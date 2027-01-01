package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	apkversion "github.com/knqyf263/go-apk-version"
	debversion "github.com/knqyf263/go-deb-version"
	rpmversion "github.com/knqyf263/go-rpm-version"

	"provaset/internal/model"
)

// Package database locations.
const (
	dpkgStatusFile = "/var/lib/dpkg/status"
	// dpkgStatusDir holds one control stanza per file. Images built without
	// dpkg (distroless) record their packages there.
	dpkgStatusDir = "/var/lib/dpkg/status.d"
)

// apkInstalledFiles: Alpine keeps the database under /lib, which newer
// releases link to /usr/lib.
var apkInstalledFiles = []string{"/lib/apk/db/installed", "/usr/lib/apk/db/installed"}

// maxPackages caps the packages of one target. A large distribution has
// about 60,000 in its archive, and nobody installs all of them. It is a
// variable so that tests can lower it.
var maxPackages = 100_000

// maxPkgLine caps one line of a text package database. The longest lines are
// dependency lists.
const maxPkgLine = 1 << 20

// errPkgDB marks a package database that is there and cannot be trusted as
// a complete list.
var errPkgDB = errors.New("package database is malformed")

// collectPkg fills facts.Pkg from the first package database found. The
// distribution family decides which one is looked for first. A database
// that exists and cannot be read completely makes pkg unknown: a partial
// package list would let an installed package look absent.
func (c *collector) collectPkg(ctx context.Context) {
	family := ""
	if c.facts.OS != nil {
		family = c.facts.OS.Family
	}
	var order []string
	switch family {
	case "debian":
		order = []string{model.ManagerDpkg, model.ManagerRPM, model.ManagerAPK}
	case "rhel", "suse":
		order = []string{model.ManagerRPM, model.ManagerDpkg, model.ManagerAPK}
	case "alpine":
		order = []string{model.ManagerAPK, model.ManagerDpkg, model.ManagerRPM}
	default:
		order = []string{model.ManagerDpkg, model.ManagerRPM, model.ManagerAPK}
	}
	empty := ""
	for _, manager := range order {
		var (
			pkgs  map[string]model.PkgFact
			found bool
			err   error
		)
		switch manager {
		case model.ManagerDpkg:
			pkgs, found, err = c.collectDpkg(ctx)
		case model.ManagerAPK:
			pkgs, found, err = c.collectAPK(ctx)
		case model.ManagerRPM:
			pkgs, found, err = c.collectRPM(ctx)
		}
		if err != nil {
			c.unknown(model.UnknownPkg, manager+" database: "+why(err))
			return
		}
		if !found {
			continue
		}
		if len(pkgs) > 0 {
			c.facts.Pkg = pkgs
			return
		}
		// Every system lists at least its base packages. A database without
		// one was truncated or emptied, and "nothing is installed" would
		// make the target look clean.
		if empty == "" {
			empty = manager + " database: it lists no installed package"
		}
		if family != "" {
			break // it is the distribution's own database
		}
	}
	if empty != "" {
		c.unknown(model.UnknownPkg, empty)
		return
	}
	c.unknown(model.UnknownPkg, "no dpkg, rpm or apk package database found")
}

// lowerVersion reports whether a sorts before b under the package manager's
// own ordering. ok is false when either version cannot be parsed.
func lowerVersion(manager, a, b string) (lower, ok bool) {
	switch manager {
	case model.ManagerDpkg:
		va, err1 := debversion.NewVersion(a)
		vb, err2 := debversion.NewVersion(b)
		if err1 != nil || err2 != nil {
			return false, false
		}
		return va.LessThan(vb), true
	case model.ManagerRPM:
		return rpmversion.NewVersion(a).LessThan(rpmversion.NewVersion(b)), true
	case model.ManagerAPK:
		va, err1 := apkversion.NewVersion(a)
		vb, err2 := apkversion.NewVersion(b)
		if err1 != nil || err2 != nil {
			return false, false
		}
		return va.LessThan(vb), true
	}
	return false, false
}

// addPkg records one installed package. When the name is already there
// (several architectures, several kernels) the lowest version is kept,
// because the oldest installed instance decides whether the target is
// affected.
func addPkg(pkgs map[string]model.PkgFact, name string, f model.PkgFact) error {
	if !validPkgToken(name) || !validPkgToken(f.Version) {
		return fmt.Errorf("package name or version is not a plain token: %w", errPkgDB)
	}
	if !validPkgToken(f.Source) {
		f.Source = name
	}
	if f.SourceVersion == f.Version || !validPkgToken(f.SourceVersion) {
		f.SourceVersion = ""
	}
	if len(f.Arch) > 64 || !validPkgToken(f.Arch) {
		f.Arch = ""
	}
	if old, ok := pkgs[name]; ok {
		if lower, ok := lowerVersion(f.Manager, f.Version, old.Version); !ok || !lower {
			return nil
		}
	} else if len(pkgs) >= maxPackages {
		return fmt.Errorf("more than %d packages: %w", maxPackages, ErrTooLarge)
	}
	pkgs[name] = f
	return nil
}

// vendorText returns the name of a vendor for a fact: one line of printable
// text without a mail address, at most 128 bytes long. An address can be the one
// of a person, and the name alone tells who it is. Some builders write the address of
// their archive, and a login can stand in it.
func vendorText(s string) string {
	if at := strings.IndexByte(s, '<'); at >= 0 {
		s = s[:at]
	}
	return printable(redactUserInfo(strings.Join(strings.Fields(s), " ")), 120)
}

// validPkgToken accepts 1 to 256 printable ASCII characters without a space.
func validPkgToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// collectDpkg reads /var/lib/dpkg/status and the files of
// /var/lib/dpkg/status.d.
func (c *collector) collectDpkg(ctx context.Context) (map[string]model.PkgFact, bool, error) {
	pkgs := map[string]model.PkgFact{}
	found := false

	haveFile, _, err := c.exists(ctx, dpkgStatusFile)
	if err != nil {
		return nil, false, err
	}
	if haveFile {
		if err := c.parsePkgFile(ctx, dpkgStatusFile, maxPkgDBBytes, pkgs, c.dpkg); err != nil {
			return nil, false, err
		}
		found = true
	}

	haveDir, isDir, err := c.exists(ctx, dpkgStatusDir)
	if err != nil {
		return nil, false, err
	}
	if haveDir && isDir {
		entries, err := c.t.ReadDir(ctx, dpkgStatusDir)
		if err != nil {
			return nil, false, err
		}
		for _, e := range entries {
			// status.d also holds "<name>.md5sums" files.
			if e.IsDir || strings.HasSuffix(e.Name, ".md5sums") || strings.HasPrefix(e.Name, ".") {
				continue
			}
			if err := c.parsePkgFile(ctx, dpkgStatusDir+"/"+e.Name, DefaultMaxFileBytes, pkgs, c.dpkg); err != nil {
				return nil, false, err
			}
		}
		found = true
	}
	return pkgs, found, nil
}

// dpkgAbsent are the dpkg states in which no file of the package is
// unpacked. Every other state (installed, unpacked, half-configured,
// half-installed, triggers-awaited, triggers-pending) has the package's
// files on disk and counts as installed.
var dpkgAbsent = map[string]bool{"not-installed": true, "config-files": true}

// parseDpkgStatus adds the installed packages of a dpkg status file. The
// file is a list of stanzas separated by blank lines, each a list of
// "Field: value" lines. Continuation lines start with a space or a tab.
func parseDpkgStatus(r io.Reader, pkgs map[string]model.PkgFact) error {
	return parseDpkg(r, pkgs, map[string][]string{})
}

func (c *collector) dpkg(r io.Reader, pkgs map[string]model.PkgFact) error {
	if c.facts.Depends == nil {
		c.facts.Depends = map[string][]string{}
	}
	return parseDpkg(r, pkgs, c.facts.Depends)
}

// parseDpkg is parseDpkgStatus, and says in needs which packages each one needs.
func parseDpkg(r io.Reader, pkgs map[string]model.PkgFact, needs map[string][]string) error {
	var name, status, version, arch, source, origin string
	depends, provides := []string{}, []string{}
	fields, twice := 0, false
	flush := func() error {
		defer func() {
			name, status, version, arch, source, origin, fields, twice = "", "", "", "", "", "", 0, false
			depends, provides = []string{}, []string{}
		}()
		if fields == 0 {
			return nil
		}
		if twice {
			// The empty line between two packages is missing.
			return fmt.Errorf("dpkg package %s has a field twice: %w", printable(name, 64), errPkgDB)
		}
		if name == "" {
			return fmt.Errorf("dpkg stanza without a Package field: %w", errPkgDB)
		}
		if status != "" {
			words := strings.Fields(status)
			if len(words) != 3 {
				return fmt.Errorf("dpkg package %s has a malformed Status field: %w", printable(name, 64), errPkgDB)
			}
			if dpkgAbsent[words[2]] {
				return nil
			}
		}
		if version == "" {
			return fmt.Errorf("dpkg package %s has no Version field: %w", printable(name, 64), errPkgDB)
		}
		f := model.PkgFact{Version: version, Manager: model.ManagerDpkg, Arch: arch, Source: name, Vendor: vendorText(origin)}
		if source != "" {
			// "Source: name" or "Source: name (version)".
			srcName, rest, _ := strings.Cut(source, " ")
			f.Source = srcName
			rest = strings.TrimSpace(rest)
			if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
				f.SourceVersion = strings.TrimSpace(rest[1 : len(rest)-1])
			}
		}
		needs[name] = append(needs[name], depends...)
		for _, other := range provides {
			needs[other] = append(needs[other], name) // the other name stands for this package
		}
		return addPkg(pkgs, name, f)
	}
	err := eachPkgLine(r, func(line []byte) error {
		if len(bytes.TrimSpace(line)) == 0 {
			return flush()
		}
		if line[0] == ' ' || line[0] == '\t' {
			return nil // continuation of a field that is not needed
		}
		key, value, ok := strings.Cut(string(line), ":")
		if !ok {
			return fmt.Errorf("dpkg status has a line that is not a field: %w", errPkgDB)
		}
		fields++
		value = strings.TrimSpace(value)
		switch key {
		case "Package":
			twice = twice || name != ""
			name = value
		case "Status":
			twice = twice || status != ""
			status = value
		case "Version":
			twice = twice || version != ""
			version = value
		case "Architecture":
			arch = value
		case "Source":
			source = value
		case "Origin":
			origin = value
		case "Depends", "Pre-Depends", "Provides":
			for word := range strings.FieldsFuncSeq(value, func(r rune) bool { return r == ',' || r == '|' }) {
				if name, _, _ := strings.Cut(strings.TrimSpace(word), " "); name != "" {
					name, _, _ = strings.Cut(name, ":")
					if key == "Provides" {
						provides = append(provides, name)
					} else {
						depends = append(depends, name)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// collectAPK reads the Alpine installed database.
func (c *collector) collectAPK(ctx context.Context) (map[string]model.PkgFact, bool, error) {
	for _, p := range apkInstalledFiles {
		have, _, err := c.exists(ctx, p)
		if err != nil {
			return nil, false, err
		}
		if !have {
			continue
		}
		pkgs := map[string]model.PkgFact{}
		if err := c.parsePkgFile(ctx, p, maxPkgDBBytes, pkgs, parseAPKInstalled); err != nil {
			return nil, false, err
		}
		return pkgs, true, nil
	}
	return nil, false, nil
}

// parseAPKInstalled adds the packages of /lib/apk/db/installed. The file is
// a list of stanzas separated by blank lines. Each line is one letter, a
// colon and a value: P name, V version, A architecture, o origin (the source
// package), c the commit of the package tree it was built from.
func parseAPKInstalled(r io.Reader, pkgs map[string]model.PkgFact) error {
	var name, version, arch, origin, commit string
	fields, twice := 0, false
	flush := func() error {
		defer func() { name, version, arch, origin, commit, fields, twice = "", "", "", "", "", 0, false }()
		if fields == 0 {
			return nil
		}
		if twice {
			return fmt.Errorf("apk package %s has a field twice: %w", printable(name, 64), errPkgDB)
		}
		if name == "" || version == "" {
			return fmt.Errorf("apk stanza without a name or version: %w", errPkgDB)
		}
		f := model.PkgFact{Version: version, Manager: model.ManagerAPK, Arch: arch, Source: origin}
		if commit == "" {
			// Alpine builds every package from a commit. Others mostly do not.
			f.Vendor = model.NoVendor
		}
		return addPkg(pkgs, name, f)
	}
	err := eachPkgLine(r, func(raw []byte) error {
		line := string(raw)
		if line == "" {
			return flush()
		}
		if len(line) < 2 || line[1] != ':' {
			return fmt.Errorf("apk database has a line that is not a field: %w", errPkgDB)
		}
		fields++
		value := line[2:]
		switch line[0] {
		case 'P':
			twice = twice || name != ""
			name = value
		case 'V':
			twice = twice || version != ""
			version = value
		case 'A':
			arch = value
		case 'o':
			origin = value
		case 'c':
			commit = value
		}
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// parsePkgFile hands a text package database to its parser. A file on the
// scanner's own filesystem is read as a stream, so that a large one is never
// in memory as a whole. The rules of readFile apply: the deny list, regular
// files only, and an error instead of a part when the file is over the cap.
func (c *collector) parsePkgFile(ctx context.Context, p string, maxBytes int64, pkgs map[string]model.PkgFact,
	parse func(io.Reader, map[string]model.PkgFact) error) error {
	opener, ok := c.t.(fileOpener)
	if !ok {
		data, err := c.readFile(ctx, p, maxBytes)
		if err != nil {
			return err
		}
		return parse(bytes.NewReader(data), pkgs)
	}
	resolved, err := resolveVia(ctx, c.t, p)
	if err != nil {
		return err
	}
	if model.DeniedPath(resolved) {
		return fmt.Errorf("%s resolves to %s: %w", p, resolved, errDenied)
	}
	f, size, err := opener.openFile(ctx, resolved)
	if err != nil {
		return err
	}
	defer f.Close()
	if size > maxBytes {
		return fmt.Errorf("%s: %d bytes, cap %d: %w", p, size, maxBytes, ErrTooLarge)
	}
	limited := &io.LimitedReader{R: f, N: maxBytes + 1}
	if err := parse(limited, pkgs); err != nil {
		return err
	}
	if limited.N <= 0 {
		return fmt.Errorf("%s: more than %d bytes: %w", p, maxBytes, ErrTooLarge)
	}
	return nil
}

// eachPkgLine calls fn for every line of a text package database, without
// its line ending. The slice is only valid during the call.
func eachPkgLine(r io.Reader, fn func(line []byte) error) error {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 64<<10), maxPkgLine)
	for s.Scan() {
		line := bytes.TrimRight(s.Bytes(), "\r")
		if bytes.IndexByte(line, 0) >= 0 {
			return fmt.Errorf("the file contains a NUL byte: %w", errPkgDB)
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	if err := s.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("a line is longer than %d bytes: %w", maxPkgLine, errPkgDB)
		}
		return err
	}
	return nil
}
