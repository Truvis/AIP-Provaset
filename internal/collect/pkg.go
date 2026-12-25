package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	apkversion "github.com/knqyf263/go-apk-version"
	debversion "github.com/knqyf263/go-deb-version"
	rpmversion "github.com/knqyf263/go-rpm-version"

	"vscan/internal/model"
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
		if found {
			c.facts.Pkg = pkgs
			return
		}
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
	}
	pkgs[name] = f
	return nil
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
		data, err := c.readFile(ctx, dpkgStatusFile, maxPkgDBBytes)
		if err != nil {
			return nil, false, err
		}
		if err := parseDpkgStatus(data, pkgs); err != nil {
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
			data, err := c.readFile(ctx, dpkgStatusDir+"/"+e.Name, DefaultMaxFileBytes)
			if err != nil {
				return nil, false, err
			}
			if err := parseDpkgStatus(data, pkgs); err != nil {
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
func parseDpkgStatus(data []byte, pkgs map[string]model.PkgFact) error {
	if bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("dpkg status contains a NUL byte: %w", errPkgDB)
	}
	var name, status, version, arch, source string
	fields := 0
	flush := func() error {
		defer func() { name, status, version, arch, source, fields = "", "", "", "", "", 0 }()
		if fields == 0 {
			return nil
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
		f := model.PkgFact{Version: version, Manager: model.ManagerDpkg, Arch: arch, Source: name}
		if source != "" {
			// "Source: name" or "Source: name (version)".
			srcName, rest, _ := strings.Cut(source, " ")
			f.Source = srcName
			rest = strings.TrimSpace(rest)
			if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
				f.SourceVersion = strings.TrimSpace(rest[1 : len(rest)-1])
			}
		}
		return addPkg(pkgs, name, f)
	}
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation of a field that is not needed
		}
		key, value, ok := strings.Cut(string(line), ":")
		if !ok {
			return fmt.Errorf("dpkg status has a line that is not a field: %w", errPkgDB)
		}
		fields++
		value = strings.TrimSpace(value)
		switch key {
		case "Package":
			name = value
		case "Status":
			status = value
		case "Version":
			version = value
		case "Architecture":
			arch = value
		case "Source":
			source = value
		}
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
		data, err := c.readFile(ctx, p, maxPkgDBBytes)
		if err != nil {
			return nil, false, err
		}
		pkgs := map[string]model.PkgFact{}
		if err := parseAPKInstalled(data, pkgs); err != nil {
			return nil, false, err
		}
		return pkgs, true, nil
	}
	return nil, false, nil
}

// parseAPKInstalled adds the packages of /lib/apk/db/installed. The file is
// a list of stanzas separated by blank lines. Each line is one letter, a
// colon and a value: P name, V version, A architecture, o origin (the source
// package).
func parseAPKInstalled(data []byte, pkgs map[string]model.PkgFact) error {
	if bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("apk database contains a NUL byte: %w", errPkgDB)
	}
	var name, version, arch, origin string
	fields := 0
	flush := func() error {
		defer func() { name, version, arch, origin, fields = "", "", "", "", 0 }()
		if fields == 0 {
			return nil
		}
		if name == "" || version == "" {
			return fmt.Errorf("apk stanza without a name or version: %w", errPkgDB)
		}
		return addPkg(pkgs, name, model.PkgFact{Version: version, Manager: model.ManagerAPK, Arch: arch, Source: origin})
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			return fmt.Errorf("apk database has a line that is not a field: %w", errPkgDB)
		}
		fields++
		value := line[2:]
		switch line[0] {
		case 'P':
			name = value
		case 'V':
			version = value
		case 'A':
			arch = value
		case 'o':
			origin = value
		}
	}
	return flush()
}
