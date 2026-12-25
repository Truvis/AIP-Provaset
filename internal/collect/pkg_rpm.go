package collect

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// rpmDBFiles are the places an rpm database is kept, newest format first in
// each directory: /var/lib/rpm (classic), /usr/lib/sysimage/rpm (SUSE and
// newer Fedora), /usr/share/rpm (image-based systems).
var rpmDBFiles = []string{
	"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages.db", "/var/lib/rpm/Packages",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/Packages.db", "/usr/lib/sysimage/rpm/Packages",
	"/usr/share/rpm/rpmdb.sqlite", "/usr/share/rpm/Packages.db", "/usr/share/rpm/Packages",
}

// rpmQueryFormat is the fixed --qf argument. The backslash sequences are
// interpreted by rpm itself, so they are passed as written.
const rpmQueryFormat = `%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`

// rpmVendorFormat also asks who built a package, and leaves the place of the
// module stream empty.
const rpmVendorFormat = `%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t\t%{VENDOR}\n`

// rpmModuleFormat asks for the module stream a package was built for as well.
const rpmModuleFormat = `%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{VENDOR}\n`

// rpmQueryArgv lists every installed package, one line each. An rpm from
// before module streams does not know the last tag and prints nothing but
// errors. rpmPlainArgv is for those.
var (
	rpmQueryArgv = []string{"rpm", "-qa", "--qf", rpmModuleFormat}
	rpmPlainArgv = []string{"rpm", "-qa", "--qf", rpmVendorFormat}
)

// collectRPM reads the rpm package list. On a live target it runs
// "rpm -qa" with the fixed query format. Offline, or when the rpm command is
// missing, it reads the database file with go-rpmdb from a private copy, so
// that nothing (not even a lock file) is written next to the original. The
// library runs in a process of its own (rpmreader.go).
func (c *collector) collectRPM(ctx context.Context) (map[string]model.PkgFact, bool, error) {
	dbFile := ""
	for _, p := range rpmDBFiles {
		have, isDir, err := c.exists(ctx, p)
		if err != nil {
			return nil, false, err
		}
		if have && !isDir {
			dbFile = p
			break
		}
	}
	if dbFile == "" {
		return nil, false, nil
	}
	if c.live {
		res, err := c.runBig(ctx, maxPkgDBBytes, rpmQueryArgv...)
		if err == nil && strings.Contains(rpmError(res.Stderr), "unknown tag") {
			res, err = c.runBig(ctx, maxPkgDBBytes, rpmPlainArgv...)
		}
		switch {
		case err == nil && res.ExitCode == 0:
			// rpm skips a header it cannot read, says so on standard error
			// and still exits with 0. The list then lacks a package that is
			// installed. Warnings, for example about a missing key, do not
			// touch the list.
			if line := rpmError(res.Stderr); line != "" {
				return nil, false, fmt.Errorf("rpm -qa reported %q: %w", line, errPkgDB)
			}
			pkgs, err := parseRPMQuery(res.Stdout)
			if err != nil {
				return nil, false, err
			}
			return pkgs, true, nil
		case err == nil:
			return nil, false, fmt.Errorf("rpm -qa exited with code %d: %s", res.ExitCode, firstLine(res.Stderr))
		case !errors.Is(err, ErrCommandNotFound):
			return nil, false, err
		}
		// No rpm command on the target: read the database file instead.
	}
	pkgs, err := c.rpmFromDB(ctx, dbFile)
	if err != nil {
		return nil, false, err
	}
	return pkgs, true, nil
}

// rpmError returns the first line of rpm's standard error that reports an
// error, or "".
func rpmError(stderr []byte) string {
	for _, line := range strings.Split(string(stderr), "\n") {
		if strings.HasPrefix(strings.ToLower(line), "error:") {
			return firstLine([]byte(line))
		}
	}
	return ""
}

// parseRPMQuery reads the output of rpmQueryArgv or rpmPlainArgv. Every line
// must have the eight tab-separated fields, or the first six or seven of them,
// as older recordings do. A line that does not makes the list unusable.
func parseRPMQuery(out []byte) (map[string]model.PkgFact, error) {
	if bytes.IndexByte(out, 0) >= 0 {
		return nil, fmt.Errorf("rpm output contains a NUL byte: %w", errPkgDB)
	}
	list := newRPMList()
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 6 || len(f) > 8 {
			return nil, fmt.Errorf("rpm output has a line with %d fields, expected 8: %w", len(f), errPkgDB)
		}
		f = append(f, "", "")[:8]
		epoch := 0
		if f[1] != "" && f[1] != "(none)" {
			n, err := strconv.Atoi(f[1])
			if err != nil || n < 0 {
				return nil, fmt.Errorf("rpm package %s has a malformed epoch: %w", printable(f[0], 64), errPkgDB)
			}
			epoch = n
		}
		if err := list.add(f[0], epoch, f[2], f[3], f[4], f[5], f[6], f[7]); err != nil {
			return nil, err
		}
	}
	return list.finish(), nil
}

// rpmList collects the packages of one rpm database.
type rpmList struct {
	pkgs map[string]model.PkgFact
	// epochs holds the epoch of every build of a source package, keyed by
	// source name and version-release. See finish.
	epochs map[string]int
}

func newRPMList() *rpmList {
	return &rpmList{pkgs: map[string]model.PkgFact{}, epochs: map[string]int{}}
}

func rpmBuild(source, verRel string) string { return source + " " + verRel }

// add records one rpm package. The version is "[epoch:]version-release",
// with the epoch written only when it is not zero. The source package name
// comes from the source rpm file name. label is the MODULARITYLABEL and vendor
// the VENDOR, "(none)" when the package has none and "" when nobody asked.
func (l *rpmList) add(name string, epoch int, version, release, arch, sourceRPM, label, vendor string) error {
	if name == "gpg-pubkey" {
		return nil // an imported signing key, not software
	}
	if version == "" || release == "" {
		return fmt.Errorf("rpm package %s has no version or release: %w", printable(name, 64), errPkgDB)
	}
	evr := version + "-" + release
	if epoch > 0 {
		evr = strconv.Itoa(epoch) + ":" + evr
	}
	if arch == "(none)" {
		arch = ""
	}
	f := model.PkgFact{Version: evr, Manager: model.ManagerRPM, Arch: arch, Source: name, Module: moduleStream(label), Vendor: vendorText(vendor)}
	if vendor != "" && f.Vendor == "" {
		f.Vendor = model.NoVendor
	}
	if srcName, srcVerRel, ok := splitSourceRPM(sourceRPM); ok {
		f.Source = srcName
		// The source rpm name carries no epoch. When version and release
		// are those of the binary package, Version already says it all.
		if srcVerRel != version+"-"+release {
			f.SourceVersion = srcVerRel
		} else {
			l.epochs[rpmBuild(srcName, srcVerRel)] = epoch
		}
	}
	return addPkg(l.pkgs, name, f)
}

var moduleStreamRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,63}:[A-Za-z0-9][A-Za-z0-9+._-]{0,63}$`)

// moduleStream returns "name:stream" of a label such as
// "nodejs:18:9070020251119205404:rhel9". Anything else gives "". A module
// build is then still known by its release, and its stream is not known.
func moduleStream(label string) string {
	parts := strings.Split(label, ":")
	if len(parts) < 3 {
		return ""
	}
	if s := parts[0] + ":" + parts[1]; moduleStreamRE.MatchString(s) {
		return s
	}
	return ""
}

// finish returns the packages. A sub-package with a version of its own, such
// as perl-IO, knows its source only by the name of the source rpm, which has
// no epoch. A package of the same build that has the version of the source,
// such as perl-libs, also has its epoch. When no such package is installed
// the source version stays without one, and the evaluation does not compare
// it with a version that has one.
func (l *rpmList) finish() map[string]model.PkgFact {
	for name, p := range l.pkgs {
		if p.SourceVersion == "" {
			continue
		}
		if epoch := l.epochs[rpmBuild(p.Source, p.SourceVersion)]; epoch > 0 {
			p.SourceVersion = strconv.Itoa(epoch) + ":" + p.SourceVersion
			l.pkgs[name] = p
		}
	}
	return l.pkgs
}

// splitSourceRPM splits "name-version-release.src.rpm" into the name and
// "version-release".
func splitSourceRPM(s string) (name, verRel string, ok bool) {
	switch {
	case strings.HasSuffix(s, ".nosrc.rpm"):
		s = strings.TrimSuffix(s, ".nosrc.rpm")
	case strings.HasSuffix(s, ".src.rpm"):
		s = strings.TrimSuffix(s, ".src.rpm")
	default:
		return "", "", false
	}
	rel := strings.LastIndexByte(s, '-')
	if rel <= 0 {
		return "", "", false
	}
	ver := strings.LastIndexByte(s[:rel], '-')
	if ver <= 0 {
		return "", "", false
	}
	return s[:ver], s[ver+1:], true
}

// rpmFromDB copies the database file to a private temporary directory on
// the scanner and reads it with go-rpmdb.
func (c *collector) rpmFromDB(ctx context.Context, dbFile string) (map[string]model.PkgFact, error) {
	tmp, err := os.MkdirTemp("", "provaset-rpmdb-")
	if err != nil {
		return nil, fmt.Errorf("temporary directory: %w", err)
	}
	defer os.RemoveAll(tmp)

	base := path.Base(dbFile)
	local := filepath.Join(tmp, base)
	if err := c.copyToLocal(ctx, dbFile, local, maxRPMDBBytes); err != nil {
		return nil, err
	}
	if base == "rpmdb.sqlite" {
		// A database that was in use when the image was taken keeps recent
		// changes in the write-ahead log next to it.
		for _, suffix := range []string{"-wal", "-shm"} {
			err := c.copyToLocal(ctx, dbFile+suffix, local+suffix, maxRPMDBBytes)
			if err != nil && !isNotExist(err) {
				return nil, err
			}
		}
	}
	records, err := readRPMDB(ctx, local)
	if err != nil {
		return nil, err
	}
	list := newRPMList()
	for _, r := range records {
		if err := list.add(r.Name, r.Epoch, r.Version, r.Release, r.Arch, r.Source, r.Module, cmp.Or(r.Vendor, model.NoVendor)); err != nil {
			return nil, err
		}
	}
	return list.finish(), nil
}

// copyToLocal copies a file from the target to the scanner, refusing
// anything larger than maxBytes.
func (c *collector) copyToLocal(ctx context.Context, src, dst string, maxBytes int64) error {
	if model.DeniedPath(src) {
		return fmt.Errorf("%s: %w", src, errDenied)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if opener, ok := c.t.(fileOpener); ok {
		in, size, err := opener.openFile(ctx, src)
		if err != nil {
			return err
		}
		defer in.Close()
		if size > maxBytes {
			return fmt.Errorf("%s: %d bytes, cap %d: %w", src, size, maxBytes, ErrTooLarge)
		}
		n, err := io.Copy(out, io.LimitReader(in, maxBytes+1))
		if err != nil {
			return err
		}
		if n > maxBytes {
			return fmt.Errorf("%s: more than %d bytes: %w", src, maxBytes, ErrTooLarge)
		}
		return out.Close()
	}
	// Command-based transports return the file in one piece, so the cap is
	// lower.
	if maxBytes > maxPkgDBBytes {
		maxBytes = maxPkgDBBytes
	}
	data, err := c.t.ReadFile(ctx, src, maxBytes)
	if err != nil {
		return err
	}
	if _, err := out.Write(data); err != nil {
		return err
	}
	return out.Close()
}
