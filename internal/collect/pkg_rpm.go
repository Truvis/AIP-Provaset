package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	// Pure Go SQLite driver registered as "sqlite". go-rpmdb needs it for
	// the sqlite rpm database of RHEL 9 and later and of Fedora.
	_ "github.com/glebarez/go-sqlite"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	"vscan/internal/model"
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

// rpmQueryArgv lists every installed package, one line each.
var rpmQueryArgv = []string{"rpm", "-qa", "--qf", rpmQueryFormat}

// collectRPM reads the rpm package list. On a live target it runs
// "rpm -qa" with the fixed query format. Offline, or when the rpm command is
// missing, it reads the database file with go-rpmdb from a private copy, so
// that nothing (not even a lock file) is written next to the original.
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
		switch {
		case err == nil && res.ExitCode == 0:
			pkgs := map[string]model.PkgFact{}
			if err := parseRPMQuery(res.Stdout, pkgs); err != nil {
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

// parseRPMQuery reads the output of rpmQueryArgv. Every line must have the
// six tab-separated fields. A line that does not makes the list unusable.
func parseRPMQuery(out []byte, pkgs map[string]model.PkgFact) error {
	if bytes.IndexByte(out, 0) >= 0 {
		return fmt.Errorf("rpm output contains a NUL byte: %w", errPkgDB)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			return fmt.Errorf("rpm output has a line with %d fields, expected 6: %w", len(f), errPkgDB)
		}
		epoch := 0
		if f[1] != "" && f[1] != "(none)" {
			n, err := strconv.Atoi(f[1])
			if err != nil || n < 0 {
				return fmt.Errorf("rpm package %s has a malformed epoch: %w", printable(f[0], 64), errPkgDB)
			}
			epoch = n
		}
		if err := addRPM(pkgs, f[0], epoch, f[2], f[3], f[4], f[5]); err != nil {
			return err
		}
	}
	return nil
}

// addRPM records one rpm package. The version is "[epoch:]version-release",
// with the epoch written only when it is not zero. The source package name
// comes from the source rpm file name.
func addRPM(pkgs map[string]model.PkgFact, name string, epoch int, version, release, arch, sourceRPM string) error {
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
	f := model.PkgFact{Version: evr, Manager: model.ManagerRPM, Arch: arch, Source: name}
	if srcName, srcVerRel, ok := splitSourceRPM(sourceRPM); ok {
		f.Source = srcName
		// The source rpm name carries no epoch. When version and release
		// are those of the binary package, Version already says it all.
		if srcVerRel != version+"-"+release {
			f.SourceVersion = srcVerRel
		}
	}
	return addPkg(pkgs, name, f)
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
	tmp, err := os.MkdirTemp("", "vscan-rpmdb-")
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
	infos, err := readRPMDB(ctx, local)
	if err != nil {
		return nil, err
	}
	pkgs := map[string]model.PkgFact{}
	for _, p := range infos {
		epoch := 0
		if p.Epoch != nil {
			epoch = *p.Epoch
		}
		if err := addRPM(pkgs, p.Name, epoch, p.Version, p.Release, p.Arch, p.SourceRpm); err != nil {
			return nil, err
		}
	}
	return pkgs, nil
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

// readRPMDB lists the packages of a local rpm database file. The file comes
// from a target and may be hostile, so the reader runs in its own goroutine
// with a recover, and a cancelled context abandons it.
func readRPMDB(ctx context.Context, localPath string) ([]*rpmdb.PackageInfo, error) {
	type result struct {
		pkgs []*rpmdb.PackageInfo
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{err: fmt.Errorf("the reader stopped on unexpected data: %w", errPkgDB)}
			}
		}()
		db, err := rpmdb.Open(localPath)
		if err != nil {
			ch <- result{err: fmt.Errorf("%s: %w", printable(err.Error(), 120), errPkgDB)}
			return
		}
		defer db.Close()
		pkgs, err := db.ListPackages()
		if err != nil {
			ch <- result{err: fmt.Errorf("%s: %w", printable(err.Error(), 120), errPkgDB)}
			return
		}
		ch <- result{pkgs: pkgs}
	}()
	select {
	case r := <-ch:
		return r.pkgs, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
