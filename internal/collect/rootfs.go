package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"provaset/internal/model"
)

// rootfsTransport reads a mounted filesystem tree (an unpacked image, a
// mounted disk). Nothing runs: Live is false and Run fails with ErrOffline.
//
// Every path is read the way a process chrooted into the root would read it.
// An absolute symbolic link restarts at the root, ".." never climbs above
// it, and no link can lead outside. Two independent mechanisms enforce that:
//
//  1. resolve walks the path one component at a time and follows links
//     itself, so the operating system is only ever asked about paths whose
//     components are all known not to be links.
//  2. Every system call goes through os.Root, which refuses any path that
//     would leave the directory, even if the tree is changed between the
//     walk and the call.
type rootfsTransport struct {
	path      string
	root      *os.Root
	closeOnce sync.Once
	closeErr  error
	log       *model.Tracer
}

func (r *rootfsTransport) tracer() *model.Tracer { return r.log }

func openRootfs(p string, opts OpenOptions) (Transport, error) {
	if p == "" {
		return nil, fmt.Errorf("rootfs target has no path: %w", ErrUnsupportedTarget)
	}
	if strings.ContainsRune(p, 0) {
		return nil, fmt.Errorf("rootfs path contains a NUL byte: %w", ErrUnsupportedTarget)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, fmt.Errorf("rootfs %q: %w", p, err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("rootfs: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("rootfs %q is not a directory", abs)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("rootfs: %w", err)
	}
	return &rootfsTransport{path: abs, root: root, log: opts.Trace}, nil
}

func (r *rootfsTransport) Kind() string { return model.TransportRootfs }
func (r *rootfsTransport) ID() string   { return r.path }
func (r *rootfsTransport) Live() bool   { return false }
func (r *rootfsTransport) Close() error {
	r.closeOnce.Do(func() { r.closeErr = r.root.Close() })
	return r.closeErr
}

func (r *rootfsTransport) Run(ctx context.Context, argv []string, timeout time.Duration) (*CommandResult, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	name := ""
	if len(argv) > 0 {
		name = argv[0]
	}
	return nil, fmt.Errorf("rootfs %s: %q: %w", r.path, name, ErrOffline)
}

// resolve returns the path below the root that p names, as a relative path
// with no symbolic link in it ("." for the root itself). followLast says
// whether a link in the final component is followed.
//
// A component that does not exist ends the walk with fs.ErrNotExist. A
// component used as a directory that is not one ends it with ENOTDIR.
func (r *rootfsTransport) resolve(p string, followLast bool) (string, error) {
	if err := checkTargetPath(p); err != nil {
		return "", err
	}
	pending := splitPath(p)
	var done []string
	hops := 0
	for len(pending) > 0 {
		c := pending[0]
		pending = pending[1:]
		if c == ".." {
			// Never above the root, exactly like "/.." in a chroot.
			if len(done) > 0 {
				done = done[:len(done)-1]
			}
			continue
		}
		cur := c
		if len(done) > 0 {
			cur = strings.Join(done, "/") + "/" + c
		}
		fi, err := r.root.Lstat(cur)
		if err != nil {
			return "", r.pathError("lstat", p, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 && (followLast || len(pending) > 0) {
			hops++
			if hops > maxSymlinkHops {
				return "", &fs.PathError{Op: "resolve", Path: p, Err: errSymlinkLoop}
			}
			target, err := r.root.Readlink(cur)
			if err != nil {
				return "", r.pathError("readlink", p, err)
			}
			if target == "" || strings.ContainsRune(target, 0) {
				return "", &fs.PathError{Op: "readlink", Path: p, Err: fs.ErrInvalid}
			}
			if strings.HasPrefix(target, "/") {
				// Absolute inside the image, not on the scanner's machine.
				done = done[:0]
			}
			pending = append(splitPath(target), pending...)
			continue
		}
		if len(pending) > 0 && !fi.IsDir() {
			return "", &fs.PathError{Op: "resolve", Path: p, Err: syscall.ENOTDIR}
		}
		done = append(done, c)
	}
	if len(done) == 0 {
		return ".", nil
	}
	return strings.Join(done, "/"), nil
}

// pathError rewrites an os error so that it names the path inside the image
// and not a location on the scanner's machine.
func (r *rootfsTransport) pathError(op, p string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return &fs.PathError{Op: op, Path: p, Err: pe.Err}
	}
	return &fs.PathError{Op: op, Path: p, Err: err}
}

func (r *rootfsTransport) open(ctx context.Context, p string) (*os.File, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	rel, err := r.resolve(p, true)
	if err != nil {
		return nil, err
	}
	// The type is checked before the open so that a device node in a
	// hostile image is never opened, and again on the open file.
	fi, err := r.root.Lstat(rel)
	if err != nil {
		return nil, r.pathError("lstat", p, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	f, err := r.root.OpenFile(rel, openFlags, 0)
	if err != nil {
		return nil, r.pathError("open", p, err)
	}
	return f, nil
}

func (r *rootfsTransport) ReadFile(ctx context.Context, p string, maxBytes int64) (data []byte, err error) {
	if r.log != nil {
		defer func(begin time.Time) { looked(r.log, model.TraceFile, begin, p, len(data), 0, err) }(time.Now())
	}
	f, err := r.open(ctx, p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err = readRegular(f, maxBytes)
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: p, Err: err}
	}
	return data, nil
}

func (r *rootfsTransport) openFile(ctx context.Context, p string) (io.ReadCloser, int64, error) {
	f, err := r.open(ctx, p)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = errNotRegular
		}
		return nil, 0, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	return f, fi.Size(), nil
}

func (r *rootfsTransport) Stat(ctx context.Context, p string) (info FileInfo, err error) {
	if r.log != nil {
		defer func(begin time.Time) { looked(r.log, model.TraceStat, begin, p, 0, 0, err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return FileInfo{}, err
	}
	rel, err := r.resolve(p, true)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := r.root.Lstat(rel)
	if err != nil {
		return FileInfo{}, r.pathError("stat", p, err)
	}
	return fileInfoOf(fi), nil
}

func (r *rootfsTransport) ReadDir(ctx context.Context, p string) (list []DirEntry, err error) {
	if r.log != nil {
		defer func(begin time.Time) { looked(r.log, model.TraceDir, begin, p, 0, len(list), err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	rel, err := r.resolve(p, true)
	if err != nil {
		return nil, err
	}
	fi, err := r.root.Lstat(rel)
	if err != nil {
		return nil, r.pathError("readdir", p, err)
	}
	if !fi.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: syscall.ENOTDIR}
	}
	f, err := r.root.Open(rel)
	if err != nil {
		return nil, r.pathError("readdir", p, err)
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, r.pathError("readdir", p, err)
	}
	return dirEntriesOf(entries), nil
}

func (r *rootfsTransport) ReadLink(ctx context.Context, p string) (to string, err error) {
	if r.log != nil {
		defer func(begin time.Time) { looked(r.log, model.TraceLink, begin, p, 0, 0, err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	rel, err := r.resolve(p, false)
	if err != nil {
		return "", err
	}
	target, err := r.root.Readlink(rel)
	if err != nil {
		return "", r.pathError("readlink", p, err)
	}
	return target, nil
}

// resolvePath returns the absolute path inside the image that p leads to.
func (r *rootfsTransport) resolvePath(ctx context.Context, p string) (to string, err error) {
	if r.log != nil {
		defer func(begin time.Time) { looked(r.log, model.TraceLink, begin, p, 0, 0, err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	rel, err := r.resolve(p, true)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "/", nil
	}
	return "/" + rel, nil
}
