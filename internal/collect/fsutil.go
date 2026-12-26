package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
)

// errNotRegular marks a path that exists and is not a regular file where one
// is needed (a directory, a FIFO, a device). Reading such a path is refused.
var errNotRegular = errors.New("not a regular file")

// errSymlinkLoop marks a path with more symbolic link hops than
// maxSymlinkHops.
var errSymlinkLoop = errors.New("too many levels of symbolic links")

// maxSymlinkHops is the number of symbolic links one path resolution may
// follow. The Linux kernel uses the same bound.
const maxSymlinkHops = 40

// modeMask is what FileInfo.Mode carries: permission bits plus setuid,
// setgid and sticky.
const modeMask = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// pathResolver is implemented by transports that can say where a path leads
// after every symbolic link is followed. The result is an absolute, clean
// path on the target. Collectors use it to check the deny list a second
// time on the real location of a file.
type pathResolver interface {
	resolvePath(ctx context.Context, p string) (string, error)
}

// fileOpener is implemented by transports whose files are on the scanner's
// own filesystem. It lets a large file (an rpm database) be copied as a
// stream instead of being held in memory. Only regular files are opened.
type fileOpener interface {
	openFile(ctx context.Context, p string) (io.ReadCloser, int64, error)
}

// cappedRunner is implemented by transports that can run a command with an
// output limit other than DefaultMaxOutputBytes.
type cappedRunner interface {
	runCapped(ctx context.Context, argv []string, maxOut int64) (*CommandResult, error)
}

// checkTargetPath is applied by every transport to every path argument.
func checkTargetPath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("empty path: %w", fs.ErrInvalid)
	case !strings.HasPrefix(p, "/"):
		return fmt.Errorf("path %q is not absolute: %w", p, fs.ErrInvalid)
	case strings.ContainsRune(p, 0):
		return fmt.Errorf("path contains a NUL byte: %w", fs.ErrInvalid)
	case len(p) > 4096:
		return fmt.Errorf("path is longer than 4096 bytes: %w", fs.ErrInvalid)
	}
	return nil
}

// splitPath returns the components of a slash-separated path, without empty
// and "." components. ".." is kept for the caller to interpret.
func splitPath(p string) []string {
	parts := strings.Split(p, "/")
	out := parts[:0]
	for _, c := range parts {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

// readRegular returns the content of an open file when it is a regular file
// of at most maxBytes. The size is checked twice: from the file's metadata,
// and again while reading, because files under /proc report size zero and a
// file can grow.
func readRegular(f *os.File, maxBytes int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", fi.Mode().Type(), errNotRegular)
	}
	if maxBytes < 0 {
		maxBytes = 0
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%d bytes, cap %d: %w", fi.Size(), maxBytes, ErrTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("more than %d bytes: %w", maxBytes, ErrTooLarge)
	}
	return data, nil
}

// openFlags opens for reading without blocking, so that a FIFO planted where
// a configuration file is expected cannot hang the scanner. The file type is
// checked after the open and anything that is not a regular file is refused.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK

// fileInfoOf converts an os file description.
func fileInfoOf(fi fs.FileInfo) FileInfo {
	return FileInfo{Size: fi.Size(), Mode: fi.Mode() & modeMask, IsDir: fi.IsDir(), Special: !fi.IsDir() && !fi.Mode().IsRegular()}
}

// dirEntriesOf converts and sorts a directory listing.
func dirEntriesOf(entries []fs.DirEntry) []DirEntry {
	out := make([]DirEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, DirEntry{
			Name:      e.Name(),
			IsDir:     e.IsDir(),
			IsSymlink: e.Type()&fs.ModeSymlink != 0,
		})
	}
	sortDirEntries(out)
	return out
}

func sortDirEntries(entries []DirEntry) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
}

// octalMode renders a FileInfo mode as four octal digits, for example
// "0644" or "4755".
func octalMode(m fs.FileMode) string {
	v := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	return fmt.Sprintf("%04o", v)
}

// cleanAbs returns the lexically clean form of an absolute path.
func cleanAbs(p string) string {
	return path.Clean("/" + p)
}

// isNotExist reports whether err means the path is not there. A path whose
// parent is a file ("not a directory") is also not there.
func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// resolveVia follows symbolic links of p using only the Transport interface.
// It is the fallback for transports that do not implement pathResolver. An
// absolute link target restarts at the target's root, the way the target
// itself would read it.
func resolveVia(ctx context.Context, t Transport, p string) (string, error) {
	if r, ok := t.(pathResolver); ok {
		return r.resolvePath(ctx, p)
	}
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
			if len(done) > 0 {
				done = done[:len(done)-1]
			}
			continue
		}
		cur := "/" + strings.Join(append(append([]string{}, done...), c), "/")
		target, err := t.ReadLink(ctx, cur)
		if err != nil || target == "" {
			done = append(done, c)
			continue
		}
		hops++
		if hops > maxSymlinkHops {
			return "", fmt.Errorf("%s: %w", p, errSymlinkLoop)
		}
		if strings.HasPrefix(target, "/") {
			done = done[:0]
		}
		pending = append(splitPath(target), pending...)
	}
	return "/" + strings.Join(done, "/"), nil
}
