package collect

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// remoteFS implements the file half of Transport on top of a command
// runner, for targets that are only reachable by running commands (ssh,
// docker exec). It uses four read-only tools that GNU coreutils, findutils
// and BusyBox all provide: stat, head, find and readlink. Every path is
// passed as its own argument after "--".
type remoteFS struct {
	// run executes argv on the target with an output cap (0 means the
	// default).
	run func(ctx context.Context, argv []string, timeout time.Duration, maxOut int64) (*CommandResult, error)
}

// File type bits of st_mode, as printed by "stat -c %f".
const (
	sIFMT  = 0o170000
	sIFDIR = 0o040000
	sIFREG = 0o100000
	sIFLNK = 0o120000
)

// toolError turns a failed tool run into an error. With LC_ALL=C the tools
// name the cause in English, which is the only portable signal there is.
func toolError(tool, p string, res *CommandResult) error {
	msg := strings.ToLower(string(res.Stderr))
	switch {
	case strings.Contains(msg, "no such file or directory"):
		return &fs.PathError{Op: tool, Path: p, Err: fs.ErrNotExist}
	case strings.Contains(msg, "not a directory"):
		return &fs.PathError{Op: tool, Path: p, Err: syscall.ENOTDIR}
	case strings.Contains(msg, "permission denied"), strings.Contains(msg, "operation not permitted"):
		return &fs.PathError{Op: tool, Path: p, Err: fs.ErrPermission}
	case strings.Contains(msg, "too many levels of symbolic links"):
		return &fs.PathError{Op: tool, Path: p, Err: errSymlinkLoop}
	}
	return &fs.PathError{Op: tool, Path: p, Err: fmt.Errorf("exit code %d: %s", res.ExitCode, firstLine(res.Stderr))}
}

// firstLine returns the first line of tool output, shortened and with
// anything unprintable replaced, for use in an error or a reason.
func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return printable(s, 160)
}

// printable returns s cut to max bytes with every byte outside printable
// ASCII replaced by "?".
func printable(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	out := []byte(s)
	for i, c := range out {
		if c < 0x20 || c > 0x7e {
			out[i] = '?'
		}
	}
	return strings.TrimSpace(string(out))
}

// rawStat runs "stat -L -c '%s %f' -- p" and returns the size and the raw
// st_mode. -L follows symbolic links.
func (r remoteFS) rawStat(ctx context.Context, p string, follow bool) (size int64, mode uint32, err error) {
	if err := ctxErr(ctx); err != nil {
		return 0, 0, err
	}
	if err := checkTargetPath(p); err != nil {
		return 0, 0, err
	}
	argv := []string{"stat"}
	if follow {
		argv = append(argv, "-L")
	}
	argv = append(argv, "-c", "%s %f", "--", p)
	res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
	if err != nil {
		return 0, 0, err
	}
	if res.ExitCode != 0 {
		return 0, 0, toolError("stat", p, res)
	}
	fields := strings.Fields(string(res.Stdout))
	if len(fields) != 2 {
		return 0, 0, &fs.PathError{Op: "stat", Path: p, Err: fmt.Errorf("unexpected output %q", firstLine(res.Stdout))}
	}
	size, err1 := strconv.ParseInt(fields[0], 10, 64)
	m, err2 := strconv.ParseUint(fields[1], 16, 32)
	if err1 != nil || err2 != nil || size < 0 {
		return 0, 0, &fs.PathError{Op: "stat", Path: p, Err: fmt.Errorf("unexpected output %q", firstLine(res.Stdout))}
	}
	return size, uint32(m), nil
}

// fileModeOf converts a raw st_mode into the bits FileInfo.Mode carries.
func fileModeOf(raw uint32) fs.FileMode {
	m := fs.FileMode(raw & 0o777)
	if raw&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if raw&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if raw&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	return m
}

func (r remoteFS) Stat(ctx context.Context, p string) (FileInfo, error) {
	size, raw, err := r.rawStat(ctx, p, true)
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Size: size, Mode: fileModeOf(raw), IsDir: raw&sIFMT == sIFDIR, Special: raw&sIFMT != sIFDIR && raw&sIFMT != sIFREG}, nil
}

// ReadFile checks the type and size with stat, then reads at most
// maxBytes+1 bytes with head so that a file that grew, or one under /proc
// that reports size zero, is still caught by the cap.
func (r remoteFS) ReadFile(ctx context.Context, p string, maxBytes int64) ([]byte, error) {
	size, raw, err := r.rawStat(ctx, p, true)
	if err != nil {
		return nil, err
	}
	if raw&sIFMT != sIFREG {
		return nil, &fs.PathError{Op: "read", Path: p, Err: errNotRegular}
	}
	if maxBytes < 0 {
		maxBytes = 0
	}
	if size > maxBytes {
		return nil, &fs.PathError{Op: "read", Path: p, Err: fmt.Errorf("%d bytes, cap %d: %w", size, maxBytes, ErrTooLarge)}
	}
	argv := []string{"head", "-c", strconv.FormatInt(maxBytes+1, 10), "--", p}
	res, err := r.run(ctx, argv, DefaultCommandTimeout, maxBytes+2)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, toolError("read", p, res)
	}
	if int64(len(res.Stdout)) > maxBytes {
		return nil, &fs.PathError{Op: "read", Path: p, Err: fmt.Errorf("more than %d bytes: %w", maxBytes, ErrTooLarge)}
	}
	return res.Stdout, nil
}

// ReadDir lists a directory with
//
//	find -H <dir> -mindepth 1 -maxdepth 1 -exec stat -c "%f %n" -- {} +
//
// which prints the raw mode and the full path of each entry, one per line,
// without following links. A line that does not have that shape (a name
// with a newline in it) makes the whole listing an error. A partial listing
// is never returned.
func (r remoteFS) ReadDir(ctx context.Context, p string) ([]DirEntry, error) {
	_, raw, err := r.rawStat(ctx, p, true)
	if err != nil {
		return nil, err
	}
	if raw&sIFMT != sIFDIR {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: syscall.ENOTDIR}
	}
	argv := []string{"find", "-H", p, "-mindepth", "1", "-maxdepth", "1", "-exec", "stat", "-c", "%f %n", "--", "{}", "+"}
	res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, toolError("readdir", p, res)
	}
	prefix := strings.TrimSuffix(p, "/") + "/"
	var out []DirEntry
	for _, line := range bytes.Split(res.Stdout, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		modeText, full, ok := strings.Cut(string(line), " ")
		m, perr := strconv.ParseUint(modeText, 16, 32)
		name := strings.TrimPrefix(full, prefix)
		if !ok || perr != nil || !strings.HasPrefix(full, prefix) || name == "" || strings.Contains(name, "/") {
			return nil, &fs.PathError{Op: "readdir", Path: p, Err: fmt.Errorf("unexpected line %q", printable(string(line), 80))}
		}
		out = append(out, DirEntry{
			Name:      name,
			IsDir:     uint32(m)&sIFMT == sIFDIR,
			IsSymlink: uint32(m)&sIFMT == sIFLNK,
		})
	}
	sortDirEntries(out)
	return out, nil
}

func (r remoteFS) ReadLink(ctx context.Context, p string) (string, error) {
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	if err := checkTargetPath(p); err != nil {
		return "", err
	}
	res, err := r.run(ctx, []string{"readlink", "--", p}, DefaultCommandTimeout, 0)
	if err != nil {
		return "", err
	}
	target := strings.TrimSuffix(string(res.Stdout), "\n")
	if res.ExitCode != 0 || target == "" {
		// readlink says nothing about why. Not a link and not there look
		// the same.
		return "", &fs.PathError{Op: "readlink", Path: p, Err: fs.ErrInvalid}
	}
	return target, nil
}

// resolvePath asks the target where p leads with "readlink -f". The error is
// fs.ErrNotExist only when stat says that the path is not there.
func (r remoteFS) resolvePath(ctx context.Context, p string) (string, error) {
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	if err := checkTargetPath(p); err != nil {
		return "", err
	}
	res, err := r.run(ctx, []string{"readlink", "-f", "--", p}, DefaultCommandTimeout, 0)
	if err != nil {
		return "", err
	}
	resolved := strings.TrimSuffix(string(res.Stdout), "\n")
	if res.ExitCode != 0 || resolved == "" {
		// "readlink -f" fails without a word, whether the path is not there
		// or lies in a directory this account cannot enter. The first is a
		// known absence and the second is unknown. stat names the cause.
		if _, _, err := r.rawStat(ctx, p, true); err != nil {
			return "", err
		}
		return "", &fs.PathError{Op: "resolve", Path: p, Err: fmt.Errorf("readlink -f exited with code %d", res.ExitCode)}
	}
	if !strings.HasPrefix(resolved, "/") || strings.ContainsAny(resolved, "\n\x00") {
		return "", &fs.PathError{Op: "resolve", Path: p, Err: fmt.Errorf("unexpected output %q", printable(resolved, 80))}
	}
	return cleanAbs(resolved), nil
}
