package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"provaset/internal/model"
)

// localTransport reads the machine or container the scanner runs in.
type localTransport struct {
	id  string
	log *model.Tracer
}

func (l *localTransport) tracer() *model.Tracer { return l.log }

func openLocal(opts OpenOptions) (Transport, error) {
	id, err := os.Hostname()
	if err != nil || id == "" {
		id = "localhost"
	}
	return &localTransport{id: id, log: opts.Trace}, nil
}

func (l *localTransport) Kind() string { return model.TransportLocal }
func (l *localTransport) ID() string   { return l.id }
func (l *localTransport) Live() bool   { return true }
func (l *localTransport) Close() error { return nil }

// lookCommand finds a command in the fixed commandPath. The scanner's own
// PATH is not used.
func lookCommand(name string) (string, error) {
	if strings.HasPrefix(name, "/") {
		if isExecutableFile(name) {
			return name, nil
		}
		return "", fmt.Errorf("%s: %w", name, ErrCommandNotFound)
	}
	for _, dir := range strings.Split(commandPath, ":") {
		candidate := filepath.Join(dir, name)
		if isExecutableFile(candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s: %w", name, ErrCommandNotFound)
}

func isExecutableFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

func (l *localTransport) Run(ctx context.Context, argv []string, timeout time.Duration) (*CommandResult, error) {
	return l.run(ctx, argv, timeout, 0)
}

func (l *localTransport) run(ctx context.Context, argv []string, timeout time.Duration, maxOut int64) (*CommandResult, error) {
	return through(ctx, l, argv, maxOut, func() (*CommandResult, error) {
		if err := Spend(ctx); err != nil {
			return nil, fmt.Errorf("%s: %w", argv[0], err)
		}
		begin := time.Now()
		res, err := runLocal(ctx, argv, nil, timeout, maxOut)
		ran(l.log, begin, argv, res, err)
		return res, err
	})
}

func (l *localTransport) runCapped(ctx context.Context, argv []string, maxOut int64) (*CommandResult, error) {
	return l.run(ctx, argv, DefaultCommandTimeout, maxOut)
}

// runLocal starts argv as a child process, with no shell in between. prefix
// is put in front of argv after validation: the docker transport passes
// "docker exec ... <container>" there, the local transport passes nothing.
// When prefix is empty the command is looked up in commandPath and gets the
// fixed environment. When prefix is set, prefix[0] is an absolute path
// chosen by the caller and the child inherits the scanner's environment,
// which the docker CLI needs to find its daemon.
func runLocal(ctx context.Context, argv, prefix []string, timeout time.Duration, maxOut int64) (*CommandResult, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if err := validateArgv(argv); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if len(prefix) == 0 {
		bin, err := lookCommand(argv[0])
		if err != nil {
			return nil, err
		}
		cmd = exec.CommandContext(runCtx, bin, argv[1:]...)
		cmd.Env = append([]string{}, commandEnv...)
	} else {
		full := append(append([]string{}, prefix[1:]...), argv...)
		cmd = exec.CommandContext(runCtx, prefix[0], full...)
		cmd.Env = os.Environ()
	}
	cmd.Dir = "/"
	cmd.Stdin = nil
	limit := outputCap(maxOut)
	stdout := &capBuffer{limit: limit, onOver: cancel}
	stderr := &capBuffer{limit: limit, onOver: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second

	err := cmd.Run()
	if stdout.Over() || stderr.Over() {
		return nil, fmt.Errorf("%s: output larger than %d bytes: %w", argv[0], limit, ErrTooLarge)
	}
	if runCtx.Err() != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s: no result after %s: %w", argv[0], timeout, context.DeadlineExceeded)
	}
	res := &CommandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("%s: %w", argv[0], ErrCommandNotFound)
			}
			return nil, fmt.Errorf("%s: %w", argv[0], err)
		}
		res.ExitCode = exit.ExitCode()
		if res.ExitCode < 0 {
			return nil, fmt.Errorf("%s: %w", argv[0], errKilled)
		}
	}
	return res, nil
}

func (l *localTransport) open(ctx context.Context, p string) (*os.File, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if err := checkTargetPath(p); err != nil {
		return nil, err
	}
	// Check the type before opening: opening a device node can have side
	// effects, and a FIFO would block without O_NONBLOCK.
	fi, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", p, errNotRegular)
	}
	return os.OpenFile(p, openFlags, 0)
}

func (l *localTransport) ReadFile(ctx context.Context, p string, maxBytes int64) (data []byte, err error) {
	if l.log != nil {
		defer func(begin time.Time) { looked(l.log, model.TraceFile, begin, p, len(data), 0, err) }(time.Now())
	}
	f, err := l.open(ctx, p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err = readRegular(f, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return data, nil
}

func (l *localTransport) openFile(ctx context.Context, p string) (io.ReadCloser, int64, error) {
	f, err := l.open(ctx, p)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = fmt.Errorf("%s: %w", p, errNotRegular)
		}
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

func (l *localTransport) Stat(ctx context.Context, p string) (info FileInfo, err error) {
	if l.log != nil {
		defer func(begin time.Time) { looked(l.log, model.TraceStat, begin, p, 0, 0, err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return FileInfo{}, err
	}
	if err := checkTargetPath(p); err != nil {
		return FileInfo{}, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return FileInfo{}, err
	}
	return fileInfoOf(fi), nil
}

func (l *localTransport) ReadDir(ctx context.Context, p string) (list []DirEntry, err error) {
	if l.log != nil {
		defer func(begin time.Time) { looked(l.log, model.TraceDir, begin, p, 0, len(list), err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if err := checkTargetPath(p); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	return dirEntriesOf(entries), nil
}

func (l *localTransport) ReadLink(ctx context.Context, p string) (to string, err error) {
	if l.log != nil {
		defer func(begin time.Time) { looked(l.log, model.TraceLink, begin, p, 0, 0, err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	if err := checkTargetPath(p); err != nil {
		return "", err
	}
	return os.Readlink(p)
}

func (l *localTransport) resolvePath(ctx context.Context, p string) (to string, err error) {
	if l.log != nil {
		defer func(begin time.Time) { looked(l.log, model.TraceLink, begin, p, 0, 0, err) }(time.Now())
	}
	if err := ctxErr(ctx); err != nil {
		return "", err
	}
	if err := checkTargetPath(p); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}
