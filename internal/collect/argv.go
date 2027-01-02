package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// commandPath is the PATH every transport gives to a command. It is fixed so
// that neither the scanner's environment nor the remote account's profile
// decides which binary runs.
const commandPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// commandEnv is the environment set for every command, on every transport.
// LC_ALL=C keeps tool output in the form the parsers expect, and TZ=UTC the
// times in it.
var commandEnv = []string{"LC_ALL=C", "LANG=C", "TZ=UTC", "PATH=" + commandPath}

// Limits on an argv.
const (
	maxArgs        = 64
	maxArgLen      = 4096
	maxCommandLine = 32 << 10
)

var (
	// A bare command name: no slash, cannot start with "-" or ".".
	commandNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,63}$`)
	// An absolute path to a command.
	commandFileRE = regexp.MustCompile(`^(/[A-Za-z0-9_][A-Za-z0-9_.+-]*)+$`)
)

// errInvalidArgv marks an argv that a transport refuses to run.
var errInvalidArgv = errors.New("invalid argv")

// validateArgv is the gate every transport applies before running anything.
// The command is a bare name or an absolute path made of plain characters.
// Every argument is printable ASCII: no NUL, no newline, no other control
// character and nothing outside ASCII, so an argument can never end a line or
// smuggle a second command into a quoted string.
func validateArgv(argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: empty", errInvalidArgv)
	}
	if len(argv) > maxArgs {
		return fmt.Errorf("%w: %d arguments, at most %d", errInvalidArgv, len(argv), maxArgs)
	}
	if len(argv[0]) > 256 || !commandNameRE.MatchString(argv[0]) && !commandFileRE.MatchString(argv[0]) {
		return fmt.Errorf("%w: command %q is not a plain name or absolute path", errInvalidArgv, argv[0])
	}
	total := 0
	for i, a := range argv {
		if len(a) > maxArgLen {
			return fmt.Errorf("%w: argument %d is longer than %d bytes", errInvalidArgv, i, maxArgLen)
		}
		for j := 0; j < len(a); j++ {
			if a[j] < 0x20 || a[j] > 0x7e {
				return fmt.Errorf("%w: argument %d has a byte outside printable ASCII at offset %d", errInvalidArgv, i, j)
			}
		}
		total += len(a) + 3
	}
	if total > maxCommandLine {
		return fmt.Errorf("%w: command line is longer than %d bytes", errInvalidArgv, maxCommandLine)
	}
	return nil
}

// shellQuote returns s as one single-quoted POSIX shell word. Inside single
// quotes the shell gives no character a meaning, so the only byte that needs
// care is the single quote itself. It is written as the four bytes
// quote, backslash, quote, quote: close the quoted word, add an escaped
// quote, open a quoted word again.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellCommand builds the one string an SSH exec request carries. The remote
// side always hands that string to the account's shell, so every word is
// single-quoted, including the command name. The command runs through
// "env" with the fixed environment:
//
//	'env' 'LC_ALL=C' 'LANG=C' 'PATH=...' 'systemctl' 'is-enabled' '--' 'ssh.service'
//
// argv is validated first. An argv that fails validation is never quoted and
// never sent. prefix stands in front of it, a constant of timelimit.go.
func shellCommand(argv []string, prefix ...string) (string, error) {
	if err := validateArgv(argv); err != nil {
		return "", err
	}
	words := make([]string, 0, len(argv)+len(commandEnv)+1)
	words = append(words, shellQuote("env"))
	for _, e := range commandEnv {
		words = append(words, shellQuote(e))
	}
	for _, a := range slices.Concat(prefix, argv) {
		words = append(words, shellQuote(a))
	}
	return strings.Join(words, " "), nil
}

// capBuffer collects command output up to a limit. The first write that
// would pass the limit sets over, calls onOver once and is refused, so the
// caller can stop the command. Nothing past the limit is kept.
type capBuffer struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	limit  int64
	over   bool
	onOver func()
}

func (b *capBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.over {
		return 0, ErrTooLarge
	}
	if int64(b.buf.Len())+int64(len(p)) > b.limit {
		b.over = true
		if b.onOver != nil {
			b.onOver()
		}
		return 0, ErrTooLarge
	}
	return b.buf.Write(p)
}

func (b *capBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

func (b *capBuffer) Over() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.over
}

// outputCap returns the output limit for a command: maxOut when positive,
// else DefaultMaxOutputBytes.
func outputCap(maxOut int64) int64 {
	if maxOut > 0 {
		return maxOut
	}
	return DefaultMaxOutputBytes
}

// exitToError maps the exit codes a POSIX shell, env and docker use for "the
// command could not be started". Any other code is a result, not an error.
func exitToError(argv []string, code int) error {
	switch code {
	case 127:
		return fmt.Errorf("%s: %w", argv[0], ErrCommandNotFound)
	case 126:
		return fmt.Errorf("%s: cannot be executed on the target", argv[0])
	}
	return nil
}

// ctxErr returns the context's error, if any, so every transport method can
// stop early on a cancelled collection.
func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	return ctx.Err()
}
