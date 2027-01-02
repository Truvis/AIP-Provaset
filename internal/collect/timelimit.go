package collect

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// A command that takes too long has to end on the target and not only here. The signal of
// SSH does not do that for everybody: OpenSSH refuses it when the login is root
// (session.c of 9.2p1, "session signalling requires privilege separation"), and "docker exec"
// has none. A find on a network drive that does not answer would stay, and each scan would
// add new ones. So the target itself is told how long a command may take, with "timeout" of
// coreutils or BusyBox:
// https://www.gnu.org/software/coreutils/manual/html_node/timeout-invocation.html

const (
	// maxSlow is how many commands may take too long. Then nothing more is asked: a disk that
	// does not answer keeps every process that asks it. The machine itself still answers. One
	// that does not is given up sooner (lost.go).
	maxSlow = 3
	// lateGrace is how much longer this side waits than the target.
	lateGrace = 3 * time.Second
	// killedExit is the exit code of a command that SIGKILL ended, as the shell and timeout give it.
	killedExit = 137
	// longestAnswer is the hard end of a command that may take its time.
	longestAnswer = 10 * time.Minute
)

// isLong reports whether an answer may be long: a list of packages, a program file, many
// files at once. Over a slow line it takes longer than any time limit for a question.
func isLong(maxOut int64) bool { return maxOut > DefaultMaxOutputBytes }

var (
	errTooSlow = errors.New("three commands took too long, so nothing more was asked")
	// errKilled marks a command that ended by a signal.
	errKilled = errors.New("ended by a signal")
)

// timeLimit is what one connection knows about it.
type timeLimit struct {
	// patient is true for a transport that counts the time of a long answer from the last byte
	// that came. The target cannot do that, so there it gets the hard end alone.
	patient bool
	once    sync.Once
	has     bool
	late    atomic.Int32
}

// limited is the beginning of a command line that ends itself after d.
func limited(d time.Duration) []string {
	return []string{"timeout", "-s", "KILL", strconv.Itoa(int((d + time.Second - 1) / time.Second))}
}

// run asks the target once whether it has the command, and puts it in front of every other one.
// Old versions of BusyBox write the time as an option. They say that they do not know the
// form, and are asked without it. send runs a command line that is made of the prefix and argv.
func (l *timeLimit) run(ctx context.Context, argv []string, timeout time.Duration, maxOut int64,
	send func(ctx context.Context, prefix, argv []string, timeout time.Duration, maxOut int64) (*CommandResult, error)) (*CommandResult, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	if err := validateArgv(argv); err != nil {
		return nil, err
	}
	if l.late.Load() >= maxSlow {
		return nil, fmt.Errorf("%s: %w", argv[0], errTooSlow)
	}
	if err := Spend(ctx); err != nil {
		return nil, fmt.Errorf("%s: %w", argv[0], err)
	}
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}
	var mute error
	l.once.Do(func() {
		// It gets as long as any question: a machine can take ten seconds for each.
		res, err := send(ctx, limited(DefaultCommandTimeout), []string{"true"}, min(timeout, DefaultCommandTimeout)+lateGrace, 0)
		if l.has = err == nil && res.ExitCode == 0; errors.Is(err, context.DeadlineExceeded) {
			mute = err // it does not even answer to a command that does nothing
		}
	})
	if mute != nil {
		l.late.Add(1)
		return nil, mute
	}
	var prefix []string
	wait, there := timeout, timeout
	if l.patient && isLong(maxOut) {
		there = longestAnswer
	}
	if l.has {
		if prefix = limited(there); there == timeout {
			wait += lateGrace
		}
	}
	started := time.Now()
	res, err := send(ctx, prefix, argv, wait, maxOut)
	if l.has && ctx.Err() == nil && time.Since(started) >= there && (errors.Is(err, errKilled) || res != nil && res.ExitCode == killedExit) {
		res, err = nil, fmt.Errorf("%s: no result after %s: %w", argv[0], there, context.DeadlineExceeded)
	}
	if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		if r := rationOf(ctx); r != nil && !r.whole {
			r.late()
		} else {
			l.late.Add(1)
		}
	}
	return res, err
}
