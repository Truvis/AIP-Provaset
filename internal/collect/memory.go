package collect

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// A scan looks at a machine several times: for its facts, for what a condition asks about, and
// for what runs. Each look has a collector of its own, and many of them begin with the same
// questions, such as the list of its programs. Within one scan of one machine the same command is
// sent once. A machine that is asked less is disturbed less, and over a slow line a scan is over
// sooner.
//
// What says something about single processes is asked anew every time. A process that has ended
// in the meantime would look like one that this account may not look at. Real tests ask anew too.

const (
	// maxKept bounds the answers that are kept for one machine, and maxKeptOne a single one.
	maxKept    = 12 << 20
	maxKeptOne = 4 << 20
)

// memory is what the commands of one scan of one machine have answered.
type memory struct {
	mu    sync.Mutex
	known map[string]*CommandResult
	bytes int
	saved int // commands that were not sent a second time
}

type memoryKey struct{}

// WithMemory lets the looks at one machine share their answers. It is for one scan of one
// machine: a context must not serve two.
func WithMemory(ctx context.Context) context.Context {
	return context.WithValue(ctx, memoryKey{}, &memory{known: map[string]*CommandResult{}})
}

// Fresh is the context for a question whose answer has to be the one of now.
func Fresh(ctx context.Context) context.Context {
	return context.WithValue(ctx, memoryKey{}, (*memory)(nil))
}

func memoryOf(ctx context.Context) *memory {
	m, _ := ctx.Value(memoryKey{}).(*memory)
	return m
}

// processRE matches a path that is about single processes. This account's own is none: the
// command that reads it is another one every time, and what is read of it stays.
var processRE = regexp.MustCompile(`^/proc(/?$|/[0-9*\[])`)

// lasting reports whether the same command may have the same answer a minute later.
func lasting(argv []string) bool { return !slices.ContainsFunc(argv[1:], processRE.MatchString) }

// through answers from memory, or sends the command and keeps what came. An error is never kept:
// the next one who asks may have more time, or a ration of his own.
func through(ctx context.Context, owner Transport, argv []string, maxOut int64, send func() (*CommandResult, error)) (*CommandResult, error) {
	m := memoryOf(ctx)
	if m == nil || len(argv) == 0 || ctx.Err() != nil || !lasting(argv) {
		return send()
	}
	key := fmt.Sprintf("%p", owner) + "\x00" + strconv.FormatInt(maxOut, 10) + "\x00" + strings.Join(argv, "\x00")
	m.mu.Lock()
	known := m.known[key]
	if known != nil {
		m.saved++
	}
	m.mu.Unlock()
	if known != nil {
		return known.copy(), nil
	}
	res, err := send()
	if err != nil || res == nil {
		return res, err
	}
	n := len(res.Stdout) + len(res.Stderr)
	m.mu.Lock()
	if n <= maxKeptOne && m.bytes+n <= maxKept {
		m.known[key], m.bytes = res.copy(), m.bytes+n
	}
	m.mu.Unlock()
	return res, nil
}

// copy keeps a reader that changes its answer away from the answer of the next one.
func (r *CommandResult) copy() *CommandResult {
	out := *r
	out.Stdout, out.Stderr = bytes.Clone(r.Stdout), bytes.Clone(r.Stderr)
	return &out
}
