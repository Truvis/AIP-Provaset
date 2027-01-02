package collect

import (
	"context"
	"errors"
	"sync"
	"time"
)

// A part of a scan that nobody has read gets a ration of a machine: so many commands, and none
// that begins after a time (docs/SPEC.md section 7.7). When it is used up the part gets no more
// answers. The command that runs then ends by itself, and the connection stays open, because
// the rest of the scan needs it.

// ErrRation is the error of a command that the ration has nothing left for.
var ErrRation = errors.New("this part of the scan may ask a machine only so much, and that is used up")

// ErrOver is the error of a command that would begin when the time for the machine is nearly over.
var ErrOver = errors.New("the time for this machine was nearly over, so it was not read")

// Ration is what a part of a scan may still ask of one machine.
type Ration struct {
	until time.Time
	// whole is true for the scan itself: it has no number of commands, and what it waits for
	// counts for the connection.
	whole bool

	mu    sync.Mutex
	left  int
	slow  int
	empty bool
}

// NewRation allows a number of commands, none of which begins after a time.
func NewRation(commands int, until time.Time) *Ration { return &Ration{left: commands, until: until} }

// Until lets no command begin after a time. What was read before that counts. Without it the end
// of the time for a machine would take everything away, its list of packages too.
func Until(end time.Time) *Ration { return &Ration{whole: true, until: end} }

// Empty reports whether something was asked for that the ration had nothing left for.
func (r *Ration) Empty() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.empty
}

// late counts a command that took too long. Three of them end the ration, and no other part of
// the scan pays for them.
func (r *Ration) late() {
	r.mu.Lock()
	r.slow++
	r.mu.Unlock()
}

func (r *Ration) take() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.whole {
		if time.Now().After(r.until) {
			r.empty = true
			return ErrOver
		}
		return nil
	}
	if r.left <= 0 || r.slow >= maxSlow || time.Now().After(r.until) {
		r.empty = true
		return ErrRation
	}
	r.left--
	return nil
}

type rationKey struct{}

// WithRation puts every command that is sent with the context on a ration.
func WithRation(ctx context.Context, r *Ration) context.Context {
	return context.WithValue(ctx, rationKey{}, r)
}

func rationOf(ctx context.Context) *Ration {
	r, _ := ctx.Value(rationKey{}).(*Ration)
	return r
}

// Spend is called by a transport before it sends a command. Without a ration it costs nothing.
func Spend(ctx context.Context) error {
	if r := rationOf(ctx); r != nil {
		return r.take()
	}
	return nil
}
