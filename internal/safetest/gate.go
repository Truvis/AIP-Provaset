package safetest

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Limits for one device, whoever asks and on whatever port. They are those of
// docs/SCAN_CONTROL.md 5.1 (every_level) and no rule makes them wider.
const (
	Pause        = 10 * time.Second // between two connections to one device
	MostInAWhile = 5                // connections without a login
	While        = 10 * time.Minute
)

// ErrBudget: the device had its connections for now. Nothing was sent.
var ErrBudget = errors.New("this device was asked often enough for now")

// ErrSilent: the device did not answer a question before, so it is left alone.
var ErrSilent = errors.New("the device did not answer before and is left alone")

// Gate counts what devices were asked. One Gate serves a process: two scans must
// not add up on a device.
type Gate struct {
	mu      sync.Mutex
	devices map[string]*device
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
}

type device struct {
	turn   chan struct{} // holds one value while somebody asks
	past   []time.Time   // starts of the connections of the last While
	silent time.Time     // when it did not answer
}

// NewGate returns an empty Gate.
func NewGate() *Gate { return &Gate{devices: map[string]*device{}, now: time.Now, sleep: sleep} }

// everybody is the Gate of this process.
var everybody = NewGate()

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// enter waits for the turn of a device and for its pause, and counts one
// connection. leave has to be called when the connection is closed, with whether
// the device answered.
func (g *Gate) enter(ctx context.Context, address string) (leave func(answered bool), err error) {
	g.mu.Lock()
	for name, old := range g.devices { // what nobody has asked for a while is forgotten
		if len(old.turn) == 0 && len(old.past) > 0 && g.now().Sub(old.past[len(old.past)-1]) > While && g.now().Sub(old.silent) > While {
			delete(g.devices, name)
		}
	}
	d := g.devices[address]
	if d == nil {
		d = &device{turn: make(chan struct{}, 1)}
		g.devices[address] = d
	}
	g.mu.Unlock()

	select {
	case d.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	free := func() { <-d.turn }

	g.mu.Lock()
	now := g.now()
	for len(d.past) > 0 && now.Sub(d.past[0]) >= While {
		d.past = d.past[1:]
	}
	var wait time.Duration
	switch {
	case !d.silent.IsZero() && now.Sub(d.silent) < While:
		err = ErrSilent
	case len(d.past) >= MostInAWhile:
		err = ErrBudget
	case len(d.past) > 0:
		wait = Pause - now.Sub(d.past[len(d.past)-1])
	}
	g.mu.Unlock()
	if err == nil && wait > 0 {
		err = g.sleep(ctx, wait)
	}
	if err != nil {
		free()
		return nil, err
	}
	g.mu.Lock()
	d.past = append(d.past, g.now())
	g.mu.Unlock()
	return func(answered bool) {
		g.mu.Lock()
		if !answered {
			d.silent = g.now()
		}
		g.mu.Unlock()
		free()
	}, nil
}
