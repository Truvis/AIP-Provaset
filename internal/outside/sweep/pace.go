package sweep

import (
	"context"
	"time"
)

// pace lets one through at a time with a gap after each. Who was held up does
// not catch up, so there is never a burst.
type pace struct {
	turn chan struct{}
	gap  time.Duration
	next time.Time // belongs to whoever has the turn
}

func newPace(gap time.Duration) *pace { return &pace{turn: make(chan struct{}, 1), gap: gap} }

// wait returns at the next free moment, or with the error of ctx.
func (p *pace) wait(ctx context.Context) error {
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.turn }()
	if err := sleep(ctx, time.Until(p.next)); err != nil {
		return err
	}
	p.next = time.Now().Add(p.gap)
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
