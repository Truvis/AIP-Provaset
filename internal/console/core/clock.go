package core

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// The clock of the server decides what is old. When it runs ahead, for a minute after a
// restart of a virtual machine or for a day, everything that is written then lies in the
// future later on, and everything from before looks as if its time was over. So a stored
// time that is still to come proves nothing, and nothing is deleted for its age before
// the clock has gone evenly for some days.

const (
	// ClockSlack is how far a stored time may lie ahead: the correction of a clock that
	// is kept right is smaller.
	ClockSlack = 10 * time.Minute
	// clockGap is the longest time without a sign of the console that is no jump.
	clockGap = 24 * time.Hour
	// ClockSteady is how long the clock has to go evenly before old data is deleted.
	ClockSteady = 3 * 24 * time.Hour

	clockKey = "console.clock"
)

// InFuture reports whether a stored time lies ahead of now, so that the clock ran ahead
// when it was written, or is slow now.
func InFuture(stored, now time.Time) bool { return stored.After(now.Add(ClockSlack)) }

// clockRecord is what the console remembers about its clock.
type clockRecord struct {
	// Seen is when it looked last, Even since when the clock goes evenly, and Before when
	// it had looked before the last jump.
	Seen   time.Time `json:"seen"`
	Even   time.Time `json:"even"`
	Before time.Time `json:"before,omitzero"`
}

func readClock(ctx context.Context, r SettingReader) (c clockRecord, err error) {
	s, err := r.Setting(ctx, clockKey)
	if errors.Is(err, ErrNotFound) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(s.Value, &c)
}

// jumped reports whether so much time lies between the last look and now that the clock
// was set, or that the console was off.
func (c clockRecord) jumped(now time.Time) bool {
	gone := now.Sub(c.Seen)
	return gone > clockGap || gone < -ClockSlack
}

// NoteClock remembers that the console runs now. The keeper calls it every few minutes.
func NoteClock(ctx context.Context, tx Tx, now time.Time) error {
	c, err := readClock(ctx, tx)
	if err != nil {
		return err
	}
	if c.Seen.IsZero() || c.jumped(now) {
		c.Even, c.Before = now, c.Seen
	}
	c.Seen = now
	value, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return tx.SetSetting(ctx, Setting{Key: clockKey, Value: value, UpdatedAt: now, UpdatedBy: System("clock").Actor()})
}

// MayDelete reports whether data may go because it is old by the clock of the server.
// Without an answer nothing is deleted.
func MayDelete(ctx context.Context, r SettingReader, now time.Time) (bool, error) {
	c, err := readClock(ctx, r)
	return err == nil && !c.Seen.IsZero() && !c.jumped(now) && now.Sub(c.Even) >= ClockSteady, err
}

// TooFar returns the next run of a cadence when the planned one lies behind it. That run
// was planned while the clock ran ahead, and until its day comes nothing would start.
func (c Cadence) TooFar(planned, now time.Time) (next time.Time, too bool, err error) {
	if planned.IsZero() || !planned.After(now) {
		return planned, false, nil
	}
	next, err = c.Next(now)
	return next, err == nil && planned.After(next), err
}

// ClockDoubt says that the clock does not fit what is stored. The zero value says that
// nothing speaks against it.
type ClockDoubt struct {
	// Now is what the clock shows, Other the time that does not fit: one that is still to
	// come, or with Jump the last one before the clock went on by more than FreshDays.
	Now   time.Time `json:"now,omitzero"`
	Other time.Time `json:"other,omitzero"`
	Jump  bool      `json:"jump,omitempty"`
}

// DoubtClock says whether the clock fits what is stored. It looks at the last entry of the
// audit log, at what the console remembers, and at times that the caller knows: when the
// content was signed, and when a machine was scanned last. The next entry of the log hides
// what a clock wrote that ran ahead. The console remembers it until the clock has gone
// evenly for some days.
func DoubtClock(ctx context.Context, r Reader, now time.Time, written ...time.Time) (ClockDoubt, error) {
	last, err := r.AuditEntries(ctx, AuditFilter{}, Page{Limit: 1})
	if err != nil {
		return ClockDoubt{}, err
	}
	if len(last.Items) > 0 {
		written = append(written, last.Items[0].At)
	}
	other := time.Time{}
	for _, at := range written {
		if at.After(other) {
			other = at
		}
	}
	if InFuture(other, now) {
		return ClockDoubt{Now: now, Other: other}, nil
	}
	c, err := readClock(ctx, r)
	if err != nil || c.Seen.IsZero() {
		return ClockDoubt{}, err
	}
	before := c.Before
	if c.jumped(now) {
		before = c.Seen // the keeper has not looked since
	} else if now.Sub(c.Even) >= ClockSteady {
		return ClockDoubt{}, nil
	}
	if InFuture(before, now) { // it ran ahead a moment ago, and what was written then is still there
		return ClockDoubt{Now: now, Other: before}, nil
	}
	if before.IsZero() || now.Sub(before) <= FreshDays*24*time.Hour+ClockSteady {
		return ClockDoubt{}, nil
	}
	return ClockDoubt{Now: now, Other: before, Jump: true}, nil
}
