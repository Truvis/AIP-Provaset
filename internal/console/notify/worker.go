package notify

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"sync"
	"time"

	"provaset/internal/console/core"
)

const (
	pollEvery = 5 * time.Second
	// atOnce is how many destinations are served at the same time.
	atOnce = 8
	// lookAhead is how many deliveries of one destination a round takes.
	lookAhead = 1000
	// single is how many events a destination gets one by one in a round. When
	// more happen at once, for example because a network went down, they come
	// in one message.
	single = 10
	// giveUp is how long a message is tried.
	giveUp = 24 * time.Hour
	// keepFor is how long the page of a destination shows a message.
	keepFor = 30 * 24 * time.Hour
)

// delays are the pauses after the first, second, ... failed try. The last try
// is at the end of the 24 hours, which makes 12 of them.
var delays = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 6 * time.Hour, 24 * time.Hour}

// Worker sends the messages. It has to run for the life of the console.
func (s *Service) Worker() core.Worker { return &worker{s: s, busy: map[string]bool{}} }

type worker struct {
	s  *Service
	wg sync.WaitGroup

	mu   sync.Mutex
	busy map[string]bool // destinations that are being served
	swep time.Time
}

func (*worker) Name() string { return "notifications" }

func (w *worker) Run(ctx context.Context) error {
	defer w.wg.Wait()
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		if err := w.round(ctx); err != nil && ctx.Err() == nil {
			w.s.log.Error("notifications", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-w.s.wake:
		}
	}
}

// round starts the work on every destination that has something due and is not
// being served. It does not wait for them, so a server that hangs holds
// nobody else up.
func (w *worker) round(ctx context.Context) error {
	if !w.s.on {
		return nil
	}
	now := w.s.time()
	if err := w.sweep(ctx, now); err != nil {
		return err
	}
	// A destination that is being served now may be done before the list is
	// looked at. What the list has for it can then be sent already. The end of
	// the work starts another round.
	w.mu.Lock()
	served := maps.Clone(w.busy)
	w.mu.Unlock()
	due, err := get(ctx, w.s, func(r core.Reader) ([]core.Delivery, error) { return r.DueDeliveries(ctx, now, lookAhead) })
	if err != nil {
		return err
	}
	for len(due) > 0 {
		id, n := due[0].DestinationID, 0
		for n < len(due) && due[n].DestinationID == id {
			n++
		}
		list := due[:n]
		due = due[n:]
		w.mu.Lock()
		start := !served[id] && !w.busy[id] && len(w.busy) < atOnce
		if start {
			w.busy[id] = true
		}
		w.mu.Unlock()
		if !start {
			continue
		}
		w.wg.Go(func() {
			err := w.s.serve(ctx, id, list)
			w.mu.Lock()
			delete(w.busy, id)
			w.mu.Unlock()
			if err != nil && ctx.Err() == nil {
				w.s.log.Error("notifications", "destination", id, "error", err)
				return
			}
			w.s.wakeUp() // there may be more, or another destination waits for a place
		})
	}
	return nil
}

// sweep deletes old messages, once an hour.
func (w *worker) sweep(ctx context.Context, now time.Time) error {
	if now.Sub(w.swep) < time.Hour {
		return nil
	}
	w.swep = now
	return w.s.store.Update(ctx, func(tx core.Tx) error {
		if sure, err := core.MayDelete(ctx, tx, now); err != nil || !sure {
			return err // the clock may run ahead
		}
		_, err := tx.DeleteOldDeliveries(ctx, now.Add(-keepFor))
		return err
	})
}

// serve sends what is due for one destination, the oldest first. After a
// failure to reach it the rest waits for the next try.
func (s *Service) serve(ctx context.Context, id string, due []core.Delivery) error {
	d, err := get(ctx, s, func(r core.Reader) (core.Destination, error) { return r.Destination(ctx, id) })
	if err != nil || !d.Enabled {
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
			return nil // deleted a moment ago, with its messages
		}
		return err
	}
	parts := split(due)
	for i, part := range parts {
		if ctx.Err() != nil {
			return nil
		}
		oldest := part[0]
		final := oldest.Attempts > 0 && s.time().Sub(oldest.CreatedAt) >= patience
		done, err := s.sendSafely(ctx, d, part, final)
		if ctx.Err() != nil && err != nil {
			return nil // the console ends. Nothing is noted, so the message is sent after the start
		}
		if err := s.note(ctx, d, part, done, err, true); err != nil {
			return err
		}
		if err == nil {
			continue
		}
		s.log.Warn("a message was not delivered", "destination", d.ID, "events", len(part), "attempt", oldest.Attempts+1, "error", reason(err))
		if errors.As(err, &unreachable{}) {
			for _, rest := range parts[i+1:] {
				if err := s.note(ctx, d, rest, outcome{}, err, false); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return nil
}

// split decides which deliveries go into one message: those of the daily
// summary, and everything that comes in a flood. A report with files goes
// alone.
func split(due []core.Delivery) (parts [][]core.Delivery) {
	var summary, events []core.Delivery
	for _, x := range due {
		switch {
		case x.Digest:
			summary = append(summary, x)
		case len(x.Notice.Attach) > 0:
			parts = append(parts, []core.Delivery{x})
		default:
			events = append(events, x)
		}
	}
	if len(events) > single {
		parts = append(parts, events)
	} else {
		for _, x := range events {
			parts = append(parts, []core.Delivery{x})
		}
	}
	if len(summary) > 0 {
		parts = append(parts, summary)
	}
	return parts
}

// sendSafely turns a fault in the program into a failed try.
func (s *Service) sendSafely(ctx context.Context, d core.Destination, part []core.Delivery, final bool) (done outcome, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("a message could not be made", "destination", d.ID, "panic", fmt.Sprint(r))
			err = errors.New("the message could not be made. The log of the console has the details")
		}
	}()
	return s.send(ctx, d, part, final)
}

// note stores what came of a try. counted is false for messages that were not
// tried themselves, because one before them did not get through.
func (s *Service) note(ctx context.Context, d core.Destination, part []core.Delivery, done outcome, failure error, counted bool) error {
	now := s.time()
	// A message that arrived is noted although the console is about to end.
	// Otherwise it would arrive twice.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.store.Update(ctx, func(tx core.Tx) error {
		for _, x := range part {
			if counted {
				x.Attempts++
			}
			if failure == nil {
				x.State, x.DeliveredAt, x.NextAttemptAt, x.LastError = core.DeliveryDelivered, now, time.Time{}, done.problem
			} else {
				x.LastError = reason(failure)
				if next, ok := nextTry(d, x, now); ok {
					x.NextAttemptAt = next
				} else {
					x.State, x.NextAttemptAt = core.DeliveryFailed, time.Time{}
				}
			}
			err := tx.UpdateDelivery(ctx, x)
			if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
				continue // the destination was deleted meanwhile
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// nextTry says when a message is tried again, or that it is given up. The 24
// hours of a daily summary begin when it was due.
func nextTry(d core.Destination, x core.Delivery, now time.Time) (time.Time, bool) {
	begin := x.CreatedAt
	if x.Digest {
		if at, err := d.DailyAt.NextAfter(x.CreatedAt, d.Zone); err == nil {
			begin = at
		}
	}
	end := begin.Add(giveUp)
	if !now.Before(end) {
		return time.Time{}, false
	}
	pause := delays[min(max(x.Attempts-1, 0), len(delays)-1)]
	// Several messages that failed together do not come back together.
	next := now.Add(pause + time.Duration(rand.Int64N(int64(pause/10)+1)))
	if next.After(end) {
		next = end
	}
	return next.Truncate(time.Millisecond), true
}
