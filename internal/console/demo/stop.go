package demo

import (
	"context"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// halted is the error of everything that would contact a machine while the
// estate is stopped.
func (w *World) halted() error {
	if w.stop != nil {
		return w.stop.Err()
	}
	return nil
}

func (s scans) Stopped(ctx context.Context, p core.Principal) (*core.Stop, error) {
	w, done := s.open(ctx)
	defer done()
	return w.stop, p.Require(core.RoleViewer)
}

func (s scans) StopAll(ctx context.Context, p core.Principal, reason string) (core.Stop, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Stop{}, err
	}
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "":
		return core.Stop{}, core.Invalidf("reason", "Say in a few words why. Everybody who opens the console reads it.")
	case len([]rune(reason)) > core.MaxStopReason:
		return core.Stop{}, core.Invalidf("reason", "The reason has at most %d characters.", core.MaxStopReason)
	case w.stop != nil && !w.stop.Unstored:
		return *w.stop, w.stop.Err()
	case w.stop != nil:
		w.stop.Unstored = false
		return *w.stop, nil
	}
	w.goOn()
	w.goOnSearching()
	now := w.now()
	w.stop = &core.Stop{Since: now, By: p.Actor(), Reason: reason}
	n := 0
	for _, x := range w.scans {
		if x.State.Ended() {
			continue
		}
		n++
		x.State, x.FinishedAt, x.EndedBy = core.ScanCancelled, now, p.Actor()
		if !x.StartedAt.Before(now) { // the first minutes of a scan of the sample are in the future
			x.StartedAt = now.Add(-time.Minute)
		}
		for i := range x.targets {
			if !x.targets[i].State.Ended() {
				x.targets[i].State = core.TargetCancelled
			}
		}
	}
	for i := range w.discoveries {
		if d := &w.discoveries[i]; !d.State.Ended() {
			d.State, d.FinishedAt = core.DiscoveryCancelled, now
		}
	}
	w.record(p, core.ActionScanStopAll, "", "", "", map[string]string{"reason": reason, "scans": itoa(n)})
	return *w.stop, nil
}

func (s scans) GoOn(ctx context.Context, p core.Principal) (core.Stop, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Stop{}, err
	}
	if w.stop == nil {
		return core.Stop{}, core.Conflictf("Nothing is stopped. Somebody has lifted it already.")
	}
	stop := *w.stop
	w.stop = nil
	w.record(p, core.ActionScanGoOn, "", "", "", map[string]string{"stopped_by": stop.By.Name, "since": stop.Since.UTC().Format(time.RFC3339), "reason": stop.Reason})
	return stop, nil
}
