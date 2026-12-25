package core

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"time"
)

// Actions of the stop in the audit log.
const (
	ActionScanStopAll Action = "scan.stop_all"
	ActionScanGoOn    Action = "scan.go_on"
)

const (
	// stopGrace is how long connections may end in order after a stop. What is
	// open then is closed, so that nothing is open after a second.
	stopGrace = 700 * time.Millisecond
	// stopStore is how long a stop waits for a database that is busy. Nothing
	// is contacted meanwhile. The person learns that it was not stored.
	stopStore = 10 * time.Second
)

// StopOptions are the parts that a stop of everything needs.
type StopOptions struct {
	// Gate is that of the dialer for machines.
	Gate *Gate
	// EndSearch ends the search of networks and empties its queue.
	EndSearch func(ctx context.Context, p Principal) error
	Log       *slog.Logger // may be nil
}

// SetStop is for the wiring at start, before anything runs. Without it StopAll
// answers that it is not available.
func (s *ScanService) SetStop(opts StopOptions) {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	s.stop = opts
}

// Stopped returns the stop that holds, nil without one. It asks no database,
// because every page calls it.
func (s *ScanService) Stopped(_ context.Context, p Principal) (*Stop, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return s.stop.Gate.Stopped(), nil
}

// StopAll ends every contact with machines and keeps it ended. The order is
// that of an emergency: first nothing new gets a connection, then it is stored,
// then what runs is told to end, and what is open after that is closed. A
// database that cannot be written changes nothing about the stop itself.
func (s *ScanService) StopAll(ctx context.Context, p Principal, reason string) (Stop, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Stop{}, err
	}
	gate := s.stop.Gate
	if gate == nil {
		return Stop{}, NotImplemented("Stop")
	}
	reason, err := checkStopReason(reason)
	if err != nil {
		return Stop{}, err
	}
	s.stopping.Lock()
	defer s.stopping.Unlock()
	now := s.now()
	stop := Stop{Since: now, By: p.Actor(), Reason: reason}
	if was := gate.Stopped(); was != nil {
		if !was.Unstored {
			return *was, was.Err()
		}
		stop = *was // somebody tries once more to store it
	}
	stop.Unstored = true
	gate.Close(stop)
	late := time.AfterFunc(stopGrace, gate.CloseOpen)
	defer late.Stop()
	closed := time.Now()

	// Whoever pressed the button may close the page. The rest is done all the
	// same.
	ctx = context.WithoutCancel(ctx)
	var ended []string
	err = s.storeStop(ctx, p, stop, now, &ended)
	if err == nil {
		stop.Unstored = false
		gate.Close(stop)
	} else {
		s.stop.Log.Error("everything is stopped, and that could not be stored: a restart would lift it", "error", err)
	}
	for _, id := range ended {
		s.engine.CancelScan(id)
	}
	if s.stop.EndSearch != nil {
		limited, cancel := context.WithTimeout(ctx, stopStore)
		defer cancel()
		if err := s.stop.EndSearch(limited, p); err != nil {
			s.stop.Log.Error("searches were ended by a stop, and that could not be stored", "error", err)
		}
	}
	for gate.Open() > 0 && time.Since(closed) < stopGrace {
		time.Sleep(10 * time.Millisecond)
	}
	gate.CloseOpen()
	s.stop.Log.Warn("everything was stopped by a person", "by", p.Name, "scans", len(ended))
	return stop, nil
}

// storeStop writes the stop and cancels every scan that has not ended, in one
// transaction.
func (s *ScanService) storeStop(ctx context.Context, p Principal, stop Stop, now time.Time, ended *[]string) error {
	value, err := json.Marshal(stop)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeoutCause(ctx, stopStore, errors.New("the database stayed busy"))
	defer cancel()
	return s.store.Update(ctx, func(tx Tx) error {
		scans, machines, err := cancelScans(ctx, tx, p, now)
		if err != nil {
			return err
		}
		if err := tx.SetSetting(ctx, Setting{Key: stopSetting, Value: value, UpdatedAt: now, UpdatedBy: stop.By}); err != nil {
			return err
		}
		e := p.Entry(now, ActionScanStopAll, Object{})
		e.Details = map[string]string{"reason": Visible(stop.Reason, MaxStopReason), "scans": strconv.Itoa(len(scans)), "machines": strconv.Itoa(machines)}
		*ended = scans
		return tx.AddAudit(ctx, e)
	})
}

// cancelScans ends every scan that has not ended, whatever started it, as
// Cancel does. machines is how many of theirs had not begun.
func cancelScans(ctx context.Context, tx Tx, p Principal, now time.Time) (ids []string, machines int, err error) {
	var scans []Scan
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := tx.Scans(ctx, ScanFilter{States: []ScanState{ScanQueued, ScanRunning}}, page)
		if err != nil {
			return nil, 0, err
		}
		scans = append(scans, list.Items...)
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	for _, x := range scans {
		n, err := tx.CancelQueuedTargets(ctx, x.ID, now)
		if err != nil {
			return nil, 0, err
		}
		x.State, x.FinishedAt, x.EndedBy = ScanCancelled, now, p.Actor()
		if err := tx.UpdateScan(ctx, x); err != nil {
			return nil, 0, err
		}
		ids, machines = append(ids, x.ID), machines+n
	}
	return ids, machines, nil
}

// GoOn lifts the stop. Nothing starts by that: the queue is empty, and plans
// run at their next time. A stop that cannot be taken out of the database goes
// on.
func (s *ScanService) GoOn(ctx context.Context, p Principal) (Stop, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Stop{}, err
	}
	s.stopping.Lock()
	defer s.stopping.Unlock()
	stop := s.stop.Gate.Stopped()
	if stop == nil {
		return Stop{}, Conflictf("Nothing is stopped. Somebody has lifted it already.")
	}
	now := s.now()
	if err := s.store.Update(ctx, func(tx Tx) error {
		// The queue was emptied by the stop. Something can be in it only when the
		// stop could not be stored.
		if _, _, err := cancelScans(ctx, tx, p, now); err != nil {
			return err
		}
		if err := tx.DeleteSetting(ctx, stopSetting); err != nil {
			return err
		}
		e := p.Entry(now, ActionScanGoOn, Object{})
		e.Details = map[string]string{"stopped_by": stop.By.Name, "since": stop.Since.UTC().Format(time.RFC3339), "reason": Visible(stop.Reason, MaxStopReason)}
		return tx.AddAudit(ctx, e)
	}); err != nil {
		return *stop, err
	}
	s.stop.Gate.Lift()
	s.stop.Log.Warn("a person has lifted the stop", "by", p.Name)
	s.engine.Wake()
	return *stop, nil
}
