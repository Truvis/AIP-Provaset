package engine

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"provaset/internal/console/core"
)

// KeeperOptions are the parts of a Keeper.
type KeeperOptions struct {
	Store      core.Store
	Exceptions core.Exceptions
	Tasks      core.Tasks   // nil leaves tasks alone
	Log        *slog.Logger // nil drops the lines
	Now        func() time.Time
	// ScanReports is how long the report of a scan is kept, and a deleted
	// machine for the reports about the past. Audit is how long an entry of
	// the audit log is kept.
	ScanReports, Audit time.Duration
	// Warm computes what the dashboard shows about the past, at the start and once an hour,
	// so that nobody waits for it. Nil does nothing.
	Warm func(ctx context.Context) error
}

// Keeper is the worker that ends exceptions and deletes what is past its
// retention time. Findings and their history stay as long as their machine.
type Keeper struct {
	opts KeeperOptions
	log  *slog.Logger
	now  func() time.Time
}

var _ core.Worker = (*Keeper)(nil)

// NewKeeper makes the worker.
func NewKeeper(opts KeeperOptions) *Keeper {
	k := &Keeper{opts: opts, log: logger(opts.Log), now: opts.Now}
	if k.now == nil {
		k.now = time.Now
	}
	return k
}

// Name implements core.Worker.
func (k *Keeper) Name() string { return "retention" }

const (
	sweepEvery = 10 * time.Minute
	peekEvery  = time.Minute
	purgeEvery = 6 * time.Hour
	// measureEvery is how much of a day the number of its end can miss.
	measureEvery = time.Hour
)

// Run implements core.Worker.
func (k *Keeper) Run(ctx context.Context) error {
	for round := 0; ; round++ {
		if err := k.opts.Store.Update(ctx, func(tx core.Tx) error { return core.NoteClock(ctx, tx, k.now()) }); err != nil && ctx.Err() == nil {
			k.log.Error("the clock could not be looked at", "error", err)
		}
		if n, err := k.opts.Exceptions.Sweep(ctx, core.System("exceptions")); err != nil && ctx.Err() == nil {
			k.log.Error("the exceptions could not be looked at", "error", err)
		} else if n > 0 {
			k.log.Info("exceptions ran out", "exceptions", n)
		}
		if k.opts.Tasks != nil {
			if _, err := k.opts.Tasks.Sweep(ctx, core.System("tasks")); err != nil && ctx.Err() == nil {
				k.log.Error("the tasks could not be looked at", "error", err)
			}
		}
		if round%int(measureEvery/sweepEvery) == 0 {
			if err := k.opts.Store.Update(ctx, func(tx core.Tx) error { return tx.MeasureLate(ctx) }); err != nil && ctx.Err() == nil {
				k.log.Error("how many findings are late could not be written down", "error", err)
			}
			if k.opts.Warm != nil {
				if err := k.opts.Warm(ctx); err != nil && ctx.Err() == nil {
					k.log.Error("the numbers of the past weeks could not be computed", "error", err)
				}
			}
		}
		if round%int(purgeEvery/sweepEvery) == 0 {
			if err := k.purge(ctx); err != nil && ctx.Err() == nil {
				k.log.Error("old data could not be deleted", "error", err)
			}
			if err := core.MeasureData(ctx, k.opts.Store, k.now()); err != nil && ctx.Err() == nil {
				k.log.Error("the size of the data could not be measured", "error", err)
			}
		}
		if !k.pause(ctx) {
			return nil
		}
	}
}

// pause waits for the next sweep, or until the next exception ends. Every page
// counts its findings as open from that second on, and the chart does when the end
// is in the history. An exception that is made meanwhile is seen within a minute.
func (k *Keeper) pause(ctx context.Context) bool {
	for left := sweepEvery; left > 0; {
		wait := min(left, peekEvery)
		if end := k.nextEnd(ctx); !end.IsZero() {
			if until := end.Sub(k.now()); until < wait {
				return sleep(ctx, max(until, 0)+50*time.Millisecond)
			}
		}
		if !sleep(ctx, wait) {
			return false
		}
		left -= wait
	}
	return true
}

// nextEnd is when the next exception ends, zero without one.
func (k *Keeper) nextEnd(ctx context.Context) (end time.Time) {
	yes := true
	err := k.opts.Store.View(ctx, func(r core.Reader) error {
		list, err := r.Exceptions(ctx, core.ExceptionFilter{InForce: &yes}, core.Page{Limit: 1})
		if len(list.Items) > 0 {
			end = list.Items[0].ExpiresAt
		}
		return err
	})
	if err != nil && ctx.Err() == nil {
		k.log.Error("the exceptions could not be looked at", "error", err)
	}
	return end
}

// purge deletes what is too old, each kind in a transaction of its own, and
// says so in the audit log when there was something.
func (k *Keeper) purge(ctx context.Context) error {
	// This is no data of anybody: parts that nothing points to any more.
	if err := k.opts.Store.Update(ctx, func(tx core.Tx) error { _, err := tx.SweepResults(ctx); return err }); err != nil {
		return err
	}
	now, by := k.now(), core.System("retention")
	sure := false
	if err := k.opts.Store.View(ctx, func(r core.Reader) (err error) { sure, err = core.MayDelete(ctx, r, now); return err }); err != nil {
		return err
	}
	if !sure {
		k.log.Info("nothing is deleted for its age: the console has not run for three days without a jump of the clock")
		return nil
	}
	for _, x := range []struct {
		what string
		keep time.Duration
		f    func(tx core.Tx, before time.Time) (int, error)
	}{
		{"scan reports", k.opts.ScanReports, func(tx core.Tx, before time.Time) (int, error) { return tx.DeleteScanReports(ctx, before) }},
		{"deleted machines", k.opts.ScanReports, func(tx core.Tx, before time.Time) (int, error) { return tx.PurgeMachines(ctx, before) }},
		{"logs of scans", k.opts.ScanReports, func(tx core.Tx, before time.Time) (int, error) {
			return tx.PurgeLogs(ctx, core.LogKeep{Steps: before, Detail: now.Add(-core.KeepLogDetail), Extra: now.Add(-core.KeepLogExtra), Facts: now.Add(-core.KeepFacts), MachineBytes: core.MaxMachineLogs})
		}},
		{"entries of the audit log", k.opts.Audit, func(tx core.Tx, before time.Time) (int, error) { return tx.PurgeAudit(ctx, before) }},
	} {
		if x.keep <= 0 {
			continue // no retention time is no order to delete everything
		}
		before := now.Add(-x.keep)
		if err := k.opts.Store.Update(ctx, func(tx core.Tx) error {
			n, err := x.f(tx, before)
			if err != nil || n == 0 {
				return err
			}
			k.log.Info("old data was deleted", "what", x.what, "number", n)
			e := by.Entry(now, core.ActionPurge, core.Object{Kind: "retention", Name: x.what})
			e.Details = map[string]string{"number": strconv.Itoa(n), "before": before.UTC().Format(time.RFC3339)}
			return tx.AddAudit(ctx, e)
		}); err != nil {
			return err
		}
	}
	return nil
}
