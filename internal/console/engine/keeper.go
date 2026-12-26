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
	purgeEvery = 6 * time.Hour
)

// Run implements core.Worker.
func (k *Keeper) Run(ctx context.Context) error {
	for round := 0; ; round++ {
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
		if round%int(purgeEvery/sweepEvery) == 0 {
			if err := k.purge(ctx); err != nil && ctx.Err() == nil {
				k.log.Error("old data could not be deleted", "error", err)
			}
		}
		if !sleep(ctx, sweepEvery) {
			return nil
		}
	}
}

// purge deletes what is too old, each kind in a transaction of its own, and
// says so in the audit log when there was something.
func (k *Keeper) purge(ctx context.Context) error {
	// This is no data of anybody: parts that nothing points to any more.
	if err := k.opts.Store.Update(ctx, func(tx core.Tx) error { _, err := tx.SweepResults(ctx); return err }); err != nil {
		return err
	}
	now, by := k.now(), core.System("retention")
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
