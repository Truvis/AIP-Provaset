package store

import (
	"errors"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// A new detection made eleven findings proven that were known by their version, and the
// page said "No new finding" about its content.
func TestWhatNewContentHasProven(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	update(t, s, func(tx core.Tx) error {
		var errs []error
		for v := range int64(3) {
			errs = append(errs, tx.AddContentVersion(ctx, core.ContentVersion{Version: 15 + v, ActivatedAt: now.Add(time.Duration(v) * time.Hour), KeyID: "k"}))
		}
		return errors.Join(errs...)
	})
	at := now.Add(90 * time.Minute)
	change := func(id string, before, after model.Verdict, origin core.Origin, cause core.Cause, version int64) core.FindingChange {
		f := newFinding(m, id, before, model.LevelHigh)
		f.Origin = origin
		c := history(f)
		was := f.Snapshot(at)
		f.Verdict, f.Origin = after, core.OriginDetection
		c.Finding = f
		c.Events = append(c.Events, core.FindingEvent{FindingID: f.ID, At: at, Kind: core.EventChanged, Cause: cause, ContentVersion: version, Before: &was, After: f.Snapshot(at)})
		return c
	}
	update(t, s, func(tx core.Tx) error {
		return tx.SaveFindings(ctx, []core.FindingChange{
			change("CVE-1", model.VerdictExposed, model.VerdictExposed, core.OriginFeed, core.CauseContent, 16),
			change("CVE-2", model.VerdictAffectedExposureUnknown, model.VerdictExposed, core.OriginDetection, core.CauseContent, 16),
			change("CVE-3", model.VerdictExposed, model.VerdictAffectedNotExposed, core.OriginDetection, core.CauseContent, 16), // the other way
			change("CVE-4", model.VerdictAffectedNotExposed, model.VerdictExposed, core.OriginDetection, core.CauseMachine, 16), // somebody changed a setting
		}, anna)
	})
	list := get(t, s, func(r core.Reader) (core.List[core.ContentVersion], error) {
		return r.ContentVersions(ctx, core.Page{})
	})
	got := map[int64]int{}
	for _, v := range list.Items {
		got[v.Version] = v.Proven
	}
	if len(got) != 3 || got[15] != 0 || got[16] != 2 || got[17] != 0 {
		t.Errorf("proven by version: %v, want 2 by 16", got)
	}
}
