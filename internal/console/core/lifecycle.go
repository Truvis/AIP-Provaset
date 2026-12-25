package core

import (
	"slices"
	"time"

	"provaset/internal/model"
)

// This file is the finding life cycle of CONSOLE.md section 8. It is data in,
// data out: no clock, no store, no scan. The engine calls ApplyScan once per
// machine after a scan and stores the result.

// DetectionResult is what a scan says about one detection on one machine. The
// scan engine makes it. It is never derived from counts.
type DetectionResult struct {
	DetectionID string
	// Finding is the result when the detection was evaluated, with any
	// verdict, not_affected and not_applicable included. Nil means that it
	// was not evaluated, and Reason says why.
	Finding *model.Finding
	Reason  string
}

// MachineResult is what a scan says about one machine.
type MachineResult struct {
	MachineID string
	// State is completed, failed or cancelled. Results counts only after
	// completed.
	State TargetState
	Error string
	// Results has one entry for each detection that was evaluated or tried.
	Results []DetectionResult
	// Report is the entry of the machine in the scan report.
	Report *model.TargetReport
}

// ScanStamp is the context of a scan that all its machines share.
type ScanStamp struct {
	ScanID string
	At     time.Time
	// InContent reports whether a detection is part of the content the scan
	// ran with. That includes detections that were skipped because they
	// failed a check: they are in the index, and their absence is no
	// retirement.
	InContent func(detectionID string) bool
	// Compare tells "below the introduced version" from "at or above the
	// fixed one". Nil gives the general reason ResolvedOther in both cases.
	Compare model.CompareFunc
}

// FindingChange is what one finding becomes.
type FindingChange struct {
	Finding Finding
	// New is true for a finding that did not exist.
	New bool
	// Result replaces the stored scanner result. Nil keeps the stored one.
	Result *model.Finding
	Events []FindingEvent
	// EndException is set when an accepted risk ends because of this scan.
	EndException EndReason
}

// ApplyScan applies the result of one machine to its findings. current holds
// every finding of the machine, whatever its state, by detection id. newID
// makes the id of a new finding. The result has only the findings that
// change, in detection id order.
//
// A machine that failed or was cancelled changes nothing: the first rule of
// the table. The caller records the error on the machine.
func ApplyScan(machine MachineRef, current map[string]Finding, res MachineResult, stamp ScanStamp, newID func() string) []FindingChange {
	if res.State != TargetCompleted {
		return nil
	}
	results := make(map[string]DetectionResult, len(res.Results))
	for _, r := range res.Results {
		results[r.DetectionID] = r
	}
	var out []FindingChange
	for id, cur := range current {
		r, ok := results[id]
		if !ok {
			if stamp.InContent == nil || stamp.InContent(id) {
				r = DetectionResult{DetectionID: id, Reason: "the scan did not evaluate this detection"}
			} else {
				if change, changed := retire(cur, stamp); changed {
					out = append(out, change)
				}
				continue
			}
		}
		if change, changed := next(cur, r, stamp); changed {
			out = append(out, change)
		}
	}
	for id, r := range results {
		if _, known := current[id]; !known && r.Finding != nil && r.Finding.Verdict.Listed() {
			out = append(out, open(machine, id, r.Finding, stamp, newID()))
		}
	}
	slices.SortFunc(out, func(a, b FindingChange) int {
		if a.Finding.DetectionID < b.Finding.DetectionID {
			return -1
		}
		return 1
	})
	return out
}

// open makes a new finding.
func open(machine MachineRef, detectionID string, f *model.Finding, stamp ScanStamp, id string) FindingChange {
	n := Finding{ID: id, Machine: machine, DetectionID: detectionID, State: FindingOpen, FirstSeenAt: stamp.At}
	take(&n, f, stamp)
	return FindingChange{
		Finding: n, New: true, Result: f,
		Events: []FindingEvent{event(EventOpened, nil, n, stamp, "")},
	}
}

// next applies one result to a finding that exists.
func next(cur Finding, r DetectionResult, stamp ScanStamp) (FindingChange, bool) {
	switch {
	case r.Finding == nil:
		// In the content and not evaluated here: only the mark changes.
		if cur.NotChecked && cur.NotCheckedReason == r.Reason {
			return FindingChange{}, false
		}
		n := cur
		n.NotChecked, n.NotCheckedReason = true, r.Reason
		return FindingChange{Finding: n}, true
	case r.Finding.Verdict.Listed():
		return seen(cur, r.Finding, stamp), true
	}
	return resolve(cur, r.Finding, stamp)
}

// seen applies a listed verdict: an update, or the return of a finding that
// was resolved or retired.
func seen(cur Finding, f *model.Finding, stamp ScanStamp) FindingChange {
	before := cur.Snapshot()
	n := cur
	take(&n, f, stamp)
	change := FindingChange{Result: f}
	accepted := cur.AcceptedUntil.After(stamp.At)

	if cur.State != FindingOpen {
		n.State = FindingOpen
		n.Reopened++
		n.ResolvedAt, n.RetiredAt, n.Resolution = time.Time{}, time.Time{}, ""
		if accepted {
			// The accepted risk belonged to a problem that had gone away.
			change.EndException = EndReopened
		}
		change.Events = append(change.Events, event(EventReopened, &before, n, stamp, ""))
	} else {
		if accepted && Worse(before, n.Snapshot()) {
			change.EndException = EndWorse
		}
		if n.Snapshot() != before {
			change.Events = append(change.Events, event(EventChanged, &before, n, stamp, ""))
		}
	}
	if change.EndException != "" {
		n.AcceptedUntil = time.Time{}
		change.Events = append(change.Events, event(EventAcceptanceEnded, &before, n, stamp, string(change.EndException)))
	}
	change.Finding = n
	return change
}

// resolve applies not_affected or not_applicable. The finding keeps the
// verdict and the versions of the time it was open.
func resolve(cur Finding, f *model.Finding, stamp ScanStamp) (FindingChange, bool) {
	n := cur
	n.NotChecked, n.NotCheckedReason = false, ""
	n.LastScanID = stamp.ScanID
	if cur.State == FindingResolved {
		return FindingChange{Finding: n}, true
	}
	n.State = FindingResolved
	n.ResolvedAt = stamp.At
	n.RetiredAt = time.Time{}
	n.Resolution = ResolutionOf(f, stamp.Compare)
	before, after := cur.Snapshot(), n
	// The history shows the version that resolved it.
	after.InstalledVersion = f.InstalledVersion
	return FindingChange{
		Finding: n,
		Events:  []FindingEvent{event(EventResolved, &before, after, stamp, string(n.Resolution))},
	}, true
}

// retire applies the absence of the detection from the content. A finding
// that was resolved stays resolved: the fix does not become undone because
// the detection is gone.
func retire(cur Finding, stamp ScanStamp) (FindingChange, bool) {
	if cur.State != FindingOpen {
		return FindingChange{}, false
	}
	before := cur.Snapshot()
	n := cur
	n.State = FindingRetired
	n.RetiredAt = stamp.At
	n.NotChecked, n.NotCheckedReason = false, ""
	return FindingChange{
		Finding: n,
		Events:  []FindingEvent{event(EventRetired, &before, n, stamp, "")},
	}, true
}

// take copies the result of a scan into the row.
func take(n *Finding, f *model.Finding, stamp ScanStamp) {
	n.Title = f.Title
	n.Verdict, n.Basis = f.Verdict, f.Basis
	n.Severity, n.Priority = f.Severity.Label, f.Priority
	n.Tier, n.Reviewed, n.KEV = f.Tier, f.Reviewed, f.KEV
	n.Package, n.InstalledVersion, n.FixedVersion = f.Package, f.InstalledVersion, f.FixedVersion
	n.LastSeenAt, n.LastScanID = stamp.At, stamp.ScanID
	n.NotChecked, n.NotCheckedReason = false, ""
}

func event(kind EventKind, before *FindingSnapshot, after Finding, stamp ScanStamp, reason string) FindingEvent {
	return FindingEvent{
		FindingID: after.ID, At: stamp.At, Kind: kind, ScanID: stamp.ScanID,
		Before: before, After: after.Snapshot(), Reason: reason,
	}
}

// Worse reports whether a change ends an accepted risk: a move to exposed or
// to potential from any other verdict, or a higher priority.
func Worse(before, after FindingSnapshot) bool {
	if after.Verdict != before.Verdict && (after.Verdict == model.VerdictExposed || after.Verdict == model.VerdictPotential) {
		return true
	}
	return after.Priority.Rank() > before.Priority.Rank()
}

// ResolutionOf says why a result of not_affected or not_applicable resolves a
// finding.
func ResolutionOf(f *model.Finding, compare model.CompareFunc) Resolution {
	switch {
	case f.Verdict == model.VerdictNotApplicable:
		return ResolvedPackageGone
	case f.Basis == model.BasisRemoteBanner:
		return ResolvedBanner
	case f.MatchedRow == nil:
		return ResolvedOther
	}
	row := f.MatchedRow
	if row.Status == model.StatusNotAffected {
		return ResolvedNotAffected
	}
	if compare == nil || f.InstalledVersion == "" {
		return ResolvedOther
	}
	scheme := row.Ecosystem.Scheme()
	if row.Introduced != "" {
		if c, err := compare(scheme, f.InstalledVersion, row.Introduced); err != nil {
			return ResolvedOther
		} else if c < 0 {
			return ResolvedBelowIntroduced
		}
	}
	if row.Fixed != "" {
		if c, err := compare(scheme, f.InstalledVersion, row.Fixed); err == nil && c >= 0 {
			return ResolvedFixedVersion
		}
	}
	return ResolvedOther
}
