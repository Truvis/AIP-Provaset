package core

import (
	"reflect"
	"slices"
	"strings"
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
	// Origin is OriginFeed for a result that comes from version data. "" means
	// OriginDetection. ApprovedBy is who approved the batch of rows.
	Origin     Origin
	ApprovedBy string
	// Row is the digest of what the version data says. It takes the place of the
	// digest of a detection: a false alarm ends when the row changes, and not
	// when the file with the row is made anew.
	Row string
}

// MachineResult is what a scan says about one machine.
type MachineResult struct {
	// State is completed, failed or cancelled. Results counts only after
	// completed.
	State TargetState
	Error string
	// Results has one entry for each detection that was evaluated or tried.
	Results []DetectionResult
	// Report is the entry of the machine in the scan report.
	Report *model.TargetReport
	// Feeds are the files of version data that the machine was compared with,
	// each with its digest. A result of OriginFeed is one row of them.
	Feeds map[string]string
}

// ContentEntry is what the life cycle needs to know of a detection.
type ContentEntry struct {
	// SHA256 is the digest from the content index.
	SHA256 string
	// Setting is true when a setting can end the exposure: the detection has
	// a mitigation.
	Setting bool
}

// DetectionSet are the detections that a scan evaluated on one machine, with
// their digests cut to DigestLength characters. Two scans are compared with
// it: a finding of a detection that is not in the older set was found by a new
// check and is no new flaw. Version data has one entry for each file and none
// for its tens of thousands of CVEs.
type DetectionSet map[string]string

// DigestLength is how much of a digest a DetectionSet keeps. It only has to
// tell two versions of one detection apart.
const DigestLength = 16

// ShortDigest cuts a digest for a DetectionSet.
func ShortDigest(sha256 string) string { return sha256[:min(len(sha256), DigestLength)] }

// Evaluated returns the set of the detections that a result evaluated.
func (r MachineResult) Evaluated(content func(string) (ContentEntry, bool)) DetectionSet {
	out := DetectionSet{}
	for _, x := range r.Results {
		if x.Finding != nil {
			digest, listed := "", false
			if content != nil {
				var entry ContentEntry
				entry, listed = content(x.DetectionID)
				digest = ShortDigest(entry.SHA256)
			}
			if x.Origin == OriginFeed && !listed {
				continue // its file stands for it
			}
			out[x.DetectionID] = digest
		}
	}
	for file, digest := range r.Feeds {
		out[file] = ShortDigest(digest)
	}
	return out
}

// GoodScan is the last good scan of a machine, as the next one compares with
// it.
type GoodScan struct {
	ScanID         string
	At             time.Time
	ContentVersion int64
	Strict         bool
	Evaluated      DetectionSet
	// Unknown are the facts that could not be read then.
	Unknown []string
}

// ScanStamp is the context of the scan of one machine.
type ScanStamp struct {
	ScanID string
	At     time.Time
	// ReadAt is when reading the machine began. Zero means At. What a person
	// reports later than that, the scan could not see.
	ReadAt         time.Time
	ContentVersion int64
	Strict         bool
	// Content returns the entry of a detection in the content that the scan
	// ran with. ok is true also for detections that were skipped because they
	// failed a check: they are in the index, and their absence is no
	// retirement. A nil function retires nothing.
	Content func(detectionID string) (e ContentEntry, ok bool)
	// Compare tells "below the introduced version" from "at or above the
	// fixed one". Nil gives the general reason ResolvedOther in both cases.
	Compare model.CompareFunc
	// Previous is the last good scan of the machine, nil before the first.
	Previous *GoodScan
	// Policy gives the target dates. Nil gives none.
	Policy *TargetPolicy
}

// FindingChange is what one finding becomes.
type FindingChange struct {
	Finding Finding
	// New is true for a finding that did not exist.
	New bool
	// Result replaces the stored scanner result. Nil keeps the stored one.
	Result *model.Finding
	// Events are in the order in which they happened.
	Events []FindingEvent
	// Left is set when the finding leaves its exception.
	Left *LeftException
	// OnlySeen is true when the scan said the same as before: apart from
	// LastSeenAt and LastScanID the finding is as it was. That is so for
	// nearly all findings of nearly every scan, and the store has a quick way
	// for it.
	OnlySeen bool
}

// LeftException says which exception a finding left, when and why.
type LeftException struct {
	ExceptionID string
	At          time.Time
	Reason      EndReason
}

// scanned is one machine with everything that its findings share.
type scanned struct {
	ScanStamp
	machine Machine
	feeds   map[string]string
	// unknown and before are the facts that could not be read now and at the
	// last good scan.
	unknown, before map[string]bool
}

// ApplyScan applies the result of one machine to its findings. current holds
// every finding of the machine, whatever its state, by detection id. newID
// makes the id of a new finding. The result has only the findings that
// change, in detection id order.
//
// A machine that failed or was cancelled changes nothing: the first rule of
// the table. The caller records the error on the machine.
func ApplyScan(m Machine, current map[string]Finding, res MachineResult, stamp ScanStamp, newID func() string) []FindingChange {
	if res.State != TargetCompleted {
		return nil
	}
	if stamp.ReadAt.IsZero() {
		stamp.ReadAt = stamp.At
	}
	s := scanned{ScanStamp: stamp, machine: m, feeds: res.Feeds, unknown: map[string]bool{}, before: map[string]bool{}}
	if res.Report != nil {
		for _, u := range res.Report.Unknown {
			s.unknown[u.Path] = true
		}
	}
	if stamp.Previous != nil {
		for _, u := range stamp.Previous.Unknown {
			s.before[u] = true
		}
	}
	results := make(map[string]DetectionResult, len(res.Results))
	for _, r := range res.Results {
		results[r.DetectionID] = r
	}
	var out []FindingChange
	for id, cur := range current {
		if cur.State == FindingRemoved {
			continue
		}
		r, ok := results[id]
		if !ok {
			if _, listed := s.entry(id); listed || stamp.Content == nil {
				r = DetectionResult{DetectionID: id, Reason: "the scan did not evaluate this detection"}
			} else {
				if change, changed := s.retire(cur); changed {
					out = append(out, change)
				}
				continue
			}
		}
		if change, changed := s.next(cur, r); changed {
			out = append(out, change)
		}
	}
	for id, r := range results {
		if _, known := current[id]; !known && r.Finding != nil && r.Finding.Verdict.Listed() {
			out = append(out, s.open(id, r, newID()))
		}
	}
	slices.SortFunc(out, func(a, b FindingChange) int { return strings.Compare(a.Finding.DetectionID, b.Finding.DetectionID) })
	return out
}

func (s scanned) entry(id string) (ContentEntry, bool) {
	if s.Content == nil {
		return ContentEntry{}, false
	}
	return s.Content(id)
}

// open makes a new finding.
func (s scanned) open(detectionID string, r DetectionResult, id string) FindingChange {
	n := Finding{ID: id, Machine: s.machine.Ref(), DetectionID: detectionID, State: FindingOpen, FirstSeenAt: s.At, OpenedAt: s.At,
		Work: Work{State: WorkNone}, Owner: s.machine.Owner}
	s.take(&n, r)
	s.Policy.SetDue(&n, s.machine, s.At)
	cause, reason := CauseMachine, ""
	if s.Previous == nil {
		reason = ReasonFirstScan
	} else if s.newCheck(detectionID, r.Origin) {
		cause = CauseContent
	}
	return FindingChange{Finding: n, New: true, Result: r.Finding, Events: []FindingEvent{s.event(EventOpened, cause, nil, n, reason)}}
}

// newCheck reports whether the last good scan did not evaluate the detection, or
// evaluated another version of it. For a result of version data the files count:
// nobody knows which of their rows is new.
func (s scanned) newCheck(detectionID string, o Origin) bool {
	differs := func(name, digest string) bool {
		was, evaluated := s.Previous.Evaluated[name]
		return !evaluated || differ(was, ShortDigest(digest))
	}
	if o != OriginFeed {
		entry, _ := s.entry(detectionID)
		return differs(detectionID, entry.SHA256)
	}
	for file, digest := range s.feeds {
		if differs(file, digest) {
			return true
		}
	}
	return false
}

// next applies one result to a finding that exists.
func (s scanned) next(cur Finding, r DetectionResult) (FindingChange, bool) {
	change := FindingChange{Finding: cur}
	settled := s.settle(&change)
	switch {
	case r.Finding == nil:
		// In the content and not evaluated here: only the mark changes.
		if cur.NotChecked && cur.NotCheckedReason == r.Reason {
			return change, settled
		}
		change.Finding.NotChecked, change.Finding.NotCheckedReason = true, r.Reason
	case r.Finding.Verdict.Listed():
		s.seen(&change, r)
		was := cur
		was.LastSeenAt, was.LastScanID = s.At, s.ScanID
		change.OnlySeen = len(change.Events) == 0 && reflect.DeepEqual(was, change.Finding)
	default:
		return change, s.resolve(&change, r.Finding) || settled
	}
	return change, true
}

// settle records the end of an exception that ran out before this scan, at
// the moment it ran out. Nothing that happens later may be written before it.
func (s scanned) settle(c *FindingChange) bool {
	f := &c.Finding
	if f.ExceptionID == "" || f.AcceptedUntil.After(s.At) {
		return false
	}
	c.Left, c.Events = leave(f, EndExpired, f.AcceptedUntil, FindingEvent{Cause: CausePerson}, c.Events)
	return true
}

// leave takes a finding out of its exception and adds the event. e has the
// cause and the scan.
func leave(f *Finding, reason EndReason, at time.Time, e FindingEvent, events []FindingEvent) (*LeftException, []FindingEvent) {
	left := &LeftException{ExceptionID: f.ExceptionID, At: at, Reason: reason}
	before := f.Snapshot(at.Add(-time.Millisecond))
	f.Uncover(at)
	e.FindingID, e.At, e.Kind, e.Before, e.After, e.Reason = f.ID, at, EventAcceptanceEnded, &before, f.Snapshot(at), string(reason)
	return left, append(events, e)
}

// LeaveException is the change of a finding whose exception ends for a reason
// outside of a scan. The store uses it.
func LeaveException(f Finding, reason EndReason, by Actor, at time.Time) FindingChange {
	c := FindingChange{Finding: f}
	cause := CausePerson
	if reason == EndDetectionChanged {
		cause = CauseContent
	}
	c.Left, c.Events = leave(&c.Finding, reason, at, FindingEvent{Cause: cause, By: by}, nil)
	return c
}

// CoverFinding is the change of a finding that an exception starts to cover.
func CoverFinding(f Finding, x Exception, by Actor, at time.Time) FindingChange {
	before := f.Snapshot(at)
	x.Cover(&f, at)
	return FindingChange{Finding: f, Events: []FindingEvent{{
		FindingID: f.ID, At: at, Kind: EventAccepted, Cause: CausePerson, By: by, Before: &before, After: f.Snapshot(at), Reason: x.Reason,
	}}}
}

// seen applies a listed verdict: an update, or the return of a finding that
// was resolved or retired.
func (s scanned) seen(c *FindingChange, r DetectionResult) {
	cur, f := c.Finding, r.Finding
	before := cur.Snapshot(s.At)
	n := &c.Finding
	s.take(n, r)
	c.Result = f
	cause := s.cause(cur, n, f)

	if cur.State != FindingOpen {
		n.State, n.OpenedAt = FindingOpen, s.At
		n.Reopened++
		n.ClosedAt, n.Resolution = time.Time{}, ""
		// A new episode starts with a new target and new work. Owner, note
		// and ticket link stay.
		n.DueAt, n.DueRule, n.DueDays, n.Work.DueAt = time.Time{}, "", 0, time.Time{}
		n.Work.State, n.Work.StateAt = WorkNone, time.Time{}
		s.Policy.SetDue(n, s.machine, s.At)
		c.Events = append(c.Events, s.event(EventReopened, cause, &before, *n, ""))
		return
	}
	s.Policy.SetDue(n, s.machine, s.At)
	if n.Accepted(s.At) {
		reason := EndReason("")
		switch {
		case n.ExceptionKind == ExceptionFalseAlarm && differ(cur.DetectionSHA256, n.DetectionSHA256):
			reason = EndDetectionChanged
		case Worse(before, n.Snapshot(s.At)):
			reason = EndWorse
		}
		if reason != "" {
			// The change comes first, so that the history reads in order.
			c.Events = append(c.Events, s.event(EventChanged, cause, &before, *n, ""))
			if n.Snapshot(s.At) == before {
				c.Events = c.Events[:len(c.Events)-1]
			}
			c.Left, c.Events = leave(n, reason, s.At, FindingEvent{Cause: cause, ScanID: s.ScanID, ContentVersion: s.ContentVersion}, c.Events)
			return
		}
	}
	if n.Snapshot(s.At) != before {
		c.Events = append(c.Events, s.event(EventChanged, cause, &before, *n, ""))
	}
	if n.Work.State == WorkReportedFixed && n.Work.StateAt.Before(s.ReadAt) {
		was := n.Work
		n.Work.State, n.Work.StateAt = WorkInProgress, s.At
		now := n.Snapshot(s.At)
		e := s.event(EventNotFixed, CauseMachine, &now, *n, "")
		is := n.Work
		e.WorkBefore, e.WorkAfter = &was, &is
		c.Events = append(c.Events, e)
	}
}

// resolve applies not_affected or not_applicable. The finding keeps the
// verdict and the versions of the time it was open.
//
// Nothing changes for a finding that is resolved already. It keeps the scan
// that closed it, and a machine with a long history is not written again
// after every scan.
func (s scanned) resolve(c *FindingChange, f *model.Finding) (changed bool) {
	cur := c.Finding
	n := &c.Finding
	n.NotChecked, n.NotCheckedReason = false, ""
	if cur.State == FindingResolved {
		return cur.NotChecked
	}
	n.LastScanID = s.ScanID
	if e, ok := s.entry(n.DetectionID); ok && cur.Origin != OriginFeed {
		n.DetectionSHA256 = e.SHA256
	}
	before := cur.Snapshot(s.At)
	n.State, n.Resolution = FindingResolved, ResolutionOf(f, s.Compare)
	if cur.State == FindingOpen { // a retired finding was closed before
		n.ClosedAt = s.At
	}
	after := *n
	// The history shows the version that resolved it.
	after.InstalledVersion = f.InstalledVersion
	c.Events = append(c.Events, s.event(EventResolved, s.cause(cur, &after, f), &before, after, string(n.Resolution)))
	s.close(c)
	return true
}

// retire applies the absence of the detection from the content. A finding
// that was resolved stays resolved: the fix does not become undone because
// the detection is gone.
func (s scanned) retire(cur Finding) (FindingChange, bool) {
	c := FindingChange{Finding: cur}
	settled := s.settle(&c)
	if cur.State != FindingOpen {
		return c, settled
	}
	before := c.Finding.Snapshot(s.At)
	n := &c.Finding
	n.State, n.ClosedAt, n.LastScanID = FindingRetired, s.At, s.ScanID
	n.NotChecked, n.NotCheckedReason = false, ""
	c.Events = append(c.Events, s.event(EventRetired, CauseContent, &before, *n, ""))
	s.close(&c)
	return c, true
}

// close ends the exception of a finding that has just been closed, and the
// work on it.
func (s scanned) close(c *FindingChange) {
	n := &c.Finding
	n.Work.State, n.Work.StateAt = WorkNone, time.Time{}
	if n.ExceptionID != "" {
		c.Left, c.Events = leave(n, EndClosed, s.At, FindingEvent{Cause: CauseMachine, ScanID: s.ScanID, ContentVersion: s.ContentVersion}, c.Events)
	}
}

// take copies the result of a scan into the row.
func (s scanned) take(n *Finding, r DetectionResult) {
	f := r.Finding
	n.Origin, n.ApprovedBy = r.Origin, r.ApprovedBy
	if n.Origin == "" {
		n.Origin = OriginDetection
	}
	entry, listed := s.entry(n.DetectionID)
	n.Title = f.Title
	n.Verdict, n.Basis = f.Verdict, f.Basis
	n.Severity, n.Priority = f.Severity.Label, f.Priority
	n.Tier, n.Reviewed, n.KEV = f.Tier, f.Reviewed, f.KEV
	n.Package, n.InstalledVersion, n.FixedVersion = f.Package, f.InstalledVersion, f.FixedVersion
	n.Fix = FixOf(f, entry.Setting)
	n.MissingFacts = nil
	if len(f.MissingFacts) > 0 {
		n.MissingFacts = slices.Clone(f.MissingFacts)
	}
	n.LastSeenAt, n.LastScanID = s.At, s.ScanID
	n.NotChecked, n.NotCheckedReason = false, ""
	switch {
	case r.Origin == OriginFeed:
		n.DetectionSHA256 = r.Row
	case listed:
		n.DetectionSHA256 = entry.SHA256
	}
}

// cause says why the answer of a detection is different from the one before.
// The rules are in the order of how sure they are:
//
//  1. Another installed version: the machine changed.
//  2. Another version of the detection: the content changed.
//  3. One of the two answers rests on a fact that could not be read, and the
//     other does not: the access changed.
//  4. Only the priority differs, and only one of the scans was strict: the
//     mode of the scan changed.
//  5. Anything else is a setting or a package of the machine.
func (s scanned) cause(cur Finding, n *Finding, f *model.Finding) Cause {
	blindBefore := slices.ContainsFunc(cur.MissingFacts, func(p string) bool { return s.before[p] })
	blindNow := slices.ContainsFunc(f.MissingFacts, func(p string) bool { return s.unknown[p] })
	switch {
	case cur.InstalledVersion != "" && f.InstalledVersion != "" && cur.InstalledVersion != f.InstalledVersion:
		return CauseMachine
	case differ(cur.DetectionSHA256, n.DetectionSHA256):
		return CauseContent
	case blindBefore != blindNow:
		return CauseAccess
	case cur.Verdict == f.Verdict && cur.Priority != f.Priority && s.Previous != nil && s.Previous.Strict != s.Strict:
		return CauseMode
	}
	return CauseMachine
}

func (s scanned) event(kind EventKind, cause Cause, before *FindingSnapshot, after Finding, reason string) FindingEvent {
	return FindingEvent{
		FindingID: after.ID, At: s.At, Kind: kind, Cause: cause, ScanID: s.ScanID, ContentVersion: s.ContentVersion,
		Before: before, After: after.Snapshot(s.At), Reason: reason,
	}
}

// Worse reports whether a change takes a finding out of its exception: a move
// to exposed or to potential from any other verdict, or a higher priority.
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
