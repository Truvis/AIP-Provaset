package engine

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/rows"
)

// The records about attacks come from the content in use. The store keeps the
// short form for each flaw, so that lists can filter by it. This file writes that
// form when new content comes into use, tells what is different, and marks the
// open findings without waiting for a scan (docs/research/intel.md 3.2).

var _ core.AttackContent = (*Content)(nil)

// Bounds of one transaction. There is one writer, and people wait for it.
const (
	attackStatesAtOnce   = 20_000
	attackFindingsAtOnce = 2_000
)

// data is the version data of a set, without the links to threat reports when an
// admin has switched them off.
func (c *Content) data(a *activeSet) *rows.Data {
	if a == nil {
		return nil
	}
	if c.noThreatReports.Load() {
		return a.set.Rows.WithoutThreatReports()
	}
	return a.set.Rows
}

// AttackRecord implements core.AttackContent.
func (c *Content) AttackRecord(cve string) *model.AttackRecord {
	a := c.active.Load()
	r := c.data(a).Attack(cve, c.now(), a.names(cve))
	if a != nil && r.Answer != core.AttackUsed {
		// Our own detection says that CISA lists the flaw, and the list in the
		// content is an older one or not there. The scanner believes the detection.
		if a.saysUsed(cve) {
			r.Answer, r.Missing = core.AttackUsed, ""
			r.Statements = append(r.Statements, model.AttackStatement{Feed: model.FeedKEV, Publisher: "CISA", Hand: model.HandAuthority, Signal: model.SignalAttemptsOrSuccess, URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + cve,
				Title: "Named by the detection. The content has no entry of the list", AttackReview: model.AttackReview{By: model.MadeByPerson}})
		}
	}
	return r
}

// AttackSources implements core.AttackContent.
func (c *Content) AttackSources() ([]model.AttackSource, string) {
	a := c.active.Load()
	d, now := c.data(a), c.now()
	if a == nil { // the moments after a start, and a console that never had any
		return d.AttackSources(now), model.AttackNoContent
	}
	return d.AttackSources(now), d.AttacksAt(now).Missing()
}

// names reports whether the content knows a flaw: version data or a detection
// names it. The pipeline has asked the lists for these flaws and for no others.
func (a *activeSet) names(cve string) bool {
	if a == nil {
		return false
	}
	l := a.list()
	_, known := l.byID[cve]
	return known || l.through[cve] != ""
}

// knownFlaw is what the content says about a CVE, kept for the next question.
type knownFlaw struct {
	flaw core.Flaw
	ok   bool
	used time.Time
}

// keptFlaws is how many are kept.
const keptFlaws = 64

// Flaw implements core.AttackContent. To find one CVE the text of all version data is searched,
// half a second of work, and the page of a CVE asks four times. So the content keeps the last
// answers for as long as it is in use.
func (c *Content) Flaw(cve string) (core.Flaw, bool) {
	a := c.active.Load()
	if a == nil {
		return core.Flaw{ID: cve, Title: cve, Severity: model.Severity{Label: model.LevelUnknown}, Detections: []string{cve}, Reviewed: []string{}}, false
	}
	a.flaws.Lock()
	x, have := a.flaws.byID[cve]
	a.flaws.Unlock()
	if !have {
		x.flaw, x.ok = a.flaw(cve)
	}
	x.used = time.Now()
	a.flaws.Lock()
	defer a.flaws.Unlock()
	if a.flaws.byID == nil {
		a.flaws.byID = map[string]knownFlaw{}
	}
	if a.flaws.byID[cve] = x; len(a.flaws.byID) > keptFlaws {
		oldest := cve
		for id, y := range a.flaws.byID {
			if y.used.Before(a.flaws.byID[oldest].used) {
				oldest = id
			}
		}
		delete(a.flaws.byID, oldest)
	}
	// Whoever adds to a list gets one of its own.
	f := x.flaw
	f.Detections, f.Reviewed, f.References, f.Statements = slices.Clip(f.Detections), slices.Clip(f.Reviewed), slices.Clip(f.References), slices.Clip(f.Statements)
	f.Covered, f.Partly, f.Programs = slices.Clip(f.Covered), slices.Clip(f.Partly), slices.Clip(f.Programs)
	return f, x.ok
}

// flaw asks the content for a CVE.
func (a *activeSet) flaw(cve string) (core.Flaw, bool) {
	f := core.Flaw{ID: cve, Title: cve, Severity: model.Severity{Label: model.LevelUnknown}, Detections: []string{cve}, Reviewed: []string{}}
	l := a.list()
	i, known := l.byID[cve]
	if by := l.through[cve]; by != "" {
		f.Through, f.Detections = by, append(f.Detections, by)
	}
	if known {
		e := &l.entries[i]
		f.Title, f.Severity.Label = e.title, e.severity
	}
	if m, ok := a.set.Rows.Meta(cve); ok {
		f.Title, f.Severity, f.References = m.Title, m.Severity, append(f.References, m.References...)
	}
	det := a.byID[cve]
	if det != nil && a.automatic[cve] {
		// What no person has read stands on the page of its own. Its rows end nothing: no
		// machine is called free of the flaw because of them, and no row of a maker goes.
		det, f.Automatic = nil, cve
	}
	if det == nil && f.Through != "" {
		det = a.byID[f.Through]
	}
	if det != nil {
		if det.ID == cve {
			f.Title, f.Severity, f.Studied, f.References = det.Title, det.Severity, det.ID, det.References
		}
		f.Reviewed, f.Probe = slices.Clone(det.Provenance.ReviewedBy), len(det.Probes) > 0
		for _, r := range det.Applicability.Rows {
			f.Statements = append(f.Statements, core.StatementOf(r))
		}
	}
	for _, s := range a.set.Rows.Statements(cve) {
		// A detection decides about the packages it has rows for.
		if det != nil && slices.ContainsFunc(det.Applicability.Rows, func(r model.Row) bool {
			return r.Distro == s.Row.Distro && r.Release == s.Row.Release && r.Package == s.Row.Package
		}) {
			continue
		}
		x := core.StatementOf(s.Row)
		x.Subscription, x.Undetermined = s.Subscription, s.Undetermined
		f.Statements = append(f.Statements, x)
	}
	for _, file := range l.files {
		r := core.Release{Distro: file.Distro, Release: file.Release}
		if file.Complete {
			f.Covered = append(f.Covered, r)
		} else {
			f.Partly = append(f.Partly, r)
		}
	}
	f.Programs = a.set.Rows.Beside(cve)
	if f.Package = core.UsualPackage(f.Statements); f.Package == "" && len(f.Programs) > 0 {
		f.Package = f.Programs[0]
	}
	known = known || len(f.Programs) > 0
	if x := a.set.Index; x != nil && !known && f.Through == "" {
		f.TakenBack = slices.ContainsFunc(x.Withdrawn, func(w model.Withdrawn) bool { return w.ID == cve })
	}
	return f, known || f.Through != ""
}

// SettingsChanged implements core.AttackContent.
func (c *Content) SettingsChanged(ctx context.Context) error {
	if err := c.readAttackSettings(ctx); err != nil {
		return err
	}
	return c.markAttacks(ctx)
}

func (c *Content) readAttackSettings(ctx context.Context) error {
	return c.opts.Store.View(ctx, func(r core.Reader) error {
		s, err := core.StoredAttackSettings(ctx, r)
		c.noThreatReports.Store(!s.ThreatReports)
		return err
	})
}

// keepAttacks is markAttacks for the worker. An error leaves the answers as they
// were, and the next look comes within the hour.
func (c *Content) keepAttacks(ctx context.Context) {
	if err := c.markAttacks(ctx); err != nil && ctx.Err() == nil {
		c.log.Error("the answers about attacks could not be written", "error", err)
	}
}

// attackMarker answers for the flaws of the store at one moment.
type attackMarker struct {
	attacks rows.Attacks
	set     *activeSet
}

func (c *Content) marker(a *activeSet) attackMarker {
	return attackMarker{c.data(a).AttacksAt(c.now()), a}
}

// currentMarker is the one of the content that is in use now. A scan that began
// with older content must not take a mark away that newer content has given.
func (c *Content) currentMarker(fallback *activeSet) attackMarker {
	return c.marker(cmp.Or(c.active.Load(), fallback))
}

// state is the short form for a detection with the CVEs that it answers for.
func (m attackMarker) state(id string, also []string) core.AttackState {
	var list []core.AttackState
	if m.own(id) {
		list = append(list, core.AttackState{Answer: core.AttackUsed, Listed: true})
	}
	for _, cve := range append([]string{id}, also...) {
		if !core.IsCVE(cve) {
			continue
		}
		x := m.attacks.Mark(cve, m.set.names(cve))
		list = append(list, core.AttackState{Answer: x.Answer, Listed: x.Listed, Reported: x.Reported, Assessed: x.Assessed, Ransomware: x.Ransomware, TracesFirst: x.TracesFirst, Since: x.Since})
	}
	return core.WorstAttack(list)
}

// of is the answer for an entry of the catalogue.
func (m attackMarker) of(e *searchEntry) core.Attack {
	var also []string
	if e.det != nil {
		also = e.det.Aliases
	}
	return m.state(e.id, also).Answer
}

// used reports whether a source of the content says that attackers use a flaw.
// A scan asks it for each finding, so it looks at the flaw itself only: what a
// detection has among its aliases is in the result of the scanner.
func (m attackMarker) used(id string) bool {
	return m.own(id) || core.IsCVE(id) && m.attacks.Mark(id, true).Answer == core.AttackUsed
}

// own reports whether our own detection says that CISA lists the flaw. The
// scanner believes it, also when the list in the content is an older one.
func (m attackMarker) own(id string) bool { return m.set.saysUsed(id) }

// saysUsed is own for a set. What a program has written and no person has read is a claim and
// not known: the page of that detection has it.
func (a *activeSet) saysUsed(id string) bool {
	det := a.byID[id]
	return det != nil && det.KEV && !a.automatic[id]
}

// newStates are the states of findings that a scan has opened, for flaws that
// the store may not know yet.
func (m attackMarker) newStates(changes []core.FindingChange) map[string]core.AttackState {
	out := map[string]core.AttackState{}
	for _, c := range changes {
		if c.New && c.Result != nil {
			out[c.Finding.DetectionID] = m.state(c.Finding.DetectionID, c.Result.Aliases)
		}
	}
	return out
}

// markAttacks compares what the store has with the content in use, and writes
// what is different. It runs when content comes into use, when an admin changes
// the settings, and once an hour, because data gets too old by itself.
func (c *Content) markAttacks(ctx context.Context) error {
	a := c.active.Load()
	if a == nil {
		return nil
	}
	c.marking.Lock()
	defer c.marking.Unlock()
	now, marker := c.now(), c.marker(a)
	var known []core.AttackKnown
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) { known, err = r.AttackStates(ctx); return err }); err != nil {
		return err
	}
	states := map[string]core.AttackState{}
	var changes []core.AttackChange
	var follow []string // flaws whose findings get or lose the mark
	for _, k := range known {
		next := marker.state(k.DetectionID, k.Also)
		if k.Stored && next == k.State {
			continue
		}
		states[k.DetectionID] = next
		if next.Used() || k.State.Used() {
			follow = append(follow, k.DetectionID)
		}
		if !k.Stored || k.Open == 0 {
			// The first look at a flaw is no news, and neither is one that nobody
			// has here.
			continue
		}
		for _, kind := range core.AttackChanges(k.State, next) {
			changes = append(changes, core.AttackChange{At: now, DetectionID: k.DetectionID, Kind: kind, Before: k.State, After: next, ContentVersion: a.version})
		}
	}
	if len(states) == 0 {
		return nil
	}
	slices.SortFunc(changes, func(x, y core.AttackChange) int {
		return cmp.Or(strings.Compare(x.DetectionID, y.DetectionID), strings.Compare(string(x.Kind), string(y.Kind)))
	})
	// The findings first: when the console stops in between, the next look finds
	// the state of the flaw as it was, and goes on.
	slices.Sort(follow)
	marked := map[string]int{} // machines that are told of, by flaw
	for part := range slices.Chunk(follow, 50) {
		if err := c.markFindings(ctx, part, states, a.version, now, marked); err != nil {
			return err
		}
	}
	if err := c.opts.Store.Update(ctx, func(tx core.Tx) error {
		if err := tx.AddAttackChanges(ctx, changes); err != nil {
			return err
		}
		told := map[string]core.AttackState{}
		for _, x := range changes {
			told[x.DetectionID] = states[x.DetectionID]
		}
		// The states of what is told go with it, so that nothing is told twice.
		if err := tx.SaveAttackStates(ctx, told); err != nil {
			return err
		}
		return c.tellAttacks(ctx, tx, changes, marked, a.version, now)
	}); err != nil {
		return err
	}
	for part := range slices.Chunk(slices.Sorted(maps.Keys(states)), attackStatesAtOnce) {
		some := map[string]core.AttackState{}
		for _, id := range part {
			some[id] = states[id]
		}
		if err := c.opts.Store.Update(ctx, func(tx core.Tx) error { return tx.SaveAttackStates(ctx, some) }); err != nil {
			return err
		}
	}
	c.log.Info("the answers about attacks were made again", "version", a.version, "flaws", len(states), "changes", len(changes))
	return nil
}

// markFindings writes the mark into the open findings of some flaws, with an
// event in the history of each. The date follows the policy.
func (c *Content) markFindings(ctx context.Context, ids []string, states map[string]core.AttackState, version int64, now time.Time, marked map[string]int) error {
	var open []core.Finding
	var policy *core.TargetPolicy
	machines := map[string]core.Machine{}
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) {
		if open, err = r.OpenOfDetections(ctx, ids); err != nil {
			return err
		}
		if p, err := r.TargetPolicy(ctx); err == nil {
			policy = &p
		} else if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		for _, f := range open {
			if _, ok := machines[f.Machine.ID]; !ok && f.KEV != states[f.DetectionID].Used() {
				if machines[f.Machine.ID], err = r.Machine(ctx, f.Machine.ID); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	var ids2 []string
	for _, f := range open {
		if f.KEV != states[f.DetectionID].Used() {
			ids2 = append(ids2, f.ID)
		}
	}
	for part := range slices.Chunk(ids2, attackFindingsAtOnce) {
		if err := c.opts.Store.Update(ctx, func(tx core.Tx) error {
			// A scan can have changed a finding since. What the store says now counts.
			var changes []core.FindingChange
			current, err := tx.OpenOfDetections(ctx, ids)
			if err != nil {
				return err
			}
			for _, f := range current {
				if !slices.Contains(part, f.ID) {
					continue
				}
				change, ok := core.UsedChanged(f, states[f.DetectionID].Used(), machines[f.Machine.ID], policy, version, now)
				if !ok {
					continue
				}
				changes = append(changes, change)
				if change.Finding.KEV && change.Finding.StatusAt(now) == core.FindingOpen && f.Verdict != model.VerdictAffectedNotExposed {
					marked[f.DetectionID]++
				}
			}
			return tx.SaveFindings(ctx, changes, core.System("content").Actor())
		}); err != nil {
			return err
		}
	}
	return nil
}

// tellAttacks tells those who asked for it: the destinations of notices, and the
// people who watch the flaw. What an exception covers, and what a setting keeps
// off, is no notice.
func (c *Content) tellAttacks(ctx context.Context, tx core.Tx, changes []core.AttackChange, marked map[string]int, version int64, now time.Time) error {
	var used, ransom []string
	total := map[string]int{}
	for _, x := range changes {
		switch {
		case x.Kind == core.AttackAnswerChanged && x.After.Used() && marked[x.DetectionID] > 0:
			used = append(used, x.DetectionID)
			total[x.DetectionID] = marked[x.DetectionID]
		case x.Kind == core.AttackRansomware && x.After.Ransomware:
			n, err := tx.TotalFindings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, DetectionID: x.DetectionID, Verdicts: slices.DeleteFunc(core.ShownVerdicts(), func(v model.Verdict) bool { return v == model.VerdictAffectedNotExposed })}, core.MaxTotal)
			if err != nil {
				return err
			}
			if n.N > 0 {
				ransom, total[x.DetectionID] = append(ransom, x.DetectionID), n.N
			}
		}
	}
	for _, x := range []struct {
		ids       []string
		kind      core.NoticeKind
		one, many string
		path      string
	}{
		{used, core.NoticeNewKEV, "Attackers use a flaw that you have", "Attackers use %d flaws that you have", "/vulnerabilities?more=attacked"},
		{ransom, core.NoticeRansomware, "Ransomware uses a flaw that you have", "Ransomware uses %d flaws that you have", "/vulnerabilities?more=attacked"},
	} {
		if len(x.ids) == 0 {
			continue
		}
		n := core.Notice{Kind: x.kind, At: now, Subject: x.one, Path: "/cve/" + x.ids[0], Lines: []string{}}
		if len(x.ids) > 1 {
			n.Subject, n.Path = strings.Replace(x.many, "%d", strconv.Itoa(len(x.ids)), 1), x.path
		}
		for i, id := range x.ids {
			if i == maxAttackLines {
				n.Lines = append(n.Lines, "And "+strconv.Itoa(len(x.ids)-i)+" more")
				break
			}
			n.Lines = append(n.Lines, core.Visible(id, 60)+": "+core.Plural(total[id], "machine", "machines"))
		}
		n.Lines = append(n.Lines, "It came with content "+strconv.Itoa(int(version))+". It says what attackers do elsewhere, and not that you were attacked.")
		if err := core.Tell(ctx, c.opts.Notifier, tx, n); err != nil {
			return err
		}
	}
	return core.TellAttackWatchers(ctx, tx, changes, version, now)
}

// maxAttackLines is how many flaws a notice names.
const maxAttackLines = 10

// SupportEnds implements core.SupportContent.
func (c *Content) SupportEnds(platform string) string {
	a := c.active.Load()
	distro, release, ok := strings.Cut(platform, " ")
	if a == nil || !ok {
		return ""
	}
	p, _ := a.set.Rows.Support(&model.OSFact{ID: distro, VersionID: release})
	return p.EndOfSupport
}
