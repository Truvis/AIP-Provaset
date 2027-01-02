package core

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"provaset/internal/model"
)

// CareThorough does not rest between two questions. It is for one scan, never for a plan that
// repeats, and for no network (docs/SCAN_CONTROL.md, sections 4.4 and 5.1). A careful scan
// works during a tenth of the time and a normal one during three tenths.
const CareThorough CareProfile = "thorough"

// ScanCares returns the levels of a scan, the most careful one first. "" means CareNormal.
func ScanCares() []CareProfile { return []CareProfile{CareCareful, CareNormal, CareThorough} }

// Label is the level of a scan for people.
func (c CareProfile) Label() string {
	switch c {
	case CareListsOnly:
		return "Nothing is sent"
	case CareCareful:
		return "Gentle"
	case CareThorough:
		return "Fast"
	}
	return "Normal"
}

// checkCare refuses a level that nobody knows.
func checkCare(c CareProfile) error {
	if c != "" && !slices.Contains(ScanCares(), c) {
		return Invalidf("care", "The care is careful, normal or thorough.")
	}
	return nil
}

// CheckPlanCare is checkCare for a plan. What repeats never runs without rest.
func CheckPlanCare(c CareProfile, cadence CadenceKind) error {
	if c == CareThorough && cadence != CadenceOnce {
		return Invalidf("care", "Fast is for one scan. Choose gentle or normal for one that repeats.")
	}
	return checkCare(c)
}

// stoppedBy begins the reason of a machine that a person has left out of a scan that runs.
const stoppedBy = "Stopped by "

// LeftOut says that a person has stopped the scan for this machine alone. A machine that was
// deleted or paused is not meant to be read, so the scan is complete without it.
func (t ScanTarget) LeftOut() bool {
	return t.State == TargetCancelled && strings.HasPrefix(t.Error, stoppedBy)
}

// ScanThing is a thing to fix that a scan has found on a machine where nothing of it was
// open before, or of which it has closed the last finding there about which somebody could do
// something. What still waits for its maker does not take that back: in the list of
// vulnerabilities such a thing is fixed too.
type ScanThing struct {
	Machine MachineRef
	// Fix is what has to be done on this machine, or had to be.
	Fix  Fix
	Gone bool
	// DetectionID and Title are those of its worst flaw, and Severity the rating of the thing.
	DetectionID, Title string
	Severity           model.Level
	Attacked           bool
	// Version is the one that ends it, and the one that the scan has read when it is gone. Unread
	// is set when only detections that no person has read name the one that ends it.
	Version string
	Unread  bool
	// UnreadRating is set when Severity is the one of such a detection alone.
	UnreadRating bool
	// Cause says why: another machine, another content, a right to read. It is the one of
	// the worst flaw.
	Cause Cause
}

// RuledOut says that it is gone and that nobody has repaired it: the machine is as it was,
// and only what is known about it is different.
func (x ScanThing) RuledOut() bool { return x.Gone && !x.Cause.repairs() }

// repairs reports whether something that ended for this reason was repaired on the machine.
func (c Cause) repairs() bool { return c == CauseMachine || c == "" }

// TargetThings is what a machine had to fix when a scan was done with it, and how much of
// that the scan has brought and closed. What waits for its maker is in Waiting alone.
type TargetThings struct {
	MachineVulns
	ScanCount
}

// ThingsOfScan says what a scan has changed on a machine, counted in things to fix. before
// are its findings as they were, in any order, and compare says which of two versions is higher.
// The version of a new thing is the one that ends all of it, as the list of vulnerabilities says
// it, and not the one of its worst finding.
func ThingsOfScan(before map[string]Finding, changes []FindingChange, compare model.CompareFunc) []ScanThing {
	type state struct {
		was, is int // open findings
		// work and left are those of them that do not wait for their maker.
		work, left int
		began      []FindingChange
		ended      []Finding // as they were, with what was read at the end
		kinds      [2]map[FixKind]bool
		causes     []Cause
	}
	things := map[Fix]*state{}
	at := func(f Fix) *state {
		t := things[f.Thing()]
		if t == nil {
			t = &state{kinds: [2]map[FixKind]bool{{}, {}}}
			things[f.Thing()] = t
		}
		return t
	}
	old := make(map[string]Finding, len(before))
	for _, f := range before {
		if old[f.ID] = f; f.State == FindingOpen {
			t := at(f.Fix)
			t.was, t.is, t.kinds[0][f.Fix.Kind] = t.was+1, t.is+1, true
			if !f.Fix.Kind.Waits() {
				t.work, t.left = t.work+1, t.left+1
			}
		}
	}
	for _, c := range changes {
		was, known := old[c.Finding.ID]
		open, is := known && was.State == FindingOpen, c.Finding.State == FindingOpen
		if open && !was.Fix.Kind.Waits() {
			at(was.Fix).left--
		}
		if is && !c.Finding.Fix.Kind.Waits() {
			at(c.Finding.Fix).left++
		}
		if is == open {
			continue
		} else if is {
			t := at(c.Finding.Fix)
			t.is, t.kinds[1][c.Finding.Fix.Kind] = t.is+1, true
			t.began = append(t.began, c)
			continue
		}
		t := at(was.Fix)
		if t.is--; c.Finding.State == FindingResolved {
			was.ClosedVersion = c.Finding.ClosedVersion
			if n := len(c.Events); n > 0 {
				was.ClosedVersion = cmp.Or(c.Events[n-1].After.InstalledVersion, was.ClosedVersion)
				t.causes = append(t.causes, c.Events[n-1].Cause)
			} else {
				t.causes = append(t.causes, CauseMachine)
			}
			t.ended = append(t.ended, was)
		}
	}
	var out []ScanThing
	for fix, t := range things {
		x := ScanThing{Fix: fix}
		worst := func(list []Finding) (i int) {
			rank := func(f Finding) int {
				if f.Answer().Counts() {
					return f.Severity.Rank() + 10
				}
				return f.Severity.Rank()
			}
			for k := range list {
				if d := cmp.Or(rank(list[k])-rank(list[i]), strings.Compare(list[i].DetectionID, list[k].DetectionID)); d > 0 {
					i = k
				}
				x.Attacked = x.Attacked || list[k].KEV
			}
			return i
		}
		// rated reports whether nobody but detections that no person has read rate the thing so.
		rated := func(list []Finding, worst Finding) bool {
			return !slices.ContainsFunc(list, func(f Finding) bool {
				return !f.Unread && !f.UnreadRating && f.Severity == worst.Severity && f.Answer().Counts() == worst.Answer().Counts()
			})
		}
		var f Finding
		switch {
		case t.was == 0 && t.is > 0:
			list := make([]Finding, len(t.began))
			var names FixVersions
			for i, c := range t.began {
				list[i] = c.Finding
				names.Add(c.Finding.FixedVersion, c.Finding.Unread, 1)
			}
			i := worst(list)
			f, x.Cause = list[i], CauseMachine
			if e := t.began[i].Events; len(e) > 0 {
				x.Cause = e[0].Cause
			}
			// What ends all of it, as the list of vulnerabilities says it.
			r := names.Reach(fix.Ecosystem, compare)
			x.Version, x.Unread, x.UnreadRating = r.Version, r.Unread, rated(list, f)
		case t.was > 0 && len(t.ended) > 0 && (t.is == 0 || t.work > 0 && t.left == 0):
			i := worst(t.ended)
			f, x.Cause, x.Gone = t.ended[i], t.causes[i], true
			if slices.ContainsFunc(t.causes, Cause.repairs) { // somebody has done something about it
				x.Cause = CauseMachine
			}
			x.Version, x.UnreadRating = f.ClosedVersion, rated(t.ended, f)
		default:
			continue
		}
		x.DetectionID, x.Title, x.Severity = f.DetectionID, f.Title, f.Severity
		kinds := t.kinds[1]
		if x.Gone {
			kinds = t.kinds[0]
		}
		for _, k := range fixOrder {
			if kinds[k] {
				x.Fix.Kind = k
				break
			}
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b ScanThing) int { return strings.Compare(a.Fix.join(), b.Fix.join()) })
	return out
}

// CountThings adds up what a scan has changed on one machine.
func CountThings(list []ScanThing) (n ScanCount) {
	for _, x := range list {
		switch {
		case x.Fix.Kind.Waits():
		case x.RuledOut():
			n.RuledOut++
		case x.Gone:
			n.Fixed++
		default:
			n.New++
		}
	}
	return n
}

// ScanThingGroup is one thing that a scan has found, or closed, on some machines.
type ScanThingGroup struct {
	// Fix has the first kind of fixOrder among the machines. What waits for its maker on a
	// machine is a group of its own, and so is what nobody has repaired there.
	Fix            Fix
	Gone, RuledOut bool
	// Machines is their number, Names are some of them, by name, at most MaxFixNames.
	Machines int
	Names    []MachineRef
	// DetectionID, Title and Severity are those of the worst machine.
	DetectionID, Title string
	Severity           model.Level
	Attacked           bool
	Version            string // "" when they differ
	Cause              Cause  // the same
	// Unread is set when only detections that no person has read name the version on one of them,
	// UnreadRating when such ones alone give it its Severity.
	Unread, UnreadRating bool
}

// GroupScanThings puts the rows of a scan together. The store does the same in SQL.
func GroupScanThings(list []ScanThing) []ScanThingGroup {
	type key struct {
		thing              Fix
		gone, ruled, waits bool
	}
	at := map[key]int{}
	var out []ScanThingGroup
	for _, x := range list {
		k := key{x.Fix.Thing(), x.Gone, x.RuledOut(), x.Fix.Kind.Waits()}
		i, known := at[k]
		if !known {
			i = len(out)
			at[k], out = i, append(out, ScanThingGroup{Fix: x.Fix, Gone: x.Gone, RuledOut: x.RuledOut(), DetectionID: x.DetectionID, Title: x.Title, Severity: x.Severity, Version: x.Version, Cause: x.Cause, UnreadRating: x.UnreadRating})
		}
		g := &out[i]
		g.Fix.Kind = FirstKind(g.Fix.Kind, x.Fix.Kind)
		if g.Machines++; len(g.Names) < MaxFixNames {
			g.Names = append(g.Names, x.Machine)
		}
		switch {
		case x.Severity.Rank() > g.Severity.Rank():
			g.DetectionID, g.Title, g.Severity, g.UnreadRating = x.DetectionID, x.Title, x.Severity, x.UnreadRating
		case x.Severity.Rank() == g.Severity.Rank():
			g.UnreadRating = g.UnreadRating && x.UnreadRating
		}
		g.Unread = g.Unread || x.Unread
		if g.Attacked = g.Attacked || x.Attacked; g.Version != x.Version {
			g.Version = ""
		}
		if g.Cause != x.Cause {
			g.Cause = ""
		}
	}
	return out
}

// FirstKind is the fix that speaks for a thing that has several, as in the list.
func FirstKind(kinds ...FixKind) FixKind {
	return slices.MinFunc(kinds, func(a, b FixKind) int { return slices.Index(fixOrder, a) - slices.Index(fixOrder, b) })
}

// ScanNews is what a scan has changed, in the things to fix of the list of vulnerabilities.
type ScanNews struct {
	// Counted is false for a scan of an older version, which nobody has counted.
	Counted bool `json:"counted"`
	// New are things that it has found on at least one machine that had nothing of them, and
	// Fixed those of which it has closed the last finding on at least one. RuledOut are closed
	// too, but nobody has repaired them: the machine is as it was, and the content says now
	// that it does not have them, or they could be read for the first time. The worst come
	// first, and of two that are as bad the one that applies here. What waits for its maker is in WaitsNew alone.
	New      []ScanNewsRow `json:"new"`
	Fixed    []ScanNewsRow `json:"fixed"`
	RuledOut []ScanNewsRow `json:"ruled_out"`
	WaitsNew int           `json:"waits_new"`
}

// ScanNewsRow is one of them.
type ScanNewsRow struct {
	Key      string      `json:"key"`
	Title    string      `json:"title"`
	Do       string      `json:"do"`
	Kind     VulnKind    `json:"kind"`
	Severity model.Level `json:"severity"`
	Attacked bool        `json:"used_in_attacks"`
	// Unread is true when only detections that no person has read name Version. Do says so too.
	// UnreadRating is true when such ones alone give it its severity.
	Unread       bool `json:"unread,omitempty"`
	UnreadRating bool `json:"unread_rating,omitempty"`
	// Machines is their number, Names are the first of them.
	Machines int          `json:"machines"`
	Names    []MachineRef `json:"machine_names"`
	// Version is the one that ends all of it, as the list of vulnerabilities names it. Of what is
	// gone it is the one that the scan has read. It is "" when they differ or when there is none.
	Version string `json:"version,omitempty"`
	// Cause is the one reason of all of it, "" when there are several.
	Cause Cause `json:"cause,omitempty"`
	// Known is false when the vulnerability has no page any more.
	Known bool `json:"known"`
}

// NotReviewed is Vulnerability.NotReviewed for a line of the news.
func (x ScanNewsRow) NotReviewed() bool { return x.UnreadRating && !x.Unread }

// OfScan says what a scan has changed.
func (s *VulnService) OfScan(ctx context.Context, p Principal, scanID string) (ScanNews, error) {
	if err := p.Require(RoleViewer); err != nil {
		return ScanNews{}, err
	}
	if err := checkID(scanID, "scan"); err != nil {
		return ScanNews{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ScanNews, error) {
		out := ScanNews{New: []ScanNewsRow{}, Fixed: []ScanNewsRow{}, RuledOut: []ScanNewsRow{}}
		x, err := r.Scan(ctx, scanID)
		if err != nil {
			return out, err
		}
		if out.Counted = x.Things != nil; !out.Counted {
			return out, nil
		}
		list, err := r.ScanThings(ctx, scanID)
		if err != nil {
			return out, err
		}
		var things []Fix
		list = slices.DeleteFunc(list, func(g ScanThingGroup) bool {
			if g.Fix.Kind.Waits() {
				out.WaitsNew += map[bool]int{false: 1}[g.Gone]
				return true
			}
			things = append(things, g.Fix.Thing())
			return false
		})
		known, answers, err := s.withPage(ctx, r, things)
		if err != nil {
			return out, err
		}
		reach, err := newReach(ctx, r, list)
		if err != nil {
			return out, err
		}
		sortNews(list, answers)
		for _, g := range list {
			v := Vulnerability{Fix: g.Fix, Name: ProgramName(g.Fix.Package), FlawID: g.DetectionID, FixedVersion: g.Version, Unread: g.Unread}
			if p, open := reach[g.Fix.Thing()]; open && !g.Gone { // the list of vulnerabilities says the same then
				v.FixedVersion, v.Versions, v.Unread = p.FixedVersion, p.Versions, p.Unread
			}
			if g.Fix.Kind == FixSetting || v.Name == "" {
				v.Flaw = g.Title
			}
			v.say(s.settingOf(g.DetectionID))
			slices.SortFunc(g.Names, func(a, b MachineRef) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
			row := ScanNewsRow{Key: g.Fix.Thing().Key(), Title: v.Title, Do: v.Do, Kind: g.Fix.Work(), Severity: g.Severity, Attacked: g.Attacked, Unread: v.Unread, UnreadRating: g.UnreadRating,
				Machines: g.Machines, Names: g.Names, Version: v.FixedVersion, Cause: g.Cause, Known: known[g.Fix.Thing()]}
			if g.Gone {
				row.Unread = false
			}
			switch {
			case g.RuledOut:
				out.RuledOut = append(out.RuledOut, row)
			case g.Gone:
				out.Fixed = append(out.Fixed, row)
			default:
				out.New = append(out.New, row)
			}
		}
		return out, nil
	})
}

// newReach is what those of some things that are still open have to reach now, on all machines. A
// scan names the version of its own day, and somebody reads its page later.
func newReach(ctx context.Context, r Reader, list []ScanThingGroup) (map[Fix]VulnPlace, error) {
	var fixes []Fix
	for _, g := range list {
		if !g.Gone && g.Fix.Kind != FixSetting {
			fixes = append(fixes, g.Fix.Thing())
		}
	}
	out := map[Fix]VulnPlace{}
	if len(fixes) == 0 {
		return out, nil
	}
	places, err := r.VulnPlaces(ctx, FindingFilter{States: []FindingState{FindingOpen}}, fixes)
	for i, p := range places {
		if p.Machines > 0 {
			out[fixes[i]] = p
		}
	}
	return out, err
}

// settingOf is the setting that a detection names, "" for one that no person has read: it stands on
// the page of that one alone.
func (s *VulnService) settingOf(detection string) (setting string) {
	if det := s.content.ActiveDetection(detection); det != nil && !s.content.Automatic(det.ID) {
		for _, m := range det.Mitigations {
			setting = cmp.Or(setting, m.Setting)
		}
	}
	return setting
}

// sortNews puts first what somebody has to see first, in the order of the list of
// vulnerabilities: how bad it is, whether attackers use it, and whether it applies here.
func sortNews(list []ScanThingGroup, answers map[Fix]Answer) {
	one := map[bool]int{true: 1}
	slices.SortStableFunc(list, func(a, b ScanThingGroup) int {
		return cmp.Or(max(b.Severity.Rank(), 0)-max(a.Severity.Rank(), 0), one[b.Attacked]-one[a.Attacked], answers[a.Fix.Thing()].Place()-answers[b.Fix.Thing()].Place(), b.Machines-a.Machines, strings.Compare(a.Fix.join(), b.Fix.join()))
	})
}

// withPage says which of some things have a page: see one. And what each of them that is open
// says now to whether it applies here, for the order.
func (s *VulnService) withPage(ctx context.Context, r Reader, list []Fix) (map[Fix]bool, map[Fix]Answer, error) {
	out, answers := map[Fix]bool{}, map[Fix]Answer{}
	if len(list) == 0 {
		return out, answers, nil
	}
	things, err := s.things(ctx, r, FindingFilter{})
	if err != nil {
		return nil, nil, err
	}
	all := true
	for _, f := range list {
		if out[f] = things[f] != nil; out[f] {
			answers[f] = things[f].Answer
		}
		all = all && out[f]
	}
	if all {
		return out, answers, nil
	}
	// Also what was ruled out has one.
	closed, err := r.VulnClosedAll(ctx, FindingFilter{}, s.now().AddDate(0, 0, -VulnFixedDays))
	for _, c := range closed {
		fix := c.Fix.Thing()
		out[fix] = true
	}
	return out, answers, err
}
