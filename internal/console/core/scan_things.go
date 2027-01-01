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

// ScanThing is a thing to fix that a scan has found on a machine where nothing of it was
// open before, or of which it has closed the last finding there.
type ScanThing struct {
	Machine MachineRef
	// Fix is what has to be done on this machine, or had to be.
	Fix  Fix
	Gone bool
	// DetectionID and Title are those of its worst flaw, and Severity the rating of the thing.
	DetectionID, Title string
	Severity           model.Level
	Attacked           bool
	// Version is the one that ends it, and the one that the scan has read when it is gone.
	Version string
	// Cause says why: another machine, another content, a right to read. It is the one of
	// the worst flaw.
	Cause Cause
}

// TargetThings is what a machine had to fix when a scan was done with it, and how much of
// that the scan has brought and closed. What waits for its maker is in Waiting alone.
type TargetThings struct {
	MachineVulns
	New   int `json:"new"`
	Fixed int `json:"fixed"`
}

// ThingsOfScan says what a scan has changed on a machine, counted in things to fix. before
// are its findings as they were, in any order.
func ThingsOfScan(before map[string]Finding, changes []FindingChange) []ScanThing {
	type state struct {
		was, is int // open findings
		began   []FindingChange
		ended   []Finding // as they were, with what was read at the end
		kinds   [2]map[FixKind]bool
		causes  []Cause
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
		}
	}
	for _, c := range changes {
		was, known := old[c.Finding.ID]
		open := known && was.State == FindingOpen
		if is := c.Finding.State == FindingOpen; is == open {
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
		var f Finding
		switch {
		case t.was == 0 && t.is > 0:
			list := make([]Finding, len(t.began))
			for i, c := range t.began {
				list[i] = c.Finding
			}
			i := worst(list)
			f, x.Cause = list[i], CauseMachine
			if e := t.began[i].Events; len(e) > 0 {
				x.Cause = e[0].Cause
			}
			x.Version = f.FixedVersion
		case t.was > 0 && t.is == 0 && len(t.ended) > 0:
			i := worst(t.ended)
			f, x.Cause, x.Gone = t.ended[i], t.causes[i], true
			x.Version = f.ClosedVersion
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
func CountThings(list []ScanThing) (opened, closed int) {
	for _, x := range list {
		switch {
		case x.Fix.Kind.Waits():
		case x.Gone:
			closed++
		default:
			opened++
		}
	}
	return opened, closed
}

// ScanNews is what a scan has changed, in the things to fix of the list of vulnerabilities.
type ScanNews struct {
	// Counted is false for a scan of an older version, which nobody has counted.
	Counted bool `json:"counted"`
	// New are things that it has found on at least one machine that had nothing of them, and
	// Fixed those of which it has closed the last finding on at least one. The worst come
	// first. What waits for its maker is in WaitsNew alone.
	New      []ScanNewsRow `json:"new"`
	Fixed    []ScanNewsRow `json:"fixed"`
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
	// Machines is their number, Names are the first of them.
	Machines int          `json:"machines"`
	Names    []MachineRef `json:"machine_names"`
	// Version is what a scan has read on them when it is fixed, "" when they differ or when
	// there is none.
	Version string `json:"version,omitempty"`
	// Cause is the one reason of all of it, "" when there are several.
	Cause Cause `json:"cause,omitempty"`
	// Known is false when the vulnerability has no page any more.
	Known bool `json:"known"`
}

// OfScan says what a scan has changed.
func (s *VulnService) OfScan(ctx context.Context, p Principal, scanID string) (ScanNews, error) {
	if err := p.Require(RoleViewer); err != nil {
		return ScanNews{}, err
	}
	if err := checkID(scanID, "scan"); err != nil {
		return ScanNews{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ScanNews, error) {
		out := ScanNews{New: []ScanNewsRow{}, Fixed: []ScanNewsRow{}}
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
		type key struct {
			thing Fix
			gone  bool
		}
		type group struct {
			ScanNewsRow
			fix      Fix
			gone     bool
			versions []string
			causes   []Cause
			title    string
			id       string
			worst    int
		}
		found := map[key]*group{}
		var order []*group
		waits := map[Fix]bool{}
		for _, x := range list {
			thing := x.Fix.Thing()
			if x.Fix.Kind.Waits() {
				if !x.Gone {
					waits[thing] = true
				}
				continue
			}
			k := key{thing, x.Gone}
			g := found[k]
			if g == nil {
				g = &group{fix: x.Fix, gone: x.Gone, worst: -1}
				g.Key, g.Names = thing.Key(), []MachineRef{}
				found[k], order = g, append(order, g)
			}
			if slices.Index(fixOrder, x.Fix.Kind) < slices.Index(fixOrder, g.fix.Kind) {
				g.fix = x.Fix
			}
			if x.Severity.Rank() > g.worst {
				g.worst, g.Severity, g.title, g.id = x.Severity.Rank(), x.Severity, x.Title, x.DetectionID
			}
			g.Attacked = g.Attacked || x.Attacked
			if g.Machines++; len(g.Names) < MaxFixNames {
				g.Names = append(g.Names, x.Machine)
			}
			if x.Version != "" && !slices.Contains(g.versions, x.Version) {
				g.versions = append(g.versions, x.Version)
			}
			if !slices.Contains(g.causes, x.Cause) {
				g.causes = append(g.causes, x.Cause)
			}
		}
		var things []Fix
		for _, g := range order {
			things = append(things, g.fix.Thing())
		}
		known, err := s.withPage(ctx, r, things)
		if err != nil {
			return out, err
		}
		for _, g := range order {
			v := Vulnerability{Fix: g.fix, Name: ProgramName(g.fix.Package), FlawID: g.id}
			if g.fix.Kind == FixSetting || v.Name == "" {
				v.Flaw = g.title
			}
			if len(g.versions) == 1 {
				v.FixedVersion, g.Version = g.versions[0], g.versions[0]
			}
			setting := ""
			if det := s.content.ActiveDetection(g.id); det != nil {
				for _, m := range det.Mitigations {
					setting = cmp.Or(setting, m.Setting)
				}
			}
			v.say(setting)
			if g.Title, g.Do, g.Kind, g.Known = v.Title, v.Do, g.fix.Work(), known[g.fix.Thing()]; len(g.causes) == 1 {
				g.Cause = g.causes[0]
			}
		}
		slices.SortStableFunc(order, func(a, b *group) int {
			return cmp.Or(b.worst-a.worst, map[bool]int{true: 1}[b.Attacked]-map[bool]int{true: 1}[a.Attacked], b.Machines-a.Machines, strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), strings.Compare(a.Key, b.Key))
		})
		for _, g := range order {
			if g.gone {
				out.Fixed = append(out.Fixed, g.ScanNewsRow)
			} else {
				out.New = append(out.New, g.ScanNewsRow)
			}
		}
		out.WaitsNew = len(waits)
		return out, nil
	})
}

// withPage says which of some things have a page: see one.
func (s *VulnService) withPage(ctx context.Context, r Reader, list []Fix) (map[Fix]bool, error) {
	out := map[Fix]bool{}
	if len(list) == 0 {
		return out, nil
	}
	things, err := s.things(ctx, r, FindingFilter{})
	if err != nil {
		return nil, err
	}
	all := true
	for _, f := range list {
		out[f] = things[f] != nil
		all = all && out[f]
	}
	if all {
		return out, nil
	}
	closed, err := s.fixed(ctx, r, FindingFilter{}, things)
	for _, t := range closed {
		out[t.fix] = true
	}
	return out, err
}
