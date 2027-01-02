package core_test

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// groupBench is an estate with everything that makes groups differ: owners in
// two spellings, findings with an owner of their own, machines in two units,
// one without any, exceptions in force and run out, dates, and a machine whose
// last scan failed.
func groupBench(t *testing.T) *office {
	o := newOffice(t)
	_, _, err := core.NewTargetService(o.store, o.now).Set(bg, admin, []core.TargetRule{{Name: "exposed", Verdicts: []model.Verdict{model.VerdictExposed}, Days: 5}, {Name: "high", Priorities: []model.Level{model.LevelHigh}, Days: 20}, {Name: "low", Priorities: []model.Level{model.LevelLow}, Days: 200}}, false)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(1, 2))
	o.feed = map[string]bool{"CVE-8": true, "CVE-9": true}
	owners := []string{"Data", "data", "Payments", "", "Stores"}
	tags := [][]string{{"unit:Shops", "prod"}, {"unit:shops", "unit:Web"}, {"prod", "db"}, nil, {"unit:Web"}, {"UNIT:Shops"}}
	packages := []string{"openssh", "glibc", "curl"}
	verdicts := []model.Verdict{model.VerdictExposed, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}
	var ids []string
	report := func(i int) []*model.Finding {
		var out []*model.Finding
		for k := range 10 {
			if r.IntN(3) == 0 {
				continue
			}
			f := benchFinding(fmt.Sprintf("CVE-%d", k), verdicts[r.IntN(4)], []model.Level{model.LevelHigh, model.LevelLow, model.LevelMedium}[r.IntN(3)])
			f.MatchedRow.Package, f.MatchedRow.Release = packages[k%3], []string{"12", "13"}[i%2]
			f.KEV = k%4 == 0
			if k > 7 {
				f.Verdict = model.VerdictExposed
			}
			if k == 5 {
				f.MatchedRow.Fixed, f.FixedVersion = "", ""
			}
			out = append(out, f)
		}
		return out
	}
	var machines []core.Machine
	for i := range 14 {
		m := o.owned(fmt.Sprintf("m%02d", i), owners[i%5], tags[i%6]...)
		if i == 13 { // one that nobody could check yet
			continue
		}
		machines = append(machines, m)
		for _, f := range o.scanned(m, "x", report(i)...) {
			ids = append(ids, f.ID)
		}
		o.wait(time.Hour)
	}
	slices.Sort(ids)
	exceptions := core.NewExceptionService(o.store, o.notices, o.now)
	for i, id := range ids {
		switch {
		case i%11 == 0:
			_, err = o.findings.Change(bg, operator, core.FindingSelection{IDs: []string{id}}, core.WorkChange{Owner: ptr([]string{"Stores", "Nobody", "DATA"}[i%3])})
		case i%7 == 0:
			_, _, err = exceptions.Create(bg, operator, core.NewException{Kind: []core.ExceptionKind{core.ExceptionAcceptedRisk, core.ExceptionFalseAlarm}[i%2], Fault: map[int]core.Fault{1: core.FaultPatched}[i%2], Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{id}},
				Reason: "x", ExpiresAt: o.now().AddDate(0, 0, 1+i%9)})
		}
		if err != nil && core.AsError(err).Code != core.CodeConflict {
			t.Fatal(err)
		}
	}
	o.wait(6 * 24 * time.Hour) // some exceptions run out, and nobody has recorded it
	o.scanned(machines[2], "x", report(2)...)
	o.update(func(tx core.Tx) error {
		return tx.MarkScanned(bg, machines[4].ID, core.ScanMark{At: o.now(), Error: "refused", Access: core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorLogin, Since: o.now()}})
	})
	return o
}

// TestGroupsAddUp opens the list behind every group and compares the numbers.
// It is the promise of the page: a number leads to its findings.
func TestGroupsAddUp(t *testing.T) {
	o := groupBench(t)
	groups := core.NewGroupService(o.store, nil)
	now := o.now()
	list := func(q url.Values) []core.Finding {
		t.Helper()
		f, err := core.ParseFindingFilter(q)
		no(t, err)
		var out []core.Finding
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			l, err := o.findings.List(bg, viewer, f, "", core.Descending, page)
			no(t, err)
			out = append(out, l.Items...)
			if page.Cursor = l.Next; page.Cursor == "" {
				return out
			}
		}
	}
	compare := func(what string, g core.GroupNumbers, found []core.Finding, sized bool) {
		t.Helper()
		var want core.GroupNumbers
		want.Verdicts = map[model.Verdict]int{}
		machines := map[string]bool{}
		for _, f := range found {
			machines[f.Machine.ID] = true
			switch f.Status {
			case core.FindingAccepted:
				want.Accepted++
				continue
			case core.FindingFalseAlarm:
				want.FalseAlarms++
				continue
			}
			want.Findings++
			want.Verdicts[f.Shown()]++
			if f.Shown() == model.VerdictExposed {
				want.Exposed++
			}
			if f.Shown() == core.ExposedByVersion {
				want.ByVersion++
			}
			if f.KEV && f.Verdict != model.VerdictAffectedNotExposed {
				want.Used++
			}
			if f.Overdue(now) {
				want.Late++
			}
		}
		if fmt.Sprint(g.Findings, g.Exposed, g.ByVersion, g.Used, g.Late, g.Accepted, g.FalseAlarms, g.Verdicts) != fmt.Sprint(want.Findings, want.Exposed, want.ByVersion, want.Used, want.Late, want.Accepted, want.FalseAlarms, want.Verdicts) {
			t.Errorf("%s: %+v, its list has %+v", what, g, want)
		}
		if sized && g.Machines != len(machines) {
			t.Errorf("%s: %d machines, its list has %d", what, g.Machines, len(machines))
		}
	}
	checked, empty := 0, 0
	for _, base := range []string{"state=open", "state=open&state=accepted&state=false_alarm", "state=open&kev=true", "state=open&owner=data", "state=open&owner=&owner=Stores", "state=open&unit=Shops&unit=", "state=open&with_tag=prod&tag=db&tag=unit%3Aweb",
		"state=open&product=openssh", "state=open&q=CVE-1", "state=open&due=late&due=week", "state=accepted", "state=open&overdue=true"} {
		q, _ := url.ParseQuery(base)
		filter, err := core.ParseFindingFilter(q)
		no(t, err)
		whole := list(q)
		for _, by := range core.GroupBys() {
			for _, then := range append([]core.GroupBy{core.ByNothing}, core.GroupBys()...) {
				if by == then || then != core.ByNothing && base != "state=open" && (len(by)*7+len(then)*3+len(base))%9 != 0 {
					continue // all pairs for one filter, a part of them for the others
				}
				got, err := groups.Findings(bg, viewer, core.GroupQuery{Filter: filter, By: by, Then: then, Open: nil, First: 2}, core.Page{Limit: core.MaxPageSize})
				no(t, err)
				what := fmt.Sprintf("%s by %s then %q", base, by, then)
				compare(what+", all", got.All, whole, true)
				if len(got.Items) != got.Total {
					t.Errorf("%s: %d of %d groups", what, len(got.Items), got.Total)
				}
				var check func(what string, base url.Values, by core.GroupBy, list []core.Group)
				check = func(what string, base url.Values, by core.GroupBy, groups []core.Group) {
					for _, g := range groups {
						what := fmt.Sprintf("%s, group %q", what, g.Key)
						// The parameters of the group stand in the place of those of the filter.
						own, _ := url.ParseQuery(g.Query)
						both := url.Values{}
						for k, v := range base {
							both[k] = v
						}
						for k, v := range own {
							both[k] = v
						}
						if by == core.ByAttacks && base.Get("kev") == "true" && g.Key != string(core.AttackUsed) {
							t.Errorf("%s is not in the filter", what)
						}
						found := list(both)
						if both.Get("due") != "" && len(base["due"]) > 0 || base.Get("owner") != "" || len(base["owner"]) > 1 || len(base["unit"]) > 0 || base.Has("with_tag") {
							// Here a group and the filter name the same thing, and the list
							// is that of the group. Take what both leave.
							found = slices.DeleteFunc(found, func(f core.Finding) bool {
								return !slices.ContainsFunc(whole, func(w core.Finding) bool { return w.ID == f.ID })
							})
						}
						ofMachines := slices.Contains([]core.GroupBy{core.ByOwner, core.ByUnit, core.ByTag, core.ByMachine, core.BySystem}, by) && strings.Count(what, "group") == 1
						compare(what, g.GroupNumbers, found, !ofMachines)
						if ofMachines && g.NotChecked > g.Machines {
							t.Errorf("%s: %d of %d machines were not checked", what, g.NotChecked, g.Machines)
						}
						if g.Findings+g.Accepted+g.FalseAlarms == 0 {
							if empty++; g.NotChecked == 0 {
								t.Errorf("%s is empty for no reason", what)
							}
						}
						if len(g.First) > 0 && (!slices.ContainsFunc(found, func(f core.Finding) bool { return f.ID == g.First[0].ID }) || len(g.First) > 2) {
							t.Errorf("%s begins with findings that are not in it", what)
						}
						checked++
						if g.Open && then != core.ByNothing && g.Groups == nil && by != then {
							t.Errorf("%s is open and shows nothing", what)
						}
						check(what, both, then, g.Groups)
					}
				}
				check(what, q, by, got.Items)
			}
		}
	}
	if checked < 1500 || empty == 0 {
		t.Errorf("only %d groups were compared, %d of them empty", checked, empty)
	}
	t.Logf("%d groups, %d empty", checked, empty)
}

func TestGroupRules(t *testing.T) {
	o := groupBench(t)
	groups := core.NewGroupService(o.store, nil)
	for name, q := range map[string]core.GroupQuery{
		"group":  {By: "x"},
		"then":   {By: core.ByOwner, Then: core.ByOwner},
		"first":  {By: core.ByOwner, First: 11},
		"state":  {By: core.ByOwner, Filter: core.FindingFilter{States: []core.FindingState{core.FindingResolved}}},
		"cursor": {By: core.ByOwner},
	} {
		page := core.Page{}
		if name == "cursor" {
			page.Cursor = "kno such owner"
		}
		_, err := groups.Findings(bg, viewer, q, page)
		wantError(t, err, core.CodeInvalid)
		if e := core.AsError(err); e.Field != name {
			t.Errorf("%s: the field is %q", name, e.Field)
		}
	}
	// Page by page the same groups, once each.
	whole, err := groups.Findings(bg, viewer, core.GroupQuery{By: core.ByMachine, Open: []string{}}, core.Page{})
	no(t, err)
	var keys []string
	for page := (core.Page{Limit: 3}); ; {
		part, err := groups.Findings(bg, viewer, core.GroupQuery{By: core.ByMachine, Open: []string{}}, page)
		no(t, err)
		for _, g := range part.Items {
			keys = append(keys, g.Key)
			if g.Open || g.Machine == nil || g.Machine.Name == "" {
				t.Errorf("a machine: %+v", g)
			}
		}
		if page.Cursor = part.Next; page.Cursor == "" {
			break
		}
	}
	if len(keys) != whole.Total || keys[0] != whole.Items[0].Key {
		t.Errorf("%d machines page by page, %d at once", len(keys), whole.Total)
	}
	for i := 1; i < len(whole.Items); i++ {
		if a, b := whole.Items[i-1], whole.Items[i]; a.Used == 0 && a.Exposed == 0 && b.Exposed > 0 {
			t.Errorf("%s stands before %s", a.Name, b.Name)
		}
	}
	// The board has every machine once, and one that is not checked is never
	// among those with nothing open.
	board, err := groups.Board(bg, viewer, core.BoardQuery{})
	no(t, err)
	n := 0
	for _, g := range board.Groups {
		n += g.Machines
		for _, m := range g.Marks {
			if (m.Name == "m04" || m.Name == "m13") != (m.State == core.BoardNotChecked) {
				t.Errorf("%s is %s", m.Name, m.State)
			}
		}
	}
	if n != 14 || board.Machines != 14 || board.Counts[core.BoardNotChecked] != 2 || board.Groups[len(board.Groups)-1].Key != "" {
		t.Errorf("the board has %d machines: %+v", n, board.Counts)
	}
	for _, by := range []core.GroupBy{core.ByUnit, core.ByTag, core.BySystem} {
		b, err := groups.Board(bg, viewer, core.BoardQuery{By: by})
		no(t, err)
		sum := 0
		for _, c := range b.Counts {
			sum += c
		}
		if sum != 14 {
			t.Errorf("by %s there are %d machines", by, sum)
		}
		machines := core.NewMachineService(core.MachineOptions{Store: o.store, Engine: o.engine, Now: o.now})
		for _, g := range b.Groups {
			q, _ := url.ParseQuery(g.Query)
			f, err := core.ParseMachineFilter(q)
			no(t, err)
			c, err := machines.Count(bg, viewer, f, core.GroupNothing)
			no(t, err)
			if c[0].Machines != g.Machines {
				t.Errorf("by %s, %q: %d machines, the list has %d", by, g.Key, g.Machines, c[0].Machines)
			}
		}
	}
	many := make([]core.BoardMachine, core.MaxMarks+1)
	if b := core.NewBoard(core.ByOwner, many, time.Now()); !b.Bars || b.Groups[0].Marks != nil || b.Groups[0].Counts[core.BoardNotChecked] != len(many) {
		t.Error("a board with too many machines has marks")
	}
}
