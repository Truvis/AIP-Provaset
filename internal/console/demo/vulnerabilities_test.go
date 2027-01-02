package demo

import (
	"cmp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// TestAnswersAgree: the answer that the store counts by is the one that the conditions on the
// page give. Two rules that differ would show "Protected" in a list and "Yes" on its page.
func TestAnswersAgree(t *testing.T) {
	seen := map[core.Answer]int{}
	for _, size := range []Size{Small, Usual} {
		w := New(Options{Size: size})
		for _, f := range w.findings {
			if f.State != core.FindingOpen {
				continue
			}
			x := w.is(f)
			conditions := core.ConditionsOf(x, f.result, load().detections[x.DetectionID], "provaset", core.Taken(w.conditionsOf(f.machine), x.Applies))
			got := core.AnswerOfLines(conditions)
			if seen[got.Answer]++; got.Answer != x.Answer() {
				t.Errorf("%s on %s (%s, %s, %s): the conditions say %s, the list says %s: %+v", x.DetectionID, f.machine.Name, x.Shown(), x.Tier, x.Basis, got.Answer, x.Answer(), got.Conditions)
			}
			for _, c := range conditions {
				if c.Needs == "" || strings.HasSuffix(c.Needs, ".") {
					t.Errorf("%s: a condition without words: %+v", x.DetectionID, c)
				}
				if c.State == core.ConditionNotRead && x.Answer() == core.AnswerYes {
					t.Errorf("%s: something was not read, and the answer is Yes", x.DetectionID)
				}
			}
		}
	}
	for _, a := range core.Answers() {
		if seen[a] == 0 {
			t.Errorf("the sample has nothing with the answer %s", a)
		}
	}
}

// TestVulnerabilities holds the rules of the list and of a page (DECISIONS 1 and 2).
func TestVulnerabilities(t *testing.T) {
	w, s, ctx, p := as(t, Options{Size: Usual}, "l.costa")
	list := must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{}, 1))
	home := must[core.Home](t)(s.Vulnerabilities.Home(ctx, p))
	if list.Total == 0 || list.Numbers != home.Numbers || list.Numbers.ToFix != list.Total || list.WaitsTotal != list.Numbers.Waiting || list.Severities != list.Numbers.Severities {
		t.Errorf("the numbers differ: %+v, %d, %d, %+v", list.Numbers, list.Total, list.WaitsTotal, home.Numbers)
	}
	for i := range min(len(home.First), len(list.Items)) {
		if home.First[i].Key != list.Items[i].Key {
			t.Errorf("the dashboard begins with %s, the list with %s", home.First[i].Name, list.Items[i].Name)
		}
	}
	now := w.now()
	var all []core.Vulnerability
	for page := 1; len(all) < list.Total; page++ {
		all = append(all, must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{}, page)).Items...)
	}
	first := func(a, b bool) int { return map[bool]int{true: 0, false: 1}[a] - map[bool]int{true: 0, false: 1}[b] }
	for i, v := range all {
		if v.Kind == core.VulnWaits || v.Title == "" || v.Do == "" || v.Machines == 0 || v.CVEs.Total() == 0 || v.CVEs.Answer() != v.Answer {
			t.Errorf("%+v", v)
		}
		if i == 0 {
			continue
		}
		a, b := all[i-1], v
		late := 0
		if a.Late(now) && b.Late(now) { // the one that is later comes first, whatever its answer is
			late = cmp.Compare(core.DayOf(a.DueAt), core.DayOf(b.DueAt))
		}
		if c := cmp.Or(first(a.Answer.Counts(), b.Answer.Counts()), first(a.Late(now), b.Late(now)), b.Severity.Rank()-a.Severity.Rank(), first(a.Attacked, b.Attacked), late, a.Answer.Place()-b.Answer.Place(), first(a.Internet, b.Internet)); c > 0 {
			t.Errorf("%s (%s %s) stands before %s (%s %s)", a.Name, a.Severity, a.Answer, b.Name, b.Severity, b.Answer)
		}
	}
	// Every open finding belongs to exactly one thing of the list or of what waits. Nothing
	// is left out because of its answer.
	things := map[string]bool{}
	for _, v := range slices.Concat(all, list.Waits) {
		things[v.Key] = true
	}
	for _, f := range w.findings {
		if x := w.is(f); x.Status == core.FindingOpen && !things[core.VulnKey(x.Fix)] {
			t.Errorf("%s on %s is in no row", x.DetectionID, f.machine.Name)
		}
	}

	for _, v := range slices.Concat(all, list.Waits) {
		d, err := s.Vulnerabilities.Get(ctx, p, v.Key, core.FlawFilter{All: true}, "")
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if d.Severity != v.Severity || d.Answer != v.Answer || d.CVEs != v.CVEs || d.Flaws.Total != v.CVEs.Total() || d.Machines != v.Machines {
			t.Errorf("%s: the page says %s %s %+v, the list %s %s %+v", v.Name, d.Severity, d.Answer, d.CVEs, v.Severity, v.Answer, v.CVEs)
		}
		worst, counting := 0, 0
		for page := 1; page <= (d.Flaws.Total+core.FlawPageSize-1)/core.FlawPageSize; page++ {
			for _, x := range must[core.VulnDetail](t)(s.Vulnerabilities.Get(ctx, p, v.Key, core.FlawFilter{All: true, Page: page}, "")).Flaws.Items {
				if worst = max(worst, x.Severity.Rank()); x.Answer.Counts() {
					counting = max(counting, x.Severity.Rank())
				}
			}
		}
		if want := cmp.Or(counting, worst); max(d.Severity.Rank(), 0) != want {
			t.Errorf("%s is rated %s, and its flaws say %d", v.Name, d.Severity, want)
		}
		if d.HostAnswers.Total() != d.Machines {
			t.Errorf("%s: %d answers of %d machines", v.Name, d.HostAnswers.Total(), d.Machines)
		}
		for _, h := range d.Hosts {
			// Every CVE of a machine is said there: under its most urgent answer, or by itself.
			n := 0
			for _, x := range h.Others {
				if n += x.N; x.Answer.Place() <= h.Applies.Answer.Place() {
					t.Errorf("%s on %s: %s stands below %s", v.Name, h.Machine.Name, x.Answer, h.Applies.Answer)
				}
			}
			here := 0
			for _, f := range w.findings {
				if x := w.is(f); f.machine.ID == h.Machine.ID && x.Status == core.FindingOpen && core.VulnKey(x.Fix) == v.Key && x.Answer() != h.Applies.Answer {
					here++
				}
			}
			if n != here {
				t.Errorf("%s on %s: %d CVEs with another answer, the page says %d", v.Name, h.Machine.Name, here, n)
			}
			if h.Applies.Answer == "" || h.Applies.Answer == core.AnswerYes && len(h.Applies.Conditions) == 0 {
				t.Errorf("%s on %s: %+v", v.Name, h.Machine.Name, h.Applies)
			}
		}
	}
}

// TestVulnerabilityWork: who, until when, accepted and open again, and what somebody may ask.
func TestVulnerabilityWork(t *testing.T) {
	w, s, ctx, p := as(t, Options{Size: Usual}, "j.hale")
	v := must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{Kinds: []core.VulnKind{core.VulnUpdate}, Who: []string{core.VulnNobody}}, 1)).Items[0]
	get := func() core.VulnDetail {
		t.Helper()
		return must[core.VulnDetail](t)(s.Vulnerabilities.Get(ctx, p, v.Key, core.FlawFilter{}, ""))
	}
	save := func(in core.VulnChange) {
		t.Helper()
		if err := s.Vulnerabilities.Save(ctx, p, v.Key, in); err != nil {
			t.Fatal(err)
		}
	}
	due := w.now().AddDate(0, 0, 5).Truncate(24 * time.Hour)
	save(core.VulnChange{Assignee: &core.AssigneeInput{UserID: p.UserID}})
	save(core.VulnChange{DueAt: &due})
	save(core.VulnChange{Status: new(core.VulnInProgress)})
	d := get()
	if d.Status != core.VulnInProgress || d.Care.Assignee.User == nil || d.Care.Assignee.User.ID != p.UserID || d.Care.InTask != d.Machines || d.DueAt.IsZero() {
		t.Errorf("%s %+v %v", d.Status, d.Care, d.DueAt)
	}
	mine := must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{Who: []string{core.VulnMe}}, 1))
	if !slices.ContainsFunc(mine.Items, func(x core.Vulnerability) bool { return x.Key == v.Key }) {
		t.Error("what somebody has is not in the list of what they have")
	}
	before := must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{}, 1)).Numbers
	for _, bad := range []core.VulnChange{{Status: new(core.VulnAccepted)}, {Status: new(core.VulnAccepted), Reason: "Because"}, {Status: new(core.VulnFixed)}, {Status: new(core.VulnStatus("gone"))}} {
		if err := s.Vulnerabilities.Save(ctx, p, v.Key, bad); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	save(core.VulnChange{Status: new(core.VulnAccepted), Reason: "The restart is planned for the end of the month.", Until: w.now().AddDate(0, 0, 20)})
	after := must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{}, 1)).Numbers
	if d = get(); d.Status != core.VulnAccepted || d.Until.IsZero() || d.Reason == "" || after.ToFix != before.ToFix-1 || after.Accepted != before.Accepted+1 {
		t.Errorf("%s %v %q, %+v then %+v", d.Status, d.Until, d.Reason, before, after)
	}
	if got := must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{Statuses: []core.VulnStatus{core.VulnAccepted}}, 1)); !slices.ContainsFunc(got.Items, func(x core.Vulnerability) bool { return x.Key == v.Key }) {
		t.Error("an accepted risk is not in the list of them")
	}
	save(core.VulnChange{Status: new(core.VulnOpen)})
	if d = get(); d.Status == core.VulnAccepted || d.Answer != v.Answer || d.Severity != v.Severity {
		t.Errorf("open again: %s %s %s", d.Status, d.Answer, d.Severity)
	}

	// Somebody who may not decide asks. Somebody who may answers, and only then does it hold.
	value := must[string](t)(w.SignIn("l.costa"))
	viewer := must[core.Principal](t)(s.Auth.Session(ctx, value, core.Client{}, true))
	if err := s.Vulnerabilities.Save(ctx, viewer, v.Key, core.VulnChange{Status: new(core.VulnAccepted), Reason: "x", Until: w.now().AddDate(0, 0, 3)}); err == nil {
		t.Error("somebody without the right has accepted a risk")
	}
	if _, err := s.Vulnerabilities.AskToAccept(ctx, viewer, v.Key, "It is switched off in January.", w.now().AddDate(0, 0, 30)); err != nil {
		t.Fatal(err)
	}
	d = get()
	if d.Asked == nil || d.Status == core.VulnAccepted {
		t.Fatalf("%+v %s", d.Asked, d.Status)
	}
	if err := s.Vulnerabilities.AnswerAsked(ctx, p, v.Key, d.Asked.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if d = get(); d.Status != core.VulnAccepted || d.Asked != nil {
		t.Errorf("%s %+v", d.Status, d.Asked)
	}
}

// A machine that could not be scanned keeps what is known about it and says so. It is never
// one without anything to fix.
func TestVulnerabilitiesOfMachinesNotScanned(t *testing.T) {
	w, s, ctx, p := as(t, Options{Size: Usual}, "l.costa")
	got := must[map[string]core.MachineVulns](t)(s.Vulnerabilities.OnMachines(ctx, p, nil))
	for _, m := range w.machines {
		one := must[core.VulnList](t)(s.Vulnerabilities.List(ctx, p, core.VulnFilter{Machine: m.ID}, 1))
		if x := got[m.ID]; x.Severities != one.Numbers.Severities || x.Waiting != one.Numbers.Waiting || x.Attacked != one.Numbers.Attacked {
			t.Errorf("%s: %+v in the list of machines, %+v in its own", m.Name, x, one.Numbers)
		}
		for _, v := range one.Items {
			if (v.NotChecked > 0) != (m.LastError != "") && !m.LastScanAt.IsZero() && v.Paused == 0 {
				t.Errorf("%s has %q and %s says %d not checked", m.Name, m.LastError, v.Name, v.NotChecked)
			}
		}
	}
}
