package demo

import (
	"context"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestAttacksOfTheSample: the lists come through the parser of the product, and
// every part of the sample gives the same answer about a flaw.
func TestAttacksOfTheSample(t *testing.T) {
	for _, size := range []Size{Empty, Small, Usual, Large} {
		w := New(Options{Size: size})
		all, ctx := Services(w), context.Background()
		p := core.Principal{Kind: core.KindUser, ID: "x", Name: "x", Roles: core.Roles{core.RoleViewer}}
		o, err := all.Attacks.Overview(ctx, p)
		if err != nil || o.Missing != "" || len(o.Sources) != 7 || len(o.Counts) != 4 {
			t.Fatalf("%s: %v %+v", size, err, o)
		}
		for _, f := range w.findings {
			if f.KEV != f.Attacks.Used() || f.KEV != f.result.KEV {
				t.Errorf("%s: %s on %s: the parts of the sample do not agree: %+v, and the scanner says %v", size, f.DetectionID, f.Machine.Name, f.Attacks, f.result.KEV)
				break
			}
		}
		if size == Empty {
			continue
		}
		for id, want := range map[string]core.Attack{"CVE-2023-4911": core.AttackUsed, "CVE-2021-3156": core.AttackUsed, "CVE-2024-6387": core.AttackCodePublic, "CVE-2026-109618": core.AttackUsed, "CVE-2022-41741": core.AttackNoReport, "CVE-2099-1234": core.AttackNotKnown} {
			page, err := all.Attacks.CVE(ctx, p, id)
			if err != nil {
				t.Fatal(err)
			}
			if page.Attacks.Answer != want {
				t.Errorf("%s: %s is %s, want %s", size, id, page.Attacks.Answer, want)
			}
			if page.Have+page.Unknown+page.Clear != page.Machines || id == "CVE-2099-1234" && (page.Known || page.Clear+page.Have > 0) || id == "CVE-2026-109618" && (!page.Known || page.Clear > 0) {
				t.Errorf("%s: %s: %d have it, %d not known, %d clear, %d machines", size, id, page.Have, page.Unknown, page.Clear, page.Machines)
			}
			t.Logf("%s %s: %d/%d/%d of %d, %d groups, %d fixed, %d reports, %d own: %s", size, id, page.Have, page.Unknown, page.Clear, page.Machines, len(page.Groups), len(page.Fixed), page.MadeTotal, len(page.Reports.Open), page.Attacks.Sentence)
		}
		r, err := all.Attacks.Record(ctx, p, "CVE-2023-4911")
		if err != nil || len(r.Statements) != 2 || r.Statements[0].Hand != model.HandFirst || len(r.Timeline) < 3 || len(r.Techniques) == 0 || len(r.Hints) == 0 || len(r.Named) != 0 {
			t.Errorf("%v %+v", err, r)
		}
		if r, _ := all.Attacks.Record(ctx, p, "CVE-2026-109618"); len(r.Statements) != 2 || !r.TracesFirst {
			t.Errorf("CISA and the threat report stand side by side: %+v", r.Statements)
		}
		admin := p
		admin.Roles = core.Roles{core.RoleAdmin}
		if _, err := all.Attacks.SaveSettings(ctx, admin, core.AttackSettings{}); err != nil {
			t.Fatal(err)
		}
		if r, _ := all.Attacks.Record(ctx, p, "CVE-2026-109618"); len(r.Statements) != 1 {
			t.Errorf("the links are off: %+v", r.Statements)
		}
	}
}
