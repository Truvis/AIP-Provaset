package report

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/page"
	"provaset/internal/model"
)

// The first page has the answer as its title, whatever the type, and four facts
// about the data. Nothing of the first section gets lost.
func TestFrontOfEveryType(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	for _, typ := range core.ReportTypes() {
		r := b.make(t, core.ReportDefinition{Type: typ, Title: "The title <b>of</b> it", Handling: "TLP:AMBER, not for customers"})
		var raw []byte
		if err := b.store.View(ctx, func(rd core.Reader) (err error) { raw, err = rd.ReportDocument(ctx, r.ID); return err }); err != nil {
			t.Fatal(err)
		}
		doc, err := unmarshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		p, err := page.Build(doc, core.MaxReportRows)
		if err != nil {
			t.Fatal(err)
		}
		f := p.Front()
		if f.Says == "" || f.Says == p.Title || !strings.HasPrefix(f.Kick, p.Title+". ") {
			t.Errorf("%s: the head says %q, above it %q", typ, f.Says, f.Kick)
		}
		if len(f.Short) != 4 || f.Short[2].Value != fmt.Sprintf("%d of %d", doc.Machines.Checked, doc.Machines.InScope) {
			t.Errorf("%s: the four facts are %+v", typ, f.Short)
		}
		for _, s := range f.Sections {
			for _, x := range s.Blocks {
				if a, ok := x.(page.Answer); ok && a.Text == f.Says {
					t.Errorf("%s: the answer is there twice", typ)
				}
			}
		}
		said := map[string]bool{}
		for _, x := range f.Left {
			said[x.Name] = true
		}
		for _, x := range f.Short {
			for _, name := range x.Of {
				said[name] = true
			}
		}
		for _, x := range p.Sections[0].Blocks[0].(page.Facts).Items {
			if !said[x.Name] {
				t.Errorf("%s: nobody says %q any more", typ, x.Name)
			}
		}
		if label, _ := p.Label(); label != "TLP:AMBER" {
			t.Errorf("%s: the label is %q", typ, label)
		}
		if p.Dots != nil {
			n := 0
			for _, x := range p.Dots.Parts {
				n += x.N
			}
			if typ != core.ReportExecutive || n != doc.Machines.InScope {
				t.Errorf("%s: %d dots for %d machines", typ, n, doc.Machines.InScope)
			}
		} else if typ == core.ReportExecutive {
			t.Error("the management report has no dots")
		}
	}
	own := buildItem(t, b.document(t, b.make(t, custom(core.ReportItem{Section: "executive.answer"}))), core.ReportItem{Section: "executive.answer"})
	if f := own.Front(); f.Says != own.Title || len(f.Sections) != 2 {
		t.Errorf("a report of own parts begins with %q and %d sections", f.Says, len(f.Sections))
	}
}

// What a report asks for follows from three rules, and here from the lists of
// the same report. Text of a person takes their place and says so.
func TestDecisionsFollowTheRules(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	decide := core.ReportItem{Section: "executive.decide"}
	def := custom(decide, core.ReportItem{Section: "technical.findings"}, core.ReportItem{Section: "technical.machines"})
	doc := b.document(t, b.make(t, def))
	type numbers struct{ used, late, exposed, missing int }
	of, machines := map[string]*numbers{}, map[string]int{}
	for _, m := range doc.MachineList {
		if of[m.Owner] == nil {
			of[m.Owner] = &numbers{}
		}
		machines[m.Owner]++
		if m.State != frozen.Checked && m.State != frozen.Off {
			of[m.Owner].missing++
		}
	}
	seen := map[string]bool{}
	for _, x := range doc.FindingList {
		if x.Verdict != model.VerdictExposed || x.State != core.FindingOpen {
			continue
		}
		o := of[doc.MachineList[x.Machine].Owner]
		at := doc.MachineList[x.Machine].ID
		if !seen[at] {
			seen[at] = true
			o.exposed++
		}
		if x.KEV && !seen[at+" used"] {
			seen[at+" used"] = true
			o.used++
		}
		if _, late := x.Overdue(doc.AsOf); late {
			o.late++
		}
	}
	if len(doc.Asks) == 0 {
		t.Fatal("the estate gives nothing to decide")
	}
	for _, x := range doc.Asks {
		o := of[x.Owner]
		switch x.Kind {
		case frozen.AskOwner:
			if x.Owner != "" || x.Machines != o.exposed || x.Of != machines[""] {
				t.Errorf("without an owner: %+v, the lists say %+v", x, o)
			}
		case frozen.AskDate:
			if x.Machines != o.used || x.Late != o.late {
				t.Errorf("a date: %+v, the lists say %+v", x, o)
			}
			for name, y := range of {
				if name != "" && (y.used > o.used || y.used == o.used && y.late > o.late) {
					t.Errorf("%s has more to do than %s", name, x.Owner)
				}
			}
		case frozen.AskAccess:
			if x.Machines != o.missing || x.Of != machines[x.Owner] {
				t.Errorf("access: %+v, the lists say %+v", x, o)
			}
			for name, y := range of {
				if name != "" && y.missing > o.missing {
					t.Errorf("%s has more machines that were not checked than %s", name, x.Owner)
				}
			}
		}
	}
	if (of[""] != nil && of[""].exposed > 0) != slices.ContainsFunc(doc.Asks, func(x frozen.Ask) bool { return x.Kind == frozen.AskOwner }) {
		t.Errorf("machines without an owner: %+v, asked: %+v", of[""], doc.Asks)
	}
	asks := buildItem(t, doc, decide).Sections[1].Blocks[0].(page.Asks)
	if len(asks.Items) != len(doc.Asks) || !strings.Contains(asks.Foot, "Nobody has changed the text") {
		t.Errorf("%+v", asks)
	}

	few := *doc
	few.Asks = []frozen.Ask{{Kind: frozen.AskAccess, Owner: "Office", Machines: 1, Of: 1}, {Kind: frozen.AskAccess, Owner: "Data", Machines: 1, Of: 4}, {Kind: frozen.AskAccess, Owner: "Web", Machines: 2, Of: 2}}
	asks = buildItem(t, &few, decide).Sections[1].Blocks[0].(page.Asks)
	for i, want := range []string{"Their only machine was not checked", "1 of their 4 machines was not checked", "2 of their 2 machines were not checked"} {
		if !strings.HasPrefix(asks.Items[i].Why, want+", so nobody can say what is open there.") {
			t.Errorf("%q, want %q", asks.Items[i].Why, want)
		}
	}

	decide.Text = "Buy <two> servers.\n\nHire somebody."
	asks = buildItem(t, doc, decide).Sections[1].Blocks[0].(page.Asks)
	if len(asks.Items) != 2 || asks.Items[0].Why != "Buy <two> servers." || !strings.Contains(asks.Foot, "Written by the sender") || strings.Contains(asks.Foot, "Nobody has changed") {
		t.Errorf("%+v", asks)
	}
	def = custom(decide)
	def.Formats = []core.ReportFormat{core.FormatHTML}
	if html := string(b.download(t, b.make(t, def), core.FormatHTML)); strings.Contains(html, "<two>") || !strings.Contains(html, "Buy &lt;two&gt; servers.") {
		t.Error("the text of a person is not escaped")
	}
	if err := custom(core.ReportItem{Section: "executive.trend", Text: "x"}).Check(sampleNow); err == nil || !strings.Contains(err.Error(), "has no text of its own") {
		t.Errorf("a part without a text takes one: %v", err)
	}
}
