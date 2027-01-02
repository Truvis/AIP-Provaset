package report

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// A report goes to people who never see a page. For one machine both say the same: how many
// findings apply, what every row of the list has, what an update ends and what stays open, and
// the steps that shut flaws out until then. No report says "no setting was looked at" where a
// scan has looked.
func TestReportAndPageSayTheSame(t *testing.T) {
	b := newBench(t, estate{machines: 6, days: 40, feed: 14})
	clock := func() time.Time { return b.clock }
	things, use := core.NewVulnService(b.store, nil, contentOfReport{}, nil, nil, nil, clock), core.NewInUseService(b.store, clock)
	answers := append(model.Answers(), "")
	steps := []model.ToFix{}
	yes, mixed := 0, 0
	for i, m := range b.machines[:3] {
		one := core.FindingFilter{Machines: []string{m.ID}}
		list, err := core.List[core.Finding]{}, error(nil)
		if err = b.store.View(ctx, func(r core.Reader) (err error) {
			list, err = r.Findings(ctx, one, core.SortFindingDetection, core.Ascending, core.Page{Limit: 500})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		// The maker has an update for most flaws of a package, and none yet for two of them.
		var more []core.FindingChange
		for _, f := range list.Items {
			if f.Fix.Kind != core.FixUpdate || f.Origin != core.OriginFeed || len(more) == 2 {
				continue
			}
			g := f
			g.ID, g.DetectionID, g.FixedVersion, g.Fix.Kind = core.NewID(), fmt.Sprintf("CVE-2099-77%02d", len(more)), "", core.FixNone
			more = append(more, core.FindingChange{Finding: g, New: true, Result: &model.Finding{ID: g.DetectionID, Title: g.Title, Verdict: g.Verdict, Package: g.Package, InstalledVersion: g.InstalledVersion},
				Events: []core.FindingEvent{{FindingID: g.ID, At: g.OpenedAt, Kind: core.EventOpened, Cause: core.CauseMachine, ScanID: g.LastScanID, After: g.Snapshot(g.OpenedAt)}}})
			list.Items = append(list.Items, g)
		}
		b.do(t, func(tx core.Tx) error { return tx.SaveFindings(ctx, more, core.System("engine").Actor()) })
		said := map[string]core.SeenUse{}
		for n, f := range list.Items { // what a scan could have said, of each answer some
			if a := answers[(n+i)%len(answers)]; a != "" {
				said[f.DetectionID] = core.SeenUse{Use: &model.Use{State: model.UseNow, How: model.HowRuns}, Applies: &model.Applies{Answer: a, Why: "reason " + fmt.Sprint(n)}}
			}
			if f.Fix.Package != "" && len(steps) < 4 {
				steps = append(steps, model.ToFix{Kind: model.ToFixUpdate, Package: f.Fix.Package, How: model.HowRuns, ShutBy: []model.ShutBy{{Do: "kernel.a=1", Flaws: 2}, {Do: "`install x /bin/false` in /etc/modprobe.d", Flaws: 1}}},
					model.ToFix{Kind: model.ToFixNone, Package: f.Fix.Package, How: model.HowRuns, ShutBy: []model.ShutBy{{Do: "kernel.a=1", Flaws: 3}}})
			}
		}
		b.do(t, func(tx core.Tx) error {
			if err := tx.SaveUse(ctx, m.ID, said); err != nil {
				return err
			}
			return tx.SaveContents(ctx, m.ID, core.ContentsOf(&model.TargetReport{Inventory: &model.Inventory{}, ToFix: steps}, b.scans[0].ID, b.clock))
		})
		counts, err := use.CountToFix(ctx, operator, one)
		if err != nil {
			t.Fatal(err)
		}
		want := counts.Applies
		want.NotChecked += counts.Undecided // nobody can say whether the machine has them
		for _, typ := range []core.ReportType{core.ReportExecutive, core.ReportTechnical} {
			def := core.ReportDefinition{Type: typ, Scope: core.Scope{Machines: []string{m.ID}}, Formats: []core.ReportFormat{core.FormatHTML}}
			if typ == core.ReportExecutive {
				def.Period = core.DefaultPeriod(typ)
			}
			doc := b.document(t, b.make(t, def))
			if doc.Findings.Applies != want || want.Total() != doc.Findings.Open {
				t.Errorf("%s, %s: %+v of %d open findings, the page %+v", m.Name, typ, doc.Findings.Applies, doc.Findings.Open, want)
			}
			text := strings.Join(strings.Fields(string(b.download(t, b.make(t, def), core.FormatHTML))), " ")
			if strings.Contains(text, "no setting was looked at") || !strings.Contains(text, "Do they apply here?") || want.Yes > 0 && !strings.Contains(text, "es "+fmt.Sprint(want.Yes)) {
				at := max(0, strings.Index(text, "apply"))
				t.Errorf("%s, %s: the words do not have the %d that apply: %s", m.Name, typ, want.Yes, text[max(0, at-300):min(len(text), at+400)])
			}
		}
		yes += want.Yes
		for _, typ := range []core.ReportType{core.ReportWork, core.ReportMachine} {
			def := whole(typ, b)
			def.Scope.Machines = []string{m.ID}
			doc := b.document(t, b.make(t, def))
			rows := append(append([]core.VulnRow{}, doc.Work.Rows...), doc.Work.Waits...)
			if len(rows) == 0 {
				t.Errorf("%s: no row", m.Name)
			}
			for _, r := range rows {
				shown, err := things.List(ctx, operator, core.VulnFilter{Machine: m.ID, Query: r.Name}, 1)
				if err != nil {
					t.Fatal(err)
				}
				for _, x := range shown.Items {
					if x.Key != r.Key {
						continue
					}
					if x.CVEs != r.CVEs || x.Left != r.Left || x.Answer != r.Answer || x.Waiting != r.Waiting || x.Closes() != r.Closes() {
						t.Errorf("%s, %s: the report has %+v, %+v, the page %+v, %+v", m.Name, r.Title, r.CVEs, r.Left, x.CVEs, x.Left)
					}
					if x.Left.Total() > 0 && x.Left.Total() < x.CVEs.Total() {
						mixed++
					}
				}
				d, err := things.Get(ctx, operator, r.Key, core.FlawFilter{}, "")
				if err != nil {
					t.Fatal(err)
				}
				var inReport []string
				for _, s := range r.Steps {
					if strings.Contains(s.Text, "shuts out") {
						inReport = append(inReport, s.Text+" "+s.Command)
					}
				}
				var onPage []string
				for _, s := range d.ShutBy {
					if strings.Contains(s.Do, "`") {
						onPage = append(onPage, "Until then: "+model.PlainRead(s.Do)+" shuts out "+core.Plural(s.Flaws, "CVE", "CVEs")+" ")
					} else {
						onPage = append(onPage, fmt.Sprintf("Until then this shuts out %d CVEs %s", s.Flaws, s.Do))
					}
				}
				if typ == core.ReportWork && d.Machines == 1 && !reflect.DeepEqual(inReport, onPage) {
					t.Errorf("%s, %s: the steps are %q, on the page %q", m.Name, r.Title, inReport, onPage)
				}
			}
		}
	}
	if yes == 0 || mixed == 0 {
		t.Errorf("the sample shows nothing: %d apply, %d are mixed", yes, mixed)
	}
}
