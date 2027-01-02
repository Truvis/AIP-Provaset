package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/console/core"
)

// TestOddChoices makes custom reports that nobody would draw: one section,
// every section, no findings, very long names, 1,000 findings picked by hand,
// other scripts, a black brand, hostile text, machines that nobody checked.
// Every format has to have the same words, and no slide may be empty or lose
// something without a word. With a directory it writes the files to look at:
//
//	PROVASET_REPORT_ODD=/some/directory go test ./internal/console/report -run TestOddChoices
func TestOddChoices(t *testing.T) {
	dir := os.Getenv("PROVASET_REPORT_ODD")
	if testing.Short() && dir == "" {
		t.Skip("it makes 15 reports in every format")
	}
	save := func(b *bench, name string, d core.ReportDefinition) {
		d.Type = core.ReportCustom
		if d.Title == "" {
			d.Title = "Odd: " + name
		}
		if d.Formats == nil {
			d.Formats = core.ReportFormatsOf(d)
		}
		r := b.make(t, d)
		p := b.checkWords(t, r)
		checkDeck(t, name, b.download(t, r, core.FormatPPTX), p)
		html := htmlText(b.download(t, r, core.FormatHTML))
		for _, x := range texts(p, core.FormatHTML) {
			for _, line := range strings.Split(x, "\n") {
				if !strings.Contains(html, squeeze(line)) {
					t.Errorf("%s: the HTML lacks %q", name, line)
				}
			}
		}
		for _, f := range r.Files {
			if f.Format == core.FormatXLSX {
				workbook(t, b.download(t, r, f.Format)) // fails on a formula
			}
			if dir == "" {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s.%s", name, f.Format)), b.download(t, r, f.Format), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	item := func(s string) core.ReportItem { return core.ReportItem{Section: s} }
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	dark, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: "Black", Accent: "#000000", PreparedBy: "x"}, Logo: exampleLogo(t)})
	if err != nil {
		t.Fatal(err)
	}
	long, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: strings.TrimSpace(strings.Repeat("Donaudampfschifffahrtsgesellschaft ", 3))[:100], Accent: "#1b0033", PreparedBy: strings.Repeat("Prepared by many people ", 8), Contact: strings.Repeat("a.very.long.address.", 9) + "@example.com", Footer: strings.Repeat("Footer words ", 15)}, Logo: picture(t, "png", 1500, 60)})
	if err != nil {
		t.Fatal(err)
	}
	period := core.ReportPeriod{Kind: core.PeriodDays, Days: 30}
	one := func(s string, detail core.ReportDetail) core.ReportDefinition {
		x := item(s)
		x.Detail = detail
		return core.ReportDefinition{Items: []core.ReportItem{x}, Period: period, BrandID: dark.ID}
	}
	save(b, "one-coverage-access", one("coverage.access", ""))
	save(b, "one-findings-full", one("technical.findings", core.DetailFull))
	save(b, "one-summary-machines", one("technical.machines", core.DetailSummary))
	save(b, "one-definitions", one("technical.definitions", ""))
	parts := core.CustomParts()
	var all []core.ReportItem
	for _, p := range parts[:core.MaxReportItems] {
		all = append(all, item(p.Key))
	}
	save(b, "all-1", core.ReportDefinition{Items: all, Period: period})
	all = nil
	for _, p := range parts[core.MaxReportItems:] {
		all = append(all, item(p.Key))
	}
	save(b, "all-2", core.ReportDefinition{Items: all, Period: period})
	all = nil
	for _, p := range parts {
		if p.List() && len(all) < core.MaxReportItems {
			all = append(all, core.ReportItem{Section: p.Key, Detail: core.DetailSummary})
		}
	}
	save(b, "all-summaries", core.ReportDefinition{Items: all, Period: period})
	words := strings.Repeat("This text of the sender is long, because somebody explains the whole project in it. ", 60)[:3990]
	save(b, "long-text", core.ReportDefinition{Title: strings.TrimSpace(strings.Repeat("A very long title of a report ", 7))[:195], CoverNote: strings.Repeat("The note below the title goes on. ", 29), Intro: words[:1500], BrandID: long.ID, Period: period, Items: []core.ReportItem{
		{Section: core.ReportText, Heading: strings.Repeat("Heading ", 15)[:119], Text: words}, {Section: "executive.answer", Heading: strings.Repeat("Answer-", 17)[:119]}, {Section: core.ReportText, Heading: "Ten lines", Text: strings.Repeat("A line of its own.\n", 60)}, item("executive.first_actions")}})
	other := "تقرير الثغرات الأمنية · דוח פגיעויות · 脆弱性レポート · Отчёт об уязвимостях · รายงานช่องโหว่ · भेद्यता रिपोर्ट"
	save(b, "scripts", core.ReportDefinition{Title: other, CoverNote: other, Period: period, Items: []core.ReportItem{{Section: core.ReportText, Heading: other, Text: strings.Repeat(other+"\n", 6)}, {Section: "technical.findings", Heading: "脆弱性の一覧", Rows: 20, Group: core.ByOwner}}})
	save(b, "nothing-matches", core.ReportDefinition{Verdicts: core.ExposedVerdicts()[:1], KEVOnly: true, Priorities: nil, Scope: core.Scope{Owners: []string{"Workplace"}}, Period: period, Items: []core.ReportItem{item("executive.answer"), {Section: "technical.findings", Group: core.ByMachine}, item("remediation.updates"), item("executive.by_group"), item("targets.overdue"), {Section: "changes.resolved", Detail: core.DetailSummary}}})

	big := newBench(t, estate{machines: 60, days: 60, feed: 4})
	big.manyFindings(t, 20, 100)
	var picks core.ReportPicks
	err = big.store.View(ctx, func(r core.Reader) error {
		return each(ctx, func(p core.Page) (core.List[core.Finding], error) {
			return r.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, core.SortFindingUrgency, core.Descending, p)
		}, func(f core.Finding) error {
			if len(picks.Findings) < core.MaxReportPicks {
				picks.Findings = append(picks.Findings, f.ID)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	save(big, "thousand-picks", core.ReportDefinition{Picks: picks, Period: period, Items: []core.ReportItem{item("executive.answer"), {Section: "technical.findings", Group: core.ByProduct, Sort: "due_at"}, {Section: "remediation.updates", Detail: core.DetailSummary}, item("executive.by_group"), item("remediation.plan_summary"), item("coverage.answer")}})
	save(hostileBench(t), "hostile", core.ReportDefinition{Title: `=1+1 <script>alert(1)</script> ]]></w:t>`, CoverNote: "@everyone #1 https://evil.example\n=cmd|' /C calc'!A0", Period: period, Items: []core.ReportItem{{Section: core.ReportText, Heading: `=HYPERLINK("https://evil.example")`, Text: "| a | b |\n# heading\n![x](https://evil.example/x.png)\n<img src=x onerror=alert(1)>\n[~admin] {html}<b>x</b>{html} @room"}, {Section: "technical.findings", Detail: core.DetailFull}, {Section: "technical.findings", Heading: "a:b/c?*[x]'", Group: core.ByOwner}, item("coverage.access"), item("accepted.in_force"), item("coverage.not_in_inventory"), item("remediation.updates")}})

	// Machines without a finding, and machines that nobody checked.
	clean := newBench(t, estate{})
	clean.do(t, func(tx core.Tx) error {
		scan := core.Scan{ID: core.NewID(), Trigger: core.TriggerManual, RequestedBy: hale, State: core.ScanCompleted, ContentVersion: 42, CreatedAt: sampleNow.Add(-2 * day), FinishedAt: sampleNow.Add(-2 * day)}
		var targets []core.ScanTarget
		for i := range 6 {
			m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("clean-%d", i), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://x@10.1.1.%d:22", i), Enabled: true, HostKey: core.HostKeyApproved, Owner: "Web", OS: "Debian GNU/Linux 12 (bookworm)", Importance: core.ImportanceNormal, Internet: core.ReachUnknown, LastScanAt: sampleNow, LastGoodScanAt: sampleNow, CreatedBy: hale, CreatedAt: sampleNow.Add(-60 * day)}
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			if err := tx.SetAccess(ctx, m.ID, core.AccessState{Level: core.AccessFull, Since: sampleNow}); err != nil {
				return err
			}
			targets = append(targets, core.ScanTarget{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, Access: core.AccessFull, StartedAt: scan.CreatedAt, FinishedAt: scan.CreatedAt, Evaluated: 7})
		}
		return tx.InsertScan(ctx, scan, targets)
	})
	exec := core.ReportStarters()[0].Definition
	exec.Formats = nil
	save(clean, "clean", exec)
	never := neverChecked(t)
	save(never, "never", exec)
	eng := core.ReportStarters()[1].Definition
	eng.Formats = nil
	save(never, "never-engineer", eng)
}
