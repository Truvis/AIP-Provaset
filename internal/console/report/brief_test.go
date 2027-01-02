package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// briefContent adds what the lists say about one flaw.
type briefContent struct {
	*fakeContent
	records map[string]*model.AttackRecord
}

func (c briefContent) AttackRecord(cve string) *model.AttackRecord {
	r := c.records[cve]
	if r == nil {
		r = &model.AttackRecord{ID: cve, Answer: core.AttackNotKnown, Missing: model.AttackNotNamed}
	}
	r.Normalize()
	return r
}
func (briefContent) AttackSources() ([]model.AttackSource, string) { return nil, "" }
func (briefContent) SettingsChanged(context.Context) error         { return nil }
func (c briefContent) Flaw(cve string) (core.Flaw, bool) {
	f := core.Flaw{ID: cve, Title: cve, Severity: model.Severity{Label: model.LevelUnknown}, Detections: []string{cve}}
	for _, d := range c.detections {
		if d.ID == cve && c.unread { // as internal/console/engine has it
			f.Title, f.Severity, f.Automatic = model.TitleUnread(d.Title), d.Severity, d.ID
			return f, true
		}
		if d.ID == cve {
			f.Title, f.Severity, f.Studied = d.Title, d.Severity, d.ID
			for _, r := range d.Applicability.Rows {
				f.Statements = append(f.Statements, core.StatementOf(r))
			}
			f.Package = core.UsualPackage(f.Statements)
			return f, true
		}
	}
	return f, false
}

func usedRecord() *model.AttackRecord {
	return &model.AttackRecord{ID: "CVE-2023-4911", Answer: core.AttackUsed, Published: "2023-10-03", ReportedSince: "2023-11-03", ListedSince: "2023-11-21", Ransomware: model.RansomwareNotKnown, TracesFirst: true,
		Statements: []model.AttackStatement{
			{Feed: model.FeedNotes, Publisher: "Aqua Security", Hand: model.HandFirst, Signal: model.SignalAttempts, URL: "https://www.example.com/looney", Published: "2023-11-03", Words: "manual efforts to manipulate", AttackReview: model.AttackReview{By: model.MadeByAgent, ReadOn: "2026-12-20", ReviewedBy: "Jane Example", ReviewedOn: "2026-12-21"}},
			{Feed: model.FeedKEV, Publisher: "CISA", Hand: model.HandAuthority, Signal: model.SignalAttemptsOrSuccess, URL: "https://www.cisa.gov/x", Title: "GNU C Library Buffer Overflow", Listed: "2023-11-21", AttackReview: model.AttackReview{By: model.MadeByFeed, ReadOn: "2026-12-24"}},
		},
		Hints:      []model.AttackHint{{Text: "A setuid program starts with GLIBC_TUNABLES set.", LookIn: []string{"auditd: execve"}, Publisher: "Red Hat", URL: "https://access.redhat.com/x", AttackReview: model.AttackReview{By: model.MadeByAgent, ReadOn: "2026-12-20"}}},
		Techniques: []model.AttackTechnique{{ID: "T1068", Name: "Exploitation for Privilege Escalation", Role: model.RoleWayIn, URL: "https://attack.mitre.org/techniques/T1068/", Platforms: []string{"Linux"}, Feed: model.FeedNotes, Why: "A local attacker becomes root", AttackReview: model.AttackReview{By: model.MadeByAgent, ReadOn: "2026-12-20"}}},
		Read:       []model.AttackSource{{Feed: model.FeedKEV, Publisher: "CISA", ReadOn: "2026-12-24"}, {Feed: model.FeedTTI, Publisher: "TRUV.IS", ReadOn: "2026-12-01", Old: true}}}
}

func briefBench(t testing.TB, e estate) *bench {
	b := newBench(t, e)
	b.svc.content = briefContent{b.content, map[string]*model.AttackRecord{
		"CVE-2023-4911": usedRecord(),
		"CVE-2024-6387": {ID: "CVE-2024-6387", Answer: core.AttackCodePublic, Code: []model.ExploitCode{{Level: model.CodeConcept, Feed: model.FeedSSVC, Publisher: "CISA", Since: "2024-07-02"}}, Read: []model.AttackSource{{Feed: model.FeedKEV, Publisher: "CISA", ReadOn: "2026-12-24"}}},
	}}
	return b
}

// TestThreatBrief: one flaw on all machines, the same in every format, with the
// links that its label allows, and never better than what is known.
func TestThreatBrief(t *testing.T) {
	b := briefBench(t, estate{120, 60, 7})
	links := core.NewOwnReportService(b.store, func() time.Time { return b.clock })
	link := func(title, handling string) core.OwnReportInput {
		h := core.Handling(handling)
		return core.OwnReportInput{TargetKind: core.LinkCVE, Target: "CVE-2023-4911", Kind: core.LinkReport, Title: title, URL: "https://wiki.example.com/" + strings.ReplaceAll(title, " ", "-"), Handling: &h}
	}
	if _, err := links.Save(ctx, operator, []core.OwnReportInput{link("Green report", "TLP:GREEN"), link("Amber report", "TLP:AMBER"), link("Inside only", "Internal")}); err != nil {
		t.Fatal(err)
	}
	r := b.make(t, core.ReportDefinition{Type: core.ReportBrief, CVE: "CVE-2023-4911"})
	doc := b.document(t, r)
	x := doc.Brief
	open, on := 0, map[string]bool{}
	b.view(t, func(rd core.Reader) error {
		return each(ctx, func(p core.Page) (core.List[core.Finding], error) {
			return rd.Findings(ctx, core.FindingFilter{DetectionID: "CVE-2023-4911", States: []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}}, core.SortFindingUrgency, core.Descending, p)
		}, func(f core.Finding) error {
			if f.Verdict != model.VerdictVersionUnknown {
				open++
				on[f.Machine.ID] = true
			}
			return nil
		})
	})
	if x.Have != open || open == 0 || x.Have+x.Unknown+x.Clear != 120 || len(x.Machines) != 120 || doc.Machines.InScope != 120 {
		t.Errorf("%d have it, %d not known, %d clear, %d machines in the list. The store has %d open findings", x.Have, x.Unknown, x.Clear, len(x.Machines), open)
	}
	for i, m := range x.Machines {
		if has := on[doc.MachineList[m.Machine].ID]; has != (m.Mark == model.MarkHas) || m.Reason == "" || (i < x.Have) != has {
			t.Errorf("%s: %+v", doc.MachineList[m.Machine].Name, m)
		}
	}
	// A report without a label of the protocol names links up to green only, and
	// says how many it leaves out.
	if len(x.Links) != 1 || x.Links[0].Title != "Green report" || x.LinksLeftOut != 2 {
		t.Errorf("links: %+v, %d left out", x.Links, x.LinksLeftOut)
	}
	p := b.checkWords(t, r)
	all := strings.Join(texts(p), "\n")
	for _, s := range []string{"Attackers use a flaw in glibc.", "Aqua Security saw it and reported it on 3 November 2023.", "Save the logs and look for traces before the update.", "manual efforts to manipulate", "Public list, shows no evidence", "auditd: execve", "No person has read it yet",
		"That no source names an attack does not mean that there was none.", "2 links are left out", "too old to say that there is nothing"} {
		if !strings.Contains(all, s) {
			t.Errorf("the brief lacks %q", s)
		}
	}
	if strings.Contains(all, "Amber report") || strings.Contains(string(b.download(t, r, core.FormatJSON)), "Inside only") {
		t.Error("the brief names a link that its label does not allow")
	}
	for _, bad := range []string{"not exploited", "is safe", "no threat", "\u2014"} {
		if strings.Contains(strings.ToLower(all), bad) {
			t.Errorf("the brief says %q", bad)
		}
	}
	if r.Outline.Answer == "" || !strings.HasPrefix(r.Outline.Answer, "Attackers use a flaw in glibc.") || len(r.Outline.Sections) != 8 {
		t.Errorf("%+v", r.Outline)
	}
	if n := len(strings.Split(strings.TrimSpace(string(b.download(t, r, core.FormatCSV))), "\n")); n != 121 {
		t.Errorf("the list has %d lines", n)
	}
	// With the label the amber link comes along, and the page of the CVE knows
	// the report.
	amber := b.make(t, core.ReportDefinition{Type: core.ReportBrief, CVE: "CVE-2023-4911", Handling: "TLP:AMBER", Formats: []core.ReportFormat{core.FormatPDF, core.FormatJSON}})
	if x := b.document(t, amber).Brief; len(x.Links) != 2 || x.LinksLeftOut != 1 {
		t.Errorf("links: %+v, %d left out", x.Links, x.LinksLeftOut)
	}
	if amber.Outline.Pages > 6 {
		t.Errorf("a brief of %d pages", amber.Outline.Pages)
	}
	b.view(t, func(rd core.Reader) error {
		list, n, err := rd.ReportsNaming(ctx, []string{"CVE-2023-4911"}, 1)
		if err != nil || n != 2 || list[0].ID != amber.ID && list[0].ID != r.ID {
			t.Errorf("%d reports name it: %v", n, err)
		}
		return nil
	})

	// Two reports of other types name it too, a report about updates by its rows.
	b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatJSON}})
	b.make(t, core.ReportDefinition{Type: core.ReportRemediation, Formats: []core.ReportFormat{core.FormatJSON}})
	b.make(t, core.ReportDefinition{Type: core.ReportCoverage, Formats: []core.ReportFormat{core.FormatJSON}})
	b.view(t, func(rd core.Reader) error {
		if _, n, err := rd.ReportsNaming(ctx, []string{"CVE-2023-4911"}, 1); err != nil || n != 4 {
			t.Errorf("%d reports name it, want 4: %v", n, err)
		}
		return nil
	})
}

// A flaw that nothing names, and an estate without a machine: no brief calls
// anything clear.
func TestThreatBriefOfWhatNobodyKnows(t *testing.T) {
	b := briefBench(t, estate{3, 30, 2})
	r := b.make(t, core.ReportDefinition{Type: core.ReportBrief, CVE: "CVE-2099-7777"})
	x := b.document(t, r).Brief
	if x.Known || x.Clear != 0 || x.Have != 0 || x.Unknown != 3 {
		t.Errorf("%+v", x)
	}
	if want := "Whether attackers use this flaw is not known. Nobody knows whether one of the 3 machines has it."; r.Outline.Answer != want {
		t.Errorf("%q, want %q", r.Outline.Answer, want)
	}
	b.checkWords(t, r)

	b = briefBench(t, estate{})
	r = b.make(t, core.ReportDefinition{Type: core.ReportBrief, CVE: "CVE-2024-6387"})
	if !strings.HasPrefix(r.Outline.Answer, "Exploit code is public for a flaw in openssh.") {
		t.Errorf("%q", r.Outline.Answer)
	}
	b.checkWords(t, r)
}

func TestDefinitionOfABrief(t *testing.T) {
	pdf := []core.ReportFormat{core.FormatPDF}
	for _, d := range []core.ReportDefinition{
		{Type: core.ReportBrief, Title: "x", Formats: pdf}, {Type: core.ReportBrief, Title: "x", Formats: pdf, CVE: "openssl"}, {Type: core.ReportTechnical, Title: "x", Formats: pdf, CVE: "CVE-2023-4911"},
		{Type: core.ReportBrief, Title: "x", Formats: pdf, CVE: "CVE-2023-4911", KEVOnly: true}, {Type: core.ReportBrief, Title: "x", Formats: []core.ReportFormat{core.FormatZIP}, CVE: "CVE-2023-4911"},
	} {
		if err := d.Check(sampleNow); core.AsError(err) == nil || core.AsError(err).Code != core.CodeInvalid {
			t.Errorf("%+v was taken: %v", d, err)
		}
	}
	if err := (core.ReportDefinition{Type: core.ReportBrief, Title: "x", Formats: pdf, CVE: "CVE-2023-4911"}).Check(sampleNow); err != nil {
		t.Error(err)
	}
	// Without content there is nothing to say, and the report says why it failed.
	b := briefBench(t, estate{3, 30, 2})
	b.content.none = true
	made, err := b.svc.Create(ctx, operator, core.ReportDefinition{Type: core.ReportBrief, Title: "x", Formats: pdf, CVE: "CVE-2023-4911"})
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	if r := b.report(t, made[0].ID); r.State != core.ReportFailed || !strings.Contains(r.Error, "No detection content") {
		t.Errorf("%s: %s", r.State, r.Error)
	}
}

// TestBriefExample writes a brief for somebody who wants to look at one.
func TestBriefExample(t *testing.T) {
	dir := os.Getenv("PROVASET_BRIEF_EXAMPLE")
	if dir == "" {
		t.Skip("PROVASET_BRIEF_EXAMPLE names no directory")
	}
	b := briefBench(t, estate{500, 100, 7})
	r := b.make(t, core.ReportDefinition{Type: core.ReportBrief, CVE: "CVE-2023-4911", Title: "Threat brief CVE-2023-4911"})
	for _, f := range r.Files {
		if err := os.WriteFile(filepath.Join(dir, f.Name), b.download(t, r, f.Format), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Log(r.Outline.Pages, "pages")
}

// An attacked flaw whose machines are all paused was "found on no machine", next to a
// head that counted its findings as open.
func TestThreatBriefWithPausedMachines(t *testing.T) {
	b := briefBench(t, estate{30, 60, 7})
	def := core.ReportDefinition{Type: core.ReportBrief, CVE: "CVE-2023-4911"}
	before := b.document(t, b.make(t, def)).Brief
	if before.Have == 0 {
		t.Fatal("nobody has it")
	}
	if err := b.store.Update(ctx, func(tx core.Tx) error {
		return each(ctx, func(p core.Page) (core.List[core.Machine], error) {
			return tx.Machines(ctx, core.MachineFilter{}, core.SortMachineName, core.Ascending, p)
		}, func(m core.Machine) error {
			m.Enabled = false
			return tx.UpdateMachine(ctx, m, operator.Actor(), b.clock)
		})
	}); err != nil {
		t.Fatal(err)
	}
	r := b.make(t, def)
	x := b.document(t, r).Brief
	if x.Have != before.Have || x.Clear != 0 || x.Have+x.Unknown != 30 {
		t.Errorf("%d have it, %d not known, %d clear. Before the pause %d had it", x.Have, x.Unknown, x.Clear, before.Have)
	}
	all := strings.Join(texts(b.checkWords(t, r)), "\n")
	if strings.Contains(all, "found on no machine") || strings.Contains(all, "No scan has found it") || !strings.Contains(all, "The machine is paused") {
		t.Errorf("%s", all)
	}
}
