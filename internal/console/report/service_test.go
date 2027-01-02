package report

import (
	"bytes"
	"context"
	"log/slog"

	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// principals of the four roles.
func as(role core.Role) core.Principal {
	return core.Principal{Kind: core.KindUser, ID: string(role) + "-id", Name: "login-" + string(role), DisplayName: "Person " + string(role), UserID: string(role) + "-id", Roles: core.Roles{role}}
}

var operator = as(core.RoleOperator)

// recorder keeps the notices instead of sending them.
type recorder struct {
	core.UnimplementedNotifier
	mu   sync.Mutex
	list []core.Notice
}

func (r *recorder) Notify(_ context.Context, _ core.Tx, n core.Notice) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = append(r.list, n)
	return nil
}

func (r *recorder) take() []core.Notice {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.list
	r.list = nil
	return out
}

// bench is a service on a sample.
type bench struct {
	*sample
	svc     *Service
	notices *recorder
	clock   time.Time
}

func newBench(t testing.TB, e estate) *bench {
	t.Helper()
	return benchOf(t, newSample(t, e))
}

func benchOf(t testing.TB, s *sample) *bench {
	b := &bench{sample: s, notices: &recorder{}, clock: sampleNow}
	b.svc = New(Options{Store: b.store, Content: b.content, Notifier: b.notices, Retention: 400 * day, Now: func() time.Time { return b.clock }, Log: slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelWarn}))})
	return b
}

// make creates a report and makes it.
func (b *bench) make(t testing.TB, def core.ReportDefinition) core.Report {
	t.Helper()
	if def.Title == "" {
		def.Title = "A title"
	}
	if def.Formats == nil {
		def.Formats = core.ReportFormats(def.Type)
	}
	rs, err := b.svc.Create(ctx, operator, def)
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	r := b.report(t, rs[0].ID)
	if r.State != core.ReportReady {
		t.Fatalf("the report %s is %s: %s", def.Type, r.State, r.Error)
	}
	return r
}

func (b *bench) report(t testing.TB, id string) core.Report {
	t.Helper()
	r, err := b.svc.Get(ctx, operator, id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (b *bench) download(t testing.TB, r core.Report, f core.ReportFormat) []byte {
	t.Helper()
	var out bytes.Buffer
	if _, err := b.svc.Download(ctx, as(core.RoleViewer), r.ID, f, &out); err != nil {
		t.Fatalf("%s %s: %v", r.Definition.Type, f, err)
	}
	return out.Bytes()
}

func (b *bench) document(t testing.TB, r core.Report) *frozen.Document {
	t.Helper()
	doc, err := unmarshal(b.download(t, r, core.FormatJSON))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func wantCode(t testing.TB, err error, code core.Code) *core.Error {
	t.Helper()
	e := core.AsError(err)
	if e == nil || e.Code != code {
		t.Fatalf("got error %v, want code %s", err, code)
	}
	return e
}

func TestRolesOfEveryMethod(t *testing.T) {
	b := newBench(t, estate{})
	s := b.svc
	def := core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatPDF}}
	id := core.NewID()
	for name, tc := range map[string]struct {
		role core.Role
		do   func(p core.Principal) error
	}{
		"List": {core.RoleViewer, func(p core.Principal) error { _, err := s.List(ctx, p, core.Page{}); return err }},
		"Get":  {core.RoleViewer, func(p core.Principal) error { _, err := s.Get(ctx, p, id); return err }},
		"Download": {core.RoleViewer, func(p core.Principal) error {
			_, err := s.Download(ctx, p, id, core.FormatPDF, &bytes.Buffer{})
			return err
		}},
		"Find":      {core.RoleViewer, func(p core.Principal) error { _, err := s.Find(ctx, p, core.ReportFilter{}, core.Page{}); return err }},
		"Count":     {core.RoleViewer, func(p core.Principal) error { _, err := s.Count(ctx, p, core.ReportFilter{}); return err }},
		"Sent":      {core.RoleViewer, func(p core.Principal) error { _, err := s.Sent(ctx, p, core.SentFilter{}); return err }},
		"Preview":   {core.RoleOperator, func(p core.Principal) error { _, err := s.Preview(ctx, p, def); return err }},
		"Draft":     {core.RoleOperator, func(p core.Principal) error { return s.Draft(ctx, p, def, &bytes.Buffer{}) }},
		"Create":    {core.RoleOperator, func(p core.Principal) error { _, err := s.Create(ctx, p, def); return err }},
		"Keep":      {core.RoleOperator, func(p core.Principal) error { return s.Keep(ctx, p, id, true) }},
		"Delete":    {core.RoleOperator, func(p core.Principal) error { return s.Delete(ctx, p, id) }},
		"Templates": {core.RoleOperator, func(p core.Principal) error { _, err := s.Templates(ctx, p, core.Page{}); return err }},
		"Template":  {core.RoleOperator, func(p core.Principal) error { _, err := s.Template(ctx, p, id); return err }},
		"SaveTemplate": {core.RoleOperator, func(p core.Principal) error {
			_, err := s.SaveTemplate(ctx, p, core.ReportTemplate{Name: "t", Definition: def})
			return err
		}},
		"DeleteTempl": {core.RoleOperator, func(p core.Principal) error { return s.DeleteTemplate(ctx, p, id) }},
		"Brands":      {core.RoleOperator, func(p core.Principal) error { _, err := s.Brands(ctx, p, core.Page{}); return err }},
		"Brand":       {core.RoleOperator, func(p core.Principal) error { _, err := s.Brand(ctx, p, id); return err }},
		"BrandLogo":   {core.RoleOperator, func(p core.Principal) error { _, _, err := s.BrandLogo(ctx, p, id); return err }},
		"SaveBrand": {core.RoleOperator, func(p core.Principal) error {
			_, err := s.SaveBrand(ctx, p, core.BrandInput{Brand: core.Brand{Name: "b"}})
			return err
		}},
		"DeleteBrand":  {core.RoleOperator, func(p core.Principal) error { return s.DeleteBrand(ctx, p, id) }},
		"Destinations": {core.RoleOperator, func(p core.Principal) error { _, err := s.Destinations(ctx, p); return err }},
		"Plans":        {core.RoleOperator, func(p core.Principal) error { _, err := s.Plans(ctx, p, core.Page{}); return err }},
		"Plan":         {core.RoleOperator, func(p core.Principal) error { _, err := s.Plan(ctx, p, id); return err }},
		"SavePlan": {core.RoleOperator, func(p core.Principal) error {
			_, err := s.SavePlan(ctx, p, core.ReportPlan{Name: "p", Definition: def})
			return err
		}},
		"RunPlan":      {core.RoleOperator, func(p core.Principal) error { _, err := s.RunPlan(ctx, p, id); return err }},
		"DeletePlan":   {core.RoleOperator, func(p core.Principal) error { return s.DeletePlan(ctx, p, id) }},
		"Settings":     {core.RoleOperator, func(p core.Principal) error { _, err := s.Settings(ctx, p); return err }},
		"SaveSettings": {core.RoleAdmin, func(p core.Principal) error { return s.SaveSettings(ctx, p, core.ReportSettings{}) }},
	} {
		for _, role := range core.AllRoles() {
			p := as(role)
			err := tc.do(p)
			denied := err != nil && core.AsError(err).Code == core.CodeForbidden
			if may := p.Roles.Has(tc.role); denied == may {
				t.Errorf("%s as %s: %v", name, role, err)
			}
		}
		wantCode(t, tc.do(core.Principal{}), core.CodeUnauthenticated)
	}
}

func TestEveryChangeIsInTheAuditLog(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	r := b.make(t, core.ReportDefinition{Type: core.ReportExecutive, Title: "Audit me", Formats: []core.ReportFormat{core.FormatHTML}})
	b.download(t, r, core.FormatHTML)
	brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: "Brand"}})
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := b.svc.SaveTemplate(ctx, operator, core.ReportTemplate{Name: "Template", Definition: r.Definition})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.svc.SavePlan(ctx, operator, core.ReportPlan{Name: "Plan", TemplateID: tpl.ID, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		b.svc.Keep(ctx, operator, r.ID, true), b.svc.Keep(ctx, operator, r.ID, false), b.svc.Delete(ctx, operator, r.ID),
		func() error { _, err := b.svc.RunPlan(ctx, operator, plan.ID); return err }(), b.svc.DeletePlan(ctx, operator, plan.ID), b.svc.DeleteTemplate(ctx, operator, tpl.ID), b.svc.DeleteBrand(ctx, operator, brand.ID),
		b.svc.SaveSettings(ctx, as(core.RoleAdmin), core.ReportSettings{AttachmentDomains: []string{"example.com"}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	seen := map[core.Action]bool{}
	b.view(t, func(rd core.Reader) error {
		l, err := rd.AuditEntries(ctx, core.AuditFilter{}, core.Page{Limit: 200})
		for _, e := range l.Items {
			seen[e.Action] = true
		}
		return err
	})
	for _, a := range []core.Action{actionCreate, actionDownload, actionKeep, actionRelease, actionDelete, actionTemplate, actionNoTempl, actionBrand, actionNoBrand, actionPlan, actionNoPlan, actionRunPlan, actionSettings} {
		if !seen[a] {
			t.Errorf("%s is not in the audit log", a)
		}
	}
}

// A report is frozen: what happens later changes neither it nor a format that
// is made from it later.
func TestAReportIsFrozen(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 30, feed: 3})
	r := b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatJSON}})
	before := b.document(t, r)
	if before.Findings.Open == 0 {
		t.Fatal("the sample has no open finding")
	}
	b.do(t, func(tx core.Tx) error {
		for _, m := range b.machines {
			if err := tx.RemoveMachine(ctx, m.ID, hale, sampleNow.Add(time.Hour)); err != nil {
				return err
			}
		}
		return nil
	})
	b.clock = sampleNow.Add(2 * time.Hour)
	html := string(b.download(t, r, core.FormatHTML))
	if !strings.Contains(html, "web-01") {
		t.Error("the HTML that was made later does not show the machine that existed then")
	}
	csv := b.rows(t, b.download(t, r, core.FormatCSV))
	if len(csv)-1 != len(before.FindingList) {
		t.Errorf("the CSV that was made later has %d rows, the frozen list %d", len(csv)-1, len(before.FindingList))
	}
	now := b.report(t, r.ID)
	if now.DataSHA256 != r.DataSHA256 || len(now.Files) != 3 {
		t.Errorf("digest %s, files %v", now.DataSHA256, now.Files)
	}
	again := b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatJSON}})
	if d := b.document(t, again); d.Findings.Open != 0 || d.Machines.InScope != 0 {
		t.Errorf("a new report still has %d findings", d.Findings.Open)
	}
}

func TestTheDigestIsTheOneOfTheFile(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	r := b.make(t, core.ReportDefinition{Type: core.ReportCoverage})
	for _, f := range r.Files {
		data := b.download(t, r, f.Format)
		if int64(len(data)) != f.Size || digest(data) != f.SHA256 {
			t.Errorf("%s: size %d and digest do not match the record", f.Format, len(data))
		}
		if strings.ContainsAny(f.Name, " /\\\"") || !strings.HasSuffix(f.Name, "."+string(f.Format)) {
			t.Errorf("file name %q", f.Name)
		}
	}
	if digest(b.download(t, r, core.FormatJSON)) != r.DataSHA256 {
		t.Error("the JSON file is not the frozen document")
	}
}

// The same data gives the same bytes, so a stored digest can be repeated.
func TestSameDataSameBytes(t *testing.T) {
	b := newBench(t, estate{machines: 12, days: 30, feed: 3})
	r := b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatJSON}})
	raw := b.download(t, r, core.FormatJSON)
	doc, err := unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []core.ReportFormat{core.FormatPDF, core.FormatHTML, core.FormatCSV, core.FormatXLSX} {
		one, err := b.svc.render(ctx, doc, raw, f)
		if err != nil {
			t.Fatal(err)
		}
		two, err := b.svc.render(ctx, doc, raw, f)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(one.Contents, two.Contents) {
			t.Errorf("%s: two files from the same data differ", f)
		}
	}
}

func TestDownloadStates(t *testing.T) {
	b := newBench(t, estate{})
	rs, err := b.svc.Create(ctx, operator, core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatHTML}})
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string, f core.ReportFormat) error {
		_, err := b.svc.Download(ctx, operator, id, f, &bytes.Buffer{})
		return err
	}
	wantCode(t, get(rs[0].ID, core.FormatHTML), core.CodeConflict)
	wantCode(t, get(core.NewID(), core.FormatHTML), core.CodeNotFound)
	b.svc.step(ctx)
	wantCode(t, get(rs[0].ID, core.FormatCSV), core.CodeInvalid) // a summary has no list
	if err := get(rs[0].ID, core.FormatPDF); err != nil {
		t.Errorf("a format that was not asked for at first: %v", err)
	}
}

// Two people who ask for a new format at the same time get the same file.
func TestTwoDownloadsAtOnce(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	r := b.make(t, core.ReportDefinition{Type: core.ReportExecutive, Formats: []core.ReportFormat{core.FormatHTML}})
	var wg sync.WaitGroup
	out := make([][]byte, 4)
	for i := range out {
		wg.Go(func() {
			var buf bytes.Buffer
			if _, err := b.svc.Download(ctx, operator, r.ID, core.FormatPDF, &buf); err != nil {
				t.Error(err)
			}
			out[i] = buf.Bytes()
		})
	}
	wg.Wait()
	for _, x := range out {
		if len(x) == 0 || !bytes.Equal(x, out[0]) {
			t.Error("the files differ")
		}
	}
}

func TestDefinitionsAreChecked(t *testing.T) {
	b := newBench(t, estate{})
	good := core.ReportDefinition{Type: core.ReportChanges, Title: "x", Formats: []core.ReportFormat{core.FormatCSV}}
	for name, tc := range map[string]struct {
		field string
		edit  func(d *core.ReportDefinition)
	}{
		"type":           {"type", func(d *core.ReportDefinition) { d.Type = "summary" }},
		"no format":      {"formats", func(d *core.ReportDefinition) { d.Formats = nil }},
		"other format":   {"formats", func(d *core.ReportDefinition) { d.Formats = []core.ReportFormat{core.FormatZIP} }},
		"format twice":   {"formats", func(d *core.ReportDefinition) { d.Formats = append(d.Formats, core.FormatCSV) }},
		"no title":       {"title", func(d *core.ReportDefinition) { d.Title = " " }},
		"title, 2 lines": {"title", func(d *core.ReportDefinition) { d.Title = "a\nb" }},
		"title, hidden":  {"title", func(d *core.ReportDefinition) { d.Title = "a\u202eb" }},
		"long intro":     {"intro", func(d *core.ReportDefinition) { d.Intro = strings.Repeat("ä", 2001) }},
		"fixed section":  {"sections", func(d *core.ReportDefinition) { d.Sections = []string{"limits"} }},
		"section twice":  {"sections", func(d *core.ReportDefinition) { d.Sections = []string{"answer", "answer"} }},
		"other section":  {"sections", func(d *core.ReportDefinition) { d.Sections = []string{"trend"} }},
		"column":         {"columns", func(d *core.ReportDefinition) { d.Columns = []string{"password"} }},
		"verdict":        {"verdicts", func(d *core.ReportDefinition) { d.Verdicts = append(d.Verdicts, "bad") }},
		"priority":       {"priorities", func(d *core.ReportDefinition) { d.Priorities = append(d.Priorities, "urgent") }},
		"days":           {"days", func(d *core.ReportDefinition) { d.Period = core.ReportPeriod{Kind: core.PeriodDays, Days: 401} }},
		"dates": {"from", func(d *core.ReportDefinition) {
			d.Period = core.ReportPeriod{Kind: core.PeriodDates, From: sampleNow, To: sampleNow}
		}},
		"future": {"from", func(d *core.ReportDefinition) {
			d.Period = core.ReportPeriod{Kind: core.PeriodDates, From: sampleNow.Add(day), To: sampleNow.Add(2 * day)}
		}},
		"same scans": {"from_scan", func(d *core.ReportDefinition) {
			d.Period = core.ReportPeriod{Kind: core.PeriodScans, FromScan: "a", ToScan: "a"}
		}},
		"zone":            {"zone", func(d *core.ReportDefinition) { d.Zone = "Mars/Base" }},
		"local zone":      {"zone", func(d *core.ReportDefinition) { d.Zone = "Local" }},
		"paper":           {"page_size", func(d *core.ReportDefinition) { d.PageSize = "a3" }},
		"unknown machine": {"scope", func(d *core.ReportDefinition) { d.Scope.Machines = []string{core.NewID()} }},
		"unknown brand":   {"brand_id", func(d *core.ReportDefinition) { d.BrandID = core.NewID() }},
		"unknown scans": {"from_scan", func(d *core.ReportDefinition) {
			d.Period = core.ReportPeriod{Kind: core.PeriodScans, FromScan: core.NewID(), ToScan: core.NewID()}
		}},
	} {
		d := good
		d.Formats = slices.Clone(good.Formats)
		tc.edit(&d)
		_, err := b.svc.Create(ctx, operator, d)
		if e := wantCode(t, err, core.CodeInvalid); e.Field != tc.field {
			t.Errorf("%s: field %q (%s), want %q", name, e.Field, e.Message, tc.field)
		}
	}
	d := core.ReportDefinition{Type: core.ReportTechnical, Title: "x", Formats: []core.ReportFormat{core.FormatCSV}, Period: core.ReportPeriod{Kind: core.PeriodDays, Days: 7}}
	_, err := b.svc.Create(ctx, operator, d)
	if e := wantCode(t, err, core.CodeInvalid); e.Field != "period" {
		t.Errorf("a period for a report about now: %v", err)
	}
	if _, err := b.svc.Create(ctx, operator, good); err != nil {
		t.Errorf("a good definition: %v", err)
	}
}

func TestOneReportPerOwner(t *testing.T) {
	b := newBench(t, estate{machines: 40, days: 30, feed: 4})
	// Somebody gives one finding on a machine of Web to a team of its own.
	var given core.Finding
	b.view(t, func(r core.Reader) error {
		l, err := r.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Owners: []string{"Web"}}, core.SortFindingUrgency, core.Descending, core.Page{})
		if err == nil {
			given = l.Items[0]
		}
		return err
	})
	team := "Night shift"
	b.do(t, func(tx core.Tx) error {
		_, err := tx.ChangeWork(ctx, core.FindingSelection{IDs: []string{given.ID}}, core.WorkChange{Owner: &team}, hale, sampleNow)
		return err
	})
	rs, err := b.svc.Create(ctx, operator, core.ReportDefinition{Type: core.ReportTechnical, Title: "Yours", Formats: []core.ReportFormat{core.FormatJSON}, PerOwner: true})
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	total := 0
	seen := map[string]bool{}
	for _, r := range rs {
		doc := b.document(t, r)
		seen[r.Owner] = true
		total += len(doc.FindingList)
		for _, f := range doc.FindingList {
			if !strings.EqualFold(f.Owner, r.Owner) {
				t.Errorf("the report of %s has a finding of %s", r.Owner, f.Owner)
			}
		}
		for _, m := range doc.MachineList {
			if m.Owner != r.Owner && !slices.ContainsFunc(doc.FindingList, func(f frozen.Finding) bool { return doc.MachineList[f.Machine].ID == m.ID }) {
				t.Errorf("the report of %s names %s, a machine of %q", r.Owner, m.Name, m.Owner)
			}
		}
	}
	if !seen[team] || !seen["Web"] || !seen[""] {
		t.Errorf("reports for %v", seen)
	}
	// A report about a period knows owners too.
	rs, err = b.svc.Create(ctx, operator, core.ReportDefinition{Type: core.ReportClosed, Title: "Yours", Formats: []core.ReportFormat{core.FormatJSON}, PerOwner: true})
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	for _, r := range rs {
		doc := b.document(t, r)
		if len(doc.Closed.Rows) == 0 && r.Owner == "Web" {
			t.Error("Web closed nothing in the sample")
		}
		for _, c := range doc.Closed.Rows {
			if o := doc.MachineList[c.Machine].Owner; o != r.Owner {
				t.Errorf("the report of %s has a closed finding on a machine of %q", r.Owner, o)
			}
		}
	}
	all := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatJSON}}))
	if total != len(all.FindingList) { // the last report has what nobody owns
		t.Errorf("%d findings in the reports, %d in all", total, len(all.FindingList))
	}
}

func TestOldReportsGoUnlessKept(t *testing.T) {
	b := newBench(t, estate{})
	def := core.ReportDefinition{Type: core.ReportExecutive, Formats: []core.ReportFormat{core.FormatHTML}}
	one, two := b.make(t, def), b.make(t, def)
	if err := b.svc.Keep(ctx, operator, two.ID, true); err != nil {
		t.Fatal(err)
	}
	b.clock = sampleNow.Add(400*day - time.Hour)
	b.svc.step(ctx)
	b.report(t, one.ID)
	b.clock = sampleNow.Add(400*day + time.Hour)
	b.svc.step(ctx)
	b.report(t, one.ID) // the clock can be wrong: the console has never been seen near this day
	b.evenClock(t)
	b.svc.step(ctx)
	_, err := b.svc.Get(ctx, operator, one.ID)
	wantCode(t, err, core.CodeNotFound)
	b.report(t, two.ID)
}

func TestPlansRunAtTheirTime(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	def := core.ReportDefinition{Type: core.ReportChanges, Title: "Every Monday", Formats: []core.ReportFormat{core.FormatCSV}, Period: core.ReportPeriod{Kind: core.PeriodSinceLastRun, Days: 7}}
	plan, err := b.svc.SavePlan(ctx, operator, core.ReportPlan{Name: "Weekly", Definition: def, Enabled: true, Cadence: &core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{time.Monday}, Hour: 6, Zone: "Europe/Berlin"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC); !plan.NextRunAt.Equal(want) {
		t.Fatalf("next run %v, want %v", plan.NextRunAt, want)
	}
	b.svc.step(ctx)
	if l, _ := b.svc.List(ctx, operator, core.Page{}); len(l.Items) != 0 {
		t.Fatal("the plan ran before its time")
	}
	runs := func(at time.Time) []core.Report {
		b.clock = at
		b.svc.step(ctx)
		l, err := b.svc.List(ctx, operator, core.Page{})
		if err != nil {
			t.Fatal(err)
		}
		return l.Items
	}
	first := runs(time.Date(2026, 12, 28, 5, 1, 0, 0, time.UTC))
	if len(first) != 1 || first[0].State != core.ReportReady || first[0].Trigger != core.TriggerSchedule || first[0].PlanID != plan.ID {
		t.Fatalf("got %+v", first)
	}
	// The next one fails.
	if b.svc.maxFindings = 1; len(runs(time.Date(2027, 1, 4, 5, 1, 0, 0, time.UTC))) != 2 {
		t.Fatal("no second report")
	}
	b.svc.maxFindings = 0
	// The console was down for two weeks: one run, and no day is lost, not
	// those of the report that failed either.
	second := runs(time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC))
	if len(second) != 3 || second[1].State != core.ReportFailed {
		t.Fatalf("%d reports after three weeks, want 3", len(second))
	}
	if !second[0].From.Equal(first[0].To) {
		t.Errorf("the second period begins at %v, the first ended at %v", second[0].From, first[0].To)
	}
	plan, _ = b.svc.Plan(ctx, operator, plan.ID)
	if want := time.Date(2027, 1, 25, 5, 0, 0, 0, time.UTC); !plan.NextRunAt.Equal(want) {
		t.Errorf("next run %v, want %v", plan.NextRunAt, want)
	}
}

// A clock that ran ahead for a moment does not hold the reports up until its day comes.
func TestPlansAfterAClockThatRanAhead(t *testing.T) {
	b := newBench(t, estate{machines: 1, days: 2, feed: 1})
	def := core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatHTML}}
	plan, err := b.svc.SavePlan(ctx, operator, core.ReportPlan{Name: "Daily", Definition: def, Enabled: true, Cadence: &core.Cadence{Kind: core.CadenceDaily, Hour: 6, Zone: "UTC"}})
	if err != nil {
		t.Fatal(err)
	}
	b.clock = time.Now() // with what a process measures besides the clock
	b.svc.step(ctx)
	if b.svc.looked != b.svc.looked.Round(0) {
		t.Errorf("the worker does not remember the clock: %v", b.svc.looked)
	}
	b.clock = sampleNow.Add(25 * day)
	b.svc.step(ctx)
	b.clock = sampleNow.Add(time.Hour)
	b.svc.step(ctx)
	if plan, _ = b.svc.Plan(ctx, operator, plan.ID); plan.NextRunAt.After(b.clock.Add(day)) || plan.LastRunAt.After(b.clock) {
		t.Errorf("on %v the next run is %v, and the last one %v", b.clock, plan.NextRunAt, plan.LastRunAt)
	}
}

func TestPlansRunAfterASchedule(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 5, feed: 1})
	sched := core.Schedule{ID: core.NewID(), Name: "Nightly", Machines: []core.MachineRef{b.machines[0].Ref()}, Cadence: core.Cadence{Kind: core.CadenceDaily, Zone: "UTC"}, Enabled: true, CreatedBy: hale, CreatedAt: sampleNow}
	b.do(t, func(tx core.Tx) error { return tx.InsertSchedule(ctx, sched) })
	if _, err := b.svc.SavePlan(ctx, operator, core.ReportPlan{Name: "After it", Enabled: true, AfterScheduleID: sched.ID, Definition: core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatHTML}}}); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		b.svc.step(ctx)
		l, _ := b.svc.List(ctx, operator, core.Page{})
		return len(l.Items)
	}
	if n := count(); n != 0 {
		t.Fatal("the plan ran without a scan")
	}
	scan := func(at time.Time, state core.ScanState) core.Scan {
		x := core.Scan{ID: core.NewID(), Trigger: core.TriggerSchedule, RequestedBy: hale, ScheduleID: sched.ID, State: state, CreatedAt: at, StartedAt: at}
		if state.Ended() {
			x.FinishedAt = at.Add(time.Minute)
		}
		b.do(t, func(tx core.Tx) error {
			if err := tx.InsertScan(ctx, x, nil); err != nil {
				return err
			}
			return tx.SetScheduleRun(ctx, sched.ID, at, at.Add(day), x.ID)
		})
		return x
	}
	b.clock = sampleNow.Add(2 * time.Hour)
	x := scan(sampleNow.Add(time.Hour), core.ScanRunning)
	if n := count(); n != 0 {
		t.Fatal("the plan ran while the scan was running")
	}
	x.State, x.FinishedAt = core.ScanCompleted, sampleNow.Add(90*time.Minute)
	b.do(t, func(tx core.Tx) error { return tx.UpdateScan(ctx, x) })
	if n := count(); n != 1 {
		t.Fatalf("%d reports after the scan, want 1", n)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d reports for one scan", n)
	}
	b.clock = sampleNow.Add(26 * time.Hour)
	scan(sampleNow.Add(25*time.Hour), core.ScanFailed)
	if n := count(); n != 2 {
		t.Fatalf("%d reports after the second scan, want 2", n)
	}
}

func TestNoticesOfReports(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 2})
	mail := core.Destination{ID: core.NewID(), Name: "Mail", Kind: core.DestinationSMTP, Address: "mail.example.com:465", Recipients: []string{"boss@example.com"}, Enabled: true, CreatedBy: hale, CreatedAt: sampleNow}
	b.do(t, func(tx core.Tx) error { return tx.SaveDestination(ctx, mail, core.Sealed("x")) })
	def := core.ReportDefinition{Type: core.ReportChanges, Title: "Changes", Formats: []core.ReportFormat{core.FormatPDF}, Period: core.ReportPeriod{Kind: core.PeriodSinceLastRun, Days: 10}}
	plan := core.ReportPlan{Name: "Weekly", Definition: def, Destinations: []string{mail.ID}, Attach: true, OnlyChanges: true, Enabled: true}
	_, err := b.svc.SavePlan(ctx, operator, plan)
	if e := wantCode(t, err, core.CodeInvalid); e.Field != "attach" {
		t.Errorf("an attachment to a domain that nobody allowed: %v", err)
	}
	if err := b.svc.SaveSettings(ctx, as(core.RoleAdmin), core.ReportSettings{AttachmentDomains: []string{" Example.COM "}}); err != nil {
		t.Fatal(err)
	}
	plan, err = b.svc.SavePlan(ctx, operator, plan)
	if err != nil {
		t.Fatal(err)
	}
	run := func(after time.Duration) []core.Notice {
		b.clock = sampleNow.Add(after)
		if _, err := b.svc.RunPlan(ctx, operator, plan.ID); err != nil {
			t.Fatal(err)
		}
		b.svc.step(ctx)
		return b.notices.take()
	}
	first := run(0)
	if len(first) != 1 || first[0].Kind != core.NoticeReportReady || !slices.Equal(first[0].Destinations, []string{mail.ID}) || !slices.Equal(first[0].Attach, []core.ReportFormat{core.FormatPDF}) || first[0].ReportID == "" {
		t.Fatalf("got %+v", first)
	}
	text := first[0].Subject + strings.Join(first[0].Lines, " ")
	for _, bad := range []string{"web-01", "CVE-", "login-operator"} {
		if strings.Contains(text, bad) {
			t.Errorf("the notice has %q: %s", bad, text)
		}
	}
	// Nothing changed since: the report is there, and nobody gets mail.
	if again := run(time.Hour); len(again) != 0 {
		t.Errorf("a notice without a change: %+v", again)
	}
	// A new finding, and there is mail again.
	b.do(t, func(tx core.Tx) error {
		l := b.life(b.machines[0], &findingForTests, core.OriginDetection, nil)
		l.f.State, l.f.FirstSeenAt, l.f.OpenedAt, l.f.LastSeenAt = core.FindingOpen, b.clock.Add(time.Minute), b.clock.Add(time.Minute), b.clock.Add(time.Minute)
		l.events = append(l.events, core.FindingEvent{FindingID: l.f.ID, At: l.f.OpenedAt, Kind: core.EventOpened, Cause: core.CauseMachine, After: l.f.Snapshot(l.f.OpenedAt)})
		return tx.SaveFindings(ctx, []core.FindingChange{{Finding: l.f, New: true, Result: &findingForTests, Events: l.events}}, hale)
	})
	if later := run(2 * time.Hour); len(later) != 1 {
		t.Errorf("%d notices after a change", len(later))
	}
}

// A report that fails says so, and is made again when the console starts
// after it was stopped in the middle.
func TestFailureAndRestart(t *testing.T) {
	b := newBench(t, estate{machines: 12, days: 20, feed: 5})
	b.svc.maxFindings = 3
	rs, err := b.svc.Create(ctx, operator, core.ReportDefinition{Type: core.ReportTechnical, Title: "Too large", Formats: []core.ReportFormat{core.FormatCSV}})
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	r := b.report(t, rs[0].ID)
	if r.State != core.ReportFailed || !strings.Contains(r.Error, "more than 3 open findings") {
		t.Fatalf("got %s: %s", r.State, r.Error)
	}
	if r.Step != stepRead {
		t.Errorf("it failed at step %d, want %d", r.Step, stepRead)
	}
	n := b.notices.take()
	if len(n) != 1 || n[0].Kind != core.NoticeReportFailed {
		t.Errorf("a missing report went unnoticed: %+v", n)
	}
	wantCode(t, func() error {
		_, err := b.svc.Download(ctx, operator, r.ID, core.FormatCSV, &bytes.Buffer{})
		return err
	}(), core.CodeConflict)

	b.svc.maxFindings = 0
	rs, err = b.svc.Create(ctx, operator, core.ReportDefinition{Type: core.ReportExecutive, Title: "Again", Formats: []core.ReportFormat{core.FormatHTML}})
	if err != nil {
		t.Fatal(err)
	}
	b.do(t, func(tx core.Tx) error { _, _, err := tx.ClaimReport(ctx); return err }) // and the process ends
	run, stop := context.WithCancel(ctx)
	done := make(chan error)
	go func() { done <- b.svc.Worker().Run(run) }()
	for range 200 {
		if b.report(t, rs[0].ID).State == core.ReportReady {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if r := b.report(t, rs[0].ID); r.State != core.ReportReady {
		t.Errorf("after the restart the report is %s", r.State)
	}
}

// stepStore notes the steps that a report goes through.
type stepStore struct {
	core.Store
	steps []int
}

type stepTx struct {
	core.Tx
	s *stepStore
}

func (s *stepStore) Update(ctx context.Context, f func(core.Tx) error) error {
	return s.Store.Update(ctx, func(tx core.Tx) error { return f(stepTx{tx, s}) })
}

func (t stepTx) SetReportStep(ctx context.Context, id string, step int) error {
	if err := t.Tx.SetReportStep(ctx, id, step); err != nil {
		return err
	}
	r, err := t.Tx.Report(ctx, id)
	t.s.steps = append(t.s.steps, r.Step)
	return err
}

// TestStepsOfAReport: the page of a report in the making shows a step that the
// worker has stored, and it only goes forward.
func TestStepsOfAReport(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 5})
	s := &stepStore{Store: b.store}
	b.svc.store = s
	for name, tt := range map[string]struct {
		def  core.ReportDefinition
		want []int
	}{
		"pages and lists":  {core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatCSV, core.FormatHTML, core.FormatJSON}}, []int{stepRead, stepPages, stepLists}},
		"pages alone":      {core.ReportDefinition{Type: core.ReportExecutive, Formats: []core.ReportFormat{core.FormatHTML}}, []int{stepRead, stepPages}},
		"an evidence pack": {core.ReportDefinition{Type: core.ReportEvidence}, []int{stepRead, stepPages, stepLists}},
		"a list by itself": {core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatCSV}}, []int{stepRead, stepPages, stepLists}},
	} {
		s.steps = nil
		r := b.make(t, tt.def)
		if !slices.Equal(s.steps, tt.want) || r.Step != 0 {
			t.Errorf("%s: steps %v, want %v, and %d after it", name, s.steps, tt.want, r.Step)
		}
	}
	// A preview is no report, so there is nothing to store.
	s.steps = nil
	if _, err := b.svc.Preview(ctx, operator, core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatHTML}}); err != nil || len(s.steps) != 0 {
		t.Errorf("a preview went through the steps %v: %v", s.steps, err)
	}
}

func TestTemplatesAndBrands(t *testing.T) {
	b := newBench(t, estate{})
	def := core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatPDF}}
	brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: "Oriel", Accent: "#7A3B74"}, Logo: picture(t, "png", 900, 300)})
	if err != nil {
		t.Fatal(err)
	}
	if brand.Accent != "#7a3b74" || brand.LogoType != "image/png" || brand.CreatedBy.Name != operator.Name {
		t.Errorf("got %+v", brand)
	}
	def.BrandID = brand.ID
	tpl, err := b.svc.SaveTemplate(ctx, operator, core.ReportTemplate{Name: "Mine", Definition: def})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.svc.SaveTemplate(ctx, operator, core.ReportTemplate{Name: "Mine", Definition: def}); core.AsError(err) == nil || core.AsError(err).Code != core.CodeConflict {
		t.Errorf("a second template of one name: %v", err)
	}
	wantCode(t, b.svc.DeleteBrand(ctx, operator, brand.ID), core.CodeConflict)
	plan, err := b.svc.SavePlan(ctx, operator, core.ReportPlan{Name: "p", TemplateID: tpl.ID, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, b.svc.DeleteTemplate(ctx, operator, tpl.ID), core.CodeConflict)
	// A plan takes its template as it is at the time of the run.
	tpl.Definition.Title = "Changed later"
	if _, err := b.svc.SaveTemplate(ctx, operator, tpl); err != nil {
		t.Fatal(err)
	}
	rs, err := b.svc.RunPlan(ctx, operator, plan.ID)
	if err != nil || rs[0].Definition.Title != "Changed later" || rs[0].Definition.TemplateID != tpl.ID {
		t.Errorf("got %+v, %v", rs, err)
	}
	// nil keeps the logo, empty removes it.
	brand.Name = "Oriel 2"
	if brand, err = b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: brand}); err != nil || brand.LogoType == "" {
		t.Errorf("the logo is gone: %+v, %v", brand, err)
	}
	if brand, err = b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: brand, Logo: []byte{}}); err != nil || brand.LogoType != "" {
		t.Errorf("the logo is still there: %+v, %v", brand, err)
	}
	for _, bad := range []core.Brand{{Name: ""}, {Name: "x", Accent: "red"}, {Name: "x", Accent: "#ffcc00"}, {Name: "x", Accent: "#12345"}, {Name: "x\u202e"}, {Name: "x", Footer: strings.Repeat("y", 201)}} {
		_, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: bad})
		wantCode(t, err, core.CodeInvalid)
	}
}

func TestSettingsNameDomains(t *testing.T) {
	b := newBench(t, estate{})
	for _, bad := range []string{"*", "*.example.com", "@example.com", "example", "exa mple.com", "example.com\r\nBcc: x", "-a.com"} {
		wantCode(t, b.svc.SaveSettings(ctx, as(core.RoleAdmin), core.ReportSettings{AttachmentDomains: []string{bad}}), core.CodeInvalid)
	}
	s := core.ReportSettings{AttachmentDomains: []string{"example.com"}}
	for address, want := range map[string]bool{"a@example.com": true, "a@EXAMPLE.com": true, "a@sub.example.com": false, "a@example.com.evil.org": false, "example.com": false, "a@b@example.com": true, "": false} {
		if got := s.AllowsAttachment(address); got != want {
			t.Errorf("%q: %v", address, got)
		}
	}
}

func digest(data []byte) string { return sha(data) }

// evenClock lets the console be seen for four days up to its clock. Before that nothing
// goes for its age.
func (b *bench) evenClock(t *testing.T) {
	t.Helper()
	b.do(t, func(tx core.Tx) error {
		for at := b.clock.Add(-4 * day); !at.After(b.clock); at = at.Add(12 * time.Hour) {
			if err := core.NoteClock(ctx, tx, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// quickContent is the content of the console: it has each detection at hand, and Detection, which
// makes its whole page, searches all version data.
type quickContent struct {
	*fakeContent
	asked []string
}

func (c *quickContent) ActiveDetection(id string) *model.Detection {
	d, _ := c.fakeContent.Detection(ctx, operator, id)
	return d.Detection
}

func (c *quickContent) Automatic(id string) bool {
	d, _ := c.fakeContent.Detection(ctx, operator, id)
	return d.Row.Automatic
}

func (c *quickContent) Detection(_ context.Context, _ core.Principal, id string) (core.DetectionDetail, error) {
	c.asked = append(c.asked, id)
	return c.fakeContent.Detection(ctx, operator, id)
}

// A report asks for the detection of every flaw in it. With the pages of them a work list of 68
// tasks took half a minute, and its preview was given up.
func TestAReportAsksForNoPages(t *testing.T) {
	b := newBench(t, estate{machines: 4, days: 3, feed: 20})
	c := &quickContent{fakeContent: b.content}
	b.svc.content = c
	for _, kind := range []core.ReportType{core.ReportWork, core.ReportTechnical} {
		b.make(t, core.ReportDefinition{Type: kind})
	}
	if len(c.asked) > 0 {
		t.Errorf("the pages of %d detections were made: %v", len(c.asked), c.asked[:min(len(c.asked), 5)])
	}
}
