package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/vercmp"
)

// What is known about attacks on the flaws of the sample. The files in
// sample/attacks are parts of the real lists for these flaws, made by
// provaforge, and the parser of the product reads them. Two things are invented:
// the person who has read our own statements, and the changes in the time line.

// attackData are the lists as the content would have them.
var attackData = sync.OnceValue(func() *rows.Data {
	var loaded []rows.Loaded
	list, err := fs.ReadDir(files, "sample/attacks")
	if err != nil {
		panic(err)
	}
	for _, x := range list {
		raw, err := files.ReadFile("sample/attacks/" + x.Name())
		if err != nil {
			panic(err)
		}
		text := string(raw)
		if x.Name() == "cisa-kev.jsonl" {
			text = withEntries(text)
		}
		var head struct {
			Kind         model.BundleKind
			Feed         string
			FeedTime     time.Time `json:"feed_time"`
			URL, Licence string
			Notes, Links []json.RawMessage
		}
		first, rest, _ := strings.Cut(text, "\n")
		n := strings.Count(rest, "\n")
		if strings.HasSuffix(x.Name(), ".json") {
			first = text
		}
		if err := json.Unmarshal([]byte(first), &head); err != nil {
			panic(err)
		}
		if head.Kind == model.BundleIntel {
			n = len(head.Notes) + len(head.Links)
		}
		e := model.Bundle{Kind: head.Kind, Feed: head.Feed, FeedTime: head.FeedTime, URL: head.URL, Licence: head.Licence, Records: n}
		e.Path = model.BundlePath(e)
		f, err := rows.Parse(e, []byte(text))
		if err != nil {
			panic(fmt.Errorf("%s: %w", x.Name(), err))
		}
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	return rows.New(loaded, nil)
})

// withEntries adds the entries without a meaning that the version data of the
// sample calls used.
func withEntries(text string) string {
	head, rest, _ := strings.Cut(text, "\n")
	_, list := flaws()
	var ids []string
	for _, f := range list {
		if f.KEV && strings.HasPrefix(f.ID, "CVE-1999-") {
			ids = append(ids, strings.TrimPrefix(f.ID, "CVE-"))
		}
	}
	slices.Sort(ids)
	var b strings.Builder
	b.WriteString(head + "\n")
	for i, id := range ids {
		fmt.Fprintf(&b, `{"id":%q,"name":"Entry of the sample","added":"2024-%02d-10","ransomware":%t,"triage":false}`+"\n", id, i%12+1, i%9 == 0)
	}
	return b.String() + rest
}

// realSizes are the numbers of entries in the whole lists on that day.
var realSizes = map[model.AttackFeed]int{model.FeedKEV: 1867, model.FeedSSVC: 41162, model.FeedRecords: 79464, model.FeedATTACK: 545, model.FeedMapping: 419, model.FeedTTI: 351}

func (w *World) attackData() *rows.Data {
	if forPictures {
		return attackData().WithoutThreatReports()
	}
	if s, ok := w.desk.settings[core.SettingAttacks]; ok {
		var in core.AttackSettings
		if json.Unmarshal(s.Value, &in) == nil && !in.ThreatReports {
			return attackData().WithoutThreatReports()
		}
	}
	return attackData()
}

func attackState(m rows.AttackMark) core.AttackState {
	return core.AttackState{Answer: m.Answer, Listed: m.Listed, Reported: m.Reported, Assessed: m.Assessed, Ransomware: m.Ransomware, TracesFirst: m.TracesFirst, Since: m.Since}
}

// mark gives a finding the answer about attacks on its flaw. used is what the
// scanner has said: a copy of a flaw for an estate with very many findings is on
// no list.
func (f *finding) mark(used bool) {
	f.Attacks = attackState(attackData().AttacksAt(Now).Mark(f.DetectionID, true))
	if used && !f.Attacks.Used() {
		f.Attacks = core.AttackState{Answer: core.AttackUsed, Listed: true, Assessed: true, Since: "2025-08-25"}
	}
	f.KEV, f.OnList = f.Attacks.Used(), f.Attacks.Listed
}

// openOf are the open findings of a flaw.
func (w *World) openOf(id string) []*finding {
	var out []*finding
	for _, f := range w.findings {
		if f.DetectionID == id && f.State == core.FindingOpen {
			out = append(out, f)
		}
	}
	return out
}

// linked reports whether a link of the organisation names the flaw or the package
// that the update is for.
func (w *World) linked(f core.Finding) bool {
	return slices.ContainsFunc(w.desk.links, func(r core.OwnReport) bool {
		return r.TargetKind == core.LinkCVE && strings.EqualFold(r.Target, f.DetectionID) || r.TargetKind == core.LinkProduct && f.Fix.Package != "" && strings.EqualFold(r.Target, f.Fix.Package)
	})
}

// addAttackChanges invents what new content has said since the machines have the
// flaws.
func (w *World) addAttackChanges() {
	for _, c := range []core.AttackChange{
		{At: at(2026, 12, 24, 14, 5), DetectionID: "CVE-2025-26465", ContentVersion: 42, Kind: core.AttackAnswerChanged, Before: core.AttackState{Answer: core.AttackNoReport}},
		{At: at(2026, 12, 14, 14, 6), DetectionID: "CVE-2025-48384", ContentVersion: 41, Kind: core.AttackAnswerChanged, Before: core.AttackState{Answer: core.AttackCodePublic, Assessed: true}},
	} {
		open := w.openOf(c.DetectionID)
		if len(open) == 0 {
			continue
		}
		c.Title, c.After, c.Machines = open[0].Title, open[0].Attacks, len(open)
		for _, f := range open {
			c.Exposed += btoi(f.Shown() == model.VerdictExposed || f.Shown() == core.ExposedByVersion)
		}
		w.desk.attacks = append(w.desk.attacks, c)
	}
}

// ---------- the content ----------

var _ core.AttackContent = content{}

func (s content) AttackRecord(cve string) *model.AttackRecord {
	w, done := s.open(context.Background())
	defer done()
	_, known := w.flaw(cve)
	r := w.attackData().Attack(cve, w.now(), known)
	if w.opts.Hostile {
		for i := range r.Statements {
			r.Statements[i].Words += Hostile
			r.Statements[i].Publisher += Hostile
		}
		for i := range r.Hints {
			r.Hints[i].Text += Hostile
		}
		for i := range r.Techniques {
			r.Techniques[i].Why += Hostile
		}
	}
	return r
}

func (s content) AttackSources() ([]model.AttackSource, string) {
	w, done := s.open(context.Background())
	defer done()
	d := w.attackData()
	list := d.AttackSources(w.now())
	for i := range list {
		if n := realSizes[list[i].Feed]; n > 0 {
			list[i].Entries = n
		}
	}
	return list, d.AttacksAt(w.now()).Missing()
}

func (s content) SettingsChanged(context.Context) error { return nil }

func (s content) Flaw(cve string) (core.Flaw, bool) {
	w, done := s.open(context.Background())
	defer done()
	f, ok := w.flaw(cve)
	if w.opts.Hostile {
		f.Title += Hostile
	}
	return f, ok
}

// flaw is what the detections and the version data of the sample say.
func (w *World) flaw(cve string) (core.Flaw, bool) {
	f := core.Flaw{ID: cve, Title: cve, Severity: model.Severity{Label: model.LevelUnknown}, Detections: []string{cve}, Reviewed: []string{}}
	det := w.det(cve)
	if det != nil && w.automatic(cve) {
		f.Title, f.Severity.Label, f.Automatic, det = model.TitleOfUnread(det.ID, det.Title), det.Severity.Label, cve, nil
	}
	for _, id := range load().ids {
		if d := w.det(id); det == nil && slices.Contains(d.Aliases, cve) {
			det, f.Through, f.Detections = d, d.ID, append(f.Detections, d.ID)
		}
	}
	by, _ := flaws()
	row := by[cve]
	switch {
	case det != nil:
		f.Title, f.Severity, f.References, f.Reviewed, f.Probe = det.Title, det.Severity, det.References, det.Provenance.ReviewedBy, len(det.Probes) > 0
		if f.Through == "" {
			f.Studied = det.ID
		} else if row != nil {
			f.Title = row.Title
		}
		for _, r := range det.Applicability.Rows {
			f.Statements = append(f.Statements, core.StatementOf(r))
		}
	case row != nil:
		f.Title, f.Severity = row.Title, model.Severity{Label: row.Severity}
		if row.cvss > 0 {
			f.Severity.CVSSv3 = &row.cvss
		}
		f.References = []model.Reference{{URL: "https://www.cve.org/CVERecord?id=" + cve, Kind: model.RefCVE}}
		for _, r := range releases {
			fixed, ok := row.fixed[r.platform]
			if !ok {
				continue
			}
			f.Statements = append(f.Statements, core.StatementOf(model.Row{Distro: r.distro, Release: r.release, Package: row.Packages[0], Fixed: fixed, Ecosystem: ecosystemOf(r.distro), Source: r.source}))
		}
	case f.Automatic == "":
		return f, false
	}
	for _, r := range releases {
		f.Covered = append(f.Covered, core.Release{Distro: r.distro, Release: r.release})
	}
	f.Package = core.UsualPackage(f.Statements)
	if f.Package == "nginx-common" {
		f.Package = "nginx"
	}
	return f, true
}

func ecosystemOf(distro string) model.Ecosystem {
	switch distro {
	case "rhel":
		return model.EcosystemRPM
	case "alpine":
		return model.EcosystemAPK
	}
	return model.EcosystemDeb
}

// ---------- the store ----------

func (t *deskTx) AttackNumbers(ctx context.Context) ([]core.AttackCounts, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.matching(w.openOnes())
	if err != nil {
		return nil, err
	}
	out := []core.AttackCounts{}
	for _, a := range model.Attacks() {
		c, seen := core.AttackCounts{Answer: a}, map[string]bool{}
		for _, f := range list {
			if f.Attacks.Answer != a {
				continue
			}
			c.Findings++
			if !seen[f.DetectionID] {
				seen[f.DetectionID] = true
				c.Flaws++
				c.Assessed += btoi(f.Attacks.Assessed)
				c.Ransomware += btoi(f.Attacks.Ransomware)
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func (t *deskTx) AttackChanges(ctx context.Context, id string, p core.Page) (core.List[core.AttackChange], error) {
	w, done := t.open(ctx)
	defer done()
	list := []core.AttackChange{}
	for _, c := range w.desk.attacks {
		if id == "" || c.DetectionID == id {
			list = append(list, c)
		}
	}
	return page("attack changes", list, p)
}

func (t *deskTx) CVEMachines(ctx context.Context, ids, sources []string) ([]core.CVEMachineRow, error) {
	w, done := t.open(ctx)
	defer done()
	return w.cveRows(ids, sources), nil
}

func (w *World) cveRows(ids, sources []string) []core.CVEMachineRow {
	out := []core.CVEMachineRow{}
	place := map[*machine]int{}
	for _, m := range w.machines {
		r := core.CVEMachineRow{Paused: !m.Enabled, Machine: m.Ref(), Kind: m.Kind, OS: m.OS, Owner: m.Owner, Trouble: core.TroubleOf(m.Machine), LastGoodScanAt: m.LastGoodScanAt, ContentVersion: 42}
		if m.Kind != core.AccessWeb && !m.LastGoodScanAt.IsZero() {
			r.Platform, r.Versions = major(m.OS), core.VersionFull
		}
		if r.Platform != "" { // what the last scan has read: see logs.go
			for name, p := range w.factsOf(m).Pkg {
				if slices.Contains(sources, name) || slices.Contains(sources, p.Source) {
					r.Installed = append(r.Installed, core.InstalledPackage{Name: name, Version: p.Version, Source: p.Source})
				}
			}
		}
		slices.SortFunc(r.Installed, func(a, b core.InstalledPackage) int { return strings.Compare(a.Name, b.Name) })
		place[m] = len(out)
		out = append(out, r)
	}
	for _, x := range w.findings {
		i, here := place[x.machine]
		if !here || !slices.Contains(ids, x.DetectionID) || x.State == core.FindingRemoved {
			continue
		}
		f := w.is(x)
		if old := out[i].Finding; old == nil || cmp.Or(btoi(f.State == core.FindingOpen)-btoi(old.State == core.FindingOpen), core.Urgency(f.Shown(), f.Priority, f.KEV, f.Reviewed)-core.Urgency(old.Shown(), old.Priority, old.KEV, old.Reviewed)) > 0 {
			out[i].Finding = &f
		}
	}
	return out
}

// briefOutline is what a threat brief of the sample holds.
func (w *World) briefOutline(d core.ReportDefinition, out *core.ReportOutline) *core.ReportOutline {
	f, known := w.flaw(d.CVE)
	record := core.NewAttackRecord(w.attackData().Attack(d.CVE, w.now(), known), f.Severity.Vector)
	have, unknown, all := 0, 0, 0
	for _, r := range w.cveRows(f.Detections, f.Sources()) {
		m := f.AnswerFor(r, 42, vercmp.Compare, w.now())
		all++
		have += btoi(m.Mark == model.MarkHas)
		unknown += btoi(m.Mark == model.MarkUnknown)
	}
	begin := map[core.Attack]string{core.AttackUsed: "Attackers use", core.AttackCodePublic: "Exploit code is public for", core.AttackNoReport: "No report of attacks was found for"}[record.Answer]
	if begin == "" {
		begin = "It is not known whether attackers use"
	}
	out.Answer = fmt.Sprintf("%s a flaw in %s. %d of %s have it.", begin, f.Package, have, many(all, "machine"))
	out.More = fmt.Sprintf("For %d nobody can say.", unknown)
	holds := map[string]string{"answer": "1 sentence", "cve_machines": many(all, "machine"), "attacks": many(len(record.Statements), "statement"), "cve_actions": "Text", "traces": "Text", "own_reports": "Text"}
	out.Sections = []core.ReportPart{{Name: core.SectionAbout, Title: "About this report"}}
	for _, s := range core.ReportSections(d.Type) {
		out.Sections = append(out.Sections, core.ReportPart{Name: s.Name, Title: s.Title, Holds: holds[s.Name]})
	}
	out.Sections = append(out.Sections, core.ReportPart{Name: core.SectionLimits, Title: "What this report cannot tell"})
	return out
}

func (t *deskTx) ReportsNaming(ctx context.Context, flaws []string, most int) ([]core.Report, int, error) {
	w, done := t.open(ctx)
	defer done()
	out, n := []core.Report{}, 0
	if !slices.ContainsFunc(flaws, func(id string) bool { return len(w.openOf(id)) > 0 }) {
		return out, 0, nil
	}
	for _, r := range w.reports { // the newest first
		if r.State != core.ReportReady || slices.Contains([]core.ReportType{core.ReportExecutive, core.ReportCoverage}, r.Definition.Type) {
			continue
		}
		if n++; len(out) < most {
			out = append(out, r)
		}
	}
	return out, n, nil
}

// attacks is the real service for the estate of a request. What the content says has
// no context, and each estate has a switch of its own for the threat reports.
type attacks struct {
	services
	of func(*World) core.Attacks
}

func (s attacks) here(ctx context.Context) core.Attacks {
	if w, _ := ctx.Value(worldKey{}).(*World); w != nil {
		return s.of(w)
	}
	return s.of(s.usual)
}

func (s attacks) Record(ctx context.Context, p core.Principal, cve string) (core.AttackRecord, error) {
	return s.here(ctx).Record(ctx, p, cve)
}

func (s attacks) CVE(ctx context.Context, p core.Principal, cve string) (core.CVEPage, error) {
	return s.here(ctx).CVE(ctx, p, cve)
}

func (s attacks) Machines(ctx context.Context, p core.Principal, cve string, f core.CVEMachineFilter, page core.Page) (core.List[core.CVEMachine], error) {
	return s.here(ctx).Machines(ctx, p, cve, f, page)
}

func (s attacks) Overview(ctx context.Context, p core.Principal) (core.AttackOverview, error) {
	return s.here(ctx).Overview(ctx, p)
}

func (s attacks) Changes(ctx context.Context, p core.Principal, cve string, page core.Page) (core.List[core.AttackChange], error) {
	return s.here(ctx).Changes(ctx, p, cve, page)
}

func (s attacks) Settings(ctx context.Context, p core.Principal) (core.AttackSettings, error) {
	return s.here(ctx).Settings(ctx, p)
}

func (s attacks) SaveSettings(ctx context.Context, p core.Principal, in core.AttackSettings) (core.AttackSettings, error) {
	return s.here(ctx).SaveSettings(ctx, p, in)
}
