package core_test

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

type startBench struct {
	*office
	start *core.StartService
	walls *core.WallService
	looks *core.AppearanceService
	links *core.OwnReportService
}

func newStart(t *testing.T, o *office) *startBench {
	o.content.status.Active, o.content.status.Info.ContentVersion = true, 42
	looks := core.NewAppearanceService(o.store, o.now)
	activity := core.NewActivityService(o.store, o.now)
	s := core.NewStartService(o.store, o.content, core.NewDashboardService(o.store, o.content, nil, o.now), activity, looks, o.now)
	return &startBench{o, s, core.NewWallService(o.store, s, looks, o.now), looks, core.NewOwnReportService(o.store, o.now)}
}

func (b *startBench) page(p core.Principal, q core.StartQuery) (core.StartPage, map[core.BlockID]core.Block) {
	b.t.Helper()
	page, err := b.start.Page(bg, p, q)
	no(b.t, err)
	out := map[core.BlockID]core.Block{}
	for _, x := range page.Blocks {
		out[x.ID] = x
	}
	return page, out
}

func TestCatalogue(t *testing.T) {
	if n := len(core.Catalogue()); n != 20 {
		t.Errorf("the catalogue has %d blocks", n)
	}
	for _, v := range core.StartViews() {
		if len(core.StartBlocks(v)) < 4 {
			t.Errorf("%s has %d blocks", v, len(core.StartBlocks(v)))
		}
		for _, w := range core.Terms() {
			if core.Word(v, w) == "" {
				t.Errorf("%s has no word for %s", v, w)
			}
		}
	}
	// The first screen of the management has no abbreviation.
	for _, w := range core.Terms() {
		if text := core.Word(core.StartManagement, w); strings.Contains(text, "CISA") || strings.Contains(text, "CVE") {
			t.Errorf("the management reads %q", text)
		}
	}
}

// TestStartPages: every view, every block, and the numbers in them are those of
// the lists that they lead to, for the whole estate and for a part of it.
func TestStartPages(t *testing.T) {
	b := newStart(t, groupBench(t))
	// The line of the past knows of the end of an exception once it is recorded.
	_, err := core.NewExceptionService(b.store, b.notices, b.now).Sweep(bg, core.System("exceptions"))
	no(t, err)
	total := func(query string) int {
		t.Helper()
		q, _ := url.ParseQuery(query)
		f, err := core.ParseFindingFilter(q, core.PageParameters()...)
		no(t, err)
		n, err := b.findings.Total(bg, viewer, f)
		no(t, err)
		return n.N
	}
	for name, q := range map[string]core.StartQuery{"all": {}, "owner": {Owner: "data"}, "tag": {Tag: "prod"}, "team": {TeamID: b.payments.ID}} {
		seen := map[core.StartView]map[core.BlockID]string{}
		for _, v := range core.StartViews() {
			q.View = v
			page, blocks := b.page(admin, q)
			if page.View != v || len(page.Blocks) != len(core.StartBlocks(v)) {
				t.Errorf("%s %s: %d blocks", name, v, len(page.Blocks))
			}
			seen[v] = map[core.BlockID]string{}
			for i, x := range page.Blocks {
				if x.ID != core.StartBlocks(v)[i] {
					t.Errorf("%s %s: block %d is %s", name, v, i, x.ID)
				}
				data, err := json.Marshal(x)
				no(t, err)
				var fields map[string]any
				no(t, json.Unmarshal(data, &fields))
				delete(fields, "id")
				delete(fields, "more")
				if want := map[bool]int{true: 0, false: 1}[x.ID == core.BlockAsk]; len(fields) != want {
					t.Errorf("%s %s: %s has %d contents", name, v, x.ID, len(fields))
				}
				seen[v][x.ID] = string(data)
			}
			f := blocks[core.BlockFigures].Figures
			if f == nil {
				continue
			}
			with := func(more string) string {
				base := map[string]string{"owner": "owner=data&", "tag": "tag=prod&", "team": "owner=Payments&owner=Payment+team&"}[name]
				return base + "state=open" + more
			}
			if f.Exposed.Now != total(with("&verdict=exposed")) || f.ByVersion != total(with("&verdict=exposed_by_version")) || f.Late != total(with("&overdue=true")) || f.LateExposed != total(with("&overdue=true&verdict=exposed")) || f.Exposed.Now == 0 {
				t.Errorf("%s %s: the figures %+v are not those of the lists", name, v, f)
			}
			if a := blocks[core.BlockAttacks].Attacks; a.Findings != f.Used.Now || a.Total == 0 {
				t.Errorf("%s %s: %d findings used by attackers, the figure says %d", name, v, a.Findings, f.Used.Now)
			}
			if f.UsedThen.Now != f.UsedMachines || f.LateThen.Now != f.LateExposed || f.LateThen.Known {
				t.Errorf("%s %s: compared with before: %+v", name, v, f)
			}
			if v == core.StartProgramme {
				x := blocks[core.BlockTasks].Tasks
				if x.NoTask != total(with("&verdict=exposed&in_task=false")) || x.NoTask == 0 {
					t.Errorf("%s: %d exposed findings have no task", name, x.NoTask)
				}
				// Each team has the number of its own page. The office has a team that is
				// known by a tag, and machines of nobody.
				sum := 0
				for _, y := range x.Teams {
					sum += y.NoTask
					if y.Team == nil {
						if y.NoTask != x.NoTaskNoTeam {
							t.Errorf("%s: %d of no team, and %d in the row", name, x.NoTaskNoTeam, y.NoTask)
						}
						continue
					}
					if name != "all" {
						continue
					}
					_, work := b.page(admin, core.StartQuery{View: core.StartWork, TeamID: y.Team.ID, Blocks: []core.BlockID{core.BlockFigures}})
					if n := work[core.BlockFigures].Figures.Exposed.Now; n != y.NoTask {
						t.Errorf("%s has %d exposed findings and no task, the table says %d", y.Team.Name, n, y.NoTask)
					}
				}
				if sum < x.NoTask {
					t.Errorf("%s: the teams have %d of %d", name, sum, x.NoTask)
				}
			}
			if x := blocks[core.BlockBlind].Blind; x != nil && x.Total != f.NotChecked.Now {
				t.Errorf("%s %s: %d machines without an answer, the figure says %d", name, v, x.Total, f.NotChecked.Now)
			}
			if x := blocks[core.BlockBoard].Board; x != nil && (x.Machines != f.Machines || x.Counts[core.BoardNotChecked] != f.NotChecked.Now) {
				t.Errorf("%s %s: the board has %d machines, the figure %d", name, v, x.Machines, f.Machines)
			}
			if x := blocks[core.BlockTrend].Trend; x != nil && x.Days[len(x.Days)-1].Total()+x.Apart != f.Exposed.Now || x != nil && x.Apart != 0 && name != "owner" && name != "team" {
				t.Errorf("%s %s: the line ends with %d, the figure says %d", name, v, x.Days[len(x.Days)-1].Total(), f.Exposed.Now)
			}
			if x := blocks[core.BlockMovement].Movement; x != nil {
				sum := x.Start
				for _, l := range x.Lines {
					sum += l.N
				}
				if sum != x.End || x.End != f.Exposed.Now && name != "owner" && name != "team" {
					t.Errorf("%s %s: the steps lead to %d, the figure says %d", name, v, sum, f.Exposed.Now)
				}
			}
			if x := blocks[core.BlockOnTime].OnTime; x != nil && (x.Off || x.Sum.Late != f.Late || x.Exposed.Late != f.LateExposed) {
				t.Errorf("%s %s: %d are late, the figure says %d", name, v, x.Sum.Late, f.Late)
			}
		}
		// One block is the same on every page.
		for _, id := range core.Catalogue() {
			first := ""
			for _, v := range core.StartViews() {
				x := seen[v][id]
				if x == "" || id == core.BlockTrend || id == core.BlockGroups || id == core.BlockActivity || id == core.BlockTasks { // these have a size or an order of the view
					continue
				}
				if first == "" {
					first = x
				} else if x != first {
					t.Errorf("%s: %s differs between two pages:\n%s\n%s", name, id, first, x)
				}
			}
		}
	}
	// Nobody needs more than viewer, and nobody without a role gets in.
	b.page(viewer, core.StartQuery{View: core.StartAudit})
	_, err = b.start.Page(bg, core.Principal{}, core.StartQuery{})
	wantError(t, err, core.CodeUnauthenticated)
	for name, q := range map[string]core.StartQuery{"view": {View: "x"}, "group": {Group: core.ByFix}, "block": {Blocks: []core.BlockID{"x"}}, "tag": {Tag: "a", Owner: "b"}} {
		_, err := b.start.Page(bg, viewer, q)
		wantError(t, err, core.CodeInvalid)
		if core.AsError(err).Field != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = b.start.Page(bg, viewer, core.StartQuery{TeamID: core.NewID()})
	wantError(t, err, core.CodeNotFound)
}

// TestTheAnswerIsNeverTooGood: what is not known keeps the first sentence from
// being green.
func TestTheAnswerIsNeverTooGood(t *testing.T) {
	b := newStart(t, newOffice(t))
	answer := func(want core.AnswerCase) *core.AnswerBlock {
		t.Helper()
		_, blocks := b.page(viewer, core.StartQuery{View: core.StartManagement})
		if a := blocks[core.BlockAnswer].Answer; a.Case != want {
			t.Errorf("the answer is %+v, want %s", a, want)
			return a
		}
		return blocks[core.BlockAnswer].Answer
	}
	answer(core.AnswerNoMachine)
	m := b.owned("a", "")
	answer(core.AnswerNotScanned)
	flaw := benchFinding("CVE-1", model.VerdictAffectedExposureUnknown, model.LevelHigh)
	flaw.KEV = true
	b.scanned(m, "x", flaw)
	if a := answer(core.AnswerAttacked); a.UsedFlaws != 1 || a.UsedUndecided != 1 || a.UsedProven != 0 {
		t.Errorf("a flaw that attackers use, and nobody can say whether it can be reached: %+v", a)
	}
	if _, blocks := b.page(viewer, core.StartQuery{View: core.StartSecurity}); blocks[core.BlockFigures].Figures.UsedMachines != 0 || blocks[core.BlockFigures].Figures.UsedUndecided != 1 {
		t.Errorf("the figures say nothing of it: %+v", blocks[core.BlockFigures].Figures)
	}
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelLow))
	answer(core.AnswerExposed)
	b.scanned(m, "x", flaw, benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))
	if a := answer(core.AnswerExposed); a.UsedUndecided != 1 {
		t.Errorf("what is proven comes before what nobody can tell: %+v", a)
	}
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictVersionUnknown, model.LevelLow))
	answer(core.AnswerUndecided)
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictAffectedNotExposed, model.LevelLow))
	answer(core.AnswerGaps)
	b.scanned(m, "x")
	answer(core.AnswerClean)
	b.content.status.Info.Stale = true
	answer(core.AnswerGaps)
	b.content.status.Info.Stale = false
	b.wait(9 * 24 * time.Hour) // the last scan is old
	answer(core.AnswerNotCurrent)
	b.scanned(m, "x")
	answer(core.AnswerClean)
	b.owned("b", "") // one that nobody has looked at
	answer(core.AnswerGaps)
}

func TestMyWork(t *testing.T) {
	b := newStart(t, newOffice(t))
	a, c := b.owned("pay-01", "Payments"), b.owned("db-01", "Data platform")
	for _, m := range []core.Machine{a, c} {
		b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	}
	b.make(core.NewTasks{Assignee: core.AssigneeInput{TeamID: b.payments.ID}})
	page, blocks := b.page(b.hand, core.StartQuery{})
	if page.View != core.StartWork || page.Team == nil || page.Team.ID != b.payments.ID || len(page.Teams) != 1 {
		t.Errorf("the first page of a member: %s, %+v", page.View, page.Team)
	}
	if x := blocks[core.BlockTasks].Tasks; len(x.Mine) != 1 || x.Counts.MyTeam != 1 {
		t.Errorf("the tasks: %+v", x)
	}
	if x := blocks[core.BlockInstall].Install; len(x.Rows) != 1 || x.Rows[0].Machines != 1 || x.Rows[0].Task == nil || x.Rows[0].Due != core.DueNever {
		t.Errorf("the updates: %+v", x)
	}
	// Somebody without a team gets the page that follows from the role.
	for p, want := range map[*core.Principal]core.StartView{&viewer: core.StartManagement, &operator: core.StartSecurity, &reviewer: core.StartSecurity, &admin: core.StartProgramme} {
		if page, _ := b.page(*p, core.StartQuery{}); page.View != want {
			t.Errorf("%s begins with %s", p.Name, page.View)
		}
	}
	if page, _ := b.page(b.other, core.StartQuery{}); page.View != core.StartWork {
		t.Errorf("a contributor whose team has no machine begins with %s", page.View)
	}
	_, err := b.looks.Choose(bg, viewer, core.AppearanceChange{Start: ptr(core.StartAudit)})
	no(t, err)
	if page, _ := b.page(viewer, core.StartQuery{}); page.View != core.StartAudit {
		t.Errorf("after a choice: %s", page.View)
	}
}

// TestNewsSinceTheLastVisit: a visit ends after a pause, and the page keeps its
// news while somebody reads it.
func TestNewsSinceTheLastVisit(t *testing.T) {
	b := newStart(t, newOffice(t))
	m := b.owned("a", "")
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	b.scanned(m, "x")
	touch := func() { b.update(func(tx core.Tx) error { return tx.TouchVisit(bg, viewer.UserID, b.now()) }) }
	news := func() *core.NewsBlock {
		t.Helper()
		_, blocks := b.page(viewer, core.StartQuery{Blocks: []core.BlockID{core.BlockNews}})
		return blocks[core.BlockNews].News
	}
	touch()
	if n := news(); !n.First {
		t.Errorf("the first visit: %+v", n)
	}
	b.wait(20 * time.Minute)
	touch()
	left := b.now()
	b.wait(26 * time.Hour)
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)) // it is back
	id := ask(b.bench, func(r core.Reader) (core.List[core.Scan], error) {
		return r.Scans(bg, core.ScanFilter{}, core.Page{Limit: 1})
	}).Items[0].ID
	b.wait(time.Hour)
	for range 3 { // three pages of the same visit
		touch()
		if n := news(); n.First || !n.Since.Equal(left) || n.Total != 1 || !strings.Contains(n.Entries[0].Title, "CVE-1 in openssh came back on a") || n.Entries[0].ScanID != id {
			t.Errorf("the second visit: %+v", n)
		}
		b.wait(10 * time.Minute)
	}
	b.wait(time.Hour)
	touch()
	if n := news(); n.Total != 0 {
		t.Errorf("the third visit has %+v", n.Entries)
	}
}

func TestAppearance(t *testing.T) {
	b := newStart(t, newOffice(t))
	state := func(p core.Principal) core.AppearanceState {
		t.Helper()
		s, err := b.looks.State(bg, p)
		no(t, err)
		return s
	}
	if s := state(core.Principal{}); s.Shown.Palette != core.PaletteHarbour || s.Shown.Mode != core.ModeSystem || s.Stylesheet != "" || slices.Contains(s.Palettes, core.PaletteOrganisation) {
		t.Errorf("the page for signing in: %+v", s)
	}
	s, err := b.looks.Choose(bg, viewer, core.AppearanceChange{Palette: ptr(core.PaletteKiln), Mode: ptr(core.ModeDark), Density: ptr(core.DensityCompact), Patterns: ptr(true)})
	no(t, err)
	if s.Shown.Palette != core.PaletteKiln || !s.Shown.Patterns || state(operator).Shown.Palette != core.PaletteHarbour {
		t.Errorf("after a choice: %+v", s.Shown)
	}
	for name, bad := range map[string]core.AppearanceChange{"palette": {Palette: ptr(core.PaletteOrganisation)}, "mode": {Mode: ptr(core.Mode("night"))}, "density": {Density: ptr(core.Density("x"))}, "start": {Start: ptr(core.StartView("x"))}} {
		_, err := b.looks.Choose(bg, viewer, bad)
		wantError(t, err, core.CodeInvalid)
		if core.AsError(err).Field != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The colour of the organisation is for admins, and its sheet for everybody.
	for _, p := range []core.Principal{viewer, operator} {
		_, err := b.looks.SetOrganisation(bg, p, core.OrganisationAppearance{Colour: "#a3161c"})
		wantError(t, err, core.CodeForbidden)
	}
	_, err = b.looks.SetOrganisation(bg, admin, core.OrganisationAppearance{Palette: core.PaletteOrganisation})
	wantError(t, err, core.CodeInvalid, "Set the colour")
	_, err = b.looks.SetOrganisation(bg, admin, core.OrganisationAppearance{Colour: "#a3161c;}body{display:none", Name: "x"})
	wantError(t, err, core.CodeInvalid)
	set, err := b.looks.SetOrganisation(bg, admin, core.OrganisationAppearance{Name: "Oriel", Colour: "A3161C", Palette: core.PaletteOrganisation, Mode: core.ModeLight, Fixed: true})
	no(t, err)
	b.audited(admin, core.ActionAppearance)
	if set.Colour != "#a3161c" {
		t.Errorf("stored %+v", set)
	}
	s = state(viewer)
	if s.Shown.Palette != core.PaletteOrganisation || s.Own.Palette != core.PaletteKiln || s.Name != "Oriel" || !slices.Equal(s.Palettes, []core.Palette{core.PaletteContrast, core.PaletteOrganisation}) || s.Shown.Mode != core.ModeDark {
		t.Errorf("with a fixed theme: %+v", s)
	}
	if s, err = b.looks.Choose(bg, viewer, core.AppearanceChange{Palette: ptr(core.PaletteContrast)}); err != nil || s.Shown.Palette != core.PaletteContrast {
		t.Errorf("high contrast can always be chosen: %+v %v", s.Shown, err)
	}
	file := strings.TrimPrefix(s.Stylesheet, core.StylesheetPath)
	css, err := b.looks.Stylesheet(bg, file)
	no(t, err)
	if !strings.Contains(css, `[data-palette="org"]`) || !strings.Contains(css, "#a3161c") {
		t.Errorf("the stylesheet:\n%s", css)
	}
	for _, bad := range []string{"", "organisation-x.css", "../" + file, file + "x"} {
		_, err := b.looks.Stylesheet(bg, bad)
		wantError(t, err, core.CodeNotFound)
	}
	// Another colour is another file, and without one the choice falls back.
	_, err = b.looks.SetOrganisation(bg, admin, core.OrganisationAppearance{Colour: "#0055a4"})
	no(t, err)
	if next := state(viewer).Stylesheet; next == s.Stylesheet || next == "" {
		t.Errorf("the address of the sheet stays %s", next)
	}
	_, err = b.looks.SetOrganisation(bg, admin, core.OrganisationAppearance{})
	no(t, err)
	if s = state(viewer); s.Stylesheet != "" || s.Shown.Palette != core.PaletteContrast {
		t.Errorf("without a colour: %+v", s)
	}
}

// TestWallScreens: the key opens one page, with no name on it unless somebody
// wanted that, and it is nothing that another service takes.
func TestWallScreens(t *testing.T) {
	b := newStart(t, newOffice(t))
	m := b.owned("secret-host-01", "Payments")
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	proven := admin
	proven.ProofAt = b.now()
	_, _, err := b.walls.Create(bg, admin, core.WallInput{Name: "Lobby", Days: 30})
	wantError(t, err, core.CodeProofRequired)
	for _, p := range []core.Principal{viewer, operator, b.hand} {
		p.ProofAt = b.now()
		_, _, err := b.walls.Create(bg, p, core.WallInput{Name: "Lobby", Days: 30})
		wantError(t, err, core.CodeForbidden)
		_, err = b.walls.List(bg, p)
		wantError(t, err, core.CodeForbidden)
	}
	_, _, err = b.walls.Create(bg, proven, core.WallInput{Name: "", Days: 999, Settings: core.WallSettings{Group: core.ByFix, Palette: "x"}})
	wantError(t, err, core.CodeInvalid)
	if n := len(core.AsError(err).FieldErrors()); n != 4 {
		t.Errorf("%d problems: %v", n, err)
	}
	w, key, err := b.walls.Create(bg, proven, core.WallInput{Name: "Lobby", Days: 30, Settings: core.WallSettings{Palette: core.PaletteGraphite, Mode: core.ModeDark}})
	no(t, err)
	b.audited(proven, core.ActionWallCreate)
	client := core.Client{Address: "192.0.2.50"}
	screen, err := b.walls.Screen(bg, key, client)
	no(t, err)
	text, _ := json.Marshal(screen)
	if strings.Contains(string(text), "secret-host") || strings.Contains(string(text), m.ID) || strings.Contains(string(text), "openssh") || strings.Contains(string(text), "Example") {
		t.Errorf("a screen without names has one: %s", text)
	}
	if screen.Figures.Exposed.Now != 1 || screen.Board.Machines != 1 || len(screen.Trend.Days) == 0 || screen.Install != nil || screen.Look.Shown.Palette != core.PaletteGraphite || screen.Look.Shown.Mode != core.ModeDark {
		t.Errorf("the screen: %s", text)
	}
	list, err := b.walls.List(bg, admin)
	no(t, err)
	if len(list) != 1 || list[0].LastUsedFrom != "192.0.2.50" || !strings.HasPrefix(key, list[0].Prefix) || len(list[0].Prefix) > 10 {
		t.Errorf("the list: %+v", list)
	}
	for _, e := range b.audit() {
		if data, _ := json.Marshal(e); strings.Contains(string(data), key) {
			t.Error("the audit log has the key")
		}
	}
	_, named, err := b.walls.Create(bg, proven, core.WallInput{Name: "Office", Days: 1, Settings: core.WallSettings{Names: true}})
	no(t, err)
	if screen, err = b.walls.Screen(bg, named, client); err != nil || screen.Install == nil || screen.Events == nil || screen.Board.Groups[0].Marks[0].Name != "secret-host-01" {
		t.Errorf("a screen with names: %+v %v", screen, err)
	}
	for name, bad := range map[string]string{"nothing": "", "the prefix": w.Prefix, "another": key[:len(key)-1] + "x", "the id": w.ID, "long": key + "x"} {
		_, err := b.walls.Screen(bg, bad, client)
		if bad != key {
			wantError(t, err, core.CodeUnauthenticated)
		}
		_ = name
	}
	b.wait(25 * time.Hour)
	_, err = b.walls.Screen(bg, named, client)
	wantError(t, err, core.CodeUnauthenticated)
	no(t, b.walls.Revoke(bg, admin, w.ID))
	_, err = b.walls.Screen(bg, key, client)
	wantError(t, err, core.CodeUnauthenticated)
	wantError(t, b.walls.Revoke(bg, admin, w.ID), core.CodeConflict)
	// A new key for the same room, but not a second one beside a key that works.
	proven.ProofAt = b.now()
	for range 2 {
		again, _, err := b.walls.Create(bg, proven, core.WallInput{Name: "LOBBY", Days: 30})
		no(t, err)
		_, _, err = b.walls.Create(bg, proven, core.WallInput{Name: "Lobby", Days: 30})
		wantError(t, err, core.CodeConflict)
		b.wait(31 * 24 * time.Hour)
		proven.ProofAt = b.now()
		if list, err := b.walls.List(bg, admin); err != nil || !slices.ContainsFunc(list, func(x core.Wall) bool { return x.ID == again.ID }) {
			t.Errorf("the screens: %+v, %v", list, err)
		}
	}
}

func TestOwnReports(t *testing.T) {
	b := newStart(t, newOffice(t))
	good := core.OwnReportInput{TargetKind: core.LinkCVE, Target: "cve-2023-46604", Title: "ActiveMQ review", URL: "https://wiki.example/r/1", Day: b.now().AddDate(0, 0, -3), Owner: "Security", Handling: ptr(core.Handling("tlp:amber"))}
	for _, p := range []core.Principal{viewer, b.hand, reviewer} {
		_, err := b.links.Save(bg, p, []core.OwnReportInput{good})
		wantError(t, err, core.CodeForbidden)
	}
	made, err := b.links.Save(bg, operator, []core.OwnReportInput{good})
	no(t, err)
	if x := made[0]; x.Target != "CVE-2023-46604" || x.Handling != core.TLPAmber || x.Kind != core.LinkReport || x.Old {
		t.Errorf("stored: %+v", x)
	}
	b.audited(operator, core.ActionOwnReportSave)
	for name, change := range map[string]func(*core.OwnReportInput){
		"url":         func(x *core.OwnReportInput) { x.URL = "javascript:alert(1)" },
		"title":       func(x *core.OwnReportInput) { x.Title = "a\u202eb" },
		"handling":    func(x *core.OwnReportInput) { x.Handling = ptr(core.Handling("TLP:RED")) },
		"target":      func(x *core.OwnReportInput) { x.Target = "CVE" },
		"target_kind": func(x *core.OwnReportInput) { x.TargetKind = "host" },
		"kind":        func(x *core.OwnReportInput) { x.Kind = "film" },
		"summary":     func(x *core.OwnReportInput) { x.Summary = strings.Repeat("x", 501) },
		"day":         func(x *core.OwnReportInput) { x.Day = b.now().AddDate(1, 0, 0) },
		"owner":       func(x *core.OwnReportInput) { x.Owner = "a\nb" },
	} {
		x := good
		change(&x)
		_, err := b.links.Save(bg, operator, []core.OwnReportInput{x})
		wantError(t, err, core.CodeInvalid)
		if core.AsError(err).Field != name {
			t.Errorf("%s: the field is %q", name, core.AsError(err).Field)
		}
	}
	// One bad link among many: nothing is stored.
	bad := good
	bad.URL = "http://x"
	_, err = b.links.Save(bg, operator, []core.OwnReportInput{good, bad})
	wantError(t, err, core.CodeInvalid)
	if f := core.AsError(err).Field; f != "links.1.url" {
		t.Errorf("the field is %q", f)
	}
	// A file: every line with its problem, updates by the name in the other
	// system, and no line is taken over half.
	file := "\ufefftarget,kind,title,url,date,owner,handling,review_by,external_id,colour\n" +
		"CVE-2023-46604,hunt,Hunt for the loader,https://wiki.example/h,2026-12-03,Security,TLP:GREEN,2026-12-20,H-1,red\n" +
		"product:openssh,playbook,\"Patch, then restart\",https://wiki.example/p,,,,,P-1,\n" +
		"tag:payments,report,Payments,https://wiki.example/t,,,Internal,,,\n" +
		"technique:T1190,report,Way in,https://wiki.example/w,,,,,,\n" +
		"CVE-1,report,,http://x,soon,,TLP:RED,,,\n" +
		"CVE-2023-46604,hunt,Twice,https://wiki.example/h2,,,,,H-1,\n"
	preview, err := b.links.PreviewImport(bg, operator, strings.NewReader(file))
	no(t, err)
	if preview.Good != 4 || preview.Bad != 2 || len(preview.Lines) != 6 || !slices.Equal(preview.Ignored, []string{"colour"}) || len(preview.Lines[4].Problems) < 4 || preview.Lines[5].Problems[0].Field != "external_id" {
		t.Errorf("the preview: %+v", preview)
	}
	_, err = b.links.Import(bg, operator, strings.NewReader(file), false)
	wantError(t, err, core.CodeInvalid, "Nothing was stored")
	n, err := b.links.Import(bg, operator, strings.NewReader(file), true)
	no(t, err)
	again, err := b.links.Import(bg, operator, strings.NewReader(strings.Replace(file, "Hunt for the loader", "Hunt second round", 1)), true)
	no(t, err)
	list, err := b.links.List(bg, viewer, core.OwnReportFilter{}, core.Page{})
	no(t, err)
	if n != 4 || again != 4 || len(list.Items) != 7 { // the two lines without a name in the other system come again
		t.Errorf("%d and %d lines, %d links", n, again, len(list.Items))
	}
	for _, text := range []string{"", "a,b\n1,2\n", "target,title,url\n", "target,title,url,url\nx,x,x,x\n", "target,title,url\n\"x,y,z\n", "target,title,url\nCVE-2020-1,\xff,x\n"} {
		_, err := b.links.PreviewImport(bg, operator, strings.NewReader(text))
		wantError(t, err, core.CodeInvalid)
	}
	// What belongs to a flaw, with the reason, and what may leave the console.
	linked, err := b.links.For(bg, viewer, core.LinkedTo{CVEs: []string{"CVE-2023-46604"}, Products: []string{"OpenSSH"}, Tags: []string{"Payments"}})
	no(t, err)
	if len(linked.Open) != 3 || len(linked.Folded) != 2 || linked.Open[0].Why != core.LinkCVE || linked.Open[2].Why != core.LinkProduct || linked.From != "Your team" {
		t.Errorf("what belongs to the flaw: %+v", linked)
	}
	old := slices.IndexFunc(linked.Open, func(x core.Linked) bool { return x.ExternalID == "H-1" })
	if x := linked.Open[old]; !x.Old || x.Title != "Hunt second round" || x.ChangedBy.Name != "otto" {
		t.Errorf("the updated link: %+v", x)
	}
	kept, left := linked.UpTo(core.TLPGreen)
	if len(kept) != 1 || left != 4 || core.HighestHandling(kept) != core.TLPGreen {
		t.Errorf("a report up to green has %d, and %d stay out", len(kept), left)
	}
	if kept, left = linked.UpTo(core.TLPAmberStrict); len(kept) != 2 || left != 3 || core.HighestHandling(kept) != core.TLPAmber {
		t.Errorf("a report up to amber+strict has %d, and %d stay out", len(kept), left)
	}
	// The usual label is set by an admin.
	_, err = b.links.SaveSettings(bg, operator, core.OwnReportSettings{})
	wantError(t, err, core.CodeForbidden)
	_, err = b.links.SaveSettings(bg, admin, core.OwnReportSettings{From: "Security team", Handling: "tlp: amber+strict"})
	no(t, err)
	good.Handling, good.TargetKind, good.Target = nil, core.LinkProduct, "glibc"
	made, err = b.links.Save(bg, operator, []core.OwnReportInput{good})
	no(t, err)
	if made[0].Handling != core.TLPAmberStrict {
		t.Errorf("the usual label: %q", made[0].Handling)
	}
	k, err := b.links.Delete(bg, operator, []string{made[0].ID, core.NewID()})
	if err != nil || k != 1 {
		t.Errorf("deleted %d: %v", k, err)
	}
	// The block of the start page has the link beside the flaw.
	m := b.owned("a", "")
	flaw := benchFinding("CVE-2023-46604", model.VerdictExposed, model.LevelHigh)
	flaw.KEV, flaw.Exploited = true, &model.Exploited{Added: "2023-11-02", Ransomware: true}
	b.scanned(m, "x", flaw)
	no(t, b.store.Update(bg, func(tx core.Tx) error {
		return tx.SaveAttackStates(bg, map[string]core.AttackState{flaw.ID: {Answer: core.AttackUsed, Listed: true, Ransomware: true, Since: "2023-11-02"}})
	}))
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartSecurity})
	x := blocks[core.BlockAttacks].Attacks
	if len(x.Flaws) != 1 || len(x.Flaws[0].Reports) != 3 || x.Flaws[0].Since != "2023-11-02" || !x.Flaws[0].Ransomware || x.Flaws[0].NoOwner != 1 || x.Unassigned != 1 {
		t.Errorf("the block: %+v", x)
	}
}

// roomless is a store on a full disk: what is there can be read.
type roomless struct{ core.Store }

func (roomless) Update(context.Context, func(core.Tx) error) error {
	return &core.Error{Code: core.CodeUnavailable, Message: "The disk of the console is full."}
}

// TestAWallWithAFullDisk: the time of the last use cannot be stored, and the screen shows
// its numbers all the same. The key ends on its day.
func TestAWallWithAFullDisk(t *testing.T) {
	b := newStart(t, newOffice(t))
	b.scanned(b.owned("a", ""), "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	proven := admin
	proven.ProofAt = b.now()
	_, key, err := b.walls.Create(bg, proven, core.WallInput{Name: "Lobby", Days: 1})
	no(t, err)
	walls := core.NewWallService(roomless{b.store}, b.start, b.looks, b.now)
	b.wait(time.Hour)
	if screen, err := walls.Screen(bg, key, core.Client{Address: "192.0.2.50"}); err != nil || screen.Figures.Exposed.Now != 1 {
		t.Errorf("%+v, %v", screen, err)
	}
	b.wait(25 * time.Hour)
	_, err = walls.Screen(bg, key, core.Client{Address: "192.0.2.50"})
	wantError(t, err, core.CodeUnauthenticated)
}

// TestNewsAfterAClockThatRanAhead: a visit that was noted 25 days ahead hides no news once
// the clock is right again.
func TestNewsAfterAClockThatRanAhead(t *testing.T) {
	const far = 25 * 24 * time.Hour
	b := newStart(t, newOffice(t))
	m := b.owned("a", "")
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	b.scanned(m, "x")
	touch := func() { b.update(func(tx core.Tx) error { return tx.TouchVisit(bg, viewer.UserID, b.now()) }) }
	touch()
	b.wait(far)
	touch()
	b.wait(time.Hour - far)
	touch()
	b.wait(26 * time.Hour)
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)) // it is back
	b.wait(time.Hour)
	touch()
	_, blocks := b.page(viewer, core.StartQuery{Blocks: []core.BlockID{core.BlockNews}})
	if n := blocks[core.BlockNews].News; n.First || n.Total != 1 {
		t.Errorf("the visit after it: %+v", n)
	}
}

// TestThePeriodOfTheAudit: the months of a period add up, a quarter cuts every panel,
// and what nobody has looked at has no number.
func TestThePeriodOfTheAudit(t *testing.T) {
	b := newStart(t, groupBench(t))
	cover := func(period string) *core.CoverageBlock {
		t.Helper()
		_, blocks := b.page(admin, core.StartQuery{View: core.StartAudit, Period: period})
		return blocks[core.BlockCoverage].Coverage
	}
	quarter := core.QuarterName(b.now())
	for _, period := range []string{"", quarter} {
		x := cover(period)
		if want := map[string]int{"": 12}[period]; want > 0 && len(x.Months) != want || len(x.Months) == 0 || len(x.Months) > 12 {
			t.Errorf("%q has %d months", period, len(x.Months))
		}
		if !slices.Contains(x.Periods, quarter) || x.Periods[0] != quarter {
			t.Errorf("the periods that can be chosen: %v", x.Periods)
		}
		sum, known := x.Population.Start, 0
		for i, m := range slices.Backward(x.Months) {
			if m.Population.Start != sum {
				t.Errorf("%q %s starts with %d machines, and the month before ended with %d", period, m.Month, m.Population.Start, sum)
			}
			if sum += m.Population.Added - m.Population.Removed; sum != m.Population.End {
				t.Errorf("%q %s: %+v", period, m.Month, m.Population)
			}
			if e := m.Exposed; e != nil {
				if known++; e.Start+e.New-e.Repaired+e.Other != e.End {
					t.Errorf("%q %s: %+v", period, m.Month, e)
				}
			} else if i == 0 {
				t.Errorf("%q: nobody knows about the last month", period)
			}
		}
		if sum != x.Population.End || known == 0 || period == "" && known == 12 {
			t.Errorf("%q ends with %d machines, want %d. %d months are known", period, sum, x.Population.End, known)
		}
	}
	_, blocks := b.page(admin, core.StartQuery{View: core.StartAudit, Period: quarter})
	from, end, _ := core.QuarterDays(quarter)
	if x := blocks[core.BlockOnTime].OnTime; x.Since != core.DayOf(from) || x.Until == "" {
		t.Errorf("the dates that were kept: %s to %s", x.Since, x.Until)
	}
	n, err := b.findings.Total(bg, viewer, core.FindingFilter{States: []core.FindingState{core.FindingResolved}, ClosedSince: from, ClosedBefore: end})
	no(t, err)
	if x := blocks[core.BlockClosed].Closed; x.Closed != n.N || x.From != core.DayOf(from) {
		t.Errorf("closed: %+v, the list has %d", x, n.N)
	}
	for _, bad := range []string{"2026-Q5", "2026", "-", "2026-Q1 "} {
		_, err := b.start.Page(bg, admin, core.StartQuery{View: core.StartAudit, Period: bad})
		wantError(t, err, core.CodeInvalid)
	}
	_, err = b.start.Page(bg, admin, core.StartQuery{View: core.StartAudit, Period: "2099-Q1"})
	wantError(t, err, core.CodeInvalid)
	if from, end, ok := core.QuarterDays("2026-Q4"); !ok || from.Format(time.DateOnly) != "2026-10-01" || end.Format(time.DateOnly) != "2027-01-01" || core.QuarterName(end) != "2027-Q1" {
		t.Errorf("a quarter: %s to %s", from, end)
	}
}
