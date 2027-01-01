package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Frame is what stands around the content of a page (design A): five areas and the
// settings, the search on top, and a band while something holds for the whole console.
type Frame struct {
	// Areas are the five entries of the navigation, Settings is the one below them.
	Areas    []NavEntry
	Settings *NavEntry
	// Pages are the entries of the settings that the person may open, set on each page
	// that belongs to them. List is true on /settings itself, which is the list of them on a
	// phone.
	Pages []NavEntry
	List  bool
	// Parts are the pages beside this one, above old content.
	Parts []NavEntry
	// Me is true on the pages of the own account.
	Me bool
	// Running is set while a scan runs. MayStop is true for who may end everything.
	Running *RunningScans
	MayStop bool
	// Bands are what every page says above everything else.
	Bands []Band
	// State is nil when it could not be read. A page without it is better than no page.
	State *core.DataState
	// Search is the text in the field on top.
	Search string
}

// NavEntry is an entry of the navigation or of the settings.
type NavEntry struct {
	Text, Href, Icon string
	// Current is set for the area, or the page of the settings, that is open.
	Current bool
	// under are the addresses that belong to the entry.
	under []string
	// parts are the pages of an entry that has several, as long as they have their old
	// content. In the design all of an entry is one page: whoever builds it takes them away.
	parts []NavEntry
}

// RunningScans is what the navigation says beside "Scans".
type RunningScans struct{ Percent int }

// Band is one line above every page.
type Band struct {
	Icon, Lead, Text string
	// Link leads to where somebody can do something about it. Action is a form in its place.
	Href, Link   string
	Action, Does string
}

// areas are the five areas (PLAN 1 of design A). There is no sixth.
var areas = []NavEntry{
	{Text: "Dashboard", Href: "/", Icon: "dash"},
	{Text: "Machines", Href: "/machines", Icon: "machines", under: []string{"/machines", "/owners"}},
	{Text: "Vulnerabilities", Href: "/vulnerabilities", Icon: "vuln", under: []string{"/vulnerabilities", "/cve", "/findings", "/fixes", "/exceptions", "/tasks"}},
	{Text: "Scans", Href: "/scans", Icon: "scans", under: []string{"/scans", "/stop", "/schedules"}},
	{Text: "Reports", Href: "/reports", Icon: "reports", under: []string{"/reports"}},
}

// settings are the twelve entries of the settings, in the order of the design. The old
// addresses are those of forms that are not built anew yet.
var settings = []NavEntry{
	{Text: "Discovery", Href: "/settings/discovery", Icon: "net", under: []string{"/discovery"}},
	{Text: "Logins and keys", Href: "/settings/logins", Icon: "key", under: []string{"/credentials", "/host-keys", "/access"},
		parts: []NavEntry{{Text: "Keys", Href: "/settings/logins"}, {Text: "Host keys", Href: "/settings/logins/host-keys"}, {Text: "What cannot be read", Href: "/settings/logins/refused"}}},
	{Text: "Users and teams", Href: "/settings/users", Icon: "team", under: []string{"/settings/teams"},
		parts: []NavEntry{{Text: "Users", Href: "/settings/users"}, {Text: "Teams", Href: "/settings/teams"}}},
	{Text: "Detection content", Href: "/settings/content", Icon: "layers", under: []string{"/detections", "/review", "/own-reports", "/settings/attacks"},
		parts: []NavEntry{{Text: "Content", Href: "/settings/content"}, {Text: "Checks", Href: "/settings/content/checks"}, {Text: "Attack data", Href: "/settings/content/sources"}, {Text: "Links to own reports", Href: "/settings/content/links"}, {Text: "Review", Href: "/settings/content/review"}}},
	{Text: "Due dates", Href: "/settings/due-dates", Icon: "calendar"},
	{Text: "Notifications", Href: "/settings/notifications", Icon: "inbox"},
	{Text: "Report brands", Href: "/settings/reports", Icon: "reports", under: []string{"/reports/brands"},
		parts: []NavEntry{{Text: "Brands", Href: "/settings/reports/brands"}, {Text: "Mail", Href: "/settings/reports"}}},
	{Text: "API and screens", Href: "/settings/api", Icon: "code", under: []string{"/settings/tokens", "/settings/walls"},
		parts: []NavEntry{{Text: "Tokens", Href: "/settings/api"}, {Text: "Screens", Href: "/settings/api/screens"}}},
	{Text: "Appearance", Href: "/settings/appearance", Icon: "bright"},
	{Text: "Logs", Href: "/settings/logs", Icon: "log", under: []string{"/logs", "/settings/log"},
		parts: []NavEntry{{Text: "Scans", Href: "/settings/logs"}, {Text: "Console", Href: "/settings/logs/console"}}},
	{Text: "Audit log", Href: "/settings/audit", Icon: "audit"},
	{Text: "About", Href: "/settings/about", Icon: "info"},
}

// mayOpen reports whether the page at an address is built and the role may open
// it.
func (s *Server) mayOpen(p core.Principal, address string) bool {
	path, _, _ := strings.Cut(address, "?")
	if path == "/" {
		path = "/{$}"
	}
	// The pattern with the most words of the address: /machines/new before /machines/{id}.
	var found *Route
	fits, parts := -1, strings.Split(path, "/")
	for i, r := range s.routes {
		pattern := strings.Split(r.Pattern, "/")
		if r.Method != get || r.Handler == nil || len(pattern) != len(parts) {
			continue
		}
		n := 0
		for j, x := range pattern {
			if x == parts[j] {
				n++
			} else if !strings.HasPrefix(x, "{") || parts[j] == "" {
				n = -1
				break
			}
		}
		if n > fits {
			found, fits = &s.routes[i], n
		}
	}
	return found != nil && (found.Access.kind == accessSignedIn || p.Roles.HasAny(found.Access.roles...))
}

// under reports whether a page stands below an entry of the navigation.
func under(path, entry string) bool {
	return path == entry || entry != "/" && strings.HasPrefix(path, entry+"/")
}

// belongs is how well a page fits an entry: the length of the address that it stands below.
func (e NavEntry) belongs(path string) int {
	best := 0
	for _, a := range append([]string{e.Href}, e.under...) {
		if under(path, a) {
			best = max(best, len(a))
		}
	}
	return best
}

// entryOf finds the entry that a page belongs to: -1 for none.
func entryOf(list []NavEntry, path string) (at, fits int) {
	at = -1
	for i, e := range list {
		if n := e.belongs(path); n > fits {
			at, fits = i, n
		}
	}
	return at, fits
}

// frame builds the frame of a page. Nothing in it may break the page or hold it
// up for long: what cannot be read is left out and written into the log.
func (s *Server) frame(r *Request, place string) *Frame {
	f := &Frame{MayStop: r.Principal.Roles.Has(core.RoleOperator), Me: under(place, "/account")}
	if r.URL.Path == "/search" {
		f.Search = r.URL.Query().Get("q")
	} else if id, ok := strings.CutPrefix(r.URL.Path, "/cve/"); ok {
		f.Search = core.Visible(id, 60)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	said := func(what string, err error) bool {
		if err != nil && !errors.Is(err, core.ErrNotImplemented) && r.Context().Err() == nil {
			s.log.Error(what+" could not be read", "request", r.ID, "error", err)
		}
		return err == nil
	}
	if state, err := s.opts.Services.Dashboard.State(ctx, r.Principal); said("the state of the data", err) {
		f.State = &state
	}
	if stop, err := s.opts.Services.Scans.Stopped(ctx, r.Principal); said("whether everything is stopped", err) && stop != nil {
		f.Bands = append(f.Bands, stoppedBand(stop, r.Now, f.MayStop && r.URL.Path != "/stop"))
	}
	if f.State != nil {
		f.Bands = append(f.Bands, stateBands(f.State, r.Now)...)
	}
	running, err := s.running(ctx, r.Principal)
	if said("the scans that run", err) {
		f.Running = running
	}

	area, fits := entryOf(areas, place)
	page, better := entryOf(settings, place)
	inSettings := under(place, "/settings") || better > fits
	for i, a := range areas {
		if s.mayOpen(r.Principal, a.Href) {
			a.Current = i == area && !inSettings && !f.Me
			f.Areas = append(f.Areas, a)
		}
	}
	var pages []NavEntry
	for i, e := range settings {
		if s.mayOpen(r.Principal, e.Href) {
			e.Current = i == page && inSettings
			pages = append(pages, e)
		}
	}
	if len(pages) > 0 {
		f.Settings = &NavEntry{Text: "Settings", Href: "/settings", Icon: "settings", Current: inSettings}
		if f.List = r.URL.Path == "/settings"; f.List { // a phone shows the list, a wide window its first page beside it
			pages[0].Current = true
		}
		if inSettings {
			f.Pages = pages
		}
	}
	if inSettings && page >= 0 {
		parts := settings[page].parts
		open, _ := entryOf(parts, r.URL.Path)
		for i, e := range parts {
			if e.Current = i == open; s.mayOpen(r.Principal, e.Href) {
				f.Parts = append(f.Parts, e)
			}
		}
	}
	return f
}

// running adds up the scans that run, as one number. Nil means that none does.
func (s *Server) running(ctx context.Context, p core.Principal) (*RunningScans, error) {
	scans := s.opts.Services.Scans
	list, err := scans.List(ctx, p, core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanQueued, core.ScanRunning}}, core.Page{Limit: 5})
	if err != nil || len(list.Items) == 0 {
		return nil, err
	}
	done, total := 0, 0
	for _, x := range list.Items {
		progress, err := scans.Progress(ctx, p, x.ID)
		if err != nil {
			return nil, err
		}
		done, total = done+progress.Percent()*progress.Total, total+progress.Total
	}
	return &RunningScans{Percent: done / max(total, 1)}, nil
}

func stoppedBand(stop *core.Stop, now time.Time, lift bool) Band {
	b := Band{Icon: "stop", Lead: "All scans are stopped", Text: core.Visible(stop.By.Public(), 60) + ", " + moment(now, stop.Since) + ": " + core.Visible(stop.Reason, core.MaxStopReason)}
	if stop.Unstored {
		b.Text += ". This could not be stored, so a restart would lift it."
	}
	if lift {
		b.Href, b.Link = "/stop", "Go on"
	}
	return b
}

// stateBands say what makes every number of the console doubtful: content that is old or
// missing, and a clock that is wrong.
func stateBands(state *core.DataState, now time.Time) (out []Band) {
	switch {
	case state.Machines == 0:
	case state.ContentVersion == 0:
		out = append(out, Band{Icon: "alert", Lead: "There is no detection content yet", Text: "No scan starts without it.", Href: "/settings/content", Link: "Get it"})
	case state.ContentStale:
		out = append(out, Band{Icon: "alert", Lead: "The detection content is " + age(now, state.ContentAt) + " old", Text: "What became known since then is not found.", Href: "/settings/content", Link: "Get new content"})
	}
	if c := state.Clock; !c.Now.IsZero() {
		b := Band{Icon: "clock", Lead: "The clock of this server is wrong, or it was", Text: "It shows " + longDay(c.Now) + ", " + c.Now.UTC().Format("15:04") + ", and something here is from " + longDay(c.Other) + ", " + c.Other.UTC().Format("15:04") + "."}
		if c.Jump {
			b.Lead = "The clock of this server went on by " + age(c.Now, c.Other) + " while nothing ran here"
			b.Text = "The last sign of this console is from " + longDay(c.Other) + ", " + c.Other.UTC().Format("15:04") + "."
		}
		out = append(out, b)
	}
	return out
}

// ---------- the look ----------

// Look is how a page looks. The server writes it into the page, so nothing
// changes its colour after the first paint (docs/CONSOLE_NEXT.md N2).
type Look struct {
	core.Appearance
	// Accent is the colour of the design that stands for the palette.
	Accent string
	// Stylesheet has the colour of the organisation, "" without one. Every page
	// links to it, because the menu shows that theme too.
	Stylesheet string
	Name       string
	Palettes   []core.Palette
	// Own is set when the choice is kept with an account. Before the sign-in the
	// browser keeps it in LookCookie.
	Own bool
}

// LookCookie holds what somebody has chosen before the sign-in: palette, mode
// and rows with dots between them. The script writes it. It is no secret and
// decides nothing but colours.
const LookCookie = "__Host-look"

// look asks for the appearance. Every page has one, also an error page of
// somebody who is not signed in.
func (s *Server) look(r *Request) (l Look) {
	defer func() { l.Accent, l.Palettes = accents[l.Palette][0], offered(l.Palettes) }()
	l = Look{Appearance: core.Appearance{Palette: core.PaletteHarbour, Mode: core.ModeSystem, Density: core.DensityComfortable}, Palettes: core.Palettes()[:7]}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	state, err := s.opts.Services.Appearances.State(ctx, r.Principal)
	switch {
	case err == nil:
		l.Appearance, l.Stylesheet, l.Name, l.Palettes = state.Shown, state.Stylesheet, state.Name, state.Palettes
	case !errors.Is(err, core.ErrNotImplemented) && r.Context().Err() == nil:
		s.log.Error("the appearance could not be read", "request", r.ID, "error", err)
	}
	if l.Own = r.Principal.Kind == core.KindUser && r.Principal.Roles.Has(core.RoleViewer); l.Own {
		return l
	}
	if c, err := r.Cookie(LookCookie); err == nil {
		if x := strings.Split(c.Value, "."); len(x) == 3 {
			if p := core.Palette(x[0]); slices.Contains(l.Palettes, p) {
				l.Palette = p
			}
			if m := core.Mode(x[1]); slices.Contains(core.Modes(), m) {
				l.Mode = m
			}
			if d := core.Density(x[2]); slices.Contains(core.Densities(), d) {
				l.Density = d
			}
		}
	}
	return l
}

// accents are the colours of the design for the themes of before. Cobalt and Mulberry have no
// place in it and look like the usual one. Nobody has to choose again.
var accents = map[core.Palette][2]string{
	core.PaletteHarbour: {"blue", "Blue"}, core.PaletteCobalt: {"blue", "Blue"}, core.PaletteMulberry: {"blue", "Blue"}, core.PaletteKiln: {"petrol", "Petrol"}, core.PaletteSpruce: {"forest", "Forest"},
	core.PaletteGraphite: {"graphite", "Graphite"}, core.PaletteContrast: {"contrast", "High contrast"}, core.PaletteOrganisation: {"org", "Your organisation"},
}

// offered are the palettes that somebody can choose: each colour of the design once.
func offered(list []core.Palette) []core.Palette {
	return slices.DeleteFunc(slices.Clone(list), func(p core.Palette) bool { return p == core.PaletteCobalt || p == core.PaletteMulberry })
}

// PaletteName is the name of a colour for people.
func (l Look) PaletteName(p core.Palette) string {
	if p == core.PaletteOrganisation && l.Name != "" {
		return l.Name
	}
	return accents[p][1]
}

// lookSave stores what somebody chose in the menu of the head, or on the page of
// the appearance. A field that is not there stays as it is, an empty one goes
// back to what the organisation has.
func (s *Server) lookSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	var in core.AppearanceChange
	if form.Values.Has("palette") {
		in.Palette = new(core.Palette(form.Get("palette")))
	}
	if form.Values.Has("mode") {
		in.Mode = new(core.Mode(form.Get("mode")))
	}
	if form.Values.Has("density") {
		in.Density = new(core.Density(form.Get("density")))
	}
	if form.Values.Has("start") {
		in.Start = new(core.StartView(form.Get("start")))
	}
	done := Flash{Lead: "Saved. Every device where you sign in looks like this now."}
	if form.Is("do", "usual") {
		in = core.AppearanceChange{Palette: new(core.Palette("")), Mode: new(core.Mode("")), Density: new(core.Density("")), Start: new(core.StartView(""))}
		done = Flash{Lead: "Your pages look as the organisation has them now."}
	}
	if _, err := s.opts.Services.Appearances.Choose(r.Context(), r.Principal, in); err != nil {
		return err
	}
	if r.Header.Get("Provaset-Live") != "" { // the script has changed the page already
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	return s.Done(w, r, SafeNext(form.Get("next")), done)
}
