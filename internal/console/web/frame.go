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

// Frame is what stands around the content of a page: the navigation, the state
// of the data, the stop, and what waits for the person.
type Frame struct {
	// Areas are the entries of the navigation, Settings the one at its end, nil
	// when the person may open none of it.
	Areas    []NavEntry
	Settings *NavEntry
	// Pages are those of the area that is open, when it has more than one. The
	// ones of the settings are Groups and stand beside the page.
	Area   string
	Pages  []NavEntry
	Groups []NavGroup
	// Pins are the views that the person has pinned, at most eight.
	Pins []core.PinnedView
	// State is nil when it could not be read. A page without it is better
	// than no page.
	State *core.DataState
	Now   time.Time
	// Search is the text in the search box.
	Search string
	// Stop is set while everything is stopped. Every page says so.
	Stop *core.Stop
	// ForMe has what waits for the person, nil while that page is not built.
	ForMe *core.ForMeCount
}

// NavEntry is an area of the console, or a page below it.
type NavEntry struct {
	Text, Href string
	// Icon is that of an area, or of a page of the settings.
	Icon string
	// Current is set for the entry of the page itself, and for the area that it
	// belongs to.
	Current bool
	Sub     []NavEntry
	// Also are pages of the area that belong to none of its entries.
	Also []string
	// Waiting is a number of things that wait for a person. Attend makes it
	// amber.
	Waiting int
	Attend  bool
}

// NavGroup is a group of pages of the settings.
type NavGroup struct {
	Text  string
	Pages []NavEntry
}

// navigation is the whole navigation, in the order of design/README.md section
// 3. An entry is there when its page is built and the role may open it, so a
// page that comes later appears by itself.
var navigation = []NavEntry{
	{Text: "Start", Href: "/", Icon: "start"},
	{Text: "Findings", Icon: "findings", Sub: []NavEntry{{Text: "All findings", Href: "/findings"}, {Text: "Exceptions", Href: "/exceptions"}, {Text: "Closed", Href: "/findings/closed"}}},
	{Text: "Fixes", Href: "/fixes", Icon: "fixes"},
	{Text: "Machines", Icon: "machines", Sub: []NavEntry{{Text: "All machines", Href: "/machines"}, {Text: "Access", Href: "/access"}, {Text: "Host keys", Href: "/host-keys"}, {Text: "SSH keys", Href: "/credentials"}, {Text: "Discovery", Href: "/discovery"}}},
	{Text: "Scans", Icon: "scans", Sub: []NavEntry{{Text: "All scans", Href: "/scans"}, {Text: "Schedules", Href: "/schedules"}, {Text: "Logs", Href: "/logs"}}, Also: []string{"/stop"}},
	{Text: "Work", Icon: "work", Sub: []NavEntry{{Text: "Tasks", Href: "/tasks"}, {Text: "For me", Href: "/for-me"}}},
	{Text: "Activity", Href: "/activity", Icon: "activity"},
	{Text: "Reports", Icon: "reports", Sub: []NavEntry{{Text: "All reports", Href: "/reports"}, {Text: "Basket", Href: "/reports/basket"}, {Text: "Planned", Href: "/reports/plans"}, {Text: "Templates and brands", Href: "/reports/templates"}}},
	{Text: "Detections", Icon: "detections", Sub: []NavEntry{{Text: "Coverage", Href: "/detections"}, {Text: "All flaws", Href: "/detections?q="}, {Text: "Quality", Href: "/detections/quality"}, {Text: "Content", Href: "/settings/content"}, {Text: "Review", Href: "/review"}}},
}

// settings are the pages of the last entry, in their groups. The same list
// stands beside each of them.
var settings = []NavGroup{
	{"Yours", []NavEntry{{Text: "Account", Href: "/account", Icon: "user"}, {Text: "Appearance", Href: "/account/appearance", Icon: "bright"}}},
	{"People", []NavEntry{{Text: "Users", Href: "/settings/users", Icon: "user"}, {Text: "Teams", Href: "/settings/teams", Icon: "team"}, {Text: "API tokens", Href: "/settings/tokens", Icon: "code"}}},
	{"How it works", []NavEntry{{Text: "Due dates", Href: "/settings/due-dates", Icon: "calendar"}, {Text: "Notifications", Href: "/settings/notifications", Icon: "inbox"}, {Text: "Reports and mail", Href: "/settings/reports", Icon: "reports"}, {Text: "Detection content", Href: "/settings/content", Icon: "detections"}}},
	{"Attacks", []NavEntry{{Text: "Attack data", Href: "/settings/attacks", Icon: "flag"}, {Text: "Own reports", Href: "/own-reports", Icon: "book"}}},
	{"This console", []NavEntry{{Text: "Look of the organisation", Href: "/settings/appearance", Icon: "unit"}, {Text: "Wall screens", Href: "/settings/walls", Icon: "machines"}, {Text: "Audit log", Href: "/settings/audit", Icon: "audit"}, {Text: "About and health", Href: "/settings/about", Icon: "question"}, {Text: "Log of the console", Href: "/settings/log", Icon: "log"}}},
}

// elsewhere are pages that belong to an entry with another address.
var elsewhere = map[string]string{
	"/reports/brands":  "/reports/templates",
	"/reports/builder": "/reports",
}

// mayOpen reports whether the page at an address is built and the role may open
// it.
func (s *Server) mayOpen(p core.Principal, address string) bool {
	path, _, _ := strings.Cut(address, "?")
	if path == "/" {
		path = "/{$}"
	}
	for _, r := range s.routes {
		if r.Method == get && r.Pattern == path && r.Handler != nil {
			return r.Access.kind == accessSignedIn || p.Roles.HasAny(r.Access.roles...)
		}
	}
	return false
}

// under reports whether a page stands below an entry of the navigation.
func under(path, entry string) bool {
	return path == entry || entry != "/" && strings.HasPrefix(path, entry+"/")
}

// entries are all entries of the navigation, those of the settings last.
func entries() []NavEntry {
	var out []NavEntry
	for _, a := range navigation {
		out = append(append(out, a), a.Sub...)
	}
	for _, g := range settings {
		out = append(out, g.Pages...)
	}
	return out
}

// entryOf is the entry that a page belongs to: the longest address that fits.
// The first entry of two with the same address counts.
func entryOf(place string) NavEntry {
	for path, entry := range elsewhere {
		if under(place, path) {
			place = entry
		}
	}
	var best NavEntry
	for _, e := range entries() {
		if e.Href != "" && under(place, e.Href) && len(e.Href) > len(best.Href) {
			best = e
		}
	}
	return best
}

// frame builds the frame of a page. Nothing in it may break the page or hold it
// up for long: what cannot be read is left out and written into the log.
func (s *Server) frame(r *Request, place string) *Frame {
	f := &Frame{Now: r.Now}
	if r.URL.Path == "/search" {
		f.Search = r.URL.Query().Get("q")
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
	stop, err := s.opts.Services.Scans.Stopped(ctx, r.Principal)
	if said("whether everything is stopped", err) {
		f.Stop = stop
	}
	if pins, err := s.opts.Services.SavedFilters.Pins(ctx, r.Principal); said("the pinned views", err) {
		f.Pins = slices.DeleteFunc(pins, func(p core.PinnedView) bool { return !s.mayOpen(r.Principal, p.Path) })
	}
	if s.mayOpen(r.Principal, "/for-me") || s.mayOpen(r.Principal, "/tasks") {
		if n, err := s.opts.Services.Inbox.Count(ctx, r.Principal); said("the number of things for the person", err) {
			f.ForMe = &n
		}
	}

	here := entryOf(place).Href
	open := func(e *NavEntry) bool {
		if !s.mayOpen(r.Principal, e.Href) || e.Href == "/review" && (f.State == nil || !f.State.Review) {
			return false
		}
		switch {
		case e.Href == "/access" && f.State != nil:
			e.Waiting, e.Attend = f.State.NotChecked+f.State.ReadLess, true
		case e.Href == "/review":
			e.Waiting = f.State.ReviewsWaiting
		case e.Href == "/tasks" && f.ForMe != nil:
			e.Waiting = f.ForMe.Tasks
		}
		e.Current = e.Href == here
		return true
	}
	current := false
	for _, a := range navigation {
		if len(a.Sub) == 0 {
			if open(&a) {
				current = current || a.Current
				f.Areas = append(f.Areas, a)
			}
			continue
		}
		var sub []NavEntry
		a.Current = slices.ContainsFunc(a.Also, func(p string) bool { return under(place, p) })
		for _, e := range a.Sub {
			if open(&e) {
				a.Current = a.Current || e.Current
				sub = append(sub, e)
			}
		}
		if len(sub) == 0 {
			continue
		}
		a.Href, a.Sub = sub[0].Href, nil
		if a.Text == "Work" {
			a.Waiting = sub[0].Waiting
		}
		if current = current || a.Current; a.Current && len(sub) > 1 {
			f.Area, f.Pages, a.Sub = a.Text, sub, sub
		}
		f.Areas = append(f.Areas, a)
	}

	var groups []NavGroup
	inSettings := false
	for _, g := range settings {
		var pages []NavEntry
		for _, e := range g.Pages {
			if open(&e) {
				pages, inSettings = append(pages, e), inSettings || e.Current && !current
			}
		}
		if len(pages) > 0 {
			groups = append(groups, NavGroup{g.Text, pages})
		}
	}
	if len(groups) > 0 {
		f.Settings = &NavEntry{Text: "Settings", Href: "/settings", Icon: "settings", Current: inSettings || place == "/settings"}
		if !s.mayOpen(r.Principal, "/settings") {
			f.Settings.Href = groups[len(groups)-1].Pages[0].Href
			if len(groups) > 1 {
				f.Settings.Href = groups[1].Pages[0].Href
			}
		}
		if inSettings {
			f.Groups = groups
		}
	}
	return f
}

// Title is the entry of the settings that is open.
func (f *Frame) Title() string {
	for _, g := range f.Groups {
		for _, e := range g.Pages {
			if e.Current {
				return e.Text
			}
		}
	}
	return ""
}

// Tabs are the four entries of the bar in a small window, and Rest all others.
func (f *Frame) Tabs() (out []NavEntry) { return f.bar(true) }

// Rest are the entries behind "More".
func (f *Frame) Rest() []NavEntry {
	out := f.bar(false)
	if f.Settings != nil {
		out = append(out, *f.Settings)
	}
	return out
}

func (f *Frame) bar(tabs bool) []NavEntry {
	first := []string{"Start", "Findings", "Work", "Machines"}
	if !slices.ContainsFunc(f.Areas, func(e NavEntry) bool { return e.Text == "Work" }) {
		first[2] = "Fixes" // as long as there is no page about work
	}
	var out []NavEntry
	for _, e := range f.Areas {
		if slices.Contains(first, e.Text) == tabs {
			out = append(out, e)
		}
	}
	if tabs {
		slices.SortStableFunc(out, func(a, b NavEntry) int { return slices.Index(first, a.Text) - slices.Index(first, b.Text) })
	}
	return out
}

// InRest reports whether the open page stands behind "More".
func (f *Frame) InRest() bool {
	return slices.ContainsFunc(f.Rest(), func(e NavEntry) bool { return e.Current })
}

// ---------- the look ----------

// Look is how a page looks. The server writes it into the page, so nothing
// changes its colour after the first paint (docs/CONSOLE_NEXT.md N2).
type Look struct {
	core.Appearance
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
func (s *Server) look(r *Request) Look {
	l := Look{Appearance: core.Appearance{Palette: core.PaletteHarbour, Mode: core.ModeSystem, Density: core.DensityComfortable}, Palettes: core.Palettes()[:7]}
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

// PaletteName is the name of a theme for people.
func (l Look) PaletteName(p core.Palette) string {
	switch {
	case p == core.PaletteContrast:
		return "High contrast"
	case p == core.PaletteOrganisation && l.Name != "":
		return l.Name
	case p == core.PaletteOrganisation:
		return "Your organisation"
	}
	return sentence(string(p))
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
