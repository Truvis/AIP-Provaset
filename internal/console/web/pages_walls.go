package web

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// Settings, Wall screens, and the screen itself. A screen has no session: its
// key opens this one page and nothing else.

// wallsPage is the data of pages/walls.html.
type wallsPage struct {
	Form   *Form
	Fields map[string]Field
	Names  Choice
	Head   string
	Walls  []wallRow
	// Over are keys that no longer work, each a sentence.
	Over []string
	// Limited opens the fields that choose some machines.
	Limited bool
}

type wallRow struct {
	ID, Name, Shows string
	Seen, From      string
	Ends            Due
}

const wallSoon = 14 * 24 * time.Hour // a key that ends within it is amber

// wallGroups are the ways to group the board of a screen.
var wallGroups = []struct {
	by   core.GroupBy
	text string
}{{core.ByOwner, "Owner"}, {core.ByUnit, "Unit"}, {core.BySystem, "System"}, {core.ByTag, "Tag"}}

func wallShows(x core.WallSettings) string {
	text := "Board by " + string(x.Group)
	if x.Tag != "" {
		text += ", tag " + core.Visible(x.Tag, 60) + " only"
	}
	if x.Owner != "" {
		text += ", owner " + core.Visible(x.Owner, 60) + " only"
	}
	if x.Names {
		return text + ", with names of machines"
	}
	return text + ", no names of machines"
}

func (s *Server) wallList(w http.ResponseWriter, r *Request) error {
	return s.wallForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) wallForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	list, err := s.opts.Services.Walls.List(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Name("wname", "name", "the name")
	form.Name("wgroup", "group", "the groups")
	form.Name("wends", "days", "the end")
	form.Name("wtag", "tags", "the tag")
	form.Name("wowner", "owner", "the owner")
	groups := make([]Option, len(wallGroups))
	for i, g := range wallGroups {
		groups[i] = Option{Value: string(g.by), Text: g.text}
	}
	owners, err := s.ownerNames(r.Context(), r)
	if err != nil {
		return err
	}
	page := wallsPage{Form: form, Names: form.Choice("wnames", "1", "Show names of machines", "Leave it off when visitors can walk past", false), Limited: form.Has("wtag") || form.Has("wowner"),
		Fields: fieldsOf(form, Field{ID: "wname", Name: "name", Label: "Name", Hint: "Where it hangs.", MaxLength: core.MaxTeamName, Required: true, Autocomplete: "off"},
			Field{ID: "wgroup", Label: "Groups", Type: "select", Options: groups}, Field{ID: "wends", Label: "Ends", Type: "select", Options: []Option{{Value: "180", Text: "In 6 months"}, {Value: "30", Text: "In 1 month"}, {Value: "365", Text: "In 1 year"}}},
			Field{ID: "wtag", Label: "Tag", Hint: "Empty for every machine.", MaxLength: core.MaxTagLength, Autocomplete: "off"},
			Field{ID: "wowner", Label: "Owner", Hint: "Empty for every machine.", MaxLength: core.MaxOwner, Autocomplete: "off", Suggest: owners})}
	page.Names.Many = true
	for _, x := range list {
		name := core.Visible(x.Name, core.MaxTeamName)
		switch {
		case !x.RevokedAt.IsZero():
			page.Over = append(page.Over, name+", revoked on "+longDay(x.RevokedAt)+".")
			continue
		case !x.Works(r.Now):
			page.Over = append(page.Over, name+", ended on "+longDay(x.ExpiresAt)+".")
			continue
		}
		row := wallRow{ID: x.ID, Name: name, Shows: wallShows(x.Settings), Ends: dueAt(r.Now, x.ExpiresAt, true)}
		if x.ExpiresAt.Sub(r.Now) < wallSoon {
			row.Ends.Late = "in " + count(days(r.Now, x.ExpiresAt), "day", "days")
		}
		switch {
		case x.LastUsedAt.IsZero():
		case r.Now.Sub(x.LastUsedAt) < 3*time.Minute:
			row.Seen = "Now"
		default:
			row.Seen = sentence(moment(r.Now, x.LastUsedAt))
		}
		if row.Seen != "" && x.LastUsedFrom != "" {
			row.From = "From " + core.Visible(x.LastUsedFrom, 60)
		}
		page.Walls = append(page.Walls, row)
	}
	page.Over = page.Over[:min(len(page.Over), 5)]
	if n := len(page.Walls); n > 0 {
		page.Head = sentence(map[bool]string{true: "one screen", false: inWords(n) + " screens"}[n == 1])
	}
	return s.Render(w, r, status, "walls", titleOf(form, "Wall screens"), page)
}

// wallMadePage is the data of pages/wall-made.html: the address with the key, on
// this one answer and nowhere else.
type wallMadePage struct {
	Name    string
	Address Command
	Until   time.Time
}

func (wallMadePage) Place() string { return "/settings/walls" }

func (s *Server) wallCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "No key was made."
	in := core.WallInput{Name: form.Get("name"), Days: number(form.Get("wends"), 1, core.MaxWallDays),
		Settings: core.WallSettings{Group: core.GroupBy(form.Get("wgroup")), Tag: form.Get("wtag"), Owner: form.Get("wowner"), Names: form.Has("wnames")}}
	x, key, err := s.opts.Services.Walls.Create(r.Context(), r.Principal, in)
	if form.Refuse(err) {
		return s.wallForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "wall-made", "Key made", wallMadePage{core.Visible(x.Name, core.MaxTeamName),
		newCommand(s.opts.PublicURL.Scheme + "://" + s.opts.PublicURL.Host + "/wall/open?key=" + url.QueryEscape(key)), x.ExpiresAt})
}

func (s *Server) wallRevoke(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Walls.Revoke(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/walls", Flash{Lead: "The key is revoked.", Text: "The screen goes dark within a minute."})
}

// ---------- the screen ----------

// wallPage is the data of pages/wall.html.
type wallPage struct {
	Name string
	// Over is set when the key does not work. The page then has no number.
	Over bool
	// Head are the words at its top: the time, the last scan, the content.
	Head []Mark
	// Only says which machines are on it, "" for all.
	Only    string
	Exposed int
	On      string
	// Unseen is set before the first scan: a zero would look like good news.
	// None is set without a machine.
	Unseen, None bool
	Rows         []wallFigure
	Groups       []wallGroup
	Few          bool
	Key          []TickKey
	// The right side. First and Events are there only with names.
	First  []wallFirst
	Events []wallEvent
	Trend  *Chart
	Days   string
}

type wallFigure struct {
	Icon, Text, Unit string
	N                int
	More             string // what the number does not have
}

type wallGroup struct {
	Name     string
	Machines int
	Marks    []Tick
	Bar      *Stack
	Parts    []Numbered
}

type wallFirst struct {
	Package, System string
	Machines        int
}

type wallEvent struct{ When, Text string }

func newWallPage(x core.WallScreen, now time.Time) wallPage {
	page := wallPage{Name: core.Visible(x.Name, core.MaxTeamName)}
	switch {
	case x.Settings.Tag != "":
		page.Only = "Tag " + core.Visible(x.Settings.Tag, 60)
	case x.Settings.Owner != "":
		page.Only = "Owner " + core.Visible(x.Settings.Owner, 60)
	}
	page.Head = append(page.Head, Mark{Text: now.UTC().Format("Monday, 2 January, 15:04") + " UTC"})
	if c := x.State.Clock; !c.Now.IsZero() { // first, because the ages of everything else rest on it
		says := "The clock is wrong, or it was: something here is from " + longDay(c.Other)
		if c.Jump {
			says = "The clock went on by " + age(c.Now, c.Other) + " while nothing ran here"
		}
		page.Head = append(page.Head, Mark{Text: says, Kind: "attend"})
	}
	at := Mark{Text: "No scan yet", Kind: "attend"}
	if !x.State.LastScanAt.IsZero() {
		at = Mark{Text: "Last scan " + clockOrDay(now, x.State.LastScanAt) + " UTC"}
	}
	content := Mark{Text: "No content yet", Kind: "attend"}
	if x.State.ContentVersion != 0 {
		content = Mark{Text: "Content " + strconv.FormatInt(int64(x.State.ContentVersion), 10) + ", " + age(now, x.State.ContentAt) + " old"}
		if x.State.ContentStale {
			content.Kind = "attend"
		}
	}
	page.Head = append(page.Head, at, content)

	if f := x.Figures; f != nil {
		page.Exposed, page.Unseen = f.Exposed.Now, f.Machines+f.Paused == 0 || f.NotChecked.Now == f.Machines && f.Exposed.Now == 0
		page.On = "on " + num(f.ExposedMachines) + " of " + count(f.Machines+f.Paused, "machine", "machines")
		page.Rows = []wallFigure{{Icon: "flag", Text: "Used in attacks", Unit: plural2(f.UsedMachines, "machine"), N: f.UsedMachines}, {Icon: "clock", Text: "Past the date", Unit: plural2(f.Late, "finding"), N: f.Late}, {Icon: "no-read", Text: "Not checked", Unit: plural2(f.NotChecked.Now, "machine"), N: f.NotChecked.Now}}
		if f.UsedUndecided > 0 { // a zero would say that nobody has such a flaw
			page.Rows[0].More = num(f.UsedUndecided) + map[bool]string{true: " more", false: ""}[f.UsedMachines > 0] + " not decided"
		}
		if f.UsedMachines == 0 && f.Missing != "" {
			page.Rows[0].More = "not known, " + core.AttacksMissingText(f.Missing)
		}
		if f.Paused > 0 {
			page.Rows[2].More = num(f.Paused) + " more paused"
		}
		if page.Unseen { // two zeros that nobody has looked at
			page.Rows = page.Rows[2:]
		}
		if page.None = f.Machines+f.Paused == 0; page.None {
			page.Rows = nil
		}
	}
	if b := x.Board; b != nil {
		before := 0
		page.Few = b.Machines < 100
		blank := map[core.GroupBy]string{core.ByOwner: "No owner", core.ByUnit: "No unit", core.ByTag: "No tag"}[b.By]
		for _, g := range b.Groups {
			row := wallGroup{Name: core.Visible(cmp.Or(g.Name, g.Key), 60), Machines: g.Machines}
			if b.By == core.BySystem {
				row.Name = systemName(cmp.Or(g.Name, g.Key))
			}
			row.Name = cmp.Or(row.Name, blank, "Not known")
			for _, p := range []Numbered{{g.Exposed, "exposed"}, {g.Used, "used in attacks"}, {g.Undecided, "not decided"}, {g.Uncovered, "checked in part"}, {g.NotChecked, "not checked"}, {g.Paused, "paused"}} {
				if p.N > 0 {
					row.Parts = append(row.Parts, p)
				}
			}
			if b.Bars {
				bar := stateBar("t", g.Counts)
				row.Bar = &bar
			}
			for _, m := range g.Marks {
				if m.Before {
					before++
				}
				row.Marks = append(row.Marks, Tick{Class: boardClass(m), Title: core.Visible(m.Name, 120)}) // without names there is none
			}
			page.Groups = append(page.Groups, row)
		}
		for _, k := range stateKey(b.Counts, before) {
			k.Href = "" // nothing on a screen leads anywhere
			page.Key = append(page.Key, k)
		}
	}
	if x.Install != nil {
		for _, u := range x.Install.Rows[:min(len(x.Install.Rows), 4)] {
			page.First = append(page.First, wallFirst{core.Visible(u.Package, 60), core.FixSystem(u.Fix), u.Machines})
		}
	}
	if x.Events != nil {
		for _, e := range x.Events.Entries[:min(len(x.Events.Entries), 4)] {
			page.Events = append(page.Events, wallEvent{clockOrDay(now, e.At), core.Visible(e.Title, 160)})
		}
	}
	if x.Trend != nil && len(x.Trend.Days) > 1 {
		list := x.Trend.Days
		values, tips := make([]int, len(list)), make([]string, len(list))
		highest := 0
		for i, d := range list {
			values[i], tips[i] = d.Total(), d.Day.Time().Format("2 Jan")+"|"+num(d.Total())
			highest = max(highest, values[i])
		}
		first, last := list[0], list[len(list)-1]
		page.Days = num(len(list)) + " days"
		page.Trend = newLine("h-s", fmt.Sprintf("Exposed findings per day, from %s on %s to %s on %s", num(first.Total()), first.Day.Time().Format("2 January"), num(last.Total()), last.Day.Time().Format("2 January")),
			values, wallTop(highest), []string{first.Day.Time().Format("2 Jan"), last.Day.Time().Format("2 Jan")}, tips, nil)
	}
	return page
}

// wallTop is the end of an axis: a round number above the highest value.
func wallTop(n int) int {
	for step := 1; ; step *= 10 {
		for _, k := range []int{4, 6, 8, 10, 20} {
			if top := k * step; top > n {
				return top
			}
		}
	}
}

func plural2(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// clockOrDay is the time of today, and the day of everything before.
func clockOrDay(now, t time.Time) string {
	if day(now, t) == day(now, now) {
		return t.UTC().Format("15:04")
	}
	return day(now, t)
}

// wallShow is the page on the screen. It asks for itself again each minute, and
// it says so when the console does not answer.
func (s *Server) wallShow(w http.ResponseWriter, r *Request) error {
	x, err := s.WallScreenOf(r)
	if err != nil && core.AsError(err).Code == core.CodeUnauthenticated {
		return s.wallOver(w, r)
	}
	if err != nil {
		return err
	}
	return s.wallRender(w, r, http.StatusOK, newWallPage(x, x.At), Look{Appearance: x.Look.Shown, Accent: accents[x.Look.Shown.Palette][0], Stylesheet: x.Look.Stylesheet})
}

// wallOver is a screen without a key that works. It has no old number: they
// would look like today.
func (s *Server) wallOver(w http.ResponseWriter, r *Request) error {
	return s.wallRender(w, r, http.StatusUnauthorized, wallPage{Over: true}, s.look(r))
}

// wallRender writes the page without anything around it.
func (s *Server) wallRender(w http.ResponseWriter, r *Request, status int, page wallPage, look Look) error {
	t := s.templates["wall"]
	if t.Template == nil {
		return core.Internal(errors.New("there is no page template \"wall\""))
	}
	title := "Wall screen"
	if page.Name != "" {
		title = page.Name
	}
	var b bytes.Buffer
	view := View{Product: brand.Name, Version: brand.Version, Page: "wall", Title: title, Path: r.URL.Path, Here: "/wall", RequestID: r.ID, Now: r.Now, Data: page, Look: look, Sample: s.opts.Sample}
	if err := t.ExecuteTemplate(&b, "wall-frame", view); err != nil {
		return core.Internal(fmt.Errorf("page wall: %w", err))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := w.Write(s.icons.fill(b.Bytes()))
	return ignoreWrite(err)
}
