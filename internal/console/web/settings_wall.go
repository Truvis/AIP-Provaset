package web

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// The screen on a wall. It has no session: its key opens this one page and nothing else.
// Anybody who walks past can read it, so it has no link, and no name of a machine unless an
// admin has allowed that.

// wallPage is the data of wall.html.
type wallPage struct {
	Name string
	// Over is set when the key does not work. The page then has no number.
	Over bool
	When string
	// Only says which machines are on it, "" for all.
	Only string
	// Doubts are what makes the numbers doubtful: an old scan, old content, a wrong clock.
	Doubts []string
	// Unseen is set before the first scan: a zero would look like good news.
	Unseen   bool
	ToFix    int
	Waiting  string
	Five     Scale
	Attacked string // "?" when it is not known
	Trend    *Plot
	Since    string
	// Read of All machines have a good last scan. Paused ones are in neither.
	Read, All int
	Paused    int
	Last      string
	First     []vulnRow
}

func newWallPage(x core.WallScreen, now time.Time) wallPage {
	page := wallPage{Name: core.Visible(x.Name, core.MaxTeamName), When: now.UTC().Format("Monday, 2 January, 15:04") + " UTC", Attacked: "0", Five: newScale(core.SeverityCounts{}, "")}
	if x.Settings.Tag != "" || x.Settings.Owner != "" {
		page.Only = screenShows(x.Settings)
	}
	if c := x.State.Clock; !c.Now.IsZero() { // first, because the age of everything else rests on it
		page.Doubts = append(page.Doubts, "The clock is wrong, or it was: something here is from "+longDay(c.Other))
	}
	switch {
	case x.State.ContentVersion == 0:
		page.Doubts = append(page.Doubts, "There is no detection content yet")
	case x.State.ContentStale:
		page.Doubts = append(page.Doubts, "The detection content is "+age(now, x.State.ContentAt)+" old")
	}
	if f := x.Figures; f != nil {
		page.All, page.Read, page.Paused = f.Machines, f.Machines-f.NotChecked.Now, f.Paused
		page.Unseen = page.Read == 0
	}
	if page.Last = "no scan yet"; !x.State.LastScanAt.IsZero() {
		page.Last = "last scan " + clockOrDay(now, x.State.LastScanAt)
	}
	n := x.ToFix
	if n == nil {
		page.Unseen = true
		return page
	}
	page.ToFix, page.Five, page.Attacked = n.ToFix, newScale(n.Severities, ""), num(n.Attacked)
	if n.Missing != "" {
		page.Attacked = "?"
	}
	if n.Waiting > 0 {
		page.Waiting = num(n.Waiting) + plural(n.Waiting, " waits", " wait") + " for the maker"
	}
	if len(n.Weeks) > 1 {
		page.Trend = newPlot(now, n.Weeks)
		page.Since = count(len(n.Weeks), "week", "weeks")
	}
	for _, v := range n.First {
		page.First = append(page.First, newVulnRow(now, v))
	}
	return page
}

// clockOrDay is the time of today, and the day of everything before.
func clockOrDay(now, t time.Time) string {
	if day(now, t) == day(now, now) {
		return t.UTC().Format("15:04")
	}
	return day(now, t)
}

// wallShow is the page on the screen. It asks for itself again each minute, and it says so
// when the console does not answer.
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

// wallOver is a screen without a key that works. It has no old number: they would look like
// today.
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
