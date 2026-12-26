package web

import (
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
)

// Settings, Log of the console: what the console itself has to say since it was
// started, how much the logs of scans hold, and the machines that write everything
// down.

// consoleLogPage is the data of pages/settings/console-log.html.
type consoleLogPage struct {
	Filters FilterForm
	Days    []logBlock
	Shown   string
	Left    string // older lines that were let go
	Since   string
	Empty   string
	Levels  []Choice
	Seen    string // the level as this page shows it
	Level   string
	Watches []everythingRow
	Kept    []Pair
}

type everythingRow struct {
	Name  Host
	Until string
	By    string
	ID    string
}

func (consoleLogPage) Place() string { return "/settings/log" }

const consoleShown = 200

func (s *Server) consoleLog(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, nil); ok {
		SeeOther(w, r, to)
		return nil
	}
	ctx, p, now, q := r.Context(), r.Principal, r.Now, r.URL.Query()
	log, err := s.opts.Services.Logs.Console(ctx, p, 0)
	if err != nil {
		return err
	}
	settings, err := s.opts.Services.Logs.Settings(ctx, p)
	if err != nil {
		return err
	}
	only, text := q.Get("show") == "problems", strings.TrimSpace(q.Get("q"))
	form := NewForm(url.Values{"show": {q.Get("show")}})
	page := consoleLogPage{Since: sentence(moment(now, log.Since)) + " UTC", Level: string(settings.Level)}
	page.Filters = FilterForm{Action: "/settings/log", Text: text, Hint: "Text or request number", Label: "Text or request number", Says: "Filter the lines", Clear: "/settings/log", Fields: []Field{
		form.Field(Field{ID: "show", Label: "Show", Type: "select", InputClass: "auto", Options: []Option{{Text: "Everything"}, {Value: "problems", Text: "Only problems"}}})}}
	if only {
		page.Filters.Tokens = append(page.Filters.Tokens, Token{Text: "Only problems", Href: address("/settings/log", with(q, "show", ""))})
	}
	if text != "" {
		page.Filters.Tokens = append(page.Filters.Tokens, Token{Text: "Text: " + core.Visible(text, 60), Href: address("/settings/log", with(q, "q", ""))})
	}
	fits, shown := 0, 0
	for i := len(log.Lines) - 1; i >= 0; i-- { // the last one first
		x := log.Lines[i]
		problem := x.Level == "warn" || x.Level == "error"
		var values []string
		for _, v := range x.Values {
			values = append(values, core.Visible(v.Name, 60)+": "+core.Visible(v.Value, 500))
		}
		l := LogLine{At: x.At.UTC().Format("15:04:05"), Icon: "check", Result: "ok", Text: sentence(core.Visible(x.Text, 500)), Code: strings.Join(values, ", ")}
		if problem {
			l.Icon, l.Result, l.Tone = "alert", "problem", "u"
		}
		if only && !problem || text != "" && !strings.Contains(strings.ToLower(l.Text+" "+l.Code), strings.ToLower(text)) {
			continue
		}
		if fits++; shown == consoleShown {
			continue
		}
		shown++
		name := longDay(x.At)
		if isoDate(x.At) == isoDate(now) {
			name = "Today"
		}
		if n := len(page.Days); n == 0 || page.Days[n-1].Title != name {
			page.Days = append(page.Days, logBlock{Title: name, Sub: "Times in UTC"})
		}
		d := &page.Days[len(page.Days)-1]
		d.Lines = append(d.Lines, l)
	}
	if fits > shown {
		page.Shown = "The last " + num(shown) + " of " + num(fits) + " lines. A text above finds older ones."
	}
	if log.Left > 0 {
		page.Left = plural(log.Left, "One older line was", "%s older lines were") + " let go: the console remembers " + num(core.MaxConsoleLines) + "."
	}
	if len(page.Days) == 0 {
		page.Empty = "The console has said nothing since it was started."
		if only || text != "" {
			page.Empty = "No line fits."
		}
	}
	levels := NewForm(url.Values{"level": {string(settings.Level)}})
	page.Seen = levels.Stored(levels.Values, levelShared).Seen()
	page.Levels = []Choice{levels.Choice("level", string(core.LogNormal), "Normal", "The steps, and with them each command, file, version and condition. The usual choice", true),
		levels.Choice("level", string(core.LogSteps), "Steps", "Only the stages, what was not read and why, and the answers that changed", false)}
	for _, m := range settings.Machines {
		page.Watches = append(page.Watches, everythingRow{Name: newHost(m.Machine.Name, "/machines/"+m.Machine.ID), Until: sentence(moment(now, m.Until)) + " UTC", By: core.Visible(m.By.Public(), 80), ID: m.Machine.ID})
	}
	kept := func(name string, days int, otherwise string) {
		x := Pair{Name: name, Text: otherwise}
		if days > 0 {
			x.Text = count(days, "day", "days")
		}
		page.Kept = append(page.Kept, x)
	}
	kept("Commands, files, conditions", settings.DetailDays, "As long as the steps")
	kept("Lines of “everything”", settings.EverythingDays, "As long as the steps")
	kept("The steps", settings.StepDays, "As long as the results of scans")
	kept("What was read", settings.FactDays, "As long as the steps")
	return s.Render(w, r, http.StatusOK, "console-log", "Log of the console", page)
}

var levelShared = []Shared{{Key: "level", Words: "the level"}}

func (s *Server) logLevelUsual(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	now, err := s.opts.Services.Logs.Settings(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Rebase(url.Values{"level": {string(now.Level)}}, levelShared) // with two answers nobody can want a third one
	x, err := s.opts.Services.Logs.SetLevel(r.Context(), r.Principal, core.LogLevel(form.Get("level")))
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/log", Flash{Lead: "The logs of scans have the level “" + strings.ToLower(logLevels[x.Level]) + "” from now on.", Text: "Logs that are there stay as they are."})
}
