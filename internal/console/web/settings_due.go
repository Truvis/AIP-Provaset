package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Settings, Due dates: how many days somebody has for a severity. A date follows from the
// rules, and a date that a person has set by hand stays.

// duePage is the data of settings-due.html.
type duePage struct {
	Form *Form
	Rows []dueRow
	// Off is true when no due dates count.
	Off bool
	// Say is what would happen with these days, and Shown is set when somebody has asked.
	Say   *Result
	Shown bool
	// More opens the days for some machines.
	More    bool
	History []policyRow
	// Other are rules of today that this form cannot show.
	Other string
	// Gone says what ends when the dates are switched off.
	Gone string
}

// dueRow is one severity, with a field for every machine and for two kinds of them.
type dueRow struct {
	Attacked bool
	Level    model.Level
	All      Field
	Some     []Field
}

type policyRow struct{ Since, By, Days string }

// dueRules are the rows, dueMachines the kinds of machines. The name of a rule stands beside
// every date that follows from it.
var dueRules = []struct {
	id, name string
	level    model.Level // "" is used in attacks
}{{"kev", "Used in attacks", ""}, {"critical", "Critical", model.LevelCritical}, {"high", "High", model.LevelHigh}, {"medium", "Medium", model.LevelMedium}, {"low", "Low", model.LevelLow}}

var dueMachines = []struct{ id, label, suffix string }{
	{"all", "every machine", ""}, {"imp", "Important machines", ", important machine"}, {"net", "On the internet", ", reachable from the internet"}}

// dueDays are the lengths that a field offers, beside the one that is stored.
var dueDays = []int{1, 2, 3, 5, 7, 10, 14, 21, 30, 45, 60, 90, 120, 180, 365}

// dueRule is one field as a rule. It holds for exposed findings alone, also for those that are
// exposed by version.
func dueRule(row, column int, days int) core.TargetRule {
	x := core.TargetRule{Name: dueRules[row].name + dueMachines[column].suffix, Days: days, Verdicts: []model.Verdict{model.VerdictExposed}}
	if l := dueRules[row].level; l == "" {
		x.KnownExploited = true
	} else {
		x.Priorities = []model.Level{l}
	}
	switch column {
	case 1:
		x.Importance = []core.Importance{core.ImportanceHigh}
	case 2:
		x.Reachable = []core.Reach{core.ReachYes}
	}
	return x
}

// sameRule compares what two rules select.
func sameRule(a, b core.TargetRule) bool {
	return a.KnownExploited == b.KnownExploited && slices.Equal(a.Priorities, b.Priorities) && slices.Equal(a.Verdicts, b.Verdicts) && slices.Equal(a.Importance, b.Importance) && slices.Equal(a.Reachable, b.Reachable)
}

func dueID(row, column int) string { return dueRules[row].id + "-" + dueMachines[column].id }

// dueValues puts rules into the fields. other are those that fit into none.
func dueValues(rules []core.TargetRule) (values url.Values, other []string) {
	values = url.Values{}
	for _, x := range rules {
		found := false
		for row := range dueRules {
			for column := range dueMachines {
				if id := dueID(row, column); !found && values.Get(id) == "" && sameRule(x, dueRule(row, column, 0)) {
					values.Set(id, strconv.Itoa(x.Days))
					found = true
				}
			}
		}
		if !found {
			other = append(other, core.Visible(x.Name, 60)+" ("+count(x.Days, "day", "days")+")")
		}
	}
	return values, other
}

// dueForm reads the fields. One that is no number is a problem of that field, and so is what
// the service finds wrong with a rule.
func dueForm(form *Form) ([]core.TargetRule, error) {
	var rules []core.TargetRule
	var problems core.Problems
	for row, x := range dueRules {
		for column, m := range dueMachines {
			id := dueID(row, column)
			text := form.Get(id)
			if text == "" {
				form.Name(id, id, x.name+", "+m.label)
				continue
			}
			days, err := strconv.Atoi(text)
			if err != nil || days < 1 || days > core.MaxTargetDays {
				form.Name(id, id, x.name+", "+m.label)
				problems.Addf(id, "Give a whole number from 1 to %s.", num(core.MaxTargetDays))
				continue
			}
			form.Name(id, fmt.Sprintf("rules.%d.days", len(rules)), x.name+", "+m.label)
			rules = append(rules, dueRule(row, column, days))
		}
	}
	return rules, problems.Err()
}

func dueRows(form *Form) (out []dueRow, more bool) {
	field := func(row, column int, none string) Field {
		id := dueID(row, column)
		f := Field{ID: id, Label: dueRules[row].name + ", " + dueMachines[column].label, Type: "select", Options: []Option{{Text: none}}}
		list := dueDays
		if n, err := strconv.Atoi(form.Get(id)); err == nil && n > 0 && !slices.Contains(list, n) {
			list = slices.Sorted(slices.Values(append(slices.Clone(list), n)))
		}
		for _, n := range list {
			f.Options = append(f.Options, Option{Value: itoa(n), Text: count(n, "day", "days")})
		}
		return form.Field(f)
	}
	for row, x := range dueRules {
		r := dueRow{Attacked: x.level == "", Level: x.level, All: field(row, 0, "None")}
		for column := 1; column < len(dueMachines); column++ {
			f := field(row, column, "The same")
			more = more || f.Value != "" || f.Error != ""
			r.Some = append(r.Some, f)
		}
		out = append(out, r)
	}
	return out, more
}

func (s *Server) dueDates(w http.ResponseWriter, r *Request) error {
	return s.duePage(w, r, http.StatusOK, nil, nil)
}

// duePage shows the days. form is nil for those that count now, preview what the days of the
// form would change.
func (s *Server) duePage(w http.ResponseWriter, r *Request, status int, form *Form, preview *core.TargetPreview) error {
	ctx, p, targets := r.Context(), r.Principal, s.opts.Services.Targets
	current, err := targets.Current(ctx, p)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	page := duePage{Off: err != nil || current.Off, Shown: preview != nil}
	rules := current.Rules
	if len(rules) == 0 { // never set, or switched off by an older version
		rules = nil
		for _, x := range core.SuggestedTargets() {
			x.Verdicts = []model.Verdict{model.VerdictExposed}
			rules = append(rules, x)
		}
	}
	values, other := dueValues(rules)
	if page.Other = joinWords(other); form == nil {
		form = NewForm(values)
	}
	form.Stored(versionOf(current), dueShared)
	page.Form = form
	page.Rows, page.More = dueRows(form)
	if page.Off && preview == nil && !form.Refused {
		x, err := targets.Preview(ctx, p, rules, false)
		if err != nil {
			return err
		}
		preview = &x
	}
	if preview != nil {
		page.Say = duePreview(*preview)
	}
	if !page.Off {
		x, err := targets.Preview(ctx, p, current.Rules, true)
		if err != nil {
			return err
		}
		page.Gone = "No date is set by these days."
		if x.Removed > 0 {
			page.Gone = plural(x.Removed, "The date of 1 CVE on a machine goes.", "The dates of %s CVEs on machines go.")
		}
	}
	history, err := targets.History(ctx, p, core.Page{Limit: 20})
	if err != nil {
		return err
	}
	page.History = policyRows(history.Items)
	return s.Render(w, r, status, "settings-due", titleOf(form, "Due dates"), page)
}

// duePreview says what some days would do to the dates of today. A date belongs to a CVE on a
// machine: those are more than the things to fix, which the dashboard counts.
func duePreview(x core.TargetPreview) *Result {
	var parts []string
	for _, c := range []struct {
		n    int
		text string
	}{{x.Added, "new"}, {x.Earlier, "earlier"}, {x.Later, "later"}, {x.Removed, "gone"}} {
		if c.n > 0 {
			parts = append(parts, num(c.n)+" "+c.text)
		}
	}
	out := &Result{Icon: "calendar", Lead: "No date would change"}
	if len(parts) > 0 {
		out.Lead = "Dates of CVEs on machines: " + joinWords(parts)
	}
	out.Text = "Nothing is saved yet. Late today: " + cvesOn(x.OverdueNow) + ". With these days: " + cvesOn(x.OverdueThen) + "."
	return out
}

func cvesOn(n int) string { return plural(n, "1 CVE on a machine", "%s CVEs on machines") }

// policyRows lists the versions, the newest first.
func policyRows(list []core.TargetPolicy) []policyRow {
	var out []policyRow
	for _, p := range list {
		x := policyRow{By: core.Visible(p.SetBy.Public(), 100), Since: longDay(p.ValidFrom), Days: "Off"}
		if !p.Off {
			var days []string
			for _, r := range p.Rules {
				days = append(days, core.Visible(r.Name, 60)+" "+itoa(r.Days))
			}
			x.Days = strings.Join(days, ", ")
		}
		out = append(out, x)
	}
	return out
}

func versionOf(p core.TargetPolicy) url.Values {
	return url.Values{"version": {strconv.FormatInt(p.Version, 10)}}
}

var dueShared = []Shared{{Key: "version", Words: "the days", Only: true}}

func (s *Server) dueDatesSet(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, targets := r.Context(), r.Principal, s.opts.Services.Targets
	if form.Is("do", "off") {
		current, err := targets.Current(ctx, p)
		if err != nil {
			return err
		}
		if _, _, err := targets.Set(ctx, p, current.Rules, true); err != nil {
			return err
		}
		return s.Done(w, r, "/settings/due-dates", Flash{Lead: "The due dates are off"})
	}
	form.Lead = "Nothing was saved."
	current, err := targets.Current(ctx, p)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	if !form.Rebase(versionOf(current), dueShared) {
		return s.duePage(w, r, http.StatusConflict, form, nil)
	}
	rules, err := dueForm(form)
	if err == nil && form.Is("do", "preview") {
		var x core.TargetPreview
		if x, err = targets.Preview(ctx, p, rules, false); err == nil {
			return s.duePage(w, r, http.StatusOK, form, &x)
		}
	}
	if err == nil {
		var n int
		if _, n, err = targets.Set(ctx, p, rules, false); err == nil {
			f := Flash{Lead: "Saved", Text: cvesOn(n) + plural(n, " has", " have") + " another date now."}
			switch {
			case n == 0:
				f.Text = "No date has changed."
			case current.Version == 0 || current.Off: // there was none before
				f.Text = cvesOn(n) + plural(n, " has", " have") + " a date now."
			}
			return s.Done(w, r, "/settings/due-dates", f)
		}
	}
	if form.Refuse(err) {
		return s.duePage(w, r, statusOf(err), form, nil)
	}
	return err
}

// interval writes how often something happens.
func interval(d time.Duration) string {
	switch {
	case d <= 0:
		return "only when somebody asks for it"
	case d == time.Hour:
		return "every hour"
	case d == 24*time.Hour:
		return "every day"
	}
	return "every " + lengthOf(d)
}
