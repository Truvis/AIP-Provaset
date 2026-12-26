package web

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The second part of a detection: what it said on the machines here.

// detectionRunsPage is the data of pages/detection-runs.html.
type detectionRunsPage struct {
	*detectionPage
	// Ran is the heading, Answers and Key divide the machines by their answer.
	Ran     string
	Answers Stack
	Key     []TickKey
	// Open are the machines where nobody knows, Others those with an answer.
	Open, Others []runRow
	MoreOpen     string
	Pager        Pager
	Alarms       string
	// Without leads to the machines without a finding of which nobody knows, Clear
	// to those that do not have the flaw.
	Without, Clear Segment
}

// Head is what both parts of a detection have.
func (p detectionRunsPage) Head() *detectionPage { return p.detectionPage }

// runRow is the answer of one machine.
type runRow struct {
	Host     Host
	About    string
	Verdict  string
	Why      string
	Missing  []string
	Versions Versions
	Due      Due
	Finding  core.Finding
}

// openVerdicts are the answers that say that nobody knows.
var openVerdicts = []model.Verdict{model.VerdictVersionUnknown, model.VerdictAffectedExposureUnknown, model.VerdictPotential}

func newRunRow(now time.Time, f core.Finding) runRow {
	x := runRow{Host: newHost(f.Machine.Name, "/findings/"+f.ID), About: core.Visible(f.OS, 60), Verdict: shown(f), Versions: newVersions(f.InstalledVersion, f.FixedVersion), Due: newDue(now, f), Finding: f}
	if f.Kind == core.AccessWeb {
		x.About = "Web address"
	}
	if f.Owner != "" {
		x.About = strings.TrimPrefix(x.About+", "+core.Visible(f.Owner, 60), ", ")
	}
	switch f.Verdict {
	case model.VerdictVersionUnknown:
		x.Why = core.WhyNoVersion(f)
	case model.VerdictAffectedExposureUnknown:
		x.Why = "A value that decides could not be read"
	case model.VerdictPotential:
		x.Why = "Only a banner was read"
	}
	for _, m := range f.MissingFacts {
		x.Missing = append(x.Missing, core.Visible(strings.TrimPrefix(m, "kv."), 100))
	}
	return x
}

const runRows = 25 // machines on a page

func (s *Server) detectionRuns(w http.ResponseWriter, r *Request) error {
	head, err := s.detectionOf(w, r)
	if head == nil || err != nil {
		return err
	}
	ctx, p, services, id := r.Context(), r.Principal, s.opts.Services, head.Row.ID
	page := detectionRunsPage{detectionPage: head}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	// Only what the last scan of a machine said. What it could not say is among
	// the machines that were not checked.
	checked := true
	counts, err := services.Findings.Count(ctx, p, core.FindingFilter{DetectionID: id, States: openStates(), Checked: &checked})
	if err != nil {
		return err
	}
	n, alarms, all := map[string]int{}, 0, 0
	for _, c := range counts {
		all += c.N
		if c.Status == core.FindingFalseAlarm {
			alarms += c.N
		}
		switch c.Verdict {
		case model.VerdictExposed:
			n["x"] += c.N
		case core.ExposedByVersion:
			n["v"] += c.N
		case model.VerdictAffectedNotExposed:
			n["s"] += c.N
		default:
			n["u"] += c.N
		}
	}
	read := max(state.Machines-state.NotChecked, 0)
	// Who has no finding does not have the flaw, or nobody knows. The answers say
	// which, computed from what the last good scan has read.
	why, err := services.Logs.WhyAll(ctx, p, id, core.WhyFilter{}, core.Page{Limit: 1})
	if err != nil {
		return err
	}
	n["n"] = state.NotChecked
	n["r"] = min(why.Marks[model.MarkHasNot], max(read-all, 0))
	n["o"] = max(read-all-n["r"], 0)
	if n["o"] > 0 && core.IsCVE(id) {
		page.Without = Segment{Text: plural(n["o"], "Why nobody knows it of one machine", "Why nobody knows it of %s machines"), Href: flawHref(id) + "?mark=" + string(model.MarkUnknown)}
	}
	if core.IsCVE(id) {
		page.Clear = Segment{Text: "Each with its reason", Href: flawHref(id) + "?mark=" + string(model.MarkHasNot)}
	}
	page.Ran = "It ran on " + count(read, "machine", "machines") + " in the last scan"
	if read == 0 {
		page.Ran = "It has not run on any machine yet"
	}
	var parts []Slice
	for _, k := range []TickKey{{Class: "x", Text: "Exposed"}, {Class: "v", Text: "Exposed by version"}, {Class: "u", Text: "Not known"}, {Class: "s", Text: "Not exposed"}, {Class: "r", Text: "Does not have it"}, {Class: "o", Text: "No answer"}, {Class: "n", Text: "Did not run"}} {
		k.N, k.Counted = n[k.Class], true
		parts = append(parts, Slice{k.Class, k.N, k.Text})
		if k.N > 0 {
			page.Key = append(page.Key, k)
		}
	}
	page.Answers = newStack("t", "Machines", 0, parts...)
	page.Alarms = "Nobody calls a finding of it a false alarm."
	if alarms > 0 {
		page.Alarms = plural(alarms, "1 finding of it is called a false alarm.", "%s findings of it are called false alarms.")
	}

	open, err := services.Findings.List(ctx, p, core.FindingFilter{DetectionID: id, States: openStates(), Verdicts: openVerdicts}, core.SortFindingUrgency, core.Descending, core.Page{Limit: runRows})
	if err != nil {
		return err
	}
	for _, f := range open.Items {
		page.Open = append(page.Open, newRunRow(r.Now, f))
	}
	if open.Next != "" {
		q := url.Values{"detection": {id}}
		for _, v := range openVerdicts {
			q.Add("verdict", string(v))
		}
		page.MoreOpen = address("/findings", q)
	}
	at := r.Page()
	at.Limit = runRows
	list, err := services.Findings.List(ctx, p, core.FindingFilter{DetectionID: id, States: openStates(), Verdicts: []model.Verdict{model.VerdictExposed, core.ExposedByVersion, model.VerdictAffectedNotExposed}}, core.SortFindingUrgency, core.Descending, at)
	if err != nil {
		return err
	}
	for _, f := range list.Items {
		page.Others = append(page.Others, newRunRow(r.Now, f))
	}
	page.Pager = newPager(r, len(list.Items), list.Next, "")
	return s.Render(w, r, http.StatusOK, "detection-runs", core.Visible(id, 60)+", runs", page)
}
