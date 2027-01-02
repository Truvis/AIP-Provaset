package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The log of one run: what a scan did on a machine, line by line. A search and an
// update of the content have one too, without a machine. What a line says to which
// role is decided by the service: the page shows everything that it gets.

// logPage is the data of pages/scans/log.html.
type logPage struct {
	// Machine is the head of the machine. It is nil for a run without one, and
	// for a machine that is gone. Then Crumb, Head and Sub stand there.
	Machine   *machinePage
	None      *Empty // the scan has left no log
	Crumb     []Segment
	Head, Sub string
	Here      string // the page without a filter

	Runs    []logRun
	AllRuns *Segment
	Kinds   []sideItem

	Answer, When string
	Running      bool
	Watch        *logWatch
	Download     string
	Bundle       string
	Facts        string
	FactsFile    string

	Stages []Stage
	Form   logForm
	Blocks []logBlock
	Empty  string
	More   string // the address of the next lines
	First  string

	Ask     string // the form "why was a CVE not reported here?"
	Same    *sameLine
	Changes []Line
	Since   string
	About   []Pair
}

func (p logPage) Place() string {
	if p.Machine == nil {
		return "/settings/logs"
	}
	return "/machines"
}

// logRun is one of the runs beside the log.
type logRun struct {
	Href, Icon, Tone, When, Took, What string
	Current                            bool
}

// logWatch is the switch "everything next time".
type logWatch struct {
	Action, Back string
	Until        string // it is on until then
}

type logForm struct {
	Action     string
	Lines      Pills
	Detections Field
	Parts      Field
	Text       Field
	Clear      string // set when something narrows the lines
}

// logBlock are the lines of a stage.
type logBlock struct {
	ID, Title, Sub string
	Lines          []LogLine
}

// sameLine is the panel "The same line elsewhere".
type sameLine struct {
	Text string
	N    int
	All  string
}

const logRuns = 7 // beside a log

// ---------- words ----------

// milli is a time of a log: 0.3 ms, 35 ms, 1.2 s, 2 min.
func milli(ms int64) string {
	switch {
	case ms < 1000:
		return num(int(ms)) + " ms"
	case ms < 10_000:
		return oneDecimal(float64(ms)/1000) + " s"
	}
	return duration(time.Duration(ms) * time.Millisecond)
}

// inSeconds is the same for the length of a run or of a stage.
func inSeconds(ms int64) string {
	switch {
	case ms < 100:
		return strconv.FormatFloat(float64(ms)/1000, 'f', 2, 64) + " s"
	case ms < 10_000:
		return oneDecimal(float64(ms)/1000) + " s"
	}
	return duration(time.Duration(ms) * time.Millisecond)
}

// logKindIcons are the icons of the kinds of runs.
var logKindIcons = map[core.LogKind]string{core.LogSSH: "terminal", core.LogWeb: "globe", core.LogAccess: "key", core.LogRootfs: "box", core.LogDiscovery: "search", core.LogContent: "detections"}

// runResult says how a run came out, in a few words.
func runResult(x core.RunLog) Mark {
	switch {
	case x.Running:
		return Mark{Text: "Runs now", Icon: "wait", Kind: "quiet"}
	case x.Result == core.LogCancelled:
		return Mark{Text: "Cancelled", Icon: "more", Kind: "quiet"}
	case x.Result == core.LogFailed && x.Kind == core.LogContent:
		if strings.HasPrefix(x.What, core.ContentRefused) {
			return Mark{Text: "Refused", Icon: "alert", Kind: "attend"}
		}
		return Mark{Text: "No content came", Icon: "alert", Kind: "attend"}
	case x.Result == core.LogFailed:
		title, _ := core.LogCauseTitle(x.Cause)
		return Mark{Text: title, Icon: "alert", Kind: "attend"}
	case x.Cause == core.CauseDetection:
		return Mark{Text: "A detection failed", Icon: "alert", Kind: "attend"}
	case x.Result == core.LogPart:
		for _, y := range x.Stages {
			if y.Stage == model.StageRead && y.Problems > 0 {
				return Mark{Text: count(y.Problems, "part", "parts") + " not read", Icon: "no-read", Kind: "attend"}
			}
		}
		return Mark{Text: "Not everything compared", Icon: "no-read", Kind: "attend"}
	case x.Unclear > 0:
		return Mark{Text: count(x.Unclear, "answer", "answers") + " not known", Icon: "question", Kind: "attend"}
	}
	return Mark{Text: "Everything read", Icon: "check"}
}

// runHref is the log of a run.
func runHref(x core.RunLog) string {
	if x.ScanID == "" {
		return "/logs/" + x.ID
	}
	return "/scans/" + x.ScanID + "/machines/" + itoa(x.Position) + "/log"
}

// lineMark is the icon, the word and the tone of a line. below is true for a
// command, a row or a condition that stands behind another line: its result
// decides nothing by itself, so it has no colour.
func lineMark(l core.LogLine, below bool, repaired bool) (icon, word, tone string) {
	switch l.Event {
	case model.TraceVerdict:
		switch model.Verdict(l.Result) {
		case model.VerdictExposed:
			return "v-exposed", "exposed", "x"
		case core.ExposedByVersion:
			return "v-byver", "by version", "v"
		case model.VerdictAffectedNotExposed:
			return "v-stopped", "not exposed", "s1"
		case model.VerdictNotAffected:
			if repaired {
				return "v-resolved", "repaired", ""
			}
			return "v-stopped", "not affected", "off"
		case model.VerdictNotApplicable:
			return "more", "not there", "off"
		case model.VerdictVersionUnknown:
			return "v-noversion", "no version", "u"
		}
		if l.Result == model.TraceFailed || l.Result == model.TraceTimeout {
			return "alert", "did not run", "u"
		}
		return "v-unknown", "not known", "u"
	case model.TraceRow, model.TracePackage, model.TraceCompare:
		switch l.Result {
		case string(model.ApplicabilityAffected):
			return "v-byver", "has it", "off"
		case string(model.ApplicabilityNotAffected), model.TraceOK:
			return "check", "clear", ""
		}
		return "more", "not decided", "off"
	case model.TraceCondition, model.TraceProbe:
		switch l.Result {
		case model.TraceTrue:
			return "check", "yes", ""
		case model.TraceFalse:
			return "more", "no", "off"
		case model.TraceAbsent:
			return "more", "not there", "off"
		}
		return "question", "not known", "off"
	case model.TraceWarn:
		return "alert", "look", "u"
	case model.TraceDropped:
		return "more", "left out", "off"
	}
	switch l.Result {
	case model.TraceOK, "":
		return "check", "ok", ""
	case model.TraceRead:
		return "check", "read", ""
	case model.TraceAbsent:
		return "more", "not there", "off"
	case model.TraceUnknown:
		return "no-read", "not read", "u"
	case model.TraceCancelled:
		return "more", "ended", "off"
	}
	if below {
		return "alert", "failed", "off"
	}
	return "alert", "failed", "u"
}

// ---------- lines ----------

// logLines puts the lines under the stages. A command stands behind the part
// that it read, and a row or a condition behind the answer that it led to.
func logLines(log core.MachineLog, here string) []logBlock {
	at := map[int]int{}
	for i, l := range log.Lines {
		at[l.N] = i
	}
	below := map[int][]core.LogLine{}
	for _, l := range log.Lines {
		if _, ok := at[l.Under]; ok && l.Under != 0 {
			below[l.Under] = append(below[l.Under], l)
		}
	}
	stage := map[string]core.LogStage{}
	for _, x := range log.Run.Stages {
		stage[x.Stage] = x
	}
	var out []logBlock
	for _, l := range log.Lines {
		if _, ok := at[l.Under]; ok && l.Under != 0 {
			continue
		}
		if len(out) == 0 || out[len(out)-1].ID != "s-"+l.Stage {
			x := stage[l.Stage]
			b := logBlock{ID: "s-" + l.Stage, Title: cmp.Or(core.StageTitle(l.Stage), "The run")}
			if x.MS > 0 {
				b.Sub = inSeconds(x.MS)
			}
			if x.Parts > 0 {
				what := count(x.Parts, "part", "parts")
				if l.Stage == model.StageDecide {
					what = count(x.Parts, "detection", "detections")
				}
				b.Sub = strings.TrimPrefix(b.Sub+", "+what, ", ")
			}
			if slices.ContainsFunc(out, func(y logBlock) bool { return y.ID == b.ID }) {
				b.ID, b.Sub = "", "" // the same stage once more
			}
			out = append(out, b)
		}
		out[len(out)-1].Lines = append(out[len(out)-1].Lines, newLogLine(log, l, below[l.N], here))
	}
	return out
}

func newLogLine(log core.MachineLog, l core.LogLine, below []core.LogLine, here string) LogLine {
	repaired := slices.ContainsFunc(below, func(x core.LogLine) bool {
		return x.Event == model.TraceRow && x.Result == string(model.ApplicabilityNotAffected) && x.Fixed != ""
	})
	x := LogLine{ID: "l" + itoa(l.N), At: strconv.FormatFloat(float64(l.T)/1000, 'f', 3, 64), Text: l.Text, Code: l.Code}
	x.Icon, x.Result, x.Tone = lineMark(l, false, repaired)
	switch {
	case l.MS > 0:
		x.Took = milli(l.MS)
	case l.US > 0:
		x.Took = strconv.FormatFloat(float64(l.US)/1000, 'f', 1, 64) + " ms"
	}
	switch {
	case l.Problem && l.Event == model.TraceFact && l.Part != "" && l.Why != "":
		x.Lead, x.Text = l.Part+".", sentence(core.WhyLabel(l.Why))
		if l.Was == model.TraceRead && l.Since != "" {
			x.Text += ". Could be read until " + core.DayInWords(core.Visible(l.Since, 20))
		}
	case l.Problem:
		x.Lead, x.Text = l.Text, ""
	}
	if l.Event == model.TraceVerdict && l.Detection != "" {
		x.Flaw = Segment{Text: core.Visible(l.Detection, 60), Href: flawHref(l.Detection)}
		x.Lead, x.Text = "", core.Visible(l.Package, 80)
		if _, was, ok := strings.Cut(l.Text, ". Before it was "); ok {
			x.Text = strings.TrimPrefix(x.Text+", before it was "+was, ", ")
		} else if strings.HasSuffix(l.Text, ", as before") {
			x.Text = strings.TrimPrefix(x.Text+", as before", ", ")
		}
		x.Code = verdictReason(l, below)
	}
	for _, y := range below {
		s := LogLine{At: strconv.FormatFloat(float64(y.T)/1000, 'f', 3, 64), Code: y.Code, Text: y.Text}
		s.Icon, s.Result, s.Tone = lineMark(y, true, false)
		if y.Event == model.TraceCommand || y.Event == model.TraceFile || y.Event == model.TraceDir || y.Event == model.TraceStat || y.Event == model.TraceLink {
			x.Commands++
			if y.Code != "" { // what came stands at the end, as beside the command
				s.Text, s.Took = "", lowerFirst(y.Text)
			}
		} else if y.US > 0 {
			s.Took = strconv.FormatFloat(float64(y.US)/1000, 'f', 1, 64) + " ms"
		}
		if y.Detection == l.Detection && y.Detection != "" {
			s.Text = sentence(strings.TrimPrefix(y.Text, core.Visible(y.Detection, 60)+": "))
		}
		x.Steps = append(x.Steps, s)
	}
	if len(below) == 0 && l.Commands > 0 && l.Fact != "" && log.Commands {
		x.Took = count(l.Commands, "command", "commands")
		x.More = here + "?" + url.Values{"lines": {"all"}, "part": {l.Fact}}.Encode() + "#l" + itoa(l.N)
		x.MoreText = map[bool]string{true: "show it", false: "show them"}[l.Commands == 1]
	}
	if c := l.Cure; c != nil {
		x.Harm, x.How = marks(c.Text, l.Asked), c.How
		if len(c.Commands) > 0 {
			var lines []string
			for _, y := range c.Commands {
				lines = append(lines, y.Text)
			}
			command := newCommand(strings.Join(lines, "\n"))
			x.Cure = &command
		}
		if c.Path != "" {
			x.Next = &Segment{Text: map[bool]string{true: "Compare the two keys", false: "The commands that put the key back"}[strings.HasSuffix(c.Path, "/host-key")], Href: c.Path}
		}
	}
	if l.Event == model.TraceVerdict && x.Tone == "u" && log.Run.Machine.ID != "" {
		if len(x.Harm) == 0 {
			x.Harm = []Segment{{Text: "Its answer is not known, and that never counts as good."}}
		}
		x.Next = &Segment{Text: "What is missing", Href: "/machines/" + log.Run.Machine.ID + "/why?" + url.Values{"cve": {l.Detection}}.Encode()}
	}
	return x
}

// verdictReason is what an answer rests on: the comparison that decided, and how
// many conditions nobody could decide.
func verdictReason(l core.LogLine, below []core.LogLine) string {
	reason, open := l.Code, 0
	for _, want := range []model.Applicability{model.ApplicabilityNotAffected, model.ApplicabilityAffected} {
		for _, y := range below {
			if y.Event == model.TraceRow && y.Result == string(want) && y.Code != "" {
				reason = y.Code
			}
		}
	}
	for _, y := range below {
		if y.Event == model.TraceCondition && y.Result == model.TraceUnknown {
			open++
		}
	}
	if open > 0 {
		reason = strings.TrimPrefix(reason+"; "+plural(open, "one condition could not be decided", "%s conditions could not be decided"), "; ")
	}
	if reason == core.Visible(l.Package, 100) {
		return "" // the name stands beside it
	}
	return reason
}

// marks makes links of the flaws in a sentence.
func marks(text string, ids []string) []Segment {
	if text == "" {
		return nil
	}
	var out []Segment
	for _, id := range ids {
		before, after, ok := strings.Cut(text, core.Visible(id, 60))
		if !ok || id == "" {
			continue
		}
		out = append(out, Segment{Text: before}, Segment{Text: core.Visible(id, 60), Href: flawHref(id)})
		text = after
	}
	return append(out, Segment{Text: text})
}

// logStages is the strip above the lines.
func logStages(x core.RunLog) []Stage {
	var out []Stage
	for _, s := range x.Stages {
		y := Stage{Icon: "check", Text: s.Title, Sub: inSeconds(s.MS)}
		switch s.State {
		case core.StageProblem:
			y.Icon, y.Tone, y.Sub = "no-read", "u", y.Sub+", "+count(max(s.Problems, 1), "problem", "problems")
		case core.StageUnknown:
			y.Icon, y.Tone, y.Sub = "question", "u", y.Sub+", "+num(max(x.Unclear, 1))+" not known"
		case core.StageNow:
			y.Icon, y.Tone, y.Sub = "wait", "now", "Now"
		case core.StageNone:
			y.Icon, y.Tone, y.Sub = "more", "off", "Not reached"
		}
		out = append(out, y)
	}
	return out
}

// ---------- the page ----------

func (s *Server) logShow(w http.ResponseWriter, r *Request) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	here := "/scans/" + scan + "/machines/" + itoa(n) + "/log"
	q, err := s.logQuery(r)
	if err != nil {
		return err
	}
	log, err := s.opts.Services.Logs.Of(r.Context(), r.Principal, scan, n, q)
	if errors.Is(err, core.ErrNotFound) {
		return s.noLog(w, r, scan, n)
	}
	if err != nil {
		return err
	}
	return s.logRender(w, r, log, q, here)
}

// noLog is the place of a log that is not there: an older version of the console has
// made the scan, the time of its log is over, or it never came to this machine.
// Links to it stand on the pages of the scan, of the machine and of its findings.
func (s *Server) noLog(w http.ResponseWriter, r *Request, scanID string, n int) error {
	ctx, p, scans := r.Context(), r.Principal, s.opts.Services.Scans
	scan, err := scans.Get(ctx, p, scanID)
	if err != nil {
		return err
	}
	var target *core.ScanTarget
	for at := (core.Page{Limit: core.MaxPageSize}); target == nil; {
		list, err := scans.Targets(ctx, p, scanID, nil, at)
		if err != nil {
			return err
		}
		if i := slices.IndexFunc(list.Items, func(t core.ScanTarget) bool { return t.Position == n }); i >= 0 {
			target = &list.Items[i]
		} else if at.Cursor = list.Next; at.Cursor == "" {
			return core.NotFoundf("This scan has no such machine.")
		}
	}
	none := &Empty{Icon: "log", Head: "This scan has left no log here", Actions: []Button{{Href: "/scans/" + scanID, Text: "Show the scan"}}}
	switch {
	case !target.State.Ended():
		none.Head, none.Text = "The scan has not come to this machine yet", "Its log begins with the first connection."
	case target.State == core.TargetCompleted || target.State == core.TargetFailed:
		none.Text = "An older version of the console has made it, or the days are over for which logs are kept. What it has found is still there. The next scan has a log again."
	default:
		none.Text = "It ended before it came to this machine."
	}
	page := logPage{None: none, Head: core.Visible(target.Machine.Name, 100), Sub: sentence(moment(r.Now, scan.CreatedAt)) + " UTC", Crumb: []Segment{{Text: "Scans", Href: "/scans"}, {Text: "The scan", Href: "/scans/" + scanID}, {Text: "Log"}}}
	if id := target.Machine.ID; id != "" {
		if page.Machine, err = s.machineHeadOf(r, id, nil, partLog); err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
	}
	return s.Render(w, r, http.StatusOK, "log", page.Head+", log", page)
}

// logOfRun is the log of a search or of an update of the content. That of a
// machine has its place below the scan.
func (s *Server) logOfRun(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	q, err := s.logQuery(r)
	if err != nil {
		return err
	}
	log, err := s.opts.Services.Logs.Get(r.Context(), r.Principal, id, q)
	if err != nil {
		return err
	}
	if log.Run.ScanID != "" {
		SeeOther(w, r, address(runHref(log.Run), r.URL.Query()))
		return nil
	}
	return s.logRender(w, r, log, q, "/logs/"+id)
}

func (s *Server) logQuery(r *Request) (core.LogQuery, error) {
	q, err := LogQueryOf(r.URL.Query())
	q.Detection, q.Part, q.Text = strings.TrimSpace(q.Detection), strings.TrimSpace(q.Part), strings.TrimSpace(q.Text)
	return q, err
}

func (s *Server) logRender(w http.ResponseWriter, r *Request, log core.MachineLog, q core.LogQuery, here string) error {
	ctx, p, run := r.Context(), r.Principal, log.Run
	page := logPage{Here: here, Answer: log.Answer, Running: log.Running || run.Running}
	name := core.Visible(run.Name, 100)
	if id := run.Machine.ID; id != "" {
		head, err := s.machineHeadOf(r, id, nil, partLog)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err == nil {
			page.Machine, head.Here = head, here
			for i := range head.Tabs.Items {
				if x := &head.Tabs.Items[i]; x.Current && run.Problems > 0 {
					x.Attend = count(run.Problems, "problem", "problems")
				}
			}
		}
	}
	started := longDay(run.StartedAt) + ", " + run.StartedAt.UTC().Format("15:04") + " UTC"
	if page.Machine == nil {
		page.Crumb = []Segment{{Text: "Logs", Href: "/settings/logs"}, {Text: core.LogKindTitle(run.Kind), Href: address("/settings/logs", url.Values{"kind": {string(run.Kind)}, "days": {"30"}})}}
		page.Head = name
		switch {
		case run.Kind == core.LogContent:
			page.Head, page.Sub = "Look for new content", "Content "+num(int(run.ContentVersion))+" was in use after it."
			if run.ContentVersion == 0 {
				page.Sub = "No content was in use after it."
			}
		case run.Kind == core.LogDiscovery:
			page.Head = "Search in " + name
			if run.ObjectID != "" && s.leads(p, "/discovery/"+run.ObjectID) {
				page.Crumb = append(page.Crumb, Segment{Text: "The search", Href: "/discovery/" + run.ObjectID})
			}
		default:
			page.Sub = "This machine is no longer in the list. Its log stays as long as the others."
		}
	}
	if facts, other := problemsOf(log.Lines); run.Result == core.LogPart && facts == run.Problems && other == 0 {
		page.Answer = plural(facts, "One part could not be read", "%s parts could not be read")
	}
	what := map[core.LogKind]string{core.LogAccess: "access check of ", core.LogWeb: "check of ", core.LogContent: "", core.LogDiscovery: ""}
	word, ok := what[run.Kind]
	if !ok {
		word = "scan of "
	}
	page.When = word + started + ", " + inSeconds(run.TookMS)
	if page.Running {
		now := slices.IndexFunc(run.Stages, func(x core.LogStage) bool { return x.State == core.StageNow })
		if page.Answer = "Being checked now"; now >= 0 {
			page.Answer += ", stage " + itoa(now+1) + " of " + itoa(len(run.Stages))
		}
		page.When = "started " + run.StartedAt.UTC().Format("15:04:05") + " UTC"
	}
	if log.Download && !page.Running && run.ScanID != "" {
		page.Download, page.Bundle = here+"/file", strings.TrimSuffix(here, "log")+"bundle"
		if run.Facts {
			page.Facts = strings.TrimSuffix(here, "log") + "facts"
		}
	}
	if m := page.Machine; m != nil && p.Roles.Has(core.RoleOperator) && m.Enabled {
		page.Watch = &logWatch{Action: "/machines/" + m.ID + "/log-level", Back: here}
		if log.Everything.After(r.Now) {
			page.Watch.Until = moment(r.Now, log.Everything) + " UTC"
		}
	}
	page.Stages = logStages(run)
	page.Blocks = logLines(log, here)
	narrow := q.Detection != "" || q.Part != "" || q.Stage != "" || q.Text != ""
	if len(page.Blocks) == 0 {
		switch {
		case narrow:
			page.Empty = "No line of this log fits. The filter looks at the lines that are kept for this run and that your role may read."
		case page.Running:
			page.Empty = "No line yet. It has just begun."
		default:
			page.Empty = "This run has no line."
		}
	}
	form := NewForm(url.Values{"lines": {map[bool]string{true: "all", false: "problems"}[q.All]}, "detection": {q.Detection}, "part": {q.Part}, "q": {q.Text}})
	page.Form = logForm{Action: here, Lines: Pills{Legend: "Lines", Hide: true, Items: []Choice{form.Choice("lines", "problems", "Problems and steps", "", true), form.Choice("lines", "all", "All lines", "", false)}}}
	dets, parts := []Option{{Text: "Any"}}, []Option{{Text: "Any"}}
	for _, id := range log.Detections {
		dets = append(dets, Option{Value: id, Text: core.Visible(id, 60)})
	}
	if q.Detection != "" && !slices.Contains(log.Detections, q.Detection) {
		dets = append(dets, Option{Value: q.Detection, Text: core.Visible(q.Detection, 60)})
	}
	known := q.Part == ""
	for _, x := range log.Parts {
		parts, known = append(parts, Option{Value: x.Key, Text: core.Visible(x.Name, 80)}), known || x.Key == q.Part
	}
	if !known {
		parts = append(parts, Option{Value: q.Part, Text: core.Visible(q.Part, 60)})
	}
	if len(dets) > 1 {
		page.Form.Detections = form.Field(Field{ID: "detection", Label: "Detection", Type: "select", InputClass: "auto", Options: dets})
	}
	if len(parts) > 1 {
		page.Form.Parts = form.Field(Field{ID: "part", Label: "Part", Type: "select", InputClass: "auto", Options: parts})
	}
	hint := "A word of a line"
	if log.Commands {
		hint = "Path, command, package"
	}
	page.Form.Text = form.Field(Field{ID: "inl", Name: "q", Label: "Find in the lines", Type: "search", Placeholder: hint})
	if narrow {
		page.Form.Clear = here
		if q.All {
			page.Form.Clear += "?lines=all"
		}
	}
	if log.More && !page.Running {
		page.More = here + "?" + with(r.URL.Query(), "after", itoa(log.Last)).Encode()
	}
	if q.After > 0 && !page.Running {
		page.First = address(here, with(r.URL.Query(), "after", ""))
	}
	if err := s.logBeside(ctx, r, &page, log); err != nil {
		return err
	}
	title := page.Head
	if page.Machine != nil {
		title = name + ", log"
	}
	return s.Render(w, r, http.StatusOK, "log", title, page)
}

// logBeside is what stands at both sides of the lines.
func (s *Server) logBeside(ctx context.Context, r *Request, page *logPage, log core.MachineLog) error {
	p, logs, run := r.Principal, s.opts.Services.Logs, log.Run
	f := core.LogFilter{MachineID: run.Machine.ID}
	if f.MachineID == "" {
		f.Kinds = []core.LogKind{run.Kind}
	}
	last, err := logs.List(ctx, p, f, core.Page{Limit: logRuns})
	if err != nil {
		return err
	}
	list, there := last.Items, false
	for _, x := range list {
		there = there || x.ID == run.ID
	}
	if !there && !page.Running {
		list = append(list, run)
	}
	for _, x := range list {
		if x.Running && x.ID == "" {
			continue
		}
		m := runResult(x)
		y := logRun{Href: runHref(x), Icon: m.Icon, When: day(r.Now, x.StartedAt) + ", " + x.StartedAt.UTC().Format("15:04"), Took: inSeconds(x.TookMS), What: m.Text, Current: x.ID == run.ID && !page.Running}
		if m.Kind == "attend" {
			y.Tone = "u"
		}
		if x.Kind != core.LogSSH && x.Kind != core.LogWeb && x.Kind != core.LogRootfs && f.MachineID != "" {
			y.What = "Access check. " + y.What
		}
		page.Runs = append(page.Runs, y)
	}
	all := url.Values{"group": {"none"}, "days": {itoa(allLogDays)}}
	if f.MachineID != "" {
		all.Set("machine", f.MachineID)
	} else {
		all.Set("kind", string(run.Kind))
	}
	if last.Total > len(last.Items) {
		page.AllRuns = &Segment{Text: "All " + num(last.Total) + " runs", Href: address("/settings/logs", all)}
	}
	if f.MachineID != "" {
		for _, k := range core.LogKinds() {
			if n := last.Kinds[k]; n > 0 {
				page.Kinds = append(page.Kinds, sideItem{Icon: logKindIcons[k], Text: core.LogKindTitle(k), N: n, Href: address("/settings/logs", with(all, "kind", string(k)))})
			}
		}
	}

	if m := page.Machine; m != nil {
		page.Ask = "/machines/" + m.ID + "/why"
	}
	if !page.Running && run.ScanID != "" {
		if i := slices.IndexFunc(log.Lines, func(l core.LogLine) bool { return l.Problem }); i >= 0 {
			line := log.Lines[i]
			same, err := logs.Elsewhere(ctx, p, run.ScanID, run.Position, line.N)
			if err != nil {
				return err
			}
			page.Same = &sameLine{Text: cmp.Or(line.Part, lineAbout(line)), N: same.Machines}
			if same.Query != "" && same.Machines > 0 {
				page.Same.All = "/logs?" + same.Query + "&group=none"
			}
		}
		diff, err := logs.Compare(ctx, p, run.ScanID, run.Position)
		if err != nil {
			return err
		}
		if diff.Before != nil {
			page.Since = day(r.Now, diff.Before.StartedAt)
			for i, c := range diff.Changes {
				if i == 8 {
					page.Changes = append(page.Changes, Line{Text: "and " + num(len(diff.Changes)-i) + " more"})
					break
				}
				icon := map[core.LogChangeKind][2]string{core.LogLost: {"no-read", "u"}, core.LogAgain: {"check", "d"}, core.LogVerdict: {"findings", ""}, core.LogBroken: {"alert", "u"}, core.LogRepair: {"check", "d"}, core.LogSlower: {"clock", ""}, core.LogGone: {"more", ""}, core.LogNew: {"plus", ""}}[c.Kind]
				x := Line{Icon: cmp.Or(icon[0], "list"), Tone: icon[1], Text: c.Text}
				if c.N > 0 {
					x.Href = "#l" + itoa(c.N)
				}
				page.Changes = append(page.Changes, x)
			}
		}
	}

	level := map[core.LogLevel]string{core.LogSteps: "Steps", core.LogNormal: "Normal", core.LogEverything: "Everything"}[run.Level]
	page.About = []Pair{{Name: "Level", Text: cmp.Or(level, "Normal")}}
	if !page.Running {
		kept := Pair{Name: "Kept", Text: "As the last one of its kind"}
		switch {
		case !run.DetailUntil.IsZero() && run.Detail:
			kept.Text = "Until " + longDay(run.DetailUntil)
			if !run.StepsUntil.IsZero() && run.StepsUntil.After(run.DetailUntil) {
				kept.Sub = "The steps until " + longDay(run.StepsUntil)
			}
		case !run.StepsUntil.IsZero():
			kept.Text, kept.Sub = "Until "+longDay(run.StepsUntil), "Only the steps are left"
		}
		page.About = append(page.About, kept)
	}
	if run.ContentVersion > 0 {
		page.About = append(page.About, Pair{Name: "Content", Text: num(int(run.ContentVersion))})
	}
	page.About = append(page.About, Pair{Name: "Engine", Text: core.Visible(run.Engine, 40)}, Pair{Name: "Lines", Text: num(run.Lines)})
	if run.Dropped > 0 {
		page.About = append(page.About, Pair{Name: "Left out", Text: count(run.Dropped, "line", "lines"), Sub: "The log was full", Late: true})
	}
	if page.Facts != "" && p.Roles.Has(core.RoleAdmin) {
		page.FactsFile = page.Facts + "/file"
	}
	return nil
}

// problemsOf counts the lines that somebody should look at: parts that were not
// read, and others.
func problemsOf(lines []core.LogLine) (facts, other int) {
	for _, l := range lines {
		switch {
		case !l.Problem || l.Event == model.TraceVerdict:
		case l.Event == model.TraceFact:
			facts++
		default:
			other++
		}
	}
	return facts, other
}

// lineAbout is what a line without a fact is about.
func lineAbout(l core.LogLine) string {
	switch l.Event {
	case model.TraceHostKey:
		return "The host key"
	case model.TraceLogin, model.TraceHandshake:
		return "The login"
	case model.TraceDial:
		return "The connection"
	case model.TraceVerdict:
		return core.Visible(l.Detection, 60)
	case model.TraceRows:
		return "The version data"
	}
	return cmp.Or(core.StageTitle(l.Stage), "The line")
}

// logLevelSet makes the next scans of a machine write everything down, or ends it.
func (s *Server) logLevelSet(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	hours := number(form.Get("hours"), 0, 24)
	watch, err := s.opts.Services.Logs.Everything(r.Context(), r.Principal, id, hours)
	if err != nil {
		return err
	}
	to := form.Get("back")
	if SafeNext(to) != to || !strings.HasPrefix(to, "/scans/") && !strings.HasPrefix(to, "/machines/") && to != "/settings/log" {
		to = "/machines/" + id
	}
	if hours == 0 {
		return s.Done(w, r, to, Flash{Lead: "The next logs of " + core.Visible(watch.Machine.Name, 100) + " have the usual level again."})
	}
	return s.Done(w, r, to, Flash{Lead: "Every scan of " + core.Visible(watch.Machine.Name, 100) + " writes everything down until " + moment(r.Now, watch.Until) + " UTC.", Text: "That is more steps and never more secrets. Start a scan to see it."})
}

// allLogDays is the period of "all that is kept".
const allLogDays = 400
