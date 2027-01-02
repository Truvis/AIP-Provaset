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

// The log of one run: what a scan did on a machine, in one list. It answers "why did it fail"
// first. A search of a network and an update of the content have a log too, without a machine.
// What a line says to which role is decided by the service: the page shows what it gets and
// reads nothing from another place.

// logPage is the data of areas/scans/log.html.
type logPage struct {
	Back     Segment
	Head     string
	Sub      string
	None     *Empty // the scan has left no log
	Running  bool
	Said     *Result // why the machine was not scanned
	Do       *Segment
	File     string
	Support  string
	Filters  Filters
	Parts    []logPart
	Nothing  string
	Prev     string
	More     string
	Instead  string // "Only the steps are left"
	Settings bool
}

func (p logPage) Place() string {
	if p.Settings {
		return "/settings/logs"
	}
	return "/scans"
}

// logPart are the lines of one part of the scan.
type logPart struct {
	Head  string
	Lines []logLine
}

// logLine is one line. Behind it stand the commands that it took, or the command that
// repairs it.
type logLine struct {
	ID, At, Icon, Class string
	Text, Code          string
	Word, Took          string
	Steps               []logStep
	More, MoreText      string
	Harm, How           string
	Cure                *Command
	Next                *Segment
	Open                bool
}

// Folds reports whether something stands behind the line.
func (l logLine) Folds() bool {
	return len(l.Steps) > 0 || l.Harm != "" || l.How != "" || l.Cure != nil || l.Next != nil || l.More != ""
}

type logStep struct{ Icon, Said, Code, Text string }

// logParts are the four parts of a log, by the stages of a run.
var logParts = map[string]string{model.StageConnect: stepWords[0], model.StageLogin: stepWords[0], model.StageRead: stepWords[1], model.StageAsk: stepWords[1], model.StageDecide: stepWords[2], model.StageStore: stepWords[3]}

// milli is a time of a log: 35 ms, 1.2 s, 2 min.
func milli(ms int64) string {
	switch {
	case ms < 1000:
		return num(int(ms)) + " ms"
	case ms < 10_000:
		return oneDecimal(float64(ms)/1000) + " s"
	}
	return tookWords(time.Duration(ms) * time.Millisecond)
}

// lineLook is the icon of a line, its class and a word for what came out. below is true for
// what stands behind another line: its result decides nothing by itself.
func lineLook(l core.LogLine, below bool) (icon, class, word string) {
	switch l.Event {
	case model.TraceVerdict:
		switch model.Verdict(l.Result) {
		case model.VerdictExposed:
			return "a-yes", "ok", "Applies"
		case model.VerdictAffectedNotExposed:
			return "a-prot", "ok", "Protected or not in use"
		case model.VerdictNotAffected:
			return "check", "ok", "Does not have it"
		case model.VerdictNotApplicable:
			return "more", "ok", "Not there"
		}
		if l.Result == model.TraceFailed || l.Result == model.TraceTimeout {
			return "alert", "no", "Did not run"
		}
		return "a-unk", map[bool]string{true: "no", false: "ok"}[l.Problem && !below], "Not checked"
	case model.TraceRow, model.TracePackage, model.TraceCompare:
		switch l.Result {
		case string(model.ApplicabilityAffected):
			return "c-y", "ok", "has it"
		case string(model.ApplicabilityNotAffected), model.TraceOK:
			return "check", "ok", ""
		}
		return "c-q", "ok", "not decided"
	case model.TraceCondition, model.TraceProbe:
		switch l.Result {
		case model.TraceTrue:
			return "c-y", "ok", "there"
		case model.TraceFalse, model.TraceAbsent:
			return "c-u", "ok", "not there"
		}
		return "c-q", "ok", "not read"
	case model.TraceWarn:
		return "alert", "no", ""
	case model.TraceDropped:
		return "more", "ok", ""
	}
	switch l.Result {
	case model.TraceOK, model.TraceRead, "":
		return "check", "ok", ""
	case model.TraceAbsent:
		return "more", "ok", ""
	case model.TraceUnknown:
		return "no-read", map[bool]string{true: "no", false: "ok"}[l.Problem && !below], ""
	case model.TraceCancelled:
		return "stop", "ok", ""
	}
	return "alert", map[bool]string{true: "ok", false: "no"}[below], ""
}

// logLinesOf puts the lines into their parts. A command stands behind the thing that it read,
// and a row or a condition behind the answer that it led to.
func logLinesOf(now time.Time, log core.MachineLog, here string) []logPart {
	at := map[int]bool{}
	for _, l := range log.Lines {
		at[l.N] = true
	}
	below := map[int][]core.LogLine{}
	for _, l := range log.Lines {
		if l.Under != 0 && at[l.Under] {
			below[l.Under] = append(below[l.Under], l)
		}
	}
	var out []logPart
	for _, l := range log.Lines {
		if l.Under != 0 && at[l.Under] {
			continue
		}
		head := cmp.Or(logParts[l.Stage], "Other")
		if len(out) == 0 || out[len(out)-1].Head != head {
			out = append(out, logPart{Head: head})
		}
		out[len(out)-1].Lines = append(out[len(out)-1].Lines, newLogLine(now, log, l, below[l.N], here))
	}
	return out
}

func newLogLine(now time.Time, log core.MachineLog, l core.LogLine, below []core.LogLine, here string) logLine {
	x := logLine{ID: "l" + itoa(l.N), At: log.Run.StartedAt.Add(time.Duration(l.T) * time.Millisecond).In(now.Location()).Format("15:04:05"), Text: l.Text, Code: l.Code}
	x.Icon, x.Class, x.Word = lineLook(l, false)
	switch {
	case l.MS > 0:
		x.Took = milli(l.MS)
	case l.US > 0:
		x.Took = strconv.FormatFloat(float64(l.US)/1000, 'f', 1, 64) + " ms"
	}
	if l.Problem && l.Event == model.TraceFact && l.Part != "" && l.Why != "" {
		x.Text = l.Part + ": " + core.WhyLabel(l.Why)
		if l.Was == model.TraceRead && l.Since != "" {
			x.Text += ". Could be read until " + core.DayInWords(core.Visible(l.Since, 20))
		}
	}
	if l.Event == model.TraceVerdict && l.Detection != "" {
		x.Text = core.Visible(l.Detection, 60)
		if p := core.Visible(l.Package, 80); p != "" {
			x.Text += ", " + p
		}
		x.Code = verdictReason(l, below)
		if _, was, ok := strings.Cut(l.Text, ". Before it was "); ok && was != "" {
			x.Word += ", another answer than last time"
		}
	}
	for _, y := range below {
		s := logStep{Code: y.Code, Text: y.Text}
		s.Icon, _, s.Said = lineLook(y, true)
		if slices.Contains([]string{model.TraceCommand, model.TraceFile, model.TraceDir, model.TraceStat, model.TraceLink}, y.Event) && y.Code != "" {
			s.Text = lowerFirst(y.Text)
		} else if y.Detection == l.Detection && y.Detection != "" {
			s.Text = sentence(strings.TrimPrefix(y.Text, core.Visible(y.Detection, 60)+": "))
		}
		x.Steps = append(x.Steps, s)
	}
	if len(below) == 0 && l.Commands > 0 && l.Fact != "" && log.Commands {
		x.More, x.MoreText = here+"?"+url.Values{"lines": {"all"}, "part": {l.Fact}}.Encode()+"#"+x.ID, plural(l.Commands, "Show the command", "Show the %s commands")
	}
	if c := l.Cure; c != nil {
		x.Open = true
		x.Harm, x.How = c.Text, c.How
		if len(c.Commands) > 0 {
			var lines []string
			for _, y := range c.Commands {
				lines = append(lines, y.Text)
			}
			command := newCommand(strings.Join(lines, "\n"))
			x.Cure = &command
		}
	}
	return x
}

// verdictReason is what an answer rests on: the comparison that decided, and how many
// conditions nobody could read.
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
		open += btoi(y.Event == model.TraceCondition && y.Result == model.TraceUnknown)
	}
	if open > 0 {
		reason = strings.TrimPrefix(reason+"; "+plural(open, "one condition was not read", "%s conditions were not read"), "; ")
	}
	if reason == core.Visible(l.Package, 100) {
		return "" // the name stands beside it
	}
	return reason
}

// ---------- the page ----------

func (s *Server) logShow(w http.ResponseWriter, r *Request) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	here := "/scans/" + scan + "/machines/" + itoa(n) + "/log"
	q, only, err := logQueryOf(r)
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Scans.Get(r.Context(), r.Principal, scan)
	if err != nil {
		return err
	}
	names, _, err := s.scheduleNames(r.Context(), r)
	if err != nil {
		return err
	}
	name, _ := scanTitle(x, names[x.ScheduleID])
	page := logPage{Back: Segment{Text: name, Href: "/scans/" + scan}}
	log, err := s.opts.Services.Logs.Of(r.Context(), r.Principal, scan, n, q)
	if errors.Is(err, core.ErrNotFound) {
		return s.noLog(w, r, page, x, n)
	}
	if err != nil {
		return err
	}
	return s.logRender(w, r, page, log, q, only, here)
}

// noLog is the place of a log that is not there: an older version of the console has made the
// scan, the time of its log is over, or the scan never came to this machine.
func (s *Server) noLog(w http.ResponseWriter, r *Request, page logPage, scan core.Scan, n int) error {
	targets, err := s.targetsOf(r.Context(), r, scan.ID, scanMachines)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(targets, func(t core.ScanTarget) bool { return t.Position == n })
	if i < 0 {
		return core.NotFoundf("This scan has no such machine.")
	}
	t := targets[i]
	page.Head, page.Sub = "Log of "+core.Visible(t.Machine.Name, 100), whenAt(r.Now, scanBegan(scan))
	page.None = &Empty{Icon: "log", Head: "There is no log any more", Text: "Logs are kept for some weeks.", Actions: []Button{{Href: page.Back.Href, Text: "Open the scan", Icon: "scans"}}}
	switch {
	case !t.State.Ended():
		page.None.Head, page.None.Text = "The scan has not come to this machine yet", ""
	case t.State == core.TargetInterrupted && hasLog(t):
		page.None.Head, page.None.Text = "The scan was cut off while it read this machine", "The console stopped. What was read so far is not kept."
	case t.State == core.TargetCancelled && hasLog(t) && scan.State != core.ScanFailed:
		page.None.Head, page.None.Text = "The scan was stopped while it read this machine", "What was read so far is not kept."
	case t.State != core.TargetCompleted && t.State != core.TargetFailed:
		page.None.Head, page.None.Text = "The scan did not come to this machine", cmp.Or(s.whyNot(t), "It was stopped before")+"."
	}
	return s.Render(w, r, http.StatusOK, "log", page.Head, page)
}

// logOfRun is the log of a search or of an update of the content. That of a machine has its
// place below the scan.
func (s *Server) logOfRun(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	q, only, err := logQueryOf(r)
	if err != nil {
		return err
	}
	log, err := s.opts.Services.Logs.Get(r.Context(), r.Principal, id, q)
	if err != nil {
		return err
	}
	if log.Run.ScanID != "" {
		SeeOther(w, r, address("/scans/"+log.Run.ScanID+"/machines/"+itoa(log.Run.Position)+"/log", r.URL.Query()))
		return nil
	}
	page := logPage{Back: Segment{Text: "Logs", Href: "/settings/logs"}, Settings: true}
	return s.logRender(w, r, page, log, q, only, "/settings/logs/"+id)
}

// logQueryOf reads the address. only is true for the lines that say what went wrong.
func logQueryOf(r *Request) (q core.LogQuery, only bool, err error) {
	v := r.URL.Query()
	only = v.Get("lines") == "problems"
	q, err = LogQueryOf(v)
	q.Detection, q.Part, q.Text = strings.TrimSpace(q.Detection), strings.TrimSpace(q.Part), strings.TrimSpace(q.Text)
	return q, only, err
}

func (s *Server) logRender(w http.ResponseWriter, r *Request, page logPage, log core.MachineLog, q core.LogQuery, only bool, here string) error {
	run := log.Run
	name := core.Visible(run.Name, 100)
	page.Running = log.Running || run.Running
	page.Head = "Log of " + name
	switch run.Kind {
	case core.LogContent:
		page.Head = "Update of the detection content"
	case core.LogDiscovery:
		page.Head = "Search in " + name
	case core.LogAccess:
		page.Head = "Login check of " + name
	}
	page.Sub = whenAt(r.Now, run.StartedAt)
	if page.Running {
		page.Sub += ", runs now"
	} else {
		page.Sub += ", " + milli(max(run.TookMS, 1))
	}
	if log.Download && !page.Running && run.ScanID != "" {
		page.File, page.Support = here+"/file", strings.TrimSuffix(here, "log")+"bundle"
	}
	if !run.Detail && !page.Running && !run.StepsUntil.IsZero() {
		page.Instead = "The commands are not kept any more. The steps are."
	}
	if s.logFailed(r, &page, log); page.Said == nil && !page.Running {
		page.Sub += ", " + logAnswer(run)
	}

	if only {
		keep := map[int]bool{}
		for _, l := range log.Lines {
			keep[l.N] = l.Problem
		}
		log.Lines = slices.DeleteFunc(slices.Clone(log.Lines), func(l core.LogLine) bool { return !keep[l.N] && !keep[l.Under] })
	}
	page.Parts = logLinesOf(r.Now, log, here)

	v := url.Values{}
	for _, name := range []string{"lines", "part", "detection", "q"} {
		if x := r.URL.Query().Get(name); x != "" {
			v.Set(name, x)
		}
	}
	list := listQuery{path: here, q: v}
	f := Filters{Action: here, Clear: here, Find: &Find{Name: "q", Value: q.Text}}
	f.Groups = []FilterGroup{list.group("Lines", "lines", [2]string{"problems", "What went wrong"}, [2]string{"all", "Every line"})}
	if f.Tokens = list.tokens(f.Groups); run.Problems == 0 && !only {
		f.Groups[0].Choices = f.Groups[0].Choices[1:]
	}
	f.N = len(f.Tokens)
	if q.Part != "" {
		text := core.Visible(q.Part, 60)
		if i := slices.IndexFunc(log.Parts, func(x core.LogFact) bool { return x.Key == q.Part }); i >= 0 {
			text = core.Visible(log.Parts[i].Name, 80)
		}
		f.Keep, f.Tokens = append(f.Keep, Hidden{"part", q.Part}), append(f.Tokens, Token{Text: text, Href: list.with("part")})
	}
	if q.Detection != "" {
		f.Keep, f.Tokens = append(f.Keep, Hidden{"detection", q.Detection}), append(f.Tokens, Token{Text: core.Visible(q.Detection, 60), Href: list.with("detection")})
	}
	page.Filters = f
	if len(page.Parts) == 0 && len(v) > 0 {
		page.Nothing = here
	}
	if log.More && !page.Running {
		page.More = here + "?" + with(r.URL.Query(), "after", itoa(log.Last)).Encode()
	}
	if q.After > 0 && !page.Running {
		page.Prev = address(here, with(r.URL.Query(), "after", ""))
	}
	return s.Render(w, r, http.StatusOK, "log", page.Head, page)
}

// logAnswer says in a few words how a run came out.
func logAnswer(x core.RunLog) string {
	switch {
	case x.Result == core.LogCancelled:
		return "stopped"
	case x.Result == core.LogFailed && x.Kind == core.LogContent:
		return "no content came"
	case x.Result == core.LogFailed:
		return lowerFirst(troubleWords(troubleOfCause(x.Cause)))
	case x.Cause == core.CauseDetection:
		return "one check did not run"
	}
	for _, y := range x.Stages {
		if (y.Stage == model.StageRead || y.Stage == model.StageAsk) && y.Problems > 0 {
			return plural(y.Problems, "one thing was not read", "%s things were not read")
		}
	}
	switch {
	case x.Problems > 0:
		return plural(x.Problems, "one problem", "%s problems")
	case x.Kind == core.LogContent, x.Kind == core.LogDiscovery:
		return "done"
	}
	return "everything was read"
}

func troubleOfCause(cause string) core.Trouble {
	return troubleOfTarget(core.ScanTarget{ErrorKind: core.ErrorKind(cause), Error: "x", FinishedAt: time.Unix(1, 0)})
}

// logFailed says above the lines why the machine was not scanned, and leads to the repair.
func (s *Server) logFailed(r *Request, page *logPage, log core.MachineLog) {
	run := log.Run
	if run.Result != core.LogFailed || page.Running {
		return
	}
	_, next := core.LogCauseTitle(run.Cause)
	if run.Kind == core.LogContent {
		page.Said = &Result{Tone: "bad", Icon: "alert", Lead: "No content came", Text: core.Visible(run.What, 300)}
		return
	}
	trouble := troubleOfCause(run.Cause)
	page.Said = &Result{Tone: "bad", Icon: "alert", Lead: troubleWords(trouble), Text: next}
	if run.Machine.ID == "" {
		return
	}
	to, do := wayOut(core.HomeMachine{MachineState: core.MachineState{Machine: run.Machine, Trouble: trouble}})
	if do != "Scan" && s.mayOpen(r.Principal, to) {
		page.Do = &Segment{Text: do + " the login", Href: to}
		if do == "Compare" {
			page.Do.Text = "Compare the host key"
		}
	}
}

// ---------- the file for support ----------

// supportPage is the data of areas/scans/support.html.
type supportPage struct {
	Form   *Form
	Name   string
	Here   string // the address of this page
	Log    string
	Action string
	CVEs   Field
	Facts  Choice
	Real   *Choice
	Files  []supportText
	Size   string
	Never  []string
	Broken bool // a field is wrong, so there is nothing to look at
	More   bool
	// RealNames is set when an admin wants the names as they are.
	RealNames bool
}

type supportText struct {
	Name, Size, Text string
	Open             bool
}

func (supportPage) Place() string { return "/scans" }

func (s *Server) supportShow(w http.ResponseWriter, r *Request) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	ctx, p, logs := r.Context(), r.Principal, s.opts.Services.Logs
	base, q := "/scans/"+scan+"/machines/"+itoa(n)+"/", r.URL.Query()
	ask := BundleQueryOf(q)
	form := NewForm(url.Values{"cve": {strings.Join(ask.CVEs, ", ")}, "facts": {q.Get("facts")}, "real_names": {q.Get("real_names")}})
	form.Name("cve", "cve", "the CVEs")
	log, err := logs.Of(ctx, p, scan, n, core.LogQuery{Limit: 1})
	if err != nil {
		return err
	}
	page := supportPage{Form: form, Name: core.Visible(log.Run.Name, 100), Here: base + "bundle", Log: base + "log", Action: base + "bundle/file"}
	bundle, err := logs.Bundle(ctx, p, scan, n, ask)
	status := http.StatusOK
	switch {
	case err == nil:
	case form.Refuse(err):
		form.Lead = "The file was not made."
		status, page.Broken, bundle = http.StatusUnprocessableEntity, true, core.SupportBundle{}
	default:
		return err
	}
	page.CVEs = form.Field(Field{ID: "cve", Label: "Explain these CVEs", Plain: true, Placeholder: "CVE-2024-6387", Hint: "At most " + num(core.MaxBundleCVEs) + ", with a comma between them"})
	page.Facts = Choice{Name: "facts", Value: "true", On: ask.Facts, Head: "What was read: packages, ports, names of settings"}
	if p.Roles.Has(core.RoleAdmin) {
		page.Real = &Choice{Name: "real_names", Value: "true", On: ask.RealNames, Head: "Real names and addresses"}
	}
	page.RealNames = ask.RealNames && page.Real != nil
	page.More = ask.Facts || ask.RealNames || len(ask.CVEs) > 0 || page.Broken
	for _, f := range bundle.Files {
		page.Files = append(page.Files, supportText{Name: f.Name, Size: fileSize(int64(f.Bytes)), Text: visibleLines(f.Text), Open: strings.HasPrefix(f.Name, "log")})
	}
	page.Size = fileSize(int64(bundle.Bytes))
	for _, x := range bundle.Never {
		page.Never = append(page.Never, sentence(x))
	}
	return s.Render(w, r, status, "support", "Save for support", page)
}

// visibleLines shows a text of several lines. What a machine has put into it to hide something
// from the reader is written out. The file itself has it as it is.
func visibleLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = core.Visible(l, 0)
	}
	return strings.Join(lines, "\n")
}

// factsMoved leads from what a scan had read to the software of the machine today, and to the
// log when the machine is gone.
func (s *Server) factsMoved(r *Request) (string, error) {
	scan, n, err := r.place()
	if err != nil {
		return "", err
	}
	id, err := s.machineAt(r.Context(), r, scan, n)
	if err != nil || id == "" {
		return "/scans/" + scan + "/machines/" + itoa(n) + "/log", err
	}
	return "/machines/" + id + "/software", nil
}

func (s *Server) machineAt(ctx context.Context, r *Request, scan string, n int) (string, error) {
	targets, err := s.targetsOf(ctx, r, scan, scanMachines)
	if err != nil {
		return "", err
	}
	for _, t := range targets {
		if t.Position == n {
			return t.Machine.ID, nil
		}
	}
	return "", core.NotFoundf("This scan has no such machine.")
}
