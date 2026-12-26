// Package runlog keeps the log of a run in memory while it goes on, and makes the
// record that is stored when it has ended (docs/CONSOLE_NEXT.md N8). The engine, the
// search of networks and the look for content use it, and so does the live view.
package runlog

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Recorder takes the lines of one run. The steps have a place of their own, so that
// a machine with ten thousand files cannot push out the line that says why it was
// not read.
//
// It is written by the goroutine of the run and read by whoever looks at the live
// view. A run that was left behind can still write: nothing is taken any more once
// the log was handed over.
type Recorder struct {
	mu    sync.Mutex
	about core.RunLog
	start time.Time

	steps, more, extra []model.TraceEvent
	n                  int // the number of the last line
	bytes, stepBytes   int
	full               bool // a line did not fit, and only steps come in any more
	lost               int  // lines that did not fit
	closed             bool
	facts              []byte
	trace              *model.Tracer
}

// New begins a log. about has what is known before the first line: the kind, the
// scan, the machine, the level and the time of the start.
func New(about core.RunLog) *Recorder {
	if about.ID == "" {
		about.ID = core.NewID()
	}
	if about.Level == "" {
		about.Level = core.LogNormal
	}
	if about.Name == "" {
		about.Name = about.Machine.Name
	}
	r := &Recorder{about: about, start: time.Now()}
	r.trace = model.NewTracer(about.Level.Trace(), r.write)
	return r
}

// Tracer is what the scanner writes into. Nil for no recorder.
func (r *Recorder) Tracer() *model.Tracer {
	if r == nil {
		return nil
	}
	return r.trace
}

func (r *Recorder) write(level model.TraceLevel, begin time.Time, e model.TraceEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	e.T = max(begin.Sub(r.start).Milliseconds(), 0)
	r.n++
	e.N = r.n
	if level <= model.TraceSteps {
		if len(r.steps) >= core.MaxLogSteps {
			r.lost++
			return
		}
		// The steps are kept for more than a year. When a machine has made them long,
		// the later ones say what happened and why, and not every name.
		if r.stepBytes+sizeOf(&e) > core.MaxLogStepBytes {
			e.Msg, e.Missing, e.NotCompared, e.Asked = "", nil, nil, e.Asked[:min(len(e.Asked), 3)]
		}
		r.stepBytes += sizeOf(&e)
		r.steps = append(r.steps, e)
		return
	}
	size := sizeOf(&e)
	if r.full || len(r.more)+len(r.extra) >= core.MaxLogLines || r.bytes+size > core.MaxLogBytes {
		r.lost, r.full = r.lost+1, true
		r.trace.Full()
		return
	}
	r.bytes += size
	if level <= model.TraceNormal {
		r.more = append(r.more, e)
	} else {
		r.extra = append(r.extra, e)
	}
}

// sizeOf is about how many bytes a line has. It does not have to be exact, and
// writing the JSON of each line only to count it would double the cost of a log.
func sizeOf(e *model.TraceEvent) int {
	n := 90 + len(e.Msg) + len(e.Fact) + len(e.Path) + len(e.Addr) + len(e.Detection) + len(e.Row) + len(e.Package) + len(e.Have) + len(e.Fixed) + len(e.From) + len(e.ID) + len(e.Server) + len(e.Fingerprint)
	for _, list := range [][]string{e.Argv, e.Missing, e.Asked, e.Reads, e.NotCompared, e.Headers} {
		for _, s := range list {
			n += len(s) + 3
		}
	}
	return n
}

// Step writes a line of the console itself.
func (r *Recorder) Step(begin time.Time, e model.TraceEvent) {
	r.Tracer().Add(model.TraceSteps, begin, e)
}

// Warned is a line that the scanner says to whoever runs it.
func (r *Recorder) Warned(text string) {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n") // a stack follows an internal error
	r.Step(time.Now(), model.TraceEvent{Event: model.TraceWarn, Result: model.TraceOK, Msg: strings.TrimPrefix(line, "warning: ")})
}

// KeepFacts remembers what was read: see FactsDocument.
func (r *Recorder) KeepFacts(f *model.Facts) {
	if r == nil {
		return
	}
	data, err := FactsDocument(f)
	if len(data) > core.MaxFactsBytes {
		// A machine decides how many packages and settings it has. Without this document
		// the question "why not" has no answer, and the log says why.
		r.Step(time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceWarn, Result: model.TraceFailed, Why: model.WhyTooLarge,
			Msg: fmt.Sprintf("what was read is larger than %d MB and is not kept, so nobody can say later why this machine does not have a flaw", core.MaxFactsBytes>>20)})
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil && !r.closed {
		r.facts = data
	}
}

// FactsDocument is the stored form of the facts of a scan: without the name of the
// machine and without the time, so that two that are the same are stored once. The
// reasons of what could not be read lose what a program has said.
func FactsDocument(f *model.Facts) ([]byte, error) {
	if f == nil {
		return nil, nil
	}
	doc := *f
	doc.Target = nil
	if f.OS != nil { // no detection reads the name for people
		os := *f.OS
		os.PrettyName = model.TraceText(os.PrettyName, 100)
		doc.OS = &os
	}
	plain := func(list []model.UnknownFact) []model.UnknownFact {
		out := slices.Clone(list)
		for i := range out {
			out[i].Reason = model.TraceText(model.WithoutQuotes(out[i].Reason), 300)
		}
		return out
	}
	doc.Unknown = plain(f.Unknown)
	doc.Instances = maps.Clone(f.Instances)
	for name, list := range doc.Instances {
		list = slices.Clone(list)
		for i := range list {
			list[i].Unknown = plain(list[i].Unknown)
		}
		doc.Instances[name] = list
	}
	return json.Marshal(&doc)
}

// Live is the log as it is now, with the lines after a number.
func (r *Recorder) Live(after int) *core.LiveLog {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	whole := slices.Concat(r.steps, r.more, r.extra)
	l := &core.LiveLog{Run: r.about, Last: r.n}
	r.mu.Unlock()
	slices.SortFunc(whole, func(a, b model.TraceEvent) int { return a.N - b.N })
	l.Run.Running, l.Run.TookMS = true, max(time.Since(r.start).Milliseconds(), 0)
	l.Run.Stages, l.Run.Lines = StagesOf(l.Run.Kind, whole, true), len(whole)
	for i := range whole {
		if whole[i].Problem() {
			l.Run.Problems++
		}
		if whole[i].N > after {
			l.Lines = append(l.Lines, whole[i])
		}
	}
	return l
}

// Change is a verdict that is another one than after the last good scan.
type Change struct{ ID, Was, Now string }

// End is what is known about a run besides its lines when it has ended.
type End struct {
	Result core.LogResult // "" when it ended well: the lines then say more
	Cause  string
	Error  string // why it failed, for a run whose lines do not say it
	// Lost are facts that were read before, until Until.
	Lost  []string
	Until time.Time
	// Changes are the verdicts that changed, the most important first. Numbers is the
	// line about the storing.
	Changes []Change
	Stored  *model.TraceEvent
	// Needed are for an access check the facts that a scan would ask for. Nil for a
	// scan.
	Needed []string
}

// MaxChanges is how many verdicts of the version data that changed have a line.
// New content can change thousands at once, and the last line has the number.
const MaxChanges = 50

// Record closes the log and makes what is stored. It can be called again when the
// transaction has to be repeated, and then gives the same lines.
func (r *Recorder) Record(end End) core.RunLogRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.about.TookMS = max(time.Since(r.start).Milliseconds(), 0)
	}
	out := core.RunLogRecord{RunLog: r.about, Steps: slices.Clone(r.steps), More: slices.Clone(r.more), Extra: r.extra, FactsJSON: r.facts}
	out.Result, out.Cause, out.Dropped = end.Result, end.Cause, r.lost
	for i := range out.Steps {
		e := &out.Steps[i]
		if e.Event != model.TraceFact {
			continue
		}
		if e.Result == model.TraceUnknown && slices.ContainsFunc(e.Missing, func(m string) bool { return slices.Contains(end.Lost, m) }) {
			if e.Was = model.TraceRead; !end.Until.IsZero() {
				e.Since = end.Until.UTC().Format(time.DateOnly)
			}
		}
		if end.Needed != nil {
			e.Idle = !slices.ContainsFunc(end.Needed, func(name string) bool { return name == e.Fact || strings.HasPrefix(e.Fact, name+".") })
		}
	}
	// A verdict that has changed belongs to the steps, also when its line was written
	// for a higher level.
	left := slices.Clone(end.Changes)
	for i := 0; i < len(out.More) && len(left) > 0; i++ {
		e := out.More[i]
		at := slices.IndexFunc(left, func(c Change) bool { return c.ID == e.Detection })
		if e.Event != model.TraceVerdict || at < 0 {
			continue
		}
		e.Was = model.TraceText(left[at].Was, 60)
		left = slices.Delete(left, at, at+1)
		place, _ := slices.BinarySearchFunc(out.Steps, e.N, func(s model.TraceEvent, n int) int { return s.N - n })
		out.Steps, out.More = slices.Insert(out.Steps, place, e), slices.Delete(out.More, i, i+1)
		i--
	}
	n := r.n
	add := func(e model.TraceEvent) {
		n++
		e.N, e.T = n, max(out.TookMS-e.MS, 0)
		out.Steps = append(out.Steps, e)
	}
	for _, c := range left[:min(len(left), MaxChanges)] {
		add(model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: model.TraceText(c.ID, 60), Result: model.TraceText(c.Now, 60), Was: model.TraceText(c.Was, 60)})
	}
	if out.Result == core.LogFailed && !slices.ContainsFunc(out.Steps, func(e model.TraceEvent) bool { return e.Problem() }) {
		// The console itself said no, or something broke between two lines.
		stage := model.StageConnect
		if len(out.Steps) > 0 && out.Steps[len(out.Steps)-1].Stage != "" {
			stage = out.Steps[len(out.Steps)-1].Stage
		}
		add(model.TraceEvent{Stage: stage, Event: model.TraceWarn, Result: model.TraceFailed, Why: model.CauseOf(end.Error), Msg: model.TraceText(model.WithoutQuotes(end.Error), 300)})
	}
	if out.Dropped > 0 {
		add(model.TraceEvent{Event: model.TraceDropped, Result: model.TraceOK, Lines: out.Dropped})
	}
	if end.Stored != nil {
		add(*end.Stored)
	}
	Summarise(&out)
	return out
}

// maxFound bounds the rows of the lines to look at.
const maxFound = 500

// Summarise fills in what a list of logs shows from the lines: the stages, the
// numbers, and the sentence that says what happened.
func Summarise(r *core.RunLogRecord) {
	lines := slices.Concat(r.Steps, r.More, r.Extra)
	r.Lines = len(lines)
	r.Stages = StagesOf(r.Kind, lines, false)
	r.Problems, r.Unclear, r.Found = 0, 0, nil
	var worst *model.TraceEvent
	lost := false
	for i := range r.Steps {
		e := &r.Steps[i]
		same := core.SameLine(e)
		if same == "" {
			continue
		}
		r.Problems++
		if readLess := e.Event == model.TraceFact && e.Was == model.TraceRead; worst == nil || readLess && !lost {
			worst, lost = e, lost || readLess
		}
		who := e.Asked
		if e.Detection != "" {
			who = []string{e.Detection}
		}
		if len(who) == 0 {
			who = []string{""}
		}
		for _, id := range who {
			r.Found = append(r.Found, core.LogProblem{N: e.N, Detection: id, Same: same, Failed: e.Event == model.TraceVerdict})
		}
	}
	for i := range lines {
		if e := &lines[i]; e.Event == model.TraceVerdict && Unclear(e.Result) {
			r.Unclear++
			r.Found = append(r.Found, core.LogProblem{N: e.N, Detection: e.Detection, Unclear: true})
		}
	}
	r.Found = r.Found[:min(len(r.Found), maxFound)]
	if r.Result == "" {
		if r.Result = core.LogRead; r.Problems > 0 {
			r.Result = core.LogPart
		}
	}
	if r.Result == core.LogPart && r.Cause == "" {
		switch {
		case lost:
			r.Cause = core.CauseReadLess
		case worst != nil && worst.Event == model.TraceVerdict:
			r.Cause = core.CauseDetection
		default:
			r.Cause = core.CauseNotRead
		}
	}
	if r.What != "" {
		return
	}
	switch {
	case worst != nil:
		// Every role reads this sentence, and the name of a stored key is for operators.
		plain := *worst
		plain.Key = ""
		if r.What, _ = core.LogText(&plain); r.Problems > 1 {
			r.What += ". " + core.Plural(r.Problems-1, "more line needs", "more lines need") + " a look"
		}
	case r.Result == core.LogCancelled:
		r.What = "Ended before it was done"
	default:
		r.What = "Everything was read"
	}
}

// Unclear reports whether a verdict leaves open what is true.
func Unclear(verdict string) bool {
	return verdict == string(model.VerdictAffectedExposureUnknown) || verdict == string(model.VerdictVersionUnknown)
}

// stagesOf are the stages that a run of a kind has.
func stagesOf(kind core.LogKind) []string {
	switch kind {
	case core.LogWeb:
		return []string{model.StageConnect, model.StageAsk, model.StageDecide, model.StageStore}
	case core.LogRootfs:
		return []string{model.StageRead, model.StageDecide, model.StageStore}
	case core.LogAccess:
		return []string{model.StageConnect, model.StageLogin, model.StageRead, model.StageStore}
	case core.LogDiscovery:
		return []string{model.StageConnect}
	case core.LogContent:
		return []string{model.StageRead, model.StageStore}
	}
	return []string{model.StageConnect, model.StageLogin, model.StageRead, model.StageDecide, model.StageStore}
}

// StagesOf puts the lines of a run together by its stages. running marks the one
// that goes on.
func StagesOf(kind core.LogKind, lines []model.TraceEvent, running bool) []core.LogStage {
	names := stagesOf(kind)
	out := make([]core.LogStage, len(names))
	last := -1
	for i, name := range names {
		s := &out[i]
		s.Stage, s.Title, s.State = name, core.StageTitle(name), core.StageNone
		from, to, any, open := int64(0), int64(0), false, false
		for j := range lines {
			e := &lines[j]
			if e.Stage != name {
				continue
			}
			if !any || e.T < from {
				from = e.T
			}
			to, any = max(to, e.T+e.MS), true
			if e.Problem() {
				s.Problems++
			}
			switch e.Event {
			case model.TraceFact:
				s.Parts++
			case model.TraceChecks:
				s.Parts = e.Count
			case model.TraceVerdict:
				open = open || Unclear(e.Result)
			}
		}
		if !any {
			continue
		}
		last = i
		s.MS = to - from
		switch {
		case s.Problems > 0:
			s.State = core.StageProblem
		case open:
			s.State = core.StageUnknown
		default:
			s.State = core.StageOK
		}
	}
	if !running {
		return out
	}
	// The machine works on the stage of the last line. Connecting and logging in are
	// over with the line that says so.
	at := max(last, 0)
	done := func(event string) bool {
		return slices.ContainsFunc(lines, func(e model.TraceEvent) bool { return e.Event == event && !e.Problem() })
	}
	if at+1 < len(out) && (names[at] == model.StageConnect && done(model.TraceHostKey) || names[at] == model.StageLogin && done(model.TraceLogin)) {
		at++
	}
	out[at].State = core.StageNow
	return out
}
