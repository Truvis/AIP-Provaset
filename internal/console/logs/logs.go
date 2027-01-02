// Package logs shows what a scan did on a machine, and explains why a machine does
// not have a CVE. It implements core.Logs (docs/CONSOLE_NEXT.md N8,
// docs/research/audiences.md section 3).
//
// What a role may see follows design/PAGES.md section 5: everybody gets the stages,
// the problems in words and the ten answers. An operator and an admin get the
// commands and the paths too, a reviewer what the detections decided. The lines are
// cut down here, before a sentence is made of them, so that no page and no answer of
// the API can show more than the role allows.
package logs

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// Actions in the audit log.
const (
	ActionLogDownload   core.Action = "log.download"
	ActionFactsDownload core.Action = "log.download_facts"
	ActionBundle        core.Action = "log.support_bundle"
	ActionLogLevel      core.Action = "log.set_level"
	ActionEverything    core.Action = "log.everything"
)

// Sets gives the content that a scan has used.
type Sets interface {
	// SetOf returns the content of a version, or the active one when that is gone, with
	// the version that it has. Version 0 asks for the active one. The set is nil when
	// there is none at all.
	SetOf(ctx context.Context, version int64) (*content.Set, int64, error)
}

// Options are the parts of the service.
type Options struct {
	Store  core.Store
	Engine core.Engine // knows the logs of what runs now. Nil without one
	Sets   Sets
	// Lines are the last lines of the console itself. Nil shows none.
	Lines *Ring
	// Steps is how long a log is kept: retention.scan_report_days.
	Steps time.Duration
	Now   func() time.Time
}

// Service implements core.Logs.
type Service struct {
	core.UnimplementedLogs
	opts Options
	now  func() time.Time

	mu         sync.Mutex
	explainers map[explainerKey]*scan.Explainer
	answers    map[string]*answers // of WhyAll, by id
	// places bounds how many facts documents are in memory and looked at at once, for
	// all people together: a scan shares the processors with these pages, and the
	// document of a large machine has several megabytes.
	places chan struct{}
}

var _ core.Logs = (*Service)(nil)

// New makes the service.
func New(opts Options) *Service {
	s := &Service{opts: opts, now: opts.Now, explainers: map[explainerKey]*scan.Explainer{}, answers: map[string]*answers{}, places: make(chan struct{}, max(runtime.GOMAXPROCS(0)/2, 1))}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// rights is what a role may see of a log.
type rights struct {
	commands bool // commands, paths, addresses, and what the scanner says
	decided  bool // rows and conditions of detections
	searches bool // logs of searches of networks
	admin    bool
}

func rightsOf(p core.Principal) rights {
	op := p.Roles.Has(core.RoleOperator)
	return rights{commands: op, decided: op || p.Roles.Has(core.RoleReviewer), searches: op, admin: p.Roles.Has(core.RoleAdmin)}
}

// read runs queries for a person who waits.
func read[T any](ctx context.Context, s *Service, f func(ctx context.Context, r core.Reader) (T, error)) (out T, err error) {
	limited, cancel := context.WithTimeout(ctx, core.QueryTimeout)
	defer cancel()
	err = s.opts.Store.View(limited, func(r core.Reader) (err error) { out, err = f(limited, r); return err })
	if err != nil && ctx.Err() == nil && errors.Is(limited.Err(), context.DeadlineExceeded) {
		var none T
		return none, &core.Error{Code: core.CodeUnavailable, Message: "This took longer than 10 seconds and was stopped. Choose fewer logs, for example those of one day.", Err: err}
	}
	return out, err
}

func notFound(what string) error {
	return core.NotFoundf("This %s does not exist, or no longer.", what)
}

// ---------- the list ----------

// limit keeps logs that a role may not see out of a filter. empty is true when
// nothing is left.
func limit(f *core.LogFilter, may rights) (empty bool) {
	if may.searches {
		return false
	}
	if len(f.Kinds) == 0 {
		f.Kinds = slices.DeleteFunc(core.LogKinds(), func(k core.LogKind) bool { return k == core.LogDiscovery })
		return false
	}
	f.Kinds = slices.DeleteFunc(slices.Clone(f.Kinds), func(k core.LogKind) bool { return k == core.LogDiscovery })
	return len(f.Kinds) == 0
}

// maxOpened is how many logs one search opens. The page then says that it goes on.
const maxOpened = 800

func (s *Service) List(ctx context.Context, p core.Principal, f core.LogFilter, page core.Page) (core.LogPage, error) {
	out := core.LogPage{List: core.List[core.RunLog]{Items: []core.RunLog{}}, Kinds: map[core.LogKind]int{}, Results: map[core.LogResult]int{}, Causes: map[string]int{}, Detections: []core.LogDetection{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	may := rightsOf(p)
	if limit(&f, may) {
		return out, nil
	}
	return read(ctx, s, func(ctx context.Context, r core.Reader) (core.LogPage, error) {
		var err error
		// Who may not see a path must not learn one by looking for it, so the search of
		// everybody else is one for names.
		if f.Query != "" && may.commands {
			out.List, out.Searched, err = r.RunLogsWith(ctx, f, page, maxOpened)
		} else {
			out.List, err = r.RunLogs(ctx, f, page)
		}
		if err != nil {
			return out, err
		}
		for i := range out.Items {
			s.shown(&out.Items[i])
		}
		// The numbers count the names alone: opening every log for them takes too long.
		plain := f
		if may.commands {
			plain.Query = ""
		}
		// Each number is counted without the filter of its own field, so that another
		// value can be chosen.
		facets, err := r.LogFacets(ctx, plain)
		if err != nil {
			return out, err
		}
		for _, n := range facets {
			kind := len(plain.Kinds) == 0 || slices.Contains(plain.Kinds, n.Kind)
			result := len(plain.Results) == 0 || slices.Contains(plain.Results, n.Result)
			cause := len(plain.Causes) == 0 || slices.Contains(plain.Causes, n.Cause)
			if kind && result && cause {
				out.Total += n.Runs
				out.Problems += n.Problems
			}
			if result && cause && (may.commands || n.Kind != core.LogDiscovery) {
				out.Kinds[n.Kind] += n.Runs
			}
			if kind && cause {
				out.Results[n.Result] += n.Runs
			}
			if kind && result && n.Cause != "" {
				out.Causes[n.Cause] += n.Runs
			}
		}
		g := plain
		g.Detection = ""
		list, err := r.LogNumbers(ctx, g, "detection", 10)
		for _, n := range list {
			out.Detections = append(out.Detections, core.LogDetection{ID: n.Key, Title: s.titleOf(ctx, n.Key), Runs: n.Runs})
		}
		return out, err
	})
}

func (s *Service) Runs(ctx context.Context, p core.Principal, f core.LogFilter, page core.Page) (core.List[core.RunLog], error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.RunLog]{}, err
	}
	may := rightsOf(p)
	if limit(&f, may) {
		return core.List[core.RunLog]{Items: []core.RunLog{}}, nil
	}
	return read(ctx, s, func(ctx context.Context, r core.Reader) (out core.List[core.RunLog], err error) {
		if f.Query != "" && may.commands {
			out, _, err = r.RunLogsWith(ctx, f, page, maxOpened)
		} else {
			out, err = r.RunLogs(ctx, f, page)
		}
		for i := range out.Items {
			s.shown(&out.Items[i])
		}
		return out, err
	})
}

// shown fills in what follows from the time.
func (s *Service) shown(r *core.RunLog) {
	if !r.Running && !r.Stays && s.opts.Steps > 0 {
		r.StepsUntil = r.StartedAt.Add(s.opts.Steps)
		if r.Machine.ID == "" {
			r.StepsUntil = r.StartedAt.Add(core.KeepLogDetail)
		}
	}
}

// titleOf is the title of a detection in the content that is in use.
func (s *Service) titleOf(ctx context.Context, id string) string {
	set, _, err := s.opts.Sets.SetOf(ctx, 0)
	if err != nil || set == nil {
		return ""
	}
	for _, d := range set.Detections {
		if d.ID == id {
			return core.Visible(d.Title, 200)
		}
	}
	if m, ok := set.Rows.Meta(id); ok {
		return core.Visible(m.Title, 200)
	}
	return ""
}

func (s *Service) Groups(ctx context.Context, p core.Principal, f core.LogFilter, by core.LogGroupBy) (core.LogGroups, error) {
	out := core.LogGroups{By: cmp.Or(by, core.LogsByKind), Groups: []core.LogGroup{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	if !slices.Contains(core.LogGroupBys(), out.By) {
		return out, core.Invalidf("group", "Logs are grouped by kind, scan, detection, cause or machine.")
	}
	may := rightsOf(p)
	if limit(&f, may) {
		return out, nil
	}
	return read(ctx, s, func(ctx context.Context, r core.Reader) (core.LogGroups, error) {
		all, err := r.LogNumbers(ctx, f, "", 1)
		if err != nil {
			return out, err
		}
		for _, n := range all {
			out.Total, out.Problems = n.Runs, n.Problems
		}
		const groups, first = 50, 4
		list, err := r.LogNumbers(ctx, f, string(out.By), groups)
		if err != nil {
			return out, err
		}
		var scans []core.LogScans
		if out.By == core.LogsByKind {
			if scans, err = r.LogScans(ctx, f); err != nil {
				return out, err
			}
		}
		for _, n := range list {
			g := core.LogGroup{Key: n.Key, Runs: n.Runs, Problems: n.Problems, SlowestMS: n.SlowestMS, First: []core.RunLog{}}
			one := f
			switch out.By {
			case core.LogsByKind:
				one.Kinds, g.Title = []core.LogKind{core.LogKind(n.Key)}, core.LogKindTitle(core.LogKind(n.Key))
				for _, x := range scans {
					if string(x.Kind) == n.Key {
						g.Scans = append(g.Scans, x)
					}
				}
			case core.LogsByScan:
				if n.Key == "" {
					continue // searches and content
				}
				one.ScanID = n.Key
				scan, err := r.Scan(ctx, n.Key)
				if err != nil {
					return out, err
				}
				origin, err := r.ScanOrigin(ctx, n.Key)
				if err != nil {
					return out, err
				}
				g.Title, g.Scan = core.NameOfScan(scan, origin.Schedule), &core.LogScan{ID: scan.ID, At: cmp.Or(scan.StartedAt, scan.CreatedAt), By: scan.RequestedBy}
			case core.LogsByDetection:
				one.Detection, g.Title = n.Key, cmp.Or(s.titleOf(ctx, n.Key), n.Key)
			case core.LogsByCause:
				if n.Key == "" {
					continue // nothing is wrong with these
				}
				one.Causes = []string{n.Key}
				g.Title, g.Next = core.LogCauseTitle(n.Key)
			case core.LogsByMachine:
				if n.Key == "" {
					continue // searches and content
				}
				one.MachineID, g.Title = n.Key, n.Name
			}
			g.Query = core.EncodeLogFilter(one).Encode()
			if n.Problems > 0 {
				one.Problems = true
			}
			// What was not read at all comes before what has a line to look at.
			parts := [][]core.LogResult{f.Results}
			if n.Problems > 0 && len(f.Results) == 0 && out.By != core.LogsByDetection {
				parts = [][]core.LogResult{{core.LogFailed}, slices.DeleteFunc(core.LogResults(), func(x core.LogResult) bool { return x == core.LogFailed })}
			}
			for _, part := range parts {
				if len(g.First) == first {
					break
				}
				one.Results = part
				runs, err := r.RunLogs(ctx, one, core.Page{Limit: first - len(g.First)})
				if err != nil {
					return out, err
				}
				for i := range runs.Items {
					s.shown(&runs.Items[i])
				}
				g.First = append(g.First, runs.Items...)
			}
			out.Groups = append(out.Groups, g)
		}
		return out, nil
	})
}

// ---------- one log ----------

// whole is a log with its lines, as it is stored or as it grows.
type whole struct {
	run     core.RunLog
	lines   []model.TraceEvent
	machine core.Machine
	until   time.Time // LogEverything
}

// find reads the log of a machine in a scan. A run that goes on has it in memory.
func (s *Service) find(ctx context.Context, scanID string, position int) (whole, error) {
	if !core.ValidID(scanID) || position < 0 {
		return whole{}, notFound("log")
	}
	if s.opts.Engine != nil {
		live, err := s.opts.Engine.Log(ctx, scanID, position, 0)
		if err != nil && !errors.Is(err, core.ErrNotImplemented) {
			return whole{}, err
		}
		if err == nil && live != nil {
			w := whole{run: live.Run, lines: live.Lines}
			return w, s.around(ctx, &w)
		}
	}
	return s.stored(ctx, func(ctx context.Context, r core.Reader) (core.RunLog, error) {
		return r.RunLogOf(ctx, scanID, position)
	})
}

func (s *Service) stored(ctx context.Context, f func(ctx context.Context, r core.Reader) (core.RunLog, error)) (whole, error) {
	w, err := read(ctx, s, func(ctx context.Context, r core.Reader) (w whole, err error) {
		if w.run, err = f(ctx, r); err != nil {
			return w, err
		}
		w.lines, err = r.RunLogLines(ctx, w.run.ID, core.LogEverything)
		return w, err
	})
	if err != nil {
		return w, err
	}
	s.shown(&w.run)
	return w, s.around(ctx, &w)
}

// around reads the machine as it is now.
func (s *Service) around(ctx context.Context, w *whole) error {
	if w.run.Machine.ID == "" {
		return nil
	}
	_, err := read(ctx, s, func(ctx context.Context, r core.Reader) (bool, error) {
		m, err := r.Machine(ctx, w.run.Machine.ID)
		if errors.Is(err, core.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		w.machine = m
		watches, err := r.LogWatches(ctx, s.now())
		for _, x := range watches {
			if x.Machine.ID == m.ID {
				w.until = x.Until
			}
		}
		return true, err
	})
	return err
}

func (s *Service) Of(ctx context.Context, p core.Principal, scanID string, position int, q core.LogQuery) (core.MachineLog, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.MachineLog{}, err
	}
	w, err := s.find(ctx, scanID, position)
	if err != nil {
		return core.MachineLog{}, err
	}
	return s.view(w, q, rightsOf(p)), nil
}

func (s *Service) Get(ctx context.Context, p core.Principal, id string, q core.LogQuery) (core.MachineLog, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.MachineLog{}, err
	}
	if !core.ValidID(id) {
		return core.MachineLog{}, notFound("log")
	}
	w, err := s.stored(ctx, func(ctx context.Context, r core.Reader) (core.RunLog, error) { return r.RunLog(ctx, id) })
	if err != nil {
		return core.MachineLog{}, err
	}
	may := rightsOf(p)
	if w.run.Kind == core.LogDiscovery && !may.searches {
		return core.MachineLog{}, &core.Error{Code: core.CodeForbidden, Message: "Your account does not have the role for this. It needs operator."}
	}
	return s.view(w, q, may), nil
}

// isStep reports whether a line belongs to the level "steps", which every role may
// read.
func isStep(e *model.TraceEvent) bool {
	switch e.Event {
	case model.TraceDial, model.TraceHostKey, model.TraceLogin, model.TraceFact, model.TraceVerdict, model.TraceChecks, model.TraceRows, model.TraceWarn, model.TraceDropped, model.TraceStored, model.TraceContent, model.TraceHost:
		return true
	}
	return false
}

// decides reports whether a line says how a detection decided.
func decides(e *model.TraceEvent) bool {
	switch e.Event {
	case model.TraceRow, model.TraceCompare, model.TraceCondition, model.TracePackage, model.TraceProbe:
		return true
	}
	return false
}

// allowed cuts a line down to what a role may see. ok is false for a line that it
// may not see at all.
func (may rights) allowed(e model.TraceEvent) (_ model.TraceEvent, ok bool) {
	if may.commands {
		return e, true
	}
	if decides(&e) {
		if !may.decided {
			return e, false
		}
		// What a condition has read can be a file, and the words of the line name it.
		e.Msg, e.Path, e.Argv = "", "", nil
		e.Reads, e.Missing = hiddenOf(e.Reads), hiddenOf(e.Missing)
		return e, true
	}
	if !isStep(&e) {
		return e, false
	}
	out := model.TraceEvent{N: e.N, T: e.T, Stage: e.Stage, Event: e.Event, Result: e.Result, Why: e.Why, MS: e.MS, US: e.US, Count: e.Count, Commands: e.Commands, Rest: e.Rest, Asked: e.Asked, AskedN: e.AskedN, Idle: e.Idle, Was: e.Was, Since: e.Since,
		Detection: e.Detection, Basis: e.Basis, Failed: e.Failed, NoProbe: e.NoProbe, Packages: e.Packages, Compared: e.Compared, Affected: e.Affected, Undetermined: e.Undetermined, NotAffected: e.NotAffected, NoRow: e.NoRow,
		Opened: e.Opened, Closed: e.Closed, Changed: e.Changed, Lines: e.Lines}
	// The name of a fact can be a path. The words for it are made before it goes.
	out.Fact = e.Fact
	return out, true
}

// hidden takes a path out of the name of a fact once its words were made.
func hidden(fact string) string {
	if head, _, found := strings.Cut(fact, "."); found && strings.ContainsAny(fact, `/\`) {
		return head
	}
	return fact
}

// hiddenOf does so for several names, each once. The log keeps its own.
func hiddenOf(facts []string) []string {
	var out []string
	for _, f := range facts {
		if f = hidden(f); !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// view chooses the lines of a log and writes them for people.
func (s *Service) view(w whole, q core.LogQuery, may rights) core.MachineLog {
	out := core.MachineLog{Run: w.run, Lines: []core.LogLine{}, Running: w.run.Running, Parts: []core.LogFact{}, Detections: []string{}, Commands: may.commands, Download: may.commands && !w.run.Running, Everything: w.until}
	out.Answer = answerOf(w.run)

	// Which line does a command or a condition belong to? The line of the fact and
	// that of the verdict come after them.
	under := map[int]int{}
	open := map[string][]int{}
	important := map[int]bool{}
	for i := range w.lines {
		e := &w.lines[i]
		out.Last = max(out.Last, e.N)
		switch {
		case e.Event == model.TraceFact:
			for _, n := range open["f "+e.Fact] {
				under[n] = e.N
			}
			delete(open, "f "+e.Fact)
		case e.Event == model.TraceVerdict:
			for _, n := range open["d "+e.Detection] {
				under[n] = e.N
			}
			delete(open, "d "+e.Detection)
		case e.Fact != "":
			open["f "+e.Fact] = append(open["f "+e.Fact], e.N)
		case decides(e) && e.Detection != "":
			open["d "+e.Detection] = append(open["d "+e.Detection], e.N)
		}
		if isStep(e) && (e.Event != model.TraceVerdict || e.Was != "" || e.Problem() || leavesOpen(e)) {
			important[e.N] = e.Problem() || e.Event == model.TraceVerdict && leavesOpen(e)
		}
	}

	parts, dets := map[string]string{}, map[string]bool{}
	size := core.MaxLogPage
	if q.Limit > 0 {
		size = min(q.Limit, size)
	}
	text := strings.ToLower(q.Text)
	for i := range w.lines {
		e, ok := may.allowed(w.lines[i])
		if !ok {
			continue
		}
		if e.Event == model.TraceFact {
			parts[hiddenUnless(may, e.Fact)] = may.title(e.Fact)
		}
		for _, id := range append([]string{e.Detection}, e.Asked...) {
			if id != "" && len(dets) < 500 {
				dets[id] = true
			}
		}
		if !q.All {
			// The steps, and what stands behind a line with a problem.
			if _, step := important[e.N]; !step && (!important[under[e.N]] || quiet(&e)) {
				continue
			}
		}
		if q.Stage != "" && e.Stage != q.Stage || q.Detection != "" && e.Detection != q.Detection && !slices.Contains(e.Asked, q.Detection) && !w.belongs(under[e.N], q.Detection) {
			continue
		}
		// By the name that the role sees: whoever may not see a path does not learn
		// here whether it is there.
		if name := hiddenUnless(may, e.Fact); q.Part != "" && name != q.Part && !strings.HasPrefix(name, q.Part+".") {
			continue
		}
		if e.N <= q.After {
			continue
		}
		line := core.LogLine{Problem: e.Problem(), Under: under[e.N]}
		if e.Fact != "" {
			line.Part = may.title(e.Fact)
		}
		line.Text, line.Code = core.LogText(&e)
		if line.Cure = core.CureOf(&e, w.machine); line.Cure != nil && !may.commands {
			line.Cure.Commands, line.Cure.How = []core.Command{}, ""
			if line.Cure.Text == "" {
				line.Cure = nil
			}
		}
		if !may.commands {
			if e.Fact = hidden(e.Fact); !decides(&e) {
				line.Code = ""
			}
		}
		line.TraceEvent = e
		if text != "" {
			data, err := json.Marshal(line)
			if err != nil || !strings.Contains(strings.ToLower(string(data)), text) {
				continue
			}
		}
		if len(out.Lines) == size {
			out.More, out.Last = true, out.Lines[size-1].N
			break
		}
		out.Lines = append(out.Lines, line)
	}
	for _, key := range slices.Sorted(maps.Keys(parts)) {
		out.Parts = append(out.Parts, core.LogFact{Key: key, Name: parts[key]})
	}
	if out.Detections = slices.Sorted(maps.Keys(dets)); out.Detections == nil {
		out.Detections = []string{}
	}
	return out
}

// quiet reports whether a line says that a look at a name went well, or that two versions
// were compared. A search for a program has a hundred of them, and none explains a problem:
// what the comparisons of a row mean stands in the line of the row.
func quiet(e *model.TraceEvent) bool {
	switch e.Event {
	case model.TraceStat, model.TraceDir, model.TraceLink, model.TraceFile:
		return e.Result == model.TraceRead || e.Result == model.TraceAbsent || e.Result == model.TraceOK
	case model.TraceCompare:
		return !e.Problem()
	}
	return false
}

// leavesOpen reports whether a verdict leaves open what is true.
func leavesOpen(e *model.TraceEvent) bool {
	return e.Result == string(model.VerdictAffectedExposureUnknown) || e.Result == string(model.VerdictVersionUnknown)
}

// title is a fact in words, without a directory for a role that sees none.
func (may rights) title(fact string) string {
	if may.commands {
		return core.FactTitle(fact)
	}
	return core.FactPlain(fact)
}

func hiddenUnless(may rights, fact string) string {
	if may.commands {
		return fact
	}
	return hidden(fact)
}

// belongs reports whether the line that a command stands under was wanted by a
// detection.
func (w whole) belongs(n int, detection string) bool {
	return n > 0 && slices.ContainsFunc(w.lines, func(e model.TraceEvent) bool {
		return e.N == n && (e.Detection == detection || slices.Contains(e.Asked, detection))
	})
}

// answerOf is the first sentence of a log.
func answerOf(r core.RunLog) string {
	switch {
	case r.Running:
		for i, st := range r.Stages {
			if st.State == core.StageNow {
				return fmt.Sprintf("Being checked now: %s, stage %d of %d", strings.ToLower(st.Title), i+1, len(r.Stages))
			}
		}
		return "Being checked now"
	case r.Result == core.LogFailed && r.Machine.ID != "":
		return "Not checked. " + r.What
	}
	return r.What
}

// ---------- the same line elsewhere, and the run before ----------

func (s *Service) Elsewhere(ctx context.Context, p core.Principal, scanID string, position, n int) (core.LogElsewhere, error) {
	out := core.LogElsewhere{First: []core.RunLog{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	w, err := s.find(ctx, scanID, position)
	if err != nil {
		return out, err
	}
	i := slices.IndexFunc(w.lines, func(e model.TraceEvent) bool { return e.N == n })
	if i < 0 {
		return out, notFound("line")
	}
	e, ok := rightsOf(p).allowed(w.lines[i])
	digest := core.SameLine(&w.lines[i])
	if !ok || digest == "" {
		return out, core.Conflictf("Only a line with a problem is looked for on other machines.")
	}
	out.Same = core.LineRef(w.run.ID, n)
	out.Text, _ = core.LogText(&e)
	out.Query = core.EncodeLogFilter(core.LogFilter{Same: out.Same, Last: true}).Encode()
	f := core.LogFilter{SameDigest: digest, Last: true} // a run that goes on is not stored yet
	return read(ctx, s, func(ctx context.Context, r core.Reader) (core.LogElsewhere, error) {
		numbers, err := r.LogNumbers(ctx, f, "", 1)
		if err != nil {
			return out, err
		}
		for _, x := range numbers {
			out.Machines = x.Runs
		}
		list, err := r.RunLogs(ctx, f, core.Page{Limit: 11})
		for _, x := range list.Items {
			if x.Machine.ID == w.run.Machine.ID {
				out.Machines--
				continue
			}
			if len(out.First) < 10 {
				s.shown(&x)
				out.First = append(out.First, x)
			}
		}
		return out, err
	})
}

func (s *Service) Compare(ctx context.Context, p core.Principal, scanID string, position int) (core.LogComparison, error) {
	out := core.LogComparison{Changes: []core.LogChange{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	w, err := s.find(ctx, scanID, position)
	if err != nil {
		return out, err
	}
	out.Run = w.run
	if w.run.Machine.ID == "" {
		return out, nil
	}
	var old whole
	found, err := read(ctx, s, func(ctx context.Context, r core.Reader) (ok bool, err error) {
		if old.run, ok, err = r.GoodRunBefore(ctx, w.run.Machine.ID, w.run.Kind, w.run.StartedAt); err != nil || !ok {
			return ok, err
		}
		old.lines, err = r.RunLogLines(ctx, old.run.ID, core.LogNormal)
		return true, err
	})
	if err != nil || !found {
		return out, err
	}
	s.shown(&old.run)
	out.Before = &old.run
	out.Changes = compare(old, w, rightsOf(p))
	return out, nil
}

// maxChanges bounds the changes of one comparison.
const maxChanges = 200

// compare holds two logs of a machine against each other.
func compare(old, now whole, may rights) []core.LogChange {
	out := []core.LogChange{}
	index := func(w whole, event string, key func(model.TraceEvent) string) map[string]model.TraceEvent {
		m := map[string]model.TraceEvent{}
		for _, e := range w.lines {
			if e.Event == event {
				m[key(e)] = e
			}
		}
		return m
	}
	add := func(c core.LogChange) {
		if len(out) < maxChanges {
			out = append(out, c)
		}
	}
	byFact := func(e model.TraceEvent) string { return e.Fact }
	byDetection := func(e model.TraceEvent) string { return e.Detection }
	readNow := now.run.Result != core.LogFailed && now.run.Result != core.LogCancelled && !now.run.Running

	was, is := index(old, model.TraceFact, byFact), index(now, model.TraceFact, byFact)
	for _, fact := range slices.Sorted(maps.Keys(is)) {
		e, before := is[fact], was[fact]
		_, known := was[fact]
		cut, _ := may.allowed(e)
		text, _ := core.LogText(&cut)
		c := core.LogChange{Name: hiddenUnless(may, fact), Text: text, Was: before.Result, Now: e.Result, N: e.N}
		switch {
		case !known:
			c.Kind = core.LogNew
		case e.Result == model.TraceUnknown && before.Result != model.TraceUnknown:
			c.Kind = core.LogLost
		case e.Result != model.TraceUnknown && before.Result == model.TraceUnknown:
			c.Kind, c.Text = core.LogAgain, text+", read again"
		default:
			continue
		}
		add(c)
	}
	saidBefore := index(old, model.TraceVerdict, byDetection)
	said := index(now, model.TraceVerdict, byDetection)
	for _, id := range slices.Sorted(maps.Keys(said)) {
		e := said[id]
		before, known := saidBefore[id]
		c := core.LogChange{Name: core.Visible(id, 60), Was: before.Result, Now: e.Result, N: e.N}
		cut, _ := may.allowed(e)
		c.Text, _ = core.LogText(&cut)
		switch {
		case e.Result == model.TraceFailed && before.Result != model.TraceFailed:
			c.Kind = core.LogBroken
		case known && e.Result != model.TraceFailed && before.Result == model.TraceFailed:
			c.Kind = core.LogRepair
		case e.Was != "" && e.Was != e.Result:
			c.Kind, c.Was = core.LogVerdict, e.Was
		case known && before.Result != e.Result:
			c.Kind = core.LogVerdict
		default:
			continue
		}
		add(c)
	}
	if readNow {
		for _, fact := range slices.Sorted(maps.Keys(was)) {
			// What was a problem and is not asked for any more needs no line.
			if _, still := is[fact]; !still && was[fact].Result == model.TraceRead {
				cut, _ := may.allowed(was[fact])
				text, _ := core.LogText(&cut)
				add(core.LogChange{Kind: core.LogGone, Name: hiddenUnless(may, fact), Text: "No detection asks for it any more: " + text, Was: was[fact].Result})
			}
		}
	}
	for i, st := range now.run.Stages {
		if i < len(old.run.Stages) && old.run.Stages[i].Stage == st.Stage && st.MS > 2*old.run.Stages[i].MS && st.MS-old.run.Stages[i].MS >= 1000 {
			before := old.run.Stages[i].MS
			add(core.LogChange{Kind: core.LogSlower, Name: st.Stage, Text: fmt.Sprintf("%s took %s in place of %s", st.Title, seconds(st.MS), seconds(before)), Was: strconv.FormatInt(before, 10), Now: strconv.FormatInt(st.MS, 10)})
		}
	}
	return out
}

func seconds(ms int64) string { return strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64) + " s" }

// ---------- the file ----------

// logHead is the first line of a log in a file.
type logHead struct {
	V       int           `json:"v"`
	Scan    string        `json:"scan,omitempty"`
	Pos     int           `json:"pos"`
	Machine string        `json:"machine,omitempty"`
	Kind    core.LogKind  `json:"kind"`
	Level   core.LogLevel `json:"level"`
	Result  string        `json:"result"`
	Engine  string        `json:"engine"`
	Content int64         `json:"content"`
	Start   time.Time     `json:"start"`
	TookMS  int64         `json:"took_ms"`
	Dropped int           `json:"dropped,omitempty"`
}

func headOf(r core.RunLog) logHead {
	return logHead{V: 1, Scan: r.ScanID, Pos: r.Position, Machine: r.Name, Kind: r.Kind, Level: r.Level, Result: string(r.Result), Engine: r.Engine, Content: r.ContentVersion, Start: r.StartedAt, TookMS: r.TookMS, Dropped: r.Dropped}
}

// writeLines writes the head and the lines, one JSON object in each line.
func writeLines(w io.Writer, head logHead, lines []model.TraceEvent) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(head); err != nil {
		return err
	}
	for i := range lines {
		if err := enc.Encode(&lines[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) Download(ctx context.Context, p core.Principal, scanID string, position int, w io.Writer) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	l, err := s.find(ctx, scanID, position)
	if err != nil {
		return err
	}
	if l.run.Running {
		return core.Conflictf("This machine is being checked now. The log can be downloaded when that is done.")
	}
	if err := s.note(ctx, p, ActionLogDownload, l.run, map[string]string{"lines": strconv.Itoa(len(l.lines))}); err != nil {
		return err
	}
	return writeLines(w, headOf(l.run), l.lines)
}

// note writes into the audit log that somebody took something away. It comes before
// the first byte: what cannot be recorded is not given out.
func (s *Service) note(ctx context.Context, p core.Principal, action core.Action, r core.RunLog, details map[string]string) error {
	e := p.Entry(s.now(), action, core.Object{Kind: "machine", ID: r.Machine.ID, Name: r.Name})
	details["scan"] = r.ScanID
	e.Details = details
	return s.opts.Store.Update(ctx, func(tx core.Tx) error { return tx.AddAudit(ctx, e) })
}

// ---------- levels ----------

func (s *Service) Settings(ctx context.Context, p core.Principal) (core.LogSettings, error) {
	day := 24 * time.Hour
	out := core.LogSettings{Level: core.LogNormal, Machines: []core.LogWatch{}, DetailDays: int(core.KeepLogDetail / day), EverythingDays: int(core.KeepLogExtra / day), StepDays: int(s.opts.Steps / day), FactDays: int(core.KeepFacts / day)}
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	return read(ctx, s, func(ctx context.Context, r core.Reader) (core.LogSettings, error) {
		x, err := r.Setting(ctx, core.SettingLogLevel)
		switch {
		case err == nil:
			if err := json.Unmarshal(x.Value, &out.Level); err != nil {
				return out, err
			}
		case !errors.Is(err, core.ErrNotFound):
			return out, err
		}
		list, err := r.LogWatches(ctx, s.now())
		out.Machines = append(out.Machines, list...)
		return out, err
	})
}

func (s *Service) SetLevel(ctx context.Context, p core.Principal, level core.LogLevel) (core.LogSettings, error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.LogSettings{}, err
	}
	switch level {
	case core.LogSteps, core.LogNormal:
	case core.LogEverything:
		return core.LogSettings{}, core.Invalidf("level", "Everything is written down for one scan, or for one machine for at most a day, and not for all of them.")
	default:
		return core.LogSettings{}, core.Invalidf("level", "The level is steps or normal.")
	}
	value, err := json.Marshal(level)
	if err != nil {
		return core.LogSettings{}, err
	}
	now := s.now()
	if err := s.opts.Store.Update(ctx, func(tx core.Tx) error {
		if err := tx.SetSetting(ctx, core.Setting{Key: core.SettingLogLevel, Value: value, UpdatedAt: now, UpdatedBy: p.Actor()}); err != nil {
			return err
		}
		e := p.Entry(now, ActionLogLevel, core.Object{Kind: "setting", Name: "log level"})
		e.Details = map[string]string{"level": string(level)}
		return tx.AddAudit(ctx, e)
	}); err != nil {
		return core.LogSettings{}, err
	}
	return s.Settings(ctx, p)
}

func (s *Service) Everything(ctx context.Context, p core.Principal, machineID string, hours int) (core.LogWatch, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.LogWatch{}, err
	}
	if most := int(core.MaxEverything / time.Hour); hours < 0 || hours > most {
		return core.LogWatch{}, core.Invalidf("hours", "Everything is written down for at most %d hours. 0 ends it.", most)
	}
	if !core.ValidID(machineID) {
		return core.LogWatch{}, notFound("machine")
	}
	now := s.now()
	w := core.LogWatch{By: p.Actor()}
	if hours > 0 {
		w.Until = now.Add(time.Duration(hours) * time.Hour)
	}
	err := s.opts.Store.Update(ctx, func(tx core.Tx) error {
		m, err := tx.Machine(ctx, machineID)
		if err == nil && m.Removed() {
			err = notFound("machine")
		}
		if err != nil {
			return err
		}
		w.Machine = m.Ref()
		if err := tx.SetLogWatch(ctx, w); err != nil {
			return err
		}
		e := p.Entry(now, ActionEverything, core.Object{Kind: "machine", ID: m.ID, Name: m.Name})
		e.Details = map[string]string{"hours": strconv.Itoa(hours)}
		return tx.AddAudit(ctx, e)
	})
	return w, err
}
