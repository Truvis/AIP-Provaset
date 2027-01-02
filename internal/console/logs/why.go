package logs

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// "Why does this machine not have CVE X?" The facts of the last good scan and the
// content decide with the functions of a scan (scan.Explain). What only the console
// knows comes on top: what is on the list, who has accepted it, that the last scan
// has failed. The rule for every step here: an answer can become less certain, and
// never more.

type explainerKey struct {
	version int64
	strict  bool
}

// explainer keeps the answers of the last few sets ready.
func (s *Service) explainer(set *content.Set, version int64, strict bool) *scan.Explainer {
	key := explainerKey{version, strict}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.explainers[key]; e != nil {
		return e
	}
	if len(s.explainers) >= 4 { // two sets, each with and without strict
		clear(s.explainers)
	}
	e := scan.NewExplainer(set, strict)
	s.explainers[key] = e
	return e
}

// parseID reads what a person has asked about.
func (s *Service) parseID(ctx context.Context, text string) (id string, set *content.Set, version int64, err error) {
	if set, version, err = s.opts.Sets.SetOf(ctx, 0); err != nil {
		return "", nil, 0, err
	}
	id, err = s.explainer(set, version, false).ParseID(text)
	if err != nil {
		return "", nil, 0, core.Invalidf("cve", "Write the number of a CVE, such as CVE-2024-3094.")
	}
	return id, set, version, nil
}

// known is what the console knows about one machine and one CVE.
type known struct {
	machine core.Machine
	finding *core.Finding
	facts   *core.MachineFacts
	// broken is why the detection has no result in the scan that read the facts.
	broken string
	// web has the lines of the last good run of a web address.
	web []model.TraceEvent
	run *core.RunLog
}

func (s *Service) Why(ctx context.Context, p core.Principal, machineID, text string) (core.MachineWhy, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.MachineWhy{}, err
	}
	if !core.ValidID(machineID) {
		return core.MachineWhy{}, notFound("machine")
	}
	id, set, version, err := s.parseID(ctx, text)
	if err != nil {
		return core.MachineWhy{}, err
	}
	var doc *model.Facts
	k, err := read(ctx, s, func(ctx context.Context, r core.Reader) (k known, err error) {
		if k.machine, err = r.Machine(ctx, machineID); err == nil && k.machine.Removed() {
			err = notFound("machine")
		}
		if err != nil {
			return k, err
		}
		found, err := r.FindingsOn(ctx, machineID, []string{id})
		if err != nil {
			return k, err
		}
		if f, ok := found[id]; ok {
			k.finding = &f
		}
		if k.machine.Kind == core.AccessWeb {
			return k, s.webRun(ctx, r, &k)
		}
		facts, err := r.FactsOf(ctx, []string{machineID})
		if err != nil {
			return k, err
		}
		f, ok := facts[machineID]
		if !ok {
			return k, nil
		}
		k.facts = &f
		if doc, err = document(ctx, r, f.SHA256); err != nil {
			return k, err
		}
		k.broken, err = brokenIn(ctx, r, f.RunID, id)
		return k, err
	})
	if err != nil {
		return core.MachineWhy{}, err
	}
	if k.machine.Kind == core.AccessWeb {
		return s.cut(p, s.combine(id, s.webAnswer(id, set, version, k), k, version, false)), nil
	}
	if k.facts == nil {
		return s.cut(p, s.combine(id, notRead(id, k.machine), k, version, false)), nil
	}
	// The content of the scan explains the list as it is. When the content of today
	// says something else, that is what a person has to know, and the page names the
	// two versions.
	used, usedVersion := set, version
	exact := k.facts.ContentVersion == version
	if !exact {
		if used, usedVersion, err = s.opts.Sets.SetOf(ctx, k.facts.ContentVersion); err != nil {
			return core.MachineWhy{}, err
		}
		exact = usedVersion == k.facts.ContentVersion
	}
	x, err := s.explainer(used, usedVersion, k.facts.Strict).Explain(ctx, doc, id)
	if err != nil {
		return core.MachineWhy{}, err
	}
	if usedVersion != version {
		now, err := s.explainer(set, version, k.facts.Strict).Explain(ctx, doc, id)
		if err != nil {
			return core.MachineWhy{}, err
		}
		if now.Mark != x.Mark {
			x, usedVersion, exact = now, version, false
		}
	}
	return s.cut(p, s.combine(id, x, k, usedVersion, exact)), nil
}

// cut takes away what a role may not see: the steps, and the paths in them.
func (s *Service) cut(p core.Principal, w core.MachineWhy) core.MachineWhy {
	may := rightsOf(p)
	steps := w.Steps
	w.Steps = nil
	if !may.commands { // a reason can begin with the place of a file
		if plain := core.WithoutPaths(w.Reason); plain != w.Reason {
			w.Reason = plain
			w.Finish()
		}
	}
	if !may.decided {
		w.Missing = withoutPaths(w.Missing) // the name of a fact can be a path
		return w
	}
	for _, e := range steps {
		if e, ok := may.allowed(e); ok {
			w.Steps = append(w.Steps, e)
		}
	}
	return w
}

func withoutPaths(facts []string) []string {
	var out []string
	for _, f := range facts {
		if f = hidden(f); !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

func document(ctx context.Context, r core.Reader, digest string) (*model.Facts, error) {
	data, err := r.FactsDocument(ctx, digest)
	if err != nil {
		return nil, err
	}
	return parseFacts(digest, data)
}

func parseFacts(digest string, data []byte) (*model.Facts, error) {
	var f model.Facts
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("the stored facts %s are damaged: %w", digest, err)
	}
	return &f, nil
}

// brokenIn says why a detection has no result in a run, "" when it has one.
func brokenIn(ctx context.Context, r core.Reader, runID, id string) (string, error) {
	lines, err := r.RunLogLines(ctx, runID, core.LogSteps)
	if err != nil {
		return "", err
	}
	for i := range lines {
		if e := &lines[i]; e.Event == model.TraceVerdict && e.Detection == id && e.Result == model.TraceFailed {
			return cmp.Or(e.Msg, core.WhyLabel(e.Why)), nil
		}
	}
	return "", nil
}

func (s *Service) webRun(ctx context.Context, r core.Reader, k *known) error {
	run, ok, err := r.GoodRunBefore(ctx, k.machine.ID, core.LogWeb, s.now().Add(time.Second))
	if err != nil || !ok {
		return err
	}
	k.run = &run
	k.web, err = r.RunLogLines(ctx, run.ID, core.LogNormal)
	return err
}

// notRead is the answer about a machine without facts.
func notRead(id string, m core.Machine) model.Explanation {
	x := model.Explanation{ID: id, Answer: model.AnswerNotRead, Reason: "No scan has read it yet"}
	if !m.LastGoodScanAt.IsZero() {
		// An older version kept nothing to answer from, and later ones not for ever.
		x.Reason = "What its last good scan has read is not kept. The next scan answers it"
	}
	x.Finish()
	return x
}

// webAnswer answers for a web address: a header is all there is, and it proves no
// fix.
func (s *Service) webAnswer(id string, set *content.Set, version int64, k known) model.Explanation {
	x := model.Explanation{ID: id, Answer: model.AnswerNotRun}
	defer func() { x.Finish() }()
	var det *model.Detection
	if set != nil {
		for _, d := range set.Detections {
			if d.ID == id || slices.Contains(d.CVEs(), id) && det == nil {
				det = d
			}
		}
	}
	switch {
	case det == nil:
		x.Reason = "No detection for it can ask a web address"
		if set == nil || set.Rows == nil || len(set.Rows.Statements(id)) == 0 {
			x.Answer, x.Reason = model.AnswerNoData, ""
		}
		return x
	case len(det.Probes) == 0:
		x.Detection, x.Reason = det.ID, "It looks at a machine from the inside, and this one is known by its web address alone"
		return x
	case k.run == nil:
		x.Detection, x.Answer, x.Reason = det.ID, model.AnswerNotRead, "The server has not answered yet"
		return x
	}
	x.Detection = det.ID
	x.Reason = "The last scan has no line about it"
	for _, e := range k.web {
		if e.Detection != det.ID {
			continue
		}
		if e.Event == model.TraceProbe {
			x.Steps = append(x.Steps, e)
		}
		if e.Event != model.TraceVerdict {
			continue
		}
		switch model.Verdict(e.Result) {
		case model.VerdictPotential:
			x.Answer, x.Verdict, x.Reason = model.AnswerHasIt, model.VerdictPotential, ""
		case model.VerdictNotAffected:
			x.Answer, x.Installed, x.Reason = model.AnswerNotCompared, e.Have, "The server says that it is version "+e.Have+", which does not have the flaw. What a server says about itself proves no fix"
		case model.TraceAbsent:
			x.Answer, x.Reason = model.AnswerNotCompared, "The server shows no version"
		default:
			x.Answer, x.Reason = model.AnswerNotRun, "It failed on this server: "+cmp.Or(e.Msg, core.WhyLabel(e.Why))
		}
	}
	return x
}

// combine puts what the console knows on top of the computed answer. exact is true
// when the answer was computed with the content of the scan.
func (s *Service) combine(id string, x model.Explanation, k known, version int64, exact bool) core.MachineWhy {
	m := k.machine
	out := core.MachineWhy{Machine: m.Ref(), Owner: m.Owner, OS: m.OS, ContentVersion: version}
	if k.facts != nil {
		out.ScanID, out.Position, out.ReadAt, out.ScanContent = k.facts.ScanID, k.facts.Position, k.facts.At, k.facts.ContentVersion
	} else if k.run != nil {
		out.ScanID, out.Position, out.ReadAt, out.ScanContent = k.run.ScanID, k.run.Position, k.run.StartedAt, k.run.ContentVersion
	}
	computed := x
	if f := k.finding; f != nil && k.facts == nil && k.run == nil && f.State == core.FindingOpen && !f.NotChecked {
		// Nothing was kept to compute from, but the scan that saw the finding is known.
		out.ReadAt = f.LastSeenAt
		if f.Origin != core.OriginFeed {
			x.Detection = f.DetectionID
		}
	}
	switch f := k.finding; {
	case f == nil:
		// The same content and the same facts had to give a finding.
		out.Fault = exact && x.Answer == model.AnswerHasIt
	case f.State == core.FindingOpen:
		out.FindingID, out.Status = f.ID, f.Status
		if f.Status != core.FindingOpen {
			out.ExceptionID, out.ExceptionUntil = f.ExceptionID, f.AcceptedUntil
		}
		// The list counts. A computation that differs with the same content and the same
		// facts is a fault of the product, and it changes nothing. Detections that nobody has
		// read take no part in it (scan.Explain).
		same := exact && !f.NotChecked && !f.Unread && f.LastScanID == out.ScanID
		if f.Verdict != model.VerdictVersionUnknown {
			if same && (computed.Answer != model.AnswerHasIt || computed.Verdict != f.Verdict) && computed.Answer != model.AnswerOtherEntry {
				out.Fault = true
			}
			if x.Answer != model.AnswerHasIt || x.Verdict != f.Verdict {
				x = model.Explanation{ID: id, System: x.System, Packages: x.Packages, Steps: x.Steps, Source: x.Source, FeedTime: x.FeedTime, Detection: x.Detection}
			}
			x.Answer, x.Verdict, x.Basis, x.Package, x.Installed, x.Fixed, x.Reason = model.AnswerHasIt, f.Verdict, f.Basis, core.Visible(f.Package, 200), core.Visible(f.InstalledVersion, 200), core.Visible(f.FixedVersion, 200), listReason(*f)
			if x.Op, x.Subscription = "", ""; x.Fixed != "" {
				x.Op = "<"
			}
			if f.Fix.Kind == core.FixSubscription { // whose number can be below the installed one
				x.Op, x.Subscription = "", cmp.Or(f.Fix.Service(), "a subscription of the vendor")
			}
		} else if x.Answer.Mark() == model.MarkHasNot {
			// The list says that nobody knows, and that is the less certain word.
			out.Fault = same
			x.Answer, x.Reason = model.AnswerNotCompared, "The last scan could not decide it"
		}
	default:
		out.FindingID, out.Status, out.ClosedAt = f.ID, f.Status, f.ClosedAt
		out.Fault = exact && x.Answer == model.AnswerHasIt
	}
	if k.broken != "" && x.Answer.Mark() == model.MarkHasNot {
		x.Answer, x.Detection, x.Reason = model.AnswerNotRun, cmp.Or(x.Detection, id), "It failed on this machine: "+k.broken
	}
	if why, since := lately(m); why != "" && k.facts != nil {
		out.Since = k.facts.At
		if m.LastError != "" {
			out.LastError, out.ErrorKind = core.Visible(m.LastError, 500), m.Access.ErrorKind
		}
		if x.Answer.Mark() == model.MarkHasNot {
			before := strings.ToLower(x.Answer.Title())
			x.Answer = model.AnswerNotRead
			x.Reason = fmt.Sprintf("%s%s. On %s the answer was: %s", why, since, k.facts.At.UTC().Format("2 January 2006"), before)
		}
	}
	x.Finish()
	out.Explanation = x
	return out
}

// lately says why what the last good scan has read is no answer for today, "" when it
// is one. It is the rule of every other page: core.TroubleOf.
func lately(m core.Machine) (why, since string) {
	trouble := core.TroubleOf(m)
	switch {
	case !m.Enabled:
		if why = "The machine is switched off"; !m.DisabledAt.IsZero() {
			since = " since " + m.DisabledAt.UTC().Format("2 January 2006")
		}
	case m.LastError != "":
		why = "The last scan failed: " + strings.ToLower(core.ErrorKindLabel(m.Access.ErrorKind))
	case trouble != core.TroubleNone:
		why = "The machine is not read now: " + strings.ToLower(core.TroubleWords(trouble))
	}
	return why, since
}

// listReason says why a list may not show an open finding.
func listReason(f core.Finding) string {
	switch f.Status {
	case core.FindingAccepted:
		return "Somebody has accepted the risk until " + f.AcceptedUntil.UTC().Format("2 January 2006")
	case core.FindingFalseAlarm:
		return "Somebody has marked it as a false alarm until " + f.AcceptedUntil.UTC().Format("2 January 2006")
	}
	return "It is on the list of open findings. A filter can leave it out"
}

// ---------- all machines ----------

// answers are the computed ones about one CVE for the content in use, by the facts
// behind them. Machines that are alike share one, and only what a scan has changed is
// computed again.
type answers struct {
	version int64
	byFacts map[string]model.Explanation
	used    time.Time
}

// maxAnswers is how many CVEs are kept.
const maxAnswers = 64

func (s *Service) kept(id string, version int64) map[string]model.Explanation {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.answers[id]
	if a == nil || a.version != version {
		return map[string]model.Explanation{}
	}
	a.used = time.Now()
	out := make(map[string]model.Explanation, len(a.byFacts))
	for k, v := range a.byFacts {
		out[k] = v
	}
	return out
}

func (s *Service) keep(id string, version int64, byFacts map[string]model.Explanation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.answers) >= maxAnswers && s.answers[id] == nil {
		oldest := ""
		for k, a := range s.answers {
			if oldest == "" || a.used.Before(s.answers[oldest].used) {
				oldest = k
			}
		}
		delete(s.answers, oldest)
	}
	s.answers[id] = &answers{version: version, byFacts: byFacts, used: time.Now()}
}

func factsKey(f core.MachineFacts) string { return f.SHA256 + strconv.FormatBool(f.Strict) }

func (s *Service) WhyAll(ctx context.Context, p core.Principal, text string, f core.WhyFilter, page core.Page) (core.WhyOverview, error) {
	out := core.WhyOverview{Marks: map[model.WhyMark]int{}, Groups: []core.WhyGroup{}, List: core.List[core.MachineWhy]{Items: []core.MachineWhy{}}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	id, set, version, err := s.parseID(ctx, text)
	if err != nil {
		return out, err
	}
	out.ID, out.Title, out.ContentVersion = id, s.titleOf(ctx, id), version
	all, computed, err := s.everybody(ctx, id, set, version)
	if err != nil {
		return out, err
	}
	rows := make([]core.MachineWhy, 0, len(all))
	for _, k := range all {
		var x model.Explanation
		switch {
		case k.machine.Kind == core.AccessWeb:
			x = s.webAnswer(id, set, version, k)
		case k.facts == nil:
			x = notRead(id, k.machine)
		default:
			var ok bool
			if x, ok = computed[factsKey(*k.facts)]; !ok {
				k.facts, x = nil, notRead(id, k.machine)
			}
		}
		w := s.combine(id, x, k, version, k.facts != nil && k.facts.ContentVersion == version)
		w.Steps = nil // a page for each machine has them
		rows = append(rows, s.cut(p, w))
	}
	counts := map[model.WhyAnswer]int{}
	for _, w := range rows {
		counts[w.Answer]++
		out.Marks[w.Mark]++
	}
	out.Machines = len(rows)
	for _, a := range model.WhyAnswers() {
		if counts[a] > 0 {
			out.Groups = append(out.Groups, core.WhyGroup{Answer: a, Mark: a.Mark(), Title: a.Title(), Machines: counts[a]})
		}
	}
	marks := model.WhyMarks()
	slices.SortStableFunc(out.Groups, func(a, b core.WhyGroup) int {
		return cmp.Or(slices.Index(marks, a.Mark)-slices.Index(marks, b.Mark), b.Machines-a.Machines)
	})
	query := strings.ToLower(f.Query)
	tagged := func(w core.MachineWhy) bool {
		i := slices.IndexFunc(all, func(k known) bool { return k.machine.ID == w.Machine.ID })
		return i >= 0 && slices.ContainsFunc(all[i].machine.Tags, func(t string) bool { return strings.EqualFold(t, f.Tag) })
	}
	rows = slices.DeleteFunc(rows, func(w core.MachineWhy) bool {
		return f.Answer != "" && w.Answer != f.Answer || f.Mark != "" && w.Mark != f.Mark || f.Owner != nil && w.Owner != *f.Owner || query != "" && !strings.Contains(strings.ToLower(w.Machine.Name), query) || f.Tag != "" && !tagged(w)
	})
	order := map[model.WhyAnswer]int{}
	for i, g := range out.Groups {
		order[g.Answer] = i
	}
	slices.SortStableFunc(rows, func(a, b core.MachineWhy) int {
		return cmp.Or(order[a.Answer]-order[b.Answer], strings.Compare(strings.ToLower(a.Machine.Name), strings.ToLower(b.Machine.Name)), strings.Compare(a.Machine.ID, b.Machine.ID))
	})
	out.List, err = cutPage("why", rows, page)
	return out, err
}

// cutPage cuts one page out of a list in memory.
func cutPage[T any](name string, items []T, p core.Page) (core.List[T], error) {
	from := 0
	if p.Cursor != "" {
		n, ok := strings.CutPrefix(p.Cursor, name+"-")
		var err error
		if from, err = strconv.Atoi(n); !ok || err != nil || from < 0 {
			return core.List[T]{Items: []T{}}, core.Invalidf("cursor", "The position in the list is not valid. Open the list again.")
		}
	}
	from = min(from, len(items))
	to := min(from+p.Size(), len(items))
	out := core.List[T]{Items: append([]T{}, items[from:to]...)}
	if to < len(items) {
		out.Next = name + "-" + strconv.Itoa(to)
	}
	return out, nil
}

// explainStored computes one answer from a stored document.
func (s *Service) explainStored(ctx context.Context, set *content.Set, version int64, f core.MachineFacts, id string) (model.Explanation, error) {
	data, err := read(ctx, s, func(ctx context.Context, r core.Reader) ([]byte, error) { return r.FactsDocument(ctx, f.SHA256) })
	if err != nil {
		return model.Explanation{}, err
	}
	return s.explainData(ctx, set, version, f, data, id)
}

func (s *Service) explainData(ctx context.Context, set *content.Set, version int64, f core.MachineFacts, data []byte, id string) (model.Explanation, error) {
	doc, err := parseFacts(f.SHA256, data)
	if err != nil {
		return model.Explanation{}, err
	}
	x, err := s.explainer(set, version, f.Strict).Explain(ctx, doc, id)
	x.Steps = nil
	return x, err
}

// compute fills in the answers that are missing, some at a time.
func (s *Service) compute(ctx context.Context, missing map[string]core.MachineFacts, computed map[string]model.Explanation, answer func(core.MachineFacts) (model.Explanation, error)) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var problems []error
	for key, f := range missing {
		select {
		case s.places <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Go(func() {
			defer func() { <-s.places }()
			x, err := answer(f)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, core.ErrNotFound):
				// It was deleted just now. Nobody knows is then the answer.
			case err != nil:
				problems = append(problems, err)
			default:
				computed[key] = x
			}
		})
	}
	wg.Wait()
	return errors.Join(problems...)
}

// Explained implements core.AttackExplainer for the page of a CVE: the answers of the
// content in use about some machines. They are kept as those of WhyAll.
func (s *Service) Explained(ctx context.Context, r core.Reader, cve string, machineIDs []string) (map[string]model.Explanation, error) {
	set, version, err := s.opts.Sets.SetOf(ctx, 0)
	if err != nil || set == nil {
		return nil, err
	}
	facts, err := r.FactsOf(ctx, machineIDs)
	if err != nil {
		return nil, err
	}
	computed := s.kept(cve, version)
	missing := map[string]core.MachineFacts{}
	for _, f := range facts {
		if _, have := computed[factsKey(f)]; !have {
			missing[factsKey(f)] = f
		}
	}
	if len(missing) > 0 {
		// The caller reads from one state of the store, and so does this.
		var one sync.Mutex
		if err := s.compute(ctx, missing, computed, func(f core.MachineFacts) (model.Explanation, error) {
			one.Lock()
			data, err := r.FactsDocument(ctx, f.SHA256)
			one.Unlock()
			if err != nil {
				return model.Explanation{}, err
			}
			return s.explainData(ctx, set, version, f, data, cve)
		}); err != nil {
			return nil, err
		}
		s.keep(cve, version, computed)
	}
	out := make(map[string]model.Explanation, len(facts))
	for id, f := range facts {
		if x, ok := computed[factsKey(f)]; ok {
			out[id] = x
		}
	}
	return out, nil
}

// everybody reads what the console knows about one CVE on all enabled machines, and
// computes the answers that it does not have yet.
func (s *Service) everybody(ctx context.Context, id string, set *content.Set, version int64) ([]known, map[string]model.Explanation, error) {
	computed := s.kept(id, version)
	var all []known
	missing := map[string]core.MachineFacts{} // those without an answer yet
	_, err := read(ctx, s, func(ctx context.Context, r core.Reader) (bool, error) {
		yes := true
		machines, err := r.SelectedMachines(ctx, core.MachineSelection{Filter: &core.MachineFilter{Enabled: &yes}})
		if err != nil {
			return false, err
		}
		facts, err := r.FactsOf(ctx, nil)
		if err != nil {
			return false, err
		}
		found := map[string]core.Finding{}
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			list, err := r.Findings(ctx, core.FindingFilter{DetectionID: id}, core.SortFindingMachine, core.Ascending, page)
			if err != nil {
				return false, err
			}
			for _, f := range list.Items {
				found[f.Machine.ID] = f
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				break
			}
		}
		broken := map[string]string{}
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			list, err := r.RunLogs(ctx, core.LogFilter{Detection: id, NoResult: true, LastGood: true}, page)
			if err != nil {
				return false, err
			}
			for _, x := range list.Items {
				if x.Kind == core.LogAccess || x.Machine.ID == "" {
					continue
				}
				if broken[x.Machine.ID], err = brokenIn(ctx, r, x.ID, id); err != nil {
					return false, err
				}
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				break
			}
		}
		for _, m := range machines {
			k := known{machine: m, broken: broken[m.ID]}
			if f, ok := found[m.ID]; ok {
				k.finding = &f
			}
			if m.Kind == core.AccessWeb {
				if err := s.webRun(ctx, r, &k); err != nil {
					return false, err
				}
			} else if f, ok := facts[m.ID]; ok {
				k.facts = &f
				key := factsKey(f)
				if _, have := computed[key]; !have {
					missing[key] = f
				}
			}
			all = append(all, k)
		}
		return true, nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(missing) == 0 {
		return all, computed, nil
	}
	if err := s.compute(ctx, missing, computed, func(f core.MachineFacts) (model.Explanation, error) { return s.explainStored(ctx, set, version, f, id) }); err != nil {
		return nil, nil, err
	}
	// Facts that no machine has any more are let go.
	left := map[string]model.Explanation{}
	for _, k := range all {
		if k.facts != nil {
			if x, ok := computed[factsKey(*k.facts)]; ok {
				left[factsKey(*k.facts)] = x
			}
		}
	}
	s.keep(id, version, left)
	return all, computed, nil
}
