package demo

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The queries of the log service on the sample.

func (t *deskTx) Now() time.Time {
	w, done := t.open(context.Background())
	defer done()
	return w.now()
}

// logsOf are the logs that a filter leaves, the newest first.
func (w *World) logsOf(f core.LogFilter) []*runRecord {
	var out []*runRecord
	last := map[string]bool{}
	all := w.syncLogs()
	if run, n, ok := core.ParseLineRef(f.Same); ok {
		f.SameDigest = "none"
		for _, r := range all {
			for _, p := range r.Found {
				if r.ID == run && p.N == n && p.Same != "" {
					f.SameDigest = p.Same
				}
			}
		}
	}
	for _, r := range all {
		var m *machine
		if r.Machine.ID != "" {
			if m = w.machineAt[r.Machine.ID]; m == nil {
				continue // it was removed
			}
			r.Machine, r.Owner = m.Ref(), m.Owner
		}
		newest := r.Machine.ID == ""
		if key := r.Machine.ID + b2s(r.Kind == core.LogAccess); !newest && !last[key] {
			newest, last[key] = true, true
		}
		day := f.On.Time()
		switch {
		case len(f.Kinds) > 0 && !slices.Contains(f.Kinds, r.Kind), len(f.Results) > 0 && !slices.Contains(f.Results, r.Result), len(f.Causes) > 0 && !slices.Contains(f.Causes, r.Cause),
			len(f.Levels) > 0 && !slices.Contains(f.Levels, r.Level), f.MachineID != "" && r.Machine.ID != f.MachineID, f.ScanID != "" && r.ScanID != f.ScanID, f.Owner != nil && (m == nil || m.Owner != *f.Owner), f.Tag != "" && (m == nil || !hasTag(m, f.Tag)),
			f.Detection != "" && !slices.ContainsFunc(r.Found, func(p core.LogProblem) bool { return p.Detection == f.Detection && (p.Failed || !f.NoResult) }),
			f.SameDigest != "" && !slices.ContainsFunc(r.Found, func(p core.LogProblem) bool { return p.Same == f.SameDigest }),
			f.SlowerThan > 0 && r.TookMS <= int64(f.SlowerThan)*1000, f.Days > 0 && r.StartedAt.Before(w.now().AddDate(0, 0, -f.Days)), f.On != "" && (r.StartedAt.Before(day) || !r.StartedAt.Before(day.AddDate(0, 0, 1))),
			f.Problems && r.Problems+r.Unclear == 0, f.Last && !newest:
			continue
		}
		out = append(out, r)
	}
	return out
}

func b2s(b bool) string {
	if b {
		return "1"
	}
	return ""
}

func (r *runRecord) named(text string) bool {
	return text == "" || contains(r.Name, text) || contains(r.Machine.Name, text)
}

func heads(list []*runRecord) []core.RunLog {
	out := make([]core.RunLog, len(list))
	for i, r := range list {
		out[i] = r.RunLog
	}
	return out
}

func (t *deskTx) RunLogs(ctx context.Context, f core.LogFilter, p core.Page) (core.List[core.RunLog], error) {
	w, done := t.open(ctx)
	defer done()
	return page("logs", heads(slices.DeleteFunc(w.logsOf(f), func(r *runRecord) bool { return !r.named(f.Query) })), p)
}

func (t *deskTx) RunLogsWith(ctx context.Context, f core.LogFilter, p core.Page, _ int) (core.List[core.RunLog], int, error) {
	w, done := t.open(ctx)
	defer done()
	all := w.logsOf(f)
	opened := len(all)
	want := []byte(strings.ToLower(f.Query))
	hits := slices.DeleteFunc(all, func(r *runRecord) bool {
		if r.named(f.Query) {
			return false
		}
		data, err := json.Marshal([][]model.TraceEvent{r.Steps, r.More, r.Extra})
		return err != nil || !bytes.Contains(bytes.ToLower(data), want)
	})
	list, err := page("logs", heads(hits), p)
	return list, opened, err
}

func (w *World) logBy(is func(r *runRecord) bool) (*runRecord, error) {
	for _, r := range w.syncLogs() {
		if !is(r) {
			continue
		}
		if m := w.machineAt[r.Machine.ID]; m != nil {
			r.Machine, r.Owner = m.Ref(), m.Owner
		} else if r.Machine.ID != "" {
			break // it was removed
		}
		return r, nil
	}
	return nil, gone("log")
}

func (t *deskTx) runLog(ctx context.Context, is func(r *runRecord) bool) (core.RunLog, error) {
	w, done := t.open(ctx)
	defer done()
	r, err := w.logBy(is)
	if err != nil {
		return core.RunLog{}, err
	}
	return r.RunLog, nil
}

func (t *deskTx) RunLog(ctx context.Context, id string) (core.RunLog, error) {
	return t.runLog(ctx, func(r *runRecord) bool { return r.ID == id })
}

func (t *deskTx) RunLogOf(ctx context.Context, scanID string, position int) (core.RunLog, error) {
	return t.runLog(ctx, func(r *runRecord) bool { return r.ScanID == scanID && r.Position == position })
}

func (t *deskTx) RunLogLines(ctx context.Context, id string, level core.LogLevel) ([]model.TraceEvent, error) {
	w, done := t.open(ctx)
	defer done()
	r, err := w.logBy(func(r *runRecord) bool { return r.ID == id })
	if err != nil {
		return nil, err
	}
	out := slices.Clone(r.Steps)
	if level != core.LogSteps {
		out = append(out, r.More...)
	}
	if level == core.LogEverything {
		out = append(out, r.Extra...)
	}
	slices.SortStableFunc(out, func(a, b model.TraceEvent) int { return a.N - b.N })
	return out, nil
}

func (t *deskTx) LogNumbers(ctx context.Context, f core.LogFilter, by string, most int) ([]core.LogNumber, error) {
	w, done := t.open(ctx)
	defer done()
	at := map[string]*core.LogNumber{}
	for _, r := range w.logsOf(f) {
		if !r.named(f.Query) {
			continue
		}
		var keys []string
		switch by {
		case "":
			keys = []string{""}
		case "kind":
			keys = []string{string(r.Kind)}
		case "result":
			keys = []string{string(r.Result)}
		case "cause":
			keys = []string{r.Cause}
		case "machine":
			keys = []string{r.Machine.ID}
		case "scan":
			keys = []string{r.ScanID}
		case "detection":
			for _, p := range r.Found {
				if p.Detection != "" && !slices.Contains(keys, p.Detection) {
					keys = append(keys, p.Detection)
				}
			}
		}
		for _, k := range keys {
			n := at[k]
			if n == nil {
				n = &core.LogNumber{Key: k, Name: cmp.Or(r.Machine.Name, r.Name)}
				at[k] = n
			}
			n.Runs++
			n.Problems += btoi(r.Problems+r.Unclear > 0)
			n.SlowestMS = max(n.SlowestMS, r.TookMS)
		}
	}
	out := make([]core.LogNumber, 0, len(at))
	for _, n := range at {
		out = append(out, *n)
	}
	newest := map[string]time.Time{}
	if by == "scan" {
		for _, x := range w.scans {
			newest[x.ID] = x.CreatedAt
		}
	}
	slices.SortFunc(out, func(a, b core.LogNumber) int {
		return cmp.Or(newest[b.Key].Compare(newest[a.Key]), b.Problems-a.Problems, b.Runs-a.Runs, strings.Compare(a.Key, b.Key))
	})
	return out[:min(len(out), most)], nil
}

func (t *deskTx) LogScans(ctx context.Context, f core.LogFilter) ([]core.LogScans, error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.LogScans
	seen := map[string]bool{}
	for _, r := range w.logsOf(f) {
		x, err := w.scan(r.ScanID)
		if err != nil || !r.named(f.Query) {
			continue
		}
		name := ""
		if i := slices.IndexFunc(w.schedules, func(s core.Schedule) bool { return s.ID == x.ScheduleID }); i >= 0 {
			name = w.schedules[i].Name
		}
		i := slices.IndexFunc(out, func(s core.LogScans) bool { return s.Kind == r.Kind && s.Schedule == name && s.Trigger == x.Trigger })
		if i < 0 {
			i, out = len(out), append(out, core.LogScans{Kind: r.Kind, Schedule: name, Trigger: x.Trigger})
		}
		out[i].Runs++
		if key := string(r.Kind) + x.ID; !seen[key] {
			seen[key] = true
			out[i].Scans++
		}
	}
	slices.SortStableFunc(out, func(a, b core.LogScans) int { return b.Runs - a.Runs })
	return out, nil
}

// ScanOrigin is what started a scan.
func (t *deskTx) ScanOrigin(ctx context.Context, id string) (core.ScanOrigin, error) {
	w, done := t.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err != nil {
		return core.ScanOrigin{}, err
	}
	out := core.ScanOrigin{Trigger: x.Trigger, By: x.RequestedBy}
	if i := slices.IndexFunc(w.schedules, func(s core.Schedule) bool { return s.ID == x.ScheduleID }); i >= 0 {
		out.Schedule = w.schedules[i].Name
	}
	return out, nil
}

func (t *deskTx) LogFacets(ctx context.Context, f core.LogFilter) ([]core.LogFacet, error) {
	w, done := t.open(ctx)
	defer done()
	f.Kinds, f.Results, f.Causes = nil, nil, nil
	var out []core.LogFacet
	for _, r := range w.logsOf(f) {
		if !r.named(f.Query) {
			continue
		}
		i := slices.IndexFunc(out, func(n core.LogFacet) bool { return n.Kind == r.Kind && n.Result == r.Result && n.Cause == r.Cause })
		if i < 0 {
			i, out = len(out), append(out, core.LogFacet{Kind: r.Kind, Result: r.Result, Cause: r.Cause})
		}
		out[i].Runs++
		out[i].Problems += btoi(r.Problems+r.Unclear > 0)
	}
	return out, nil
}

func good(r *runRecord) bool { return r.Result == core.LogRead || r.Result == core.LogPart }

func (t *deskTx) GoodRunBefore(ctx context.Context, machineID string, kind core.LogKind, before time.Time) (core.RunLog, bool, error) {
	w, done := t.open(ctx)
	defer done()
	for _, r := range w.logsOf(core.LogFilter{MachineID: machineID, Kinds: []core.LogKind{kind}}) {
		if good(r) && r.StartedAt.Before(before) {
			return r.RunLog, true, nil
		}
	}
	return core.RunLog{}, false, nil
}

func (t *deskTx) FactsOf(ctx context.Context, ids []string) (map[string]core.MachineFacts, error) {
	w, done := t.open(ctx)
	defer done()
	out := map[string]core.MachineFacts{}
	for _, r := range w.logsOf(core.LogFilter{}) {
		id := r.Machine.ID
		if _, ok := out[id]; ok || r.digest == "" || !good(r) || ids != nil && !slices.Contains(ids, id) {
			continue
		}
		out[id] = core.MachineFacts{MachineID: id, RunID: r.ID, ScanID: r.ScanID, Position: r.Position, At: r.StartedAt, ContentVersion: r.ContentVersion, SHA256: r.digest}
	}
	return out, nil
}

func (t *deskTx) FactsDocument(ctx context.Context, digest string) ([]byte, error) {
	w, done := t.open(ctx)
	defer done()
	r, err := w.logBy(func(r *runRecord) bool { return r.digest == digest })
	if err != nil {
		return nil, gone("list of facts")
	}
	return r.FactsJSON, nil
}

func (t *deskTx) FactsOfRun(ctx context.Context, id string) (string, error) {
	w, done := t.open(ctx)
	defer done()
	r, err := w.logBy(func(r *runRecord) bool { return r.ID == id })
	if err != nil {
		return "", err
	}
	if r.digest == "" {
		return "", core.NotFoundf("The facts behind this run are not there. They are kept for 90 days, and there are none for a machine that was not read, for a web address and for an access check.")
	}
	return r.digest, nil
}

func (t *deskTx) LogWatches(ctx context.Context, when time.Time) ([]core.LogWatch, error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.LogWatch
	for _, x := range w.watched {
		if m := w.machineAt[x.Machine.ID]; m != nil && x.Until.After(when) {
			x.Machine = m.Ref()
			out = append(out, x)
		}
	}
	return out, nil
}

func (t *deskTx) SetLogWatch(ctx context.Context, x core.LogWatch) error {
	w, done := t.open(ctx)
	defer done()
	w.watched = slices.DeleteFunc(w.watched, func(o core.LogWatch) bool { return o.Machine.ID == x.Machine.ID })
	if !x.Until.IsZero() {
		w.watched = append(w.watched, x)
	}
	return nil
}

func (t *deskTx) FindingsOn(ctx context.Context, machineID string, ids []string) (map[string]core.Finding, error) {
	w, done := t.open(ctx)
	defer done()
	out := map[string]core.Finding{}
	for _, f := range w.findings {
		if f.machine != nil && f.machine.ID == machineID && slices.Contains(ids, f.DetectionID) {
			out[f.DetectionID] = w.is(f)
		}
	}
	return out, nil
}
