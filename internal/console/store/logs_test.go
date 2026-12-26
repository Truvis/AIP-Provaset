package store

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// logBench keeps scans with one machine each and the logs of them.
type logBench struct {
	*testing.T
	s *Store
	c *clock
}

// run stores a scan of a machine at a time and its log.
func (b logBench) run(m core.Machine, at time.Time, edit ...func(*core.RunLogRecord)) core.RunLogRecord {
	b.Helper()
	r := core.RunLogRecord{RunLog: core.RunLog{ID: core.NewID(), Kind: core.LogSSH, ScanID: core.NewID(), Machine: m.Ref(), Level: core.LogNormal, Result: core.LogRead, What: "Everything was read",
		Lines: 3, Engine: "0.5.0", ContentVersion: 42, StartedAt: at, TookMS: 600, Stages: []core.LogStage{{Stage: "read", Title: "Read", State: core.StageOK, MS: 450, Parts: 7}}},
		Steps:     []model.TraceEvent{{N: 2, T: 5, Stage: "read", Event: "fact", Fact: "sshd", Result: "read", Count: 4}},
		More:      []model.TraceEvent{{N: 1, T: 1, Stage: "read", Event: "command", Fact: "sshd", Argv: []string{"head", "-c", "1048577", "--", "/etc/ssh/sshd_config"}, Result: "read", Out: 3254}},
		FactsJSON: []byte(`{"os":{"id":"debian"}}`)}
	for _, e := range edit {
		e(&r)
	}
	update(b, b.s, func(tx core.Tx) error {
		if r.ScanID != "" && r.Machine.ID != "" {
			kind := core.KindScan
			if r.Kind == core.LogAccess {
				kind = core.KindAccess
			}
			if err := tx.InsertScan(ctx, core.Scan{ID: r.ScanID, Kind: kind, Trigger: core.TriggerManual, RequestedBy: anna, State: core.ScanCompleted, Strict: true, CreatedAt: at, StartedAt: at, FinishedAt: at.Add(time.Second)},
				[]core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, StartedAt: at, FinishedAt: at.Add(time.Second)}}); err != nil {
				return err
			}
		}
		return tx.SaveRunLog(ctx, r)
	})
	return r
}

func (b logBench) numbers(query string) (n int) {
	b.Helper()
	if err := b.s.read.QueryRow(query).Scan(&n); err != nil {
		b.Fatal(err)
	}
	return n
}

func logNames(list []core.RunLog) string {
	var out []string
	for _, r := range list {
		out = append(out, r.Name)
	}
	return strings.Join(out, " ")
}

func TestRunLogs(t *testing.T) {
	s, c := newStore(t)
	b := logBench{t, s, c}
	web, db, office := addMachine(t, s, "web-01", "web"), addMachine(t, s, "db-01", "database"), addMachine(t, s, "print-gw-01", "Office")
	problem := func(r *core.RunLogRecord) {
		r.Result, r.Cause, r.What, r.Problems, r.Unclear = core.LogPart, core.CauseReadLess, "Settings of cups-browsed could not be read any more", 1, 1
		r.Steps = append(r.Steps, model.TraceEvent{N: 3, Stage: "read", Event: "fact", Fact: "kv./etc/cups/cups-browsed.conf", Result: "unknown", Why: "permission", Asked: []string{"CVE-2024-47176"}})
		r.Found = []core.LogProblem{{N: 3, Detection: "CVE-2024-47176", Same: "fact kv./etc/cups/cups-browsed.conf permission"}, {N: 4, Detection: "CVE-2024-6387", Same: "x", Unclear: true}}
	}
	first := b.run(web, now.Add(-time.Hour))
	b.run(db, now.Add(-50*time.Minute), problem)
	last := b.run(office, now.Add(-40*time.Minute), problem, func(r *core.RunLogRecord) {
		r.TookMS, r.Level, r.Lines = 31_000, core.LogEverything, 9
		r.Extra = []model.TraceEvent{{N: 4, Stage: "read", Event: "stat", Path: "/etc/Only-Here", Result: "absent"}}
	})
	b.run(web, now.Add(-30*time.Minute), func(r *core.RunLogRecord) {
		r.Result, r.Cause, r.FactsJSON, r.Problems = core.LogFailed, string(core.ErrorLogin), nil, 1
	})
	b.run(core.Machine{}, now.Add(-20*time.Minute), func(r *core.RunLogRecord) {
		r.Kind, r.ScanID, r.ObjectID, r.Name, r.FactsJSON = core.LogDiscovery, "", core.NewID(), "10.20.1.0/24", nil
	})

	// What was stored comes back, and facts that are the same are there once.
	got := get(t, s, func(r core.Reader) (core.RunLog, error) { return r.RunLogOf(ctx, first.ScanID, 0) })
	if got.ID != first.ID || got.Name != "web-01" || got.Machine != web.Ref() || got.Stages[0].Parts != 7 || !got.Detail || !got.Facts || !got.StartedAt.Equal(first.StartedAt) || got.TookMS != 600 {
		t.Errorf("the log: %+v", got)
	}
	if n := b.numbers("SELECT count(*) FROM facts_documents"); n != 1 {
		t.Errorf("%d facts documents for three machines that are alike", n)
	}
	for level, want := range map[core.LogLevel]string{core.LogSteps: "2 3", core.LogNormal: "1 2 3", core.LogEverything: "1 2 3 4"} {
		var order []string
		for _, e := range get(t, s, func(r core.Reader) ([]model.TraceEvent, error) { return r.RunLogLines(ctx, last.ID, level) }) {
			order = append(order, fmt.Sprint(e.N))
		}
		if strings.Join(order, " ") != want {
			t.Errorf("%s has the lines %v", level, order)
		}
	}
	err := s.View(ctx, func(r core.Reader) error { _, err := r.RunLogOf(ctx, first.ScanID, 1); return err })
	wantCode(t, err, core.CodeNotFound)

	owner := ""
	for _, x := range []struct {
		f    core.LogFilter
		want string
	}{
		{core.LogFilter{}, "10.20.1.0/24 web-01 print-gw-01 db-01 web-01"},
		{core.LogFilter{Kinds: []core.LogKind{core.LogDiscovery}}, "10.20.1.0/24"},
		{core.LogFilter{Results: []core.LogResult{core.LogFailed}}, "web-01"},
		{core.LogFilter{Causes: []string{core.CauseReadLess}}, "print-gw-01 db-01"},
		{core.LogFilter{Levels: []core.LogLevel{core.LogEverything}}, "print-gw-01"},
		{core.LogFilter{MachineID: web.ID}, "web-01 web-01"},
		{core.LogFilter{MachineID: web.ID, Last: true}, "web-01"},
		{core.LogFilter{Last: true, Problems: true}, "web-01 print-gw-01 db-01"},
		{core.LogFilter{Tag: "office"}, "print-gw-01"},
		{core.LogFilter{Owner: &owner, Results: []core.LogResult{core.LogPart}}, "print-gw-01 db-01"},
		{core.LogFilter{Detection: "CVE-2024-6387"}, "print-gw-01 db-01"},
		{core.LogFilter{SameDigest: "fact kv./etc/cups/cups-browsed.conf permission"}, "print-gw-01 db-01"},
		{core.LogFilter{Same: core.LineRef(last.ID, 3)}, "print-gw-01 db-01"},
		{core.LogFilter{Same: core.LineRef(last.ID, 2)}, ""}, // a line without a problem
		{core.LogFilter{Same: "fact kv./etc/cups/cups-browsed.conf permission"}, ""},
		{core.LogFilter{SlowerThan: 30}, "print-gw-01"},
		{core.LogFilter{On: "2026-12-24"}, ""},
		{core.LogFilter{On: "2026-12-25", Query: "GW"}, "print-gw-01"},
	} {
		if got := logNames(pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.RunLog], error) { return r.RunLogs(ctx, x.f, p) })); got != x.want {
			t.Errorf("%+v gives %q, not %q", x.f, got, x.want)
		}
	}

	// A text is looked for in the lines, page by page, and with an end.
	find := func(text string, limit, most int) (all []string, opened int) {
		page := core.Page{Limit: limit}
		for range 20 {
			view(t, s, func(r core.Reader) error {
				list, n, err := r.RunLogsWith(ctx, core.LogFilter{Query: text}, page, most)
				opened, page.Cursor = opened+n, list.Next
				for _, x := range list.Items {
					all = append(all, x.Name)
				}
				return err
			})
			if page.Cursor == "" {
				return all, opened
			}
		}
		t.Fatal("the search does not end")
		return nil, 0
	}
	for text, want := range map[string]string{"SSHD_CONFIG": "10.20.1.0/24 web-01 print-gw-01 db-01 web-01", "/etc/only-here": "print-gw-01", "cve-2024-47176": "print-gw-01 db-01", "web-0": "web-01 web-01", "nowhere": ""} {
		for _, limit := range []int{1, 2, 50} {
			if got, _ := find(text, limit, 3); strings.Join(got, " ") != want {
				t.Errorf("%q with %d in a page: %v", text, limit, got)
			}
		}
	}

	// Numbers for the filters and the groups.
	for by, want := range map[string]string{
		"": ":5:3", "kind": "ssh:4:3 discovery:1:0", "result": "part:2:2 failed:1:1 read:2:0", "detection": "CVE-2024-47176:2:2 CVE-2024-6387:2:2", "machine": "web-01:2:1",
	} {
		list := get(t, s, func(r core.Reader) ([]core.LogNumber, error) { return r.LogNumbers(ctx, core.LogFilter{}, by, 10) })
		var got []string
		for _, n := range list {
			got = append(got, fmt.Sprintf("%s:%d:%d", max(n.Name, n.Key), n.Runs, n.Problems))
		}
		if by == "machine" {
			got = got[:1]
			if !strings.HasPrefix(got[0], "web-01") && !strings.HasPrefix(got[0], web.ID) {
				t.Errorf("machines: %v", list)
			}
			continue
		}
		if strings.Join(got, " ") != want {
			t.Errorf("by %q: %v", by, got)
		}
	}

	// By scan the newest comes first, and what is no scan is one group without a key.
	scans := get(t, s, func(r core.Reader) ([]core.LogNumber, error) { return r.LogNumbers(ctx, core.LogFilter{}, "scan", 10) })
	if len(scans) != 5 || scans[0].Key != "" || scans[2].Key != last.ScanID || scans[4].Key != first.ScanID {
		t.Errorf("by scan: %+v", scans)
	}
	if one := get(t, s, func(r core.Reader) (core.List[core.RunLog], error) {
		return r.RunLogs(ctx, core.LogFilter{ScanID: last.ScanID}, core.Page{})
	}); logNames(one.Items) != "print-gw-01" {
		t.Errorf("the logs of one scan: %s", logNames(one.Items))
	}
	update(t, s, func(tx core.Tx) error {
		return tx.InsertSchedule(ctx, core.Schedule{ID: "nightly", Name: "Nightly scan", Machines: []core.MachineRef{web.Ref()}, Cadence: core.Cadence{Kind: core.CadenceDaily, Zone: "UTC"}, CreatedBy: anna, CreatedAt: now})
	})
	if _, err := s.write.Exec("UPDATE scans SET schedule_id = 'nightly', trigger = 'schedule' WHERE id IN (?, ?)", first.ScanID, last.ScanID); err != nil {
		t.Fatal(err)
	}
	if got := get(t, s, func(r core.Reader) ([]core.LogScans, error) { return r.LogScans(ctx, core.LogFilter{}) }); len(got) != 2 ||
		!slices.Contains(got, core.LogScans{Kind: core.LogSSH, Schedule: "Nightly scan", Trigger: core.TriggerSchedule, Scans: 2, Runs: 2}) || !slices.Contains(got, core.LogScans{Kind: core.LogSSH, Trigger: core.TriggerManual, Scans: 2, Runs: 2}) {
		t.Errorf("the scans of the groups: %+v", got)
	}

	// The facts of the last good scan: web-01 has failed since then.
	facts := get(t, s, func(r core.Reader) (map[string]core.MachineFacts, error) { return r.FactsOf(ctx, nil) })
	if len(facts) != 3 || facts[web.ID].RunID != first.ID || facts[web.ID].ContentVersion != 42 || !facts[web.ID].Strict {
		t.Errorf("the facts: %+v", facts)
	}
	if one := get(t, s, func(r core.Reader) (map[string]core.MachineFacts, error) { return r.FactsOf(ctx, []string{db.ID}) }); len(one) != 1 {
		t.Errorf("the facts of one machine: %+v", one)
	}
	if doc := get(t, s, func(r core.Reader) ([]byte, error) { return r.FactsDocument(ctx, facts[web.ID].SHA256) }); string(doc) != `{"os":{"id":"debian"}}` {
		t.Errorf("the document: %s", doc)
	}
	if v := get(t, s, func(r core.Reader) ([]int64, error) { return r.ContentOfFacts(ctx) }); !slices.Equal(v, []int64{42}) {
		t.Errorf("versions of the content: %v", v)
	}
	if before, ok, err := func() (r core.RunLog, ok bool, err error) {
		view(t, s, func(rd core.Reader) error { r, ok, err = rd.GoodRunBefore(ctx, web.ID, core.LogSSH, now); return err })
		return r, ok, err
	}(); err != nil || !ok || before.ID != first.ID {
		t.Errorf("the good run before: %+v, %v", before, err)
	}
}

// TestPurgeLogs moves the clock over every time in the contract. The last good log
// and the last failed one of a machine stay whole, and so do the facts of the last
// good scan.
func TestPurgeLogs(t *testing.T) {
	s, c := newStore(t)
	b := logBench{t, s, c}
	m, quiet := addMachine(t, s, "web-01"), addMachine(t, s, "quiet")
	failed := func(r *core.RunLogRecord) {
		r.Result, r.Cause, r.FactsJSON = core.LogFailed, string(core.ErrorLogin), nil
	}
	everything := func(r *core.RunLogRecord) {
		r.Level, r.Extra = core.LogEverything, []model.TraceEvent{{N: 9, Event: "stat", Path: "/x"}}
	}
	day := 24 * time.Hour
	old := b.run(m, now, everything, func(r *core.RunLogRecord) { r.FactsJSON = []byte(`{"first":1}`) })
	oldFailed := b.run(m, now.Add(time.Hour), failed)
	lastFailed := b.run(m, now.Add(2*time.Hour), failed)
	last := b.run(m, now.Add(3*time.Hour), everything)
	b.run(m, now.Add(4*time.Hour), func(r *core.RunLogRecord) { r.Kind = core.LogAccess }) // no scan: it ends nothing
	alone := b.run(quiet, now, everything)
	b.run(core.Machine{}, now, func(r *core.RunLogRecord) { r.Kind, r.ScanID, r.Name, r.FactsJSON = core.LogContent, "", "43", nil })

	purge := func(after time.Duration) {
		t.Helper()
		c.t = now.Add(after)
		update(t, s, func(tx core.Tx) error {
			_, err := tx.PurgeLogs(ctx, core.LogKeep{Steps: c.t.Add(-400 * day), Detail: c.t.Add(-core.KeepLogDetail), Extra: c.t.Add(-core.KeepLogExtra), Facts: c.t.Add(-core.KeepFacts)})
			return err
		})
	}
	// parts says which of the lines and facts are left: "sde f".
	parts := func(r core.RunLogRecord) string {
		t.Helper()
		var steps, detail, extra, facts bool
		if err := s.read.QueryRow("SELECT steps IS NOT NULL, detail IS NOT NULL, extra IS NOT NULL, facts IS NOT NULL FROM run_logs WHERE id = ?", r.ID).Scan(&steps, &detail, &extra, &facts); err != nil {
			return "gone"
		}
		out := ""
		for name, on := range map[string]bool{"1s": steps, "2d": detail, "3e": extra, "4f": facts} {
			if on {
				out += name + " "
			}
		}
		list := strings.Fields(out)
		slices.Sort(list)
		return strings.Join(list, " ")
	}
	for _, x := range []struct {
		after                            time.Duration
		old, oldFailed, lastFailed, last string
		content                          int
	}{
		{6 * day, "1s 2d 3e 4f", "1s 2d", "1s 2d", "1s 2d 3e 4f", 1},
		{8 * day, "1s 2d 4f", "1s 2d", "1s 2d", "1s 2d 3e 4f", 1},
		{31 * day, "1s 4f", "1s", "1s 2d", "1s 2d 3e 4f", 0},
		{91 * day, "1s", "1s", "1s 2d", "1s 2d 3e 4f", 0},
		{401 * day, "gone", "gone", "1s 2d", "1s 2d 3e 4f", 0},
	} {
		purge(x.after)
		if got := []string{parts(old), parts(oldFailed), parts(lastFailed), parts(last), parts(alone)}; !slices.Equal(got, []string{x.old, x.oldFailed, x.lastFailed, x.last, "1s 2d 3e 4f"}) {
			t.Errorf("after %s: %q", x.after, got)
		}
		if n := b.numbers("SELECT count(*) FROM run_logs WHERE kind = 'content'"); n != x.content {
			t.Errorf("after %s there are %d looks for content", x.after, n)
		}
	}
	if n := b.numbers("SELECT count(*) FROM facts_documents"); n != 1 {
		t.Errorf("%d facts documents are left", n)
	}

	// The dates on a page follow the same rules.
	c.t = now
	fresh := b.run(quiet, now.Add(time.Minute))
	list := get(t, s, func(r core.Reader) (core.List[core.RunLog], error) {
		return r.RunLogs(ctx, core.LogFilter{MachineID: quiet.ID}, core.Page{})
	})
	if len(list.Items) != 2 || list.Items[0].ID != fresh.ID || !list.Items[0].DetailUntil.IsZero() || !list.Items[1].DetailUntil.Equal(now.Add(core.KeepLogDetail)) {
		t.Errorf("the dates: %+v", list.Items)
	}

	// The log of a machine goes with the machine.
	if _, err := s.write.Exec("DELETE FROM machines WHERE id = ?", quiet.ID); err != nil {
		t.Fatal(err)
	}
	if n := b.numbers("SELECT count(*) FROM run_logs WHERE object_name = 'quiet'"); n != 0 {
		t.Errorf("%d logs of a machine that is gone", n)
	}
}

// TestOneMachineCannotFillTheDisk: a machine that has something new to say for every scan
// keeps the newest logs, and the others keep all of theirs.
func TestOneMachineCannotFillTheDisk(t *testing.T) {
	s, c := newStore(t)
	b := logBench{t, s, c}
	loud, quiet := addMachine(t, s, "loud"), addMachine(t, s, "quiet")
	noise := func(n int) string {
		x := make([]byte, n)
		for i := range x {
			x[i] = byte('a' + rand.IntN(26))
		}
		return string(x)
	}
	same := []byte(`{"doc":"` + noise(8000) + `"}`)
	var logs []core.RunLogRecord
	for i := range 10 {
		at := now.Add(time.Duration(i) * time.Minute)
		logs = append(logs, b.run(loud, at, func(r *core.RunLogRecord) {
			r.FactsJSON = []byte(`{"doc":"` + noise(8000) + `"}`)
			r.More = []model.TraceEvent{{N: 1, Event: "file", Path: noise(8000)}}
		}))
		b.run(quiet, at, func(r *core.RunLogRecord) { r.FactsJSON = same })
	}
	failed := b.run(loud, now.Add(-time.Hour), func(r *core.RunLogRecord) {
		r.Result, r.Cause, r.FactsJSON = core.LogFailed, string(core.ErrorLogin), nil
		r.More = []model.TraceEvent{{N: 1, Event: "file", Path: noise(8000)}}
	})
	size := func(m core.Machine) int {
		return b.numbers("SELECT sum(coalesce(length(detail), 0)) + (SELECT sum(length(contents)) FROM facts_documents WHERE seq IN (SELECT facts FROM run_logs WHERE machine_id = '" + m.ID + "')) FROM run_logs WHERE machine_id = '" + m.ID + "'")
	}
	before, calm := size(loud), size(quiet)
	const most = 40_000
	if before < 2*most {
		t.Fatalf("only %d bytes were stored", before)
	}
	update(t, s, func(tx core.Tx) error {
		_, err := tx.PurgeLogs(ctx, core.LogKeep{MachineBytes: most})
		return err
	})
	if got := size(loud); got > most+10_000 || got < most/2 { // the last failed run stays on top
		t.Errorf("%d bytes are left of %d", got, before)
	}
	if got := size(quiet); got != calm {
		t.Errorf("the machine that says the same every time had %d bytes and has %d", calm, got)
	}
	for id, want := range map[string]bool{logs[0].ID: false, logs[9].ID: true, failed.ID: true} {
		r := get(t, s, func(r core.Reader) (core.RunLog, error) { return r.RunLog(ctx, id) })
		if r.Detail != want || r.Facts != (id == logs[9].ID) {
			t.Errorf("%s: detail %v, facts %v", r.StartedAt, r.Detail, r.Facts)
		}
	}
	// The steps of all of them are there.
	if n := b.numbers("SELECT count(*) FROM run_logs WHERE machine_id = '" + loud.ID + "' AND length(steps) > 0"); n != 11 {
		t.Errorf("%d logs are left", n)
	}
}

// TestFactsOfTheLastScanOnly: when the last scan has kept no facts, because they were too
// large, those of the scan before are no answer for today.
func TestFactsOfTheLastScanOnly(t *testing.T) {
	s, c := newStore(t)
	b := logBench{t, s, c}
	m := addMachine(t, s, "web-01")
	have := func() int {
		return len(get(t, s, func(r core.Reader) (map[string]core.MachineFacts, error) { return r.FactsOf(ctx, []string{m.ID}) }))
	}
	b.run(m, now)
	b.run(m, now.Add(time.Minute), func(r *core.RunLogRecord) { r.Kind, r.FactsJSON = core.LogAccess, nil })
	b.run(m, now.Add(2*time.Minute), func(r *core.RunLogRecord) { r.Result, r.FactsJSON = core.LogFailed, nil })
	if n := have(); n != 1 {
		t.Errorf("an access check and a scan that failed take the facts away: %d", n)
	}
	b.run(m, now.Add(3*time.Minute), func(r *core.RunLogRecord) { r.Result, r.FactsJSON = core.LogPart, nil })
	if n := have(); n != 0 {
		t.Error("facts of the scan before the last good one")
	}
}

func TestLogWatches(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	set := func(until time.Time) {
		update(t, s, func(tx core.Tx) error {
			return tx.SetLogWatch(ctx, core.LogWatch{Machine: m.Ref(), Until: until, By: anna})
		})
	}
	on := func(at time.Time) []core.LogWatch {
		return get(t, s, func(r core.Reader) ([]core.LogWatch, error) { return r.LogWatches(ctx, at) })
	}
	set(now.Add(time.Hour))
	set(now.Add(2 * time.Hour))
	if w := on(now); len(w) != 1 || w[0].Machine != m.Ref() || !w[0].Until.Equal(now.Add(2*time.Hour)) || w[0].By != anna {
		t.Errorf("watches: %+v", w)
	}
	if w := on(now.Add(2 * time.Hour)); len(w) != 0 {
		t.Errorf("after its end: %+v", w)
	}
	if set(now.Add(25 * 24 * time.Hour)); len(on(now)) != 0 {
		t.Error("everything is written down until a day that a wrong clock has chosen")
	}
	set(time.Time{})
	if w := on(now); len(w) != 0 {
		t.Errorf("ended by a person: %+v", w)
	}
	err := s.Update(ctx, func(tx core.Tx) error {
		return tx.SetLogWatch(ctx, core.LogWatch{Machine: core.MachineRef{ID: core.NewID()}, Until: now, By: anna})
	})
	wantCode(t, err, core.CodeNotFound)
}
