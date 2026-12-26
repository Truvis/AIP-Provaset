package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// logOf returns the log of the only machine of a scan with all its lines.
func (b *bench) logOf(s core.Scan) (core.RunLog, []model.TraceEvent) {
	b.t.Helper()
	run := ask(b, func(r core.Reader) (core.RunLog, error) { return r.RunLogOf(bg, s.ID, 0) })
	return run, ask(b, func(r core.Reader) ([]model.TraceEvent, error) { return r.RunLogLines(bg, run.ID, core.LogEverything) })
}

func linesOf(lines []model.TraceEvent, event string) (out []model.TraceEvent) {
	for _, e := range lines {
		if e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

func stagesIn(r core.RunLog) string {
	var out []string
	for _, s := range r.Stages {
		out = append(out, s.Stage+" "+s.State)
	}
	return strings.Join(out, ", ")
}

// TestLogOverSSH follows one machine through its logs: no approved key, no login, a
// good scan, and one in which a file can no longer be read. Then every place that
// the machine controls holds a secret, and none of it may be in what is stored.
func TestLogOverSSH(t *testing.T) {
	const mark = "LEAK-MARK"
	r := newRealBench(t)
	srv := serveSSH(t, hostKey(t))
	srv.change(func() {
		srv.version = "SSH-2.0-x password=" + mark
		srv.says = "nginx: [emerg] unknown directive \"" + mark + "\" in /etc/nginx/nginx.conf:3\n"
		srv.files = map[string]string{
			"/etc/os-release":       "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"token=" + mark + "\"\n",
			"/var/lib/dpkg/status":  "Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh\nVersion: 1:9.2p1-2+deb12u2\n\nPackage: nginx\nStatus: install ok installed\nVersion: 1.18.0-6\n",
			"/etc/ssh/sshd_config":  "LoginGraceTime 120\n",
			"/etc/nginx/nginx.conf": "http { proxy_set_header Authorization \"Basic " + mark + "\"; resolver 10.0.0.1; include /etc/nginx/api_key=" + mark + "/*.conf; }\n",
		}
	})
	m := r.ssh("web-01", srv.addr, r.key)
	everything := func() core.Scan {
		s, err := r.scans.Start(bg, operator, core.NewScan{MachineIDs: []string{m.ID}, LogLevel: core.LogEverything})
		no(t, err)
		return r.done(s.ID)
	}

	run, _ := r.logOf(everything())
	if run.Kind != core.LogSSH || run.Result != core.LogFailed || run.Cause != string(core.ErrorHostKey) || run.Problems != 1 || !strings.Contains(run.What, "nobody has approved it yet") {
		t.Errorf("no approved key: %+v", run)
	}
	if got := stagesIn(run); got != "connect problem, login none, read none, decide none, store ok" {
		t.Errorf("the stages: %s", got)
	}
	r.approve(m)
	run, _ = r.logOf(everything())
	if run.Cause != string(core.ErrorLogin) || stagesIn(run) != "connect ok, login problem, read none, decide none, store ok" || run.Facts {
		t.Errorf("no login: %+v", run)
	}
	srv.change(func() { srv.authorized = publicKey(t, r.key) })
	good := everything()
	run, lines := r.logOf(good)
	if run.Result == core.LogFailed || run.Level != core.LogEverything || run.ContentVersion != 1 || run.Engine != scan.Version() || !run.Facts || !run.Detail || run.Lines != len(lines) {
		t.Errorf("a good scan: %+v", run)
	}
	if l := linesOf(lines, model.TraceLogin); len(l) != 1 || l[0].Key != "fleet" || l[0].Result != model.TraceOK {
		t.Errorf("the login: %+v", l)
	}
	var verdict model.TraceEvent
	for _, e := range linesOf(lines, model.TraceVerdict) {
		if e.Detection == "CVE-2024-6387" {
			verdict = e
		}
	}
	if verdict.Was != core.LogNotFound || verdict.Result == "" {
		t.Errorf("the new finding is not in the steps: %+v", verdict)
	}
	steps := ask(r.bench, func(rd core.Reader) ([]model.TraceEvent, error) { return rd.RunLogLines(bg, run.ID, core.LogSteps) })
	if len(linesOf(steps, model.TraceVerdict)) == 0 || len(linesOf(steps, model.TraceCommand)) != 0 {
		t.Errorf("the steps: %+v", steps)
	}
	for i, e := range lines {
		if i > 0 && e.N <= lines[i-1].N {
			t.Errorf("line %d comes after %d", e.N, lines[i-1].N)
		}
	}

	// A file that could be read then and not now.
	r.wait(24 * time.Hour)
	srv.change(func() { delete(srv.files, "/etc/ssh/sshd_config"); srv.says = "stat: '/etc/ssh/sshd_config': " + mark })
	bad := everything()
	// Nothing that the machine has said is in the database.
	var stored []string
	for _, s := range []core.Scan{good, bad} {
		run, lines := r.logOf(s)
		data, err := json.Marshal(lines)
		no(t, err)
		stored = append(stored, string(data))
		digest := ask(r.bench, func(rd core.Reader) (string, error) { return rd.FactsOfRun(bg, run.ID) })
		stored = append(stored, string(ask(r.bench, func(rd core.Reader) ([]byte, error) { return rd.FactsDocument(bg, digest) })))
	}
	for _, text := range stored {
		for rest := text; ; {
			i := strings.Index(rest, mark)
			if i < 0 {
				break
			}
			t.Errorf("a secret is stored: ...%s...", rest[max(0, i-120):min(len(rest), i+30)])
			rest = rest[i+len(mark):]
		}
	}
	if !strings.Contains(stored[0], "/etc/ssh/sshd_config") {
		t.Errorf("the log has no commands: %s", stored[0])
	}
	if strings.Contains(stored[1], "web-01") || strings.Contains(stored[1], srv.addr) || strings.Contains(stored[1], "collected_at") {
		t.Errorf("the facts have a name, an address or a time in them: %s", stored[1])
	}
}

// TestLogOfTheWeb: requests with the names of the headers, and no value.
func TestLogOfTheWeb(t *testing.T) {
	const mark = "LEAK-MARK"
	r := newRealBench(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Server", "nginx/1.20.0")
		w.Header().Set("Set-Cookie", "session="+mark)
		w.Header().Set("X-"+strings.Repeat("a", 500), mark)
		if req.URL.Path == "/" && req.URL.RawQuery == "" {
			http.Redirect(w, req, "/login;jsessionid="+mark+"?token="+mark, http.StatusFound)
		}
	}))
	defer srv.Close()
	m := core.Machine{ID: core.NewID(), Name: "shop", Kind: core.AccessWeb, Target: srv.URL, Tags: []string{}, Enabled: true, HostKey: core.HostKeyNone,
		Importance: core.ImportanceNormal, Internet: core.ReachYes, CreatedBy: operator.Actor(), CreatedAt: r.time()}
	r.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
	run, lines := r.logOf(r.scan(m))
	if run.Kind != core.LogWeb || run.Result != core.LogRead || stagesIn(run) != "connect ok, ask ok, decide ok, store ok" || run.Facts {
		t.Errorf("%+v", run)
	}
	requests := linesOf(lines, model.TraceRequest)
	if len(requests) != 2 || requests[0].Status != 302 || requests[1].Path != "/login" || !slices.Contains(requests[0].Headers, "Set-Cookie") {
		t.Errorf("the requests: %+v", requests)
	}
	if p := linesOf(lines, model.TraceProbe); len(p) != 1 || p[0].Have != "1.20.0" || p[0].Result != model.TraceTrue {
		t.Errorf("the probe: %+v", p)
	}
	if data, _ := json.Marshal(lines); strings.Contains(string(data), mark) {
		t.Errorf("the value of a header is in the log: %s", data)
	}
	srv.Close()
	run, _ = r.logOf(r.scan(m))
	if run.Result != core.LogFailed || run.Cause != string(core.ErrorUnreachable) || !strings.Contains(stagesIn(run), "connect problem") {
		t.Errorf("a server that is gone: %+v", run)
	}
}

// TestLogLevels: the console has a usual level, a scan can have its own, and a machine
// that somebody looks at writes everything down for some time.
func TestLogLevels(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	traced := func(_ context.Context, set *content.Set, o scan.Options) answer {
		log := o.Trace("rootfs:/mnt/a")
		for level := model.TraceSteps; level <= model.TraceEverything; level++ {
			log.Add(level, time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFile, Result: model.TraceRead, Path: "/" + level.String()})
		}
		return clean(nil, set, o)
	}
	b.host(m, traced)
	setting := func(level core.LogLevel) {
		b.update(func(tx core.Tx) error {
			value, _ := json.Marshal(level)
			return tx.SetSetting(bg, core.Setting{Key: core.SettingLogLevel, Value: value, UpdatedAt: b.time()})
		})
	}
	for _, x := range []struct {
		name string
		edit func()
		in   core.LogLevel
		want core.LogLevel
		n    int
	}{
		{"as it comes", func() {}, "", core.LogNormal, 2},
		{"an admin has lowered it", func() { setting(core.LogSteps) }, "", core.LogSteps, 1},
		{"for one scan", func() {}, core.LogEverything, core.LogEverything, 3},
		{"for one machine", func() {
			b.update(func(tx core.Tx) error {
				return tx.SetLogWatch(bg, core.LogWatch{Machine: m.Ref(), Until: b.time().Add(time.Hour), By: operator.Actor()})
			})
		}, "", core.LogEverything, 3},
		{"until its time is over", func() { b.wait(2 * time.Hour) }, "", core.LogSteps, 1},
		{"back again", func() { setting(core.LogNormal) }, "", core.LogNormal, 2},
	} {
		x.edit()
		s, err := b.scans.Start(bg, operator, core.NewScan{MachineIDs: []string{m.ID}, LogLevel: x.in})
		no(t, err)
		run, lines := b.logOf(b.done(s.ID))
		if run.Level != x.want || len(linesOf(lines, model.TraceFile)) != x.n {
			t.Errorf("%s: %s with %d lines", x.name, run.Level, len(linesOf(lines, model.TraceFile)))
		}
	}
	if _, err := b.scans.Start(bg, operator, core.NewScan{MachineIDs: []string{m.ID}, LogLevel: "all"}); err == nil {
		t.Error("a level that does not exist")
	}
}

// TestLiveLog looks at a log while the machine is read, cancels the scan, and finds
// what was written until then. A machine that writes without an end fills its own
// place and no other.
func TestLiveLog(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	wrote := make(chan struct{})
	b.host(m, func(ctx context.Context, _ *content.Set, o scan.Options) answer {
		log := o.Trace("x")
		log.Add(model.TraceSteps, time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: "sshd", Result: model.TraceUnknown, Why: model.WhyPermission, Asked: []string{"CVE-1"}})
		for i := range core.MaxLogLines + 100 {
			log.Add(model.TraceNormal, time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFile, Result: model.TraceRead, Path: fmt.Sprint("/", i)})
		}
		log.Add(model.TraceSteps, time.Now(), model.TraceEvent{Stage: model.StageDecide, Event: model.TraceChecks, Result: model.TraceOK, Count: 3})
		close(wrote)
		<-ctx.Done()
		log.Add(model.TraceSteps, time.Now(), model.TraceEvent{Event: model.TraceWarn, Msg: "after the end"})
		return answer{}
	})
	s := b.queue(m)
	<-wrote
	live, err := b.engine.Log(bg, s.ID, 0, 0)
	if err != nil || live == nil {
		t.Fatalf("no log while it runs: %v", err)
	}
	if !live.Run.Running || live.Run.Machine != m.Ref() || live.Run.Problems != 1 || stagesIn(live.Run) != "read problem, decide now, store none" || len(live.Lines) != core.MaxLogLines+2 {
		t.Errorf("while it runs: %+v with %d lines", live.Run, len(live.Lines))
	}
	if more, _ := b.engine.Log(bg, s.ID, 0, live.Last-1); len(more.Lines) != 1 || more.Lines[0].Event != model.TraceChecks {
		t.Errorf("after a number: %+v", more.Lines)
	}
	for _, x := range []struct {
		id string
		n  int
	}{{s.ID, 1}, {core.NewID(), 0}} {
		if l, err := b.engine.Log(bg, x.id, x.n, 0); l != nil || err != nil {
			t.Errorf("a machine that does not run: %+v, %v", l, err)
		}
	}
	no(t, b.scans.Cancel(bg, operator, s.ID))
	b.done(s.ID)
	run, lines := b.logOf(s)
	if run.Result != core.LogCancelled || run.Dropped != 100 || len(linesOf(lines, model.TraceFile)) != core.MaxLogLines || len(linesOf(lines, model.TraceFact)) != 1 {
		t.Errorf("after it was cancelled: %+v", run)
	}
	if d := linesOf(lines, model.TraceDropped); len(d) != 1 || d[0].Lines != 100 {
		t.Errorf("the lines that did not fit: %+v", d)
	}
	if l, _ := b.engine.Log(bg, s.ID, 0, 0); l != nil {
		t.Error("the log is still live")
	}
	list := ask(b, func(r core.Reader) (core.List[core.RunLog], error) {
		return r.RunLogs(bg, core.LogFilter{Detection: "CVE-1"}, core.Page{})
	})
	if len(list.Items) != 1 {
		t.Errorf("the detection that wanted the fact: %+v", list.Items)
	}
}

// TestLogOfReadingLess: a fact that was read before says so, with the day.
func TestLogOfReadingLess(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	fact := func(result string) func(context.Context, *content.Set, scan.Options) answer {
		return func(_ context.Context, set *content.Set, o scan.Options) answer {
			e := model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: "sshd", Result: result}
			a := clean(nil, set, o)
			if result == model.TraceUnknown {
				e.Why, e.Missing, e.Asked, e.AskedN = model.WhyPermission, []string{"sshd"}, []string{"CVE-1", "CVE-2"}, 2
				a.unknown = []string{"sshd"}
			}
			o.Trace("x").Add(model.TraceSteps, time.Now(), e)
			return a
		}
	}
	b.host(m, fact(model.TraceRead))
	b.done(b.queue(m).ID)
	b.wait(24 * time.Hour)
	b.host(m, fact(model.TraceUnknown))
	run, lines := b.logOf(b.done(b.queue(m).ID))
	e := linesOf(lines, model.TraceFact)[0]
	if e.Was != model.TraceRead || e.Since != "2026-12-25" || run.Cause != core.CauseReadLess || run.Result != core.LogPart || run.What != "Settings of the ssh server could not be read any more: permission denied. It could be read until 25 December 2026" {
		t.Errorf("%+v\n%+v", run, e)
	}
}

// TestLogOfContent: each look for content has a log, also one that failed.
func TestLogOfContent(t *testing.T) {
	b := newBench(t)
	set := contentSet(1, "CVE-1", "CVE-2")
	set.Skipped = []model.SkippedDetection{{ID: "CVE-9", Path: "detections/CVE-9.json", Reason: `the text "LEAK" is not valid`}}
	b.deliver(set)
	no(t, b.content.pullOnce(bg, core.System("content")))
	b.deliver(contentSet(2, "CVE-1!", "CVE-3"))
	no(t, b.content.pullOnce(bg, core.System("content")))
	no(t, b.content.pullOnce(bg, core.System("content")))
	b.deliver(nil)
	b.content.pullOnce(bg, core.System("content"))
	list := ask(b, func(r core.Reader) (core.List[core.RunLog], error) {
		return r.RunLogs(bg, core.LogFilter{Kinds: []core.LogKind{core.LogContent}}, core.Page{})
	})
	what := map[string]core.RunLog{}
	for _, r := range list.Items {
		what[r.What] = r
	}
	first, second := what["CVE-9 was left out"], what["Version 2 is in use, with 2 detections"]
	if len(list.Items) != 4 || first.Problems != 1 || second.ContentVersion != 2 || what["Nothing new. Version 2 stays in use"].ID == "" || what["No content came from the source. The one in use stays"].Result != core.LogFailed {
		t.Errorf("the logs: %+v", what)
	}
	lines := ask(b, func(r core.Reader) ([]model.TraceEvent, error) { return r.RunLogLines(bg, second.ID, core.LogNormal) })
	var ids []string
	for _, e := range linesOf(lines, model.TraceContent) {
		if e.Stage == model.StageStore {
			if text, _ := core.LogText(&e); text != "Stored: 2 detections, 2 of them new or changed" {
				t.Errorf("the end: %s", text)
			}
			continue
		}
		ids = append(ids, e.Detection)
	}
	if slices.Sort(ids); strings.Join(ids, " ") != "CVE-1 CVE-3" {
		t.Errorf("what is new: %v", ids)
	}
	lines = ask(b, func(r core.Reader) ([]model.TraceEvent, error) { return r.RunLogLines(bg, first.ID, core.LogNormal) })
	if data, _ := json.Marshal(lines); strings.Contains(string(data), "LEAK") {
		t.Errorf("a quoted text is in the log: %s", data)
	}
}
