package runlog

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestLimits: a machine that decides how many files there are cannot fill the disk, and
// it cannot push out the line that says why it was not read.
func TestLimits(t *testing.T) {
	r := New(core.RunLog{Kind: core.LogSSH, Level: core.LogEverything, Machine: core.MachineRef{Name: "x"}})
	log := r.Tracer()
	long := strings.Repeat("d", 200)
	for i := range 3 * core.MaxLogLines {
		log.Add(model.TraceNormal, time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFile, Path: fmt.Sprint("/etc/nginx/", long, i), Result: model.TraceRead})
	}
	r.Step(time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: "sshd", Result: model.TraceUnknown, Why: model.WhyPermission, Missing: []string{"sshd"}})
	for range 2 * core.MaxLogSteps {
		r.Step(time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceWarn, Msg: "again", Result: model.TraceOK})
	}
	rec := r.Record(End{Stored: &model.TraceEvent{Stage: model.StageStore, Event: model.TraceStored, Result: model.TraceOK}})
	size := 0
	for _, e := range rec.More {
		data, _ := json.Marshal(e)
		size += len(data)
	}
	if len(rec.More) > core.MaxLogLines || size > core.MaxLogBytes+1000 || len(rec.Steps) > core.MaxLogSteps+2 {
		t.Errorf("%d lines of %d bytes, %d steps", len(rec.More), size, len(rec.Steps))
	}
	if rec.Steps[0].Fact != "sshd" || rec.Result != core.LogPart || rec.Cause != core.CauseNotRead {
		t.Errorf("the reason is lost: %+v, %+v", rec.Steps[0], rec.RunLog)
	}
	last := rec.Steps[len(rec.Steps)-1]
	dropped := rec.Steps[len(rec.Steps)-2]
	if last.Event != model.TraceStored || dropped.Event != model.TraceDropped || dropped.Lines != rec.Dropped || rec.Dropped != 3*core.MaxLogLines+2*core.MaxLogSteps+1-len(rec.More)-core.MaxLogSteps {
		t.Errorf("the end: %+v, %+v, %d left out", dropped, last, rec.Dropped)
	}
	// A run that was left behind writes nothing more, and the record can be made again
	// when the transaction is repeated.
	log.Add(model.TraceSteps, time.Now(), model.TraceEvent{Event: model.TraceWarn})
	if again := r.Record(End{Stored: &model.TraceEvent{Event: model.TraceStored}}); again.Lines != rec.Lines || again.TookMS != rec.TookMS {
		t.Errorf("the second record has %d lines, the first one %d", again.Lines, rec.Lines)
	}
}

// TestStepsStaySmall: the steps are kept for more than a year, so a machine cannot make
// them long. The later ones lose their names and keep what happened and why.
func TestStepsStaySmall(t *testing.T) {
	r := New(core.RunLog{Kind: core.LogSSH})
	var names []string
	for i := range 10 {
		names = append(names, fmt.Sprint(strings.Repeat("\u00e4", 300), i))
	}
	for i := range core.MaxLogSteps {
		r.Step(time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: fmt.Sprint("kv./etc/", i), Result: model.TraceUnknown, Why: model.WhyPermission, Missing: names, Msg: strings.Repeat("x", 900), Asked: []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"}, AskedN: 4})
	}
	rec := r.Record(End{})
	data, err := json.Marshal(rec.Steps)
	if err != nil || len(data) > 3*core.MaxLogStepBytes {
		t.Errorf("%d kB of steps, %v", len(data)>>10, err)
	}
	first, last := rec.Steps[0], rec.Steps[len(rec.Steps)-1]
	if len(first.Missing) != 10 || first.Msg == "" || last.Missing != nil || last.Msg != "" || last.Why != model.WhyPermission || last.Fact == "" || len(last.Asked) != 3 || last.AskedN != 4 || rec.Problems != core.MaxLogSteps {
		t.Errorf("the first one %+v, the last one %+v, %d problems", first, last, rec.Problems)
	}
}

// TestTooManyFacts: a document that a machine has made too large is not kept, and the log
// says so.
func TestTooManyFacts(t *testing.T) {
	r := New(core.RunLog{Kind: core.LogSSH, Machine: core.MachineRef{Name: "x"}})
	f := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}, Pkg: map[string]model.PkgFact{}}
	for i := range 50_000 {
		f.Pkg[fmt.Sprintf("%0200d", i)] = model.PkgFact{Version: "1"}
	}
	r.KeepFacts(f)
	rec := r.Record(End{})
	if rec.FactsJSON != nil || rec.Result != core.LogPart || len(rec.Steps) != 1 || !rec.Steps[0].Problem() || rec.Steps[0].Why != model.WhyTooLarge || !strings.Contains(rec.Steps[0].Msg, "larger than 8 MB") {
		t.Errorf("%d bytes are kept, %s, %+v", len(rec.FactsJSON), rec.Result, rec.Steps)
	}
}

// TestChanges: a verdict that is another one belongs to the steps, whatever level it was
// written for, and one of the version data gets a line of its own.
func TestChanges(t *testing.T) {
	r := New(core.RunLog{Kind: core.LogSSH})
	log := r.Tracer()
	log.Add(model.TraceNormal, time.Now(), model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: "CVE-1", Result: string(model.VerdictExposed)})
	log.Add(model.TraceNormal, time.Now(), model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: "CVE-2", Result: string(model.VerdictNotAffected)})
	r.Step(time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: "kv./etc/x", Result: model.TraceUnknown, Why: model.WhyPermission, Missing: []string{"kv./etc/x"}, Asked: []string{"CVE-1", "CVE-3"}})
	rec := r.Record(End{Changes: []Change{{"CVE-1", string(model.VerdictAffectedNotExposed), string(model.VerdictExposed)}, {"CVE-9", core.LogNotFound, string(model.VerdictExposed)}}, Lost: []string{"kv./etc/x"}, Until: time.Date(2026, 12, 24, 5, 0, 0, 0, time.UTC)})
	if len(rec.Steps) != 3 || rec.Steps[0].Detection != "CVE-1" || rec.Steps[0].Was != string(model.VerdictAffectedNotExposed) || rec.Steps[1].Since != "2026-12-24" || rec.Steps[2].Detection != "CVE-9" || len(rec.More) != 1 {
		t.Errorf("%+v, %+v", rec.Steps, rec.More)
	}
	if rec.Cause != core.CauseReadLess || len(rec.Found) != 2 || rec.Found[1].Detection != "CVE-3" || strings.Contains(rec.Found[0].Same, "/etc") {
		t.Errorf("%+v", rec.Found)
	}
}

// TestLiveWhileItIsWritten is for the race detector.
func TestLiveWhileItIsWritten(t *testing.T) {
	r := New(core.RunLog{Kind: core.LogSSH})
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 500 {
			r.Tracer().Add(model.TraceNormal, time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceCommand, Argv: []string{fmt.Sprint(i)}, Result: model.TraceOK})
		}
		r.Record(End{})
	})
	last := 0
	for last < 500 {
		l := r.Live(last)
		for _, e := range l.Lines {
			if e.N != last+1 {
				t.Fatalf("line %d after %d", e.N, last)
			}
			last = e.N
		}
	}
	wg.Wait()
	if (*Recorder)(nil).Live(0) != nil || (*Recorder)(nil).Tracer() != nil {
		t.Error("no recorder has a log")
	}
}

// TestFactsDocument: two machines that are alike share a document, and neither the name
// of a machine nor what a program said is in it.
func TestFactsDocument(t *testing.T) {
	f := &model.Facts{OS: &model.OSFact{ID: "debian", PrettyName: "Debian \x1b[31m12"}, Unknown: []model.UnknownFact{{Path: "nginx", Reason: `nginx -T: exit 1: "unknown directive \"password hunter2\""`}},
		Instances: map[string][]model.Instance{"nginx": {{Unknown: []model.UnknownFact{{Path: "args", Reason: `ps: "token=abc"`}}}}}}
	one, err := FactsDocument(f)
	if err != nil {
		t.Fatal(err)
	}
	f.Target = &model.TargetInfo{ID: "ssh://scan@web-01:22"}
	two, _ := FactsDocument(f)
	if string(one) != string(two) {
		t.Error("the target is in the document")
	}
	for _, bad := range []string{"hunter2", "token=abc", "web-01", "\\u001b"} {
		if strings.Contains(string(two), bad) {
			t.Errorf("%q is in the document: %s", bad, two)
		}
	}
	if f.Unknown[0].Reason == "" || !strings.Contains(f.Unknown[0].Reason, "hunter2") || !strings.Contains(f.Instances["nginx"][0].Unknown[0].Reason, "abc") {
		t.Error("the facts of the scan were changed")
	}
}
