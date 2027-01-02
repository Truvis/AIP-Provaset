package logs

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/model"
)

// The tests of this file are attempts to get something out of the logs that a role must
// not see, or to get "does not have it" for a machine of which nobody knows.

// TestNoRoleLearnsAPath: the reason of an answer can begin with the place of a file, and
// so can the filter of a log. Only who may see commands gets one.
func TestNoRoleLearnsAPath(t *testing.T) {
	b := newBench(t)
	b.set(42, sample)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01.example.internal:22")
	const place = "/etc/cups/customer-acme.conf"
	s := b.scan(m, debian(t, nil), 42, func(_ *runlog.End, f *model.Facts) {
		f.Unknown = append([]model.UnknownFact{{Path: "kv./etc/cups/cups-browsed.conf", Reason: place + ": permission denied"}}, f.Unknown...)
		f.KV = nil
	})
	ask := func(p core.Principal) string {
		t.Helper()
		w, err := b.Why(bg, p, m.ID, "CVE-2024-47176")
		no(t, err)
		if w.Verdict != model.VerdictAffectedExposureUnknown {
			t.Fatalf("the question is another one: %+v", w)
		}
		w.Steps = nil // a reviewer reads which facts a condition needs
		one, err := json.Marshal(w)
		no(t, err)
		o, err := b.WhyAll(bg, p, "CVE-2024-47176", core.WhyFilter{}, core.Page{})
		no(t, err)
		all, err := json.Marshal(o)
		no(t, err)
		return w.Sentence + "\n" + string(one) + string(all)
	}
	if got := ask(operator); !strings.Contains(got, place) {
		t.Errorf("an operator does not see which file it is: %s", got)
	}
	for _, p := range []core.Principal{viewer, reviewer} {
		got := ask(p)
		if strings.Contains(got, "customer-acme") || p.Name == viewer.Name && strings.Contains(got, "/etc/") {
			t.Errorf("%s reads a path: %s", p.Name, got)
		}
		if !strings.Contains(got, "a file: permission denied") {
			t.Errorf("%s does not read why: %s", p.Name, got)
		}
		for _, part := range []string{"kv./etc/cups/cups-browsed", "kv./etc/cups/cups-browsed.conf"} {
			if l, err := b.Of(bg, p, s.ID, 0, core.LogQuery{All: true, Part: part}); err != nil || len(l.Lines) != 0 {
				t.Errorf("%s learns by a filter that %s is there: %d lines, %v", p.Name, part, len(l.Lines), err)
			}
		}
		l, err := b.Of(bg, p, s.ID, 0, core.LogQuery{All: true, Part: "kv"})
		if err != nil || len(l.Lines) == 0 {
			t.Errorf("the filter for %s finds nothing: %v", p.Name, err)
		}
		c, err := b.Compare(bg, p, s.ID, 0)
		no(t, err)
		if data, _ := json.Marshal(c); strings.Contains(string(data), "/etc/") {
			t.Errorf("%s compares paths: %s", p.Name, data)
		}
	}
	if l, err := b.Of(bg, operator, s.ID, 0, core.LogQuery{All: true, Part: "kv./etc/cups/cups-browsed.conf"}); err != nil || len(l.Lines) == 0 {
		t.Errorf("an operator filters by a file: %v", err)
	}
	// The sentence of a list is made once for everybody, so the name of a stored key is
	// not in it.
	failed := b.scan(m, "", 42)
	l, err := b.Of(bg, viewer, failed.ID, 0, core.LogQuery{All: true})
	no(t, err)
	if data, _ := json.Marshal(l); strings.Contains(string(data), "fleet") || !strings.Contains(l.Run.What, "The key did not open the machine") {
		t.Errorf("a viewer reads the name of a stored key: %s", data)
	}
}

// TestOnlyWhatIsReadNowIsClear: whatever says on another page that a machine is not
// checked ends "does not have it" here too.
func TestOnlyWhatIsReadNowIsClear(t *testing.T) {
	const id = "CVE-2098-0003" // about a package that is not there
	for name, c := range map[string]struct {
		edit func(tx core.Tx, m core.Machine, at time.Time) error
		says string
	}{
		"switched off": {func(tx core.Tx, m core.Machine, at time.Time) error {
			m.Enabled, m.DisabledAt = false, at
			return tx.UpdateMachine(bg, m, operator.Actor(), at)
		}, "The machine is switched off since 25 December 2026. On 25 December 2026 the answer was: not installed"},
		"an access check after the scan did not get in": {func(tx core.Tx, m core.Machine, _ time.Time) error {
			return tx.SetAccess(bg, m.ID, core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorLogin})
		}, "The machine is not read now: the machine did not accept the key"},
	} {
		b := newBench(t)
		b.set(42, sample)
		m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
		b.scan(m, debian(t, nil), 42)
		if w, err := b.Why(bg, viewer, m.ID, id); err != nil || w.Answer != model.AnswerNotInstalled {
			t.Fatalf("%s: before: %+v, %v", name, w, err)
		}
		b.update(func(tx core.Tx) error {
			now, err := tx.Machine(bg, m.ID)
			if err != nil {
				return err
			}
			return c.edit(tx, now, b.at)
		})
		w, err := b.Why(bg, viewer, m.ID, id)
		if err != nil || w.Answer != model.AnswerNotRead || w.Mark != model.MarkUnknown || !strings.Contains(w.Sentence, c.says) {
			t.Errorf("%s: %s: %s, %v", name, w.Answer, w.Sentence, err)
		}
	}
}

// TestBrokenDetectionBehindACancelledRun: a scan that somebody has ended says nothing
// about the detection that failed in the last one that read the machine.
func TestBrokenDetectionBehindACancelledRun(t *testing.T) {
	const id = "CVE-2024-6387"
	b := newBench(t)
	b.set(42, nil)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
	root := debian(t, map[string]string{"var/lib/dpkg/status": "Package: base-files\nStatus: install ok installed\nVersion: 12.4\n"})
	run := func(result core.LogResult, events ...model.TraceEvent) {
		b.at = b.at.Add(time.Hour)
		s := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), State: core.ScanCompleted, ContentVersion: 42, CreatedAt: b.at, StartedAt: b.at, FinishedAt: b.at}
		rec := runlog.New(core.RunLog{Kind: core.LogSSH, ScanID: s.ID, Machine: m.Ref(), Engine: "x", ContentVersion: 42, StartedAt: b.at})
		for _, e := range events {
			rec.Step(time.Now(), e)
		}
		if result == "" {
			rec.KeepFacts(b.facts(root, 42))
		}
		b.update(func(tx core.Tx) error {
			if err := tx.InsertScan(bg, s, []core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, StartedAt: b.at, FinishedAt: b.at}}); err != nil {
				return err
			}
			if result == "" {
				if err := tx.MarkScanned(bg, m.ID, core.ScanMark{At: b.at, ScanID: s.ID, OS: "Debian", Access: core.AccessState{Level: core.AccessFull}}); err != nil {
					return err
				}
			}
			return tx.SaveRunLog(bg, rec.Record(runlog.End{Result: result}))
		})
	}
	run("", model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: id, Result: model.TraceFailed, Why: model.WhyTimeout, Msg: "it took too long"})
	run(core.LogCancelled)
	one, err := b.Why(bg, viewer, m.ID, id)
	no(t, err)
	all, err := b.WhyAll(bg, viewer, id, core.WhyFilter{}, core.Page{})
	no(t, err)
	if one.Answer != model.AnswerNotRun || len(all.Items) != 1 || all.Items[0].Answer != model.AnswerNotRun {
		t.Errorf("one machine: %s, all machines: %+v", one.Answer, all.Items)
	}
}

// TestBundleHidesWhatNamesAMachine: with the key of a host its address can be looked up,
// and the name of our own key is one that somebody has given.
func TestBundleHidesWhatNamesAMachine(t *testing.T) {
	b := newBench(t)
	b.set(42, sample)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
	root := debian(t, map[string]string{"var/lib/dpkg/status": "Package: openssh-server\nStatus: install ok installed\nSource: openssh\nVersion: 1:9.2p1-2+deb12u2\nOrigin: Meridian Ltd.\n"})
	b.at = b.at.Add(time.Hour)
	s := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), State: core.ScanCompleted, ContentVersion: 42, CreatedAt: b.at, StartedAt: b.at, FinishedAt: b.at}
	rec := runlog.New(core.RunLog{Kind: core.LogSSH, ScanID: s.ID, Machine: m.Ref(), Engine: "x", ContentVersion: 42, StartedAt: b.at})
	const print = "SHA256:9hx1YkQb0m3l5Zr0a7d3Q2w8Jv5n6P1s0T9u8V7w6X5"
	rec.Step(time.Now(), model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHostKey, Result: model.TraceOK, KeyType: "ssh-ed25519", Fingerprint: print, State: "trusted"})
	rec.Step(time.Now(), model.TraceEvent{Stage: model.StageLogin, Event: model.TraceLogin, Result: model.TraceOK, Key: "meridian-prod-root", Server: "SSH-2.0-OpenSSH_9.2p1"})
	rec.KeepFacts(b.facts(root, 42))
	b.update(func(tx core.Tx) error {
		if err := tx.InsertScan(bg, s, []core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, StartedAt: b.at, FinishedAt: b.at}}); err != nil {
			return err
		}
		if err := tx.MarkScanned(bg, m.ID, core.ScanMark{At: b.at, ScanID: s.ID, OS: "Debian of web-01", Access: core.AccessState{Level: core.AccessFull}}); err != nil {
			return err
		}
		return tx.SaveRunLog(bg, rec.Record(runlog.End{}))
	})
	q := core.BundleQuery{CVEs: []string{"CVE-2098-0001"}, Facts: true}
	made, err := b.Bundle(bg, operator, s.ID, 0, q)
	no(t, err)
	whole := ""
	for _, f := range made.Files {
		whole += f.Text
	}
	for _, bad := range []string{print, "9hx1YkQb0m3l5", "eridian", "web-01"} {
		if i := strings.Index(whole, bad); i >= 0 {
			t.Errorf("%q is in the bundle: ...%s...", bad, whole[max(0, i-100):min(len(whole), i+60)])
		}
	}
	for _, good := range []string{`"fp":"host-key-01"`, `"key":"key-01"`, `"vendor": "vendor-01"`} {
		if !strings.Contains(whole, good) {
			t.Errorf("%s is not in the bundle: %s", good, whole)
		}
	}
	q.RealNames = true
	if _, err := b.Bundle(bg, operator, s.ID, 0, q); !errors.Is(err, core.ErrForbidden) {
		t.Errorf("an operator takes the real names: %v", err)
	}
	if made, err = b.Bundle(bg, admin, s.ID, 0, q); err != nil || !strings.Contains(made.Files[1].Text, print) {
		t.Errorf("an admin gets the real names: %v", err)
	}
}

// TestExplainedForThePageOfACVE: what the page of a CVE asks for machines whose last scan
// had older data. The answers are those of the content of today, a machine without facts
// has none, and what was computed once is kept.
func TestExplainedForThePageOfACVE(t *testing.T) {
	b := newBench(t)
	b.set(41, map[string][]string{"debian 12": {`{"package":"zlib","unfixed":["2098-0009"]}`}})
	m, fresh := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22"), b.machine("new-01", core.AccessSSH, "ssh://provaset@new-01:22")
	b.scan(m, debian(t, nil), 41)
	b.set(42, sample)
	ask := func(id string) (out map[string]model.Explanation) {
		t.Helper()
		no(t, b.store.View(bg, func(r core.Reader) (err error) {
			out, err = b.Explained(bg, r, id, []string{m.ID, fresh.ID})
			return err
		}))
		return out
	}
	for id, want := range map[string]model.WhyAnswer{"CVE-2098-0001": model.AnswerHasIt, "CVE-2098-0002": model.AnswerRepaired, "CVE-2098-0003": model.AnswerNotInstalled, "CVE-2098-0004": model.AnswerNoStatement} {
		for range 2 {
			if got := ask(id); len(got) != 1 || got[m.ID].Answer != want || got[m.ID].Steps != nil {
				t.Errorf("%s: %+v", id, got)
			}
		}
	}
	if n := len(b.kept("CVE-2098-0001", 42)); n != 1 {
		t.Errorf("%d answers are kept", n)
	}
	all, err := b.WhyAll(bg, viewer, "CVE-2098-0001", core.WhyFilter{}, core.Page{})
	if err != nil || all.Machines != 2 || all.Marks[model.MarkHas] != 1 {
		t.Errorf("the page for all machines after it: %+v, %v", all, err)
	}
}

// An open finding that only a detection names which nobody has read: the question leaves such
// detections out, and that is no fault of the product.
func TestWhyOfAnUnreadFinding(t *testing.T) {
	for _, unread := range []bool{true, false} {
		f := core.Finding{DetectionID: "CVE-2099-0001", State: core.FindingOpen, Status: core.FindingOpen, Verdict: model.VerdictExposed, Unread: unread, LastScanID: "s-1"}
		out := (&Service{}).combine(f.DetectionID, model.Explanation{Answer: model.AnswerNoStatement}, known{finding: &f, facts: &core.MachineFacts{ScanID: "s-1", ContentVersion: 42}}, 42, true)
		if out.Answer != model.AnswerHasIt || out.Fault == unread {
			t.Errorf("unread %v: %s, a fault %v", unread, out.Answer, out.Fault)
		}
	}
}
