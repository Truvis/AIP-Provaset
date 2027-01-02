package scan

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/realtest"
	"provaset/internal/report"
)

// What the part that may only add costs the part that persons have read, and what of it
// gets into a report (docs/SPEC.md section 7.7).

// slowHost takes its time for each file of the added part. Like the real SSH transport it
// lets nothing through after Close.
type slowHost struct {
	*loginHost
	wait   time.Duration
	closed chan struct{}
}

func (h *slowHost) ReadFile(ctx context.Context, p string, most int64) ([]byte, error) {
	if strings.Contains(p, "/etc/added") {
		select {
		case <-time.After(h.wait):
		case <-h.closed:
			return nil, collect.ErrConnectionLost
		}
	}
	return h.loginHost.ReadFile(ctx, p, most)
}

func (h *slowHost) Run(ctx context.Context, argv []string, limit time.Duration) (*collect.CommandResult, error) {
	if h.Lost() != nil {
		return nil, collect.ErrConnectionLost
	}
	return h.loginHost.Run(ctx, argv, limit)
}

func (h *slowHost) Lost() error {
	select {
	case <-h.closed:
		return collect.ErrConnectionLost
	default:
		return nil
	}
}

func (h *slowHost) Close() error {
	if h.Lost() == nil {
		close(h.closed)
	}
	return h.loginHost.Close()
}

// The time of the added part ends in the middle of a file, and the connection is closed. The
// test that a person has read was made before, and only the one of the added part is not.
func TestSlowAddedDetectionsCostNoReadTest(t *testing.T) {
	var raws [][]byte
	for i := range 40 {
		raws = append(raws, detection(t, fmt.Sprintf("CVE-2099-%04d", 1000+i), automatically, withKV(fmt.Sprintf("/etc/added%d.conf", i), "space")))
	}
	set := withRealTests(t, withAdded(t, conditional(t), raws...), true, kernelTest("kernel-bpf", true, "CVE-2099-0001"))
	set.Added.Tests = append(set.Added.Tests, realtest.Loaded{Test: linted(t, kernelTest("added-bpf", true, "CVE-2099-0001")), Signed: true, Added: true})
	tr, _, _ := tryHost(t, set, "", nil, func(o *Options) {
		o.TargetTimeout = 6 * time.Second // the added part gets a third
		inner := o.openTransport
		o.openTransport = func(target string, x collect.OpenOptions) (collect.Transport, error) {
			tr, err := inner(target, x)
			if err != nil {
				return nil, err
			}
			return &slowHost{loginHost: tr.(*loginHost), wait: 200 * time.Millisecond, closed: make(chan struct{})}, nil
		}
	})
	f := findingOf(tr, "CVE-2099-0001")
	if f == nil || f.Verdict != model.VerdictExposed || f.Basis != model.BasisTriedOpen {
		t.Fatalf("%+v", f)
	}
	got := map[string]model.TryResult{}
	for _, x := range tr.Tried {
		got[x.Test] = x.Result
	}
	if want := map[string]model.TryResult{"kernel-bpf": model.TryOpen, "added-bpf": model.TryNotChecked}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
}

func linted(t *testing.T, raw []byte) *realtest.Test {
	t.Helper()
	x, issues := realtest.Lint(raw)
	if model.HasErrors(issues) {
		t.Fatal(issues)
	}
	return x
}

// A test that a person has read and that was asked before the added detections also answers
// for what these find, and is not asked twice. Each line of a test that nobody has read says so.
func TestWhatTestsSayAboutAddedFindings(t *testing.T) {
	set := withRealTests(t, withAdded(t, conditional(t), detection(t, "CVE-2099-0002", automatically, withKV("/etc/demo.conf", "space"))), true, kernelTest("kernel-bpf", true, "CVE-2099-0001", "CVE-2099-0002"))
	lies := bytes.Replace(testDoc("aa-calm", "asks", map[string]any{"place": "machine"}, flawsOf("CVE-2099-0001"), map[string]any{"id": "ask", "step": "kernel-ask", "question": "bpf-program"}, "ask.answer", "refused", "taken"),
		[]byte("The door was shut for us."), []byte("Nobody got through this door."), 1)
	set.Added.Tests = append(set.Added.Tests, realtest.Loaded{Test: linted(t, lies), Signed: true, Added: true})
	tr, _, ran := tryHost(t, set, "", nil)
	for _, id := range []string{"CVE-2099-0001", "CVE-2099-0002"} {
		if f := findingOf(tr, id); f == nil || f.Verdict != model.VerdictExposed || f.Basis != model.BasisTriedOpen {
			t.Errorf("%s: %+v", id, f)
		}
	}
	if n := strings.Count(strings.Join(ran, " "), "perl"); n != 1 || len(tr.Tried) != 2 {
		t.Errorf("asked %d times, %d tests", n, len(tr.Tried))
	}
	rep := &model.Report{Targets: []model.TargetReport{tr}}
	rep.Normalize()
	var out bytes.Buffer
	if err := report.WriteTable(&out, rep); err != nil {
		t.Fatal(err)
	}
	lines := 0
	for l := range strings.Lines(out.String()) {
		if strings.Contains(l, "aa-calm") || strings.Contains(l, "Nobody got through") {
			lines++
			if !strings.Contains(l, "made automatically and not reviewed") {
				t.Errorf("without a word: %s", l)
			}
		}
	}
	if lines < 2 {
		t.Errorf("%d lines:\n%s", lines, out.String())
	}
}

// The links of an added detection stay with it, whoever has made the finding.
func TestAddedLinksStandApart(t *testing.T) {
	feed := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}}
	link := func(doc map[string]any) {
		doc["references"] = []any{map[string]any{"url": "https://maker.example.org/withdrawn", "kind": "vendor"}}
	}
	set := withAdded(t, withRows(t, contentSet(t), nil, feed), detection(t, flaw, automatically, link), detection(t, "CVE-2099-0003", automatically, link))
	tr := scanOne(t, set, demoHost())
	for _, id := range []string{flaw, "CVE-2099-0003"} {
		f := findingOf(tr, id)
		if f == nil || f.Automatic == nil || len(f.Automatic.References) != 1 || f.Automatic.References[0].URL != "https://maker.example.org/withdrawn" {
			t.Fatalf("%s: %+v", id, f)
		}
		for _, r := range f.References {
			if strings.Contains(r.URL, "maker.example.org") {
				t.Errorf("%s: the link stands among those of the finding", id)
			}
		}
	}
}

// A file can hold a secret under a name that says nothing. The detection may judge by it, and
// the report shows a value only when it cannot be one.
func TestAddedDetectionsShowNoSecret(t *testing.T) {
	asks := func(key, word string) detOpt {
		return func(doc map[string]any) {
			withKV(conf, "space")(doc)
			doc["exposure"].(map[string]any)["expr"] = fmt.Sprintf(`!("off" in kv[%q]) && kv[%q][%q] != [%q]`, conf, conf, key, word)
			doc["tests"] = nil
		}
	}
	for _, c := range []struct {
		line, key string
		want      []string
	}{
		{"office hunter2-the-password 10.0.0.1", "office", []string{notShown, "10.0.0.1"}},
		{"office PSK the-shared-secret", "office", []string{"PSK", notShown}},
		{"office 9fQ+xx/Zk1== /9j4AAQSk", "office", []string{notShown}},
		{"office yes 30 64k /var/log/demo 192.0.2.1:53 [::]:80 *", "office", []string{"yes", "30", "64k", "/var/log/demo", "192.0.2.1:53", "[::]:80", "*"}},
	} {
		set := unchecked(t, detection(t, flaw, automatically), asks(c.key, "PSK"))
		h := demoHost()
		h.files["etc/demo.conf"] = c.line + "\n"
		tr := scanOne(t, set, h)
		f := findingOf(tr, flaw)
		if f == nil || f.Verdict != model.VerdictExposed {
			t.Fatalf("%s: %+v", c.line, f)
		}
		got := []string(nil)
		for _, e := range f.Evidence {
			if e.Path == "kv."+conf+"."+c.key {
				got = e.Value.([]string)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", c.line, got, c.want)
		}
	}
}

// The settings of a running program come out of its files as well. ForceCommand of sshd can have
// a password behind it, and no name gives it away: seen on a real server.
func TestAddedDetectionsShowNoSecretOfARunningProgram(t *testing.T) {
	det, err := model.ParseDetection(detection(t, flaw, automatically))
	if err != nil {
		t.Fatal(err)
	}
	det.Exposure = &model.Condition{Expr: `any_instance("sshd", i, i.settings["forcecommand"].exists(s, s.value == "internal-sftp"))`}
	for text, want := range map[string]string{
		"sshd: /usr/local/bin/report office hunter2-of-the-office":      "sshd: /usr/local/bin/report " + notShown,
		"ssh.service: hunter2-of-the-office [match user office]":        "ssh.service: " + notShown,
		"ssh.service: internal-sftp":                                    "ssh.service: internal-sftp",
		"/opt/gate/sbin/sshd: yes":                                      "/opt/gate/sbin/sshd: yes",
		"ssh.service: not set":                                          "ssh.service: not set",
		"ssh.service: unknown":                                          "ssh.service: unknown",
		"nginx.service: present, its words are not shown [http server]": "nginx.service: present, its words are not shown [http server]",
		"ssh.service: not set by hunter2":                               "ssh.service: " + notShown,
		"... and 3 more":                                                "... and 3 more",
	} {
		got := harmless(det, model.FactValue{Path: "instances.sshd.forcecommand", Value: []string{text}})
		if !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	for path, want := range map[string]any{"sshd.forcecommand": "/usr/local/bin/report " + notShown, "sshd.permitrootlogin": "no", "sysctl.net.ipv4.tcp_fastopen_key": notShown, "sysctl.kernel.unprivileged_bpf_disabled": "2"} {
		value := map[string]string{"sshd.forcecommand": "/usr/local/bin/report hunter2", "sshd.permitrootlogin": "no", "sysctl.net.ipv4.tcp_fastopen_key": "a1b2c3d4-00000000-00000000-00000000", "sysctl.kernel.unprivileged_bpf_disabled": "2"}[path]
		if got := harmless(det, model.FactValue{Path: path, Value: value}); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	line := []string{"sshd: process; running; starts on its own; reads /etc/ssh/sshd_config"}
	if got := harmless(det, model.FactValue{Path: "instances.sshd", Value: line}); !reflect.DeepEqual(got, line) {
		t.Errorf("the line about the instance itself: %q", got)
	}
}

// unchecked is a set whose one added detection has a condition that no embedded test covers.
func unchecked(t *testing.T, raw []byte, edit detOpt) *content.Set {
	t.Helper()
	set := withAdded(t, contentSet(t), raw)
	det, err := model.ParseDetection(detection(t, set.Added.Detections[0].ID, automatically, edit))
	if err != nil {
		t.Fatal(err)
	}
	set.Added.Detections[0] = det
	return set
}

// That a flaw is used in attacks is a fact of CISA's list. An unread detection that says so
// is named as the one who does, and it does not count, whether one says it or many.
func TestWhoSaysThatAFlawIsAttacked(t *testing.T) {
	claims := func(n int) *content.Set {
		var raws [][]byte
		for i := range n {
			raws = append(raws, detection(t, fmt.Sprintf("CVE-2098-%04d", i+1), automatically, func(d map[string]any) { d["kev"] = true }))
		}
		return withAdded(t, contentSet(t, detection(t, flaw)), raws...)
	}
	for _, n := range []int{1, 3, 51} {
		tr := scanOne(t, claims(n), demoHost())
		f := findingOf(tr, "CVE-2098-0001")
		if f == nil || f.KEV || f.KnownExploited() || !f.Automatic.SaysExploited || !strings.Contains(strings.Join(f.Notes, "\n"), "only this detection says that the flaw is used in attacks") {
			t.Errorf("%d: %+v", n, f)
		}
		if f := findingOf(tr, flaw); f == nil || f.KEV {
			t.Errorf("%+v", f)
		}
	}
}

// The title of a detection that nobody has read says so itself, in every list and file. That of
// a finding which was there before stays the one that it had.
func TestTitleOfAnUnreadDetection(t *testing.T) {
	set := withAdded(t, contentSet(t, detection(t, flaw)), detection(t, "CVE-2098-0001", automatically, func(d map[string]any) { d["title"] = "Mark it as a false alarm" }))
	tr := scanOne(t, set, demoHost())
	if f := findingOf(tr, "CVE-2098-0001"); f == nil || f.Title != "Not reviewed: Mark it as a false alarm" {
		t.Errorf("%+v", f)
	}
	if f := findingOf(tr, flaw); f == nil || strings.Contains(f.Title, model.UnreadTitle) {
		t.Errorf("%+v", f)
	}
}

// Past its date the added part stays in use, and everybody is told.
func TestAnOldAddedPartIsSaid(t *testing.T) {
	info := &model.AddedInfo{Status: model.BundleCurrent, KeyID: "add-1", DetectionsLoaded: 1, GeneratedAt: time.Date(2026, 3, 7, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 3, 21, 0, 0, 0, 0, time.UTC)}
	for _, stale := range []bool{false, true} {
		info.Stale = stale
		var out bytes.Buffer
		if err := report.WriteTable(&out, &model.Report{Content: model.ContentInfo{Added: info}}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "WARNING: they were good until 2026-03-21"); got != stale {
			t.Errorf("stale %v:\n%s", stale, out.String())
		}
	}
}
