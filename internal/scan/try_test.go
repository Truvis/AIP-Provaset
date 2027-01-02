package scan

import (
	"bytes"
	"context"
	"encoding/json"

	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/policy"
	"provaset/internal/realtest"
	"provaset/internal/realtest/ask"
	"provaset/internal/report"
)

// A machine with a login, for real tests. The kernel and the address answer as they are set.
type loginHost struct {
	*fakeTransport
	uid     string
	kernel  string // what perl prints
	address netip.Addr
	same    bool
	hello   []byte
	gone    *bool // the connection was lost
	// noAddress is why the machine could not be asked which address it has.
	noAddress error
	ran       *[]string
}

func (h *loginHost) Run(ctx context.Context, argv []string, limit time.Duration) (*collect.CommandResult, error) {
	*h.ran = append(*h.ran, argv[0])
	switch {
	case argv[0] == "cat" && argv[1] == "/proc/self/status":
		return &collect.CommandResult{Stdout: []byte("Uid:\t" + strings.TrimSpace(strings.Repeat(h.uid+"\t", 4)) + "\nCapEff:\t0000000000000000\nSeccomp:\t0\n")}, nil
	case argv[0] == "ls" && argv[1] == "-d": // no program watches the machine
		return &collect.CommandResult{ExitCode: 2}, nil
	case argv[0] == "perl" && h.kernel == "lost":
		*h.gone = true
		return nil, collect.ErrConnectionLost
	case argv[0] == "perl":
		return &collect.CommandResult{Stdout: []byte(h.kernel + "\n")}, nil
	}
	return h.fakeTransport.Run(ctx, argv, limit)
}
func (h *loginHost) ServerHello() (string, []byte) { return "SSH-2.0-OpenSSH_9.2p1", h.hello }
func (h *loginHost) Address() netip.Addr           { return h.address }
func (h *loginHost) SameAddress(context.Context) (netip.Addr, bool, error) {
	return h.address, h.same, h.noAddress
}
func (h *loginHost) Lost() error {
	if *h.gone {
		return collect.ErrConnectionLost
	}
	return nil
}

// kernelTest answers for the flaws with a question about BPF.
func kernelTest(id string, alone bool, flaws ...string) []byte {
	var list []map[string]any
	for _, f := range flaws {
		list = append(list, map[string]any{"id": f, "alone": alone, "needs": "bpf() for accounts", "source": map[string]any{"url": "https://example.org/a", "quote": "unprivileged users can load"}})
	}
	return testDoc(id, "asks", map[string]any{"place": "machine"}, list, map[string]any{"id": "ask", "step": "kernel-ask", "question": "bpf-program"}, "ask.answer", "taken", "refused")
}

func testDoc(id, class string, at map[string]any, flaws []map[string]any, step map[string]any, field, open, shut string) []byte {
	name := strings.TrimPrefix(field, "ask.")
	example := func(word, want string) map[string]any {
		a := map[string]any{"outcome": "answered", "fields": map[string]any{name: []string{word}}}
		if word == "" {
			a = map[string]any{"outcome": "silent"}
		}
		return map[string]any{"name": "example " + want, "answers": map[string]any{"ask": a}, "expect": want}
	}
	raw, err := json.Marshal(map[string]any{
		"schema_version": "1.0", "id": id, "version": 1, "title": "Is the door open?", "door": id + "-door", "class": class, "at": at, "flaws": flaws, "steps": []any{step},
		"open_when": map[string]any{"field": field, "has": []string{open}}, "shut_when": map[string]any{"field": field, "has": []string{shut}},
		"says":       map[string]any{"open": "The door is open.", "shut": "The door was shut for us.", "shut_by": "door no"},
		"examples":   []any{example(open, "open"), example(shut, "shut"), example("", "not_checked")},
		"provenance": map[string]any{"authored_by": "ai-assisted", "reviewed_by": []string{}, "sources": []any{map[string]any{"url": "https://example.org/a"}}},
	})
	if err != nil {
		panic(err)
	}
	return raw
}

// withRealTests adds tests to a set, as content that a person has read or nobody has.
func withRealTests(t *testing.T, set *content.Set, reviewed bool, raws ...[]byte) *content.Set {
	t.Helper()
	for _, raw := range raws {
		if reviewed {
			raw = bytes.Replace(raw, []byte(`"reviewed_by":[]`), []byte(`"reviewed_by":["Jane Example"]`), 1)
		}
		x, issues := realtest.Lint(raw)
		if model.HasErrors(issues) {
			t.Fatalf("%v", issues)
		}
		set.Tests = append(set.Tests, realtest.Loaded{Test: x, Signed: true})
	}
	return set
}

const loginTarget = "ssh://scan@10.0.0.5"

// tryHost scans one machine with package demo and a detection with a condition.
func tryHost(t *testing.T, set *content.Set, conf string, edit func(*loginHost), opts ...func(*Options)) (model.TargetReport, map[string]*model.Finding, []string) {
	t.Helper()
	files := map[string]string{}
	if conf != "" {
		files["etc/sysctl.d/demo.conf"] = "Mode " + conf + "\n"
	} else {
		files["etc/sysctl.d/demo.conf"] = "-> /nowhere/outside" // cannot be read
	}
	l := &lab{t: t, hosts: map[string]*fakeHost{loginTarget: debianHost("1.0-1", files)}}
	var ran []string
	gone := false
	said := map[string]*model.Finding{}
	rep := run(t, set, l, []string{loginTarget}, append([]func(*Options){func(o *Options) {
		o.testLedger, o.testRest = &ask.Ledger{}, -1
		o.OnResult = func(_ string, r Result) { said[r.DetectionID] = r.Finding }
		o.openTransport = func(target string, x collect.OpenOptions) (collect.Transport, error) {
			tr, err := l.open(target, x)
			if err != nil {
				return nil, err
			}
			h := &loginHost{fakeTransport: tr.(*fakeTransport), uid: "1000", kernel: "taken", address: netip.MustParseAddr("10.0.0.5"), same: true, gone: &gone, ran: &ran}
			if edit != nil {
				edit(h)
			}
			return h, nil
		}
	}}, opts...)...)
	return rep.Targets[0], said, ran
}

func conditional(t *testing.T, more ...[]byte) *content.Set {
	return contentSet(t, append([][]byte{detection(t, "CVE-2099-0001", withKV("/etc/sysctl.d/demo.conf", "space"))}, more...)...)
}

// TestOpenMakesStronger: an open door that is all that a flaw needs makes an unknown answer
// a yes, in the report and for the caller, and the counts follow.
func TestOpenMakesStronger(t *testing.T) {
	for _, c := range []struct {
		name            string
		conf            string
		alone, reviewed bool
		want            model.Verdict
		basis           model.Basis
		answer          model.Answer // of "Does it apply here?", which is made behind the tests
	}{
		{"unknown, a person has read the test", "", true, true, model.VerdictExposed, model.BasisTriedOpen, model.AnswerYes},
		{"unknown, nobody has", "", true, false, model.VerdictExposed, model.BasisTriedOpen, model.AnswerYes},
		{"unknown, and the flaw needs more", "", false, true, model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, model.AnswerNotChecked},
		{"the settings say no, a person has read the test", "closed", true, true, model.VerdictExposed, model.BasisTriedOpen, model.AnswerYes},
		{"the settings say no, nobody has", "closed", true, false, model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, model.AnswerNotChecked},
		{"the settings say no, and the flaw needs more", "closed", false, true, model.VerdictAffectedNotExposed, model.BasisPreconditionFalse, model.AnswerOnlyIf},
		{"the settings say yes", "open", true, true, model.VerdictExposed, model.BasisConditionMet, model.AnswerYes},
	} {
		t.Run(c.name, func(t *testing.T) {
			set := withRealTests(t, conditional(t), c.reviewed, kernelTest("kernel-bpf", c.alone, "CVE-2099-0001"))
			tr, said, _ := tryHost(t, set, c.conf, nil)
			f := findingOf(tr, "CVE-2099-0001")
			if f == nil || f.Verdict != c.want || f.Basis != c.basis || f.Priority != model.LevelHigh || len(f.Tried) != 1 || f.Tried[0].Result != model.TryOpen {
				t.Fatalf("%+v", f)
			}
			if f.Verdict == model.VerdictAffectedExposureUnknown && len(f.MissingFacts) == 0 {
				t.Error("nobody can tell what is not known")
			}
			if tr.Counts.Get(c.want) != 1 || tr.Counts.Total() != 1 {
				t.Errorf("counts %+v", tr.Counts)
			}
			if x := said["CVE-2099-0001"]; x == nil || x.Verdict != c.want || len(x.Tried) != 1 {
				t.Errorf("the caller got %+v", x)
			}
			if f.Applies.AnswerOf() != c.answer || len(tr.ToFix) != 1 || tr.ToFix[0].Answer != c.answer || tr.ToFix[0].Applies.Get(c.answer) != 1 {
				t.Errorf("the answer is %+v, and the thing to fix %+v, want %s", f.Applies, tr.ToFix, c.answer)
			}
			if x := said["CVE-2099-0001"]; x == nil || x.Applies.AnswerOf() != c.answer || x.Applies.Why != f.Applies.Why || (x.InUse == nil) != (f.InUse == nil) {
				t.Errorf("the caller got another answer: %+v", x)
			}
			if f.Applies.Tried() != (f.Basis == model.BasisTriedOpen || c.conf == "open") {
				t.Errorf("the test is no ground of the answer: %+v", f.Applies)
			}
			if len(tr.Tried) != 1 || tr.Tried[0].Text != "The door is open." || tr.Tried[0].As == "" || tr.Tried[0].Exchange[0].Sent == "" || tr.Tried[0].Repeat == "" || tr.Tried[0].Reviewed != c.reviewed {
				t.Errorf("%+v", tr.Tried)
			}
		})
	}
}

// TestShutChangesNothing is the rule that matters most: whatever a test says besides "open",
// every finding stays as it is without the test.
func TestShutChangesNothing(t *testing.T) {
	for _, conf := range []string{"", "open", "closed"} {
		plain, _, _ := tryHost(t, conditional(t), conf, nil)
		for name, edit := range map[string]func(*loginHost){
			"shut":                 func(h *loginHost) { h.kernel = "refused 1" },
			"an odd answer":        func(h *loginHost) { h.kernel = "fine" },
			"no memory":            func(h *loginHost) { h.kernel = "refused 12" },
			"a login as root":      func(h *loginHost) { h.uid = "0" },
			"the connection ended": func(h *loginHost) { h.kernel = "lost" },
		} {
			set := withRealTests(t, conditional(t), true, kernelTest("kernel-bpf", true, "CVE-2099-0001"))
			tr, _, ran := tryHost(t, set, conf, edit)
			want := model.TryNotChecked
			if name == "shut" {
				want = model.TryShut
			}
			if len(tr.Tried) != 1 || tr.Tried[0].Result != want || (want == model.TryNotChecked) != (tr.Tried[0].Reason != "") {
				t.Errorf("%s, %s: %+v", conf, name, tr.Tried)
			}
			if name == "a login as root" && (strings.Contains(strings.Join(ran, " "), "perl") || tr.Tried[0].As != "") {
				t.Errorf("root was asked: %v %+v", ran, tr.Tried[0])
			}
			if name == "the connection ended" {
				if len(tr.Incomplete) == 0 || !strings.Contains(strings.Join(tr.Incomplete, " "), "was lost while the real test") {
					t.Errorf("nobody says that the connection was lost: %v", tr.Incomplete)
				}
			}
			a, b := *findingOf(plain, "CVE-2099-0001"), *findingOf(tr, "CVE-2099-0001")
			b.Tried = nil
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			if !bytes.Equal(x, y) || plain.Counts != tr.Counts {
				t.Errorf("%q, %s: the finding changed:\n%s\n%s", conf, name, x, y)
			}
		}
	}
}

// TestBothPartsThatOnlyAdd: a detection and a test that came with the key that may only add.
// The test runs for the finding of such a detection, and can make it a yes. Shut changes
// nothing, and neither of the two counts as read.
func TestBothPartsThatOnlyAdd(t *testing.T) {
	for _, c := range []struct {
		name, conf, kernel string
		want               model.Verdict
		result             model.TryResult
	}{
		{"the setting cannot be read, open", "", "taken", model.VerdictExposed, model.TryOpen},
		{"the setting looks shut, open", "closed", "taken", model.VerdictExposed, model.TryOpen},
		{"the setting looks shut, and the door too", "closed", "refused 1", model.VerdictAffectedExposureUnknown, model.TryShut},
		{"the setting is open, the door shut", "open", "refused 1", model.VerdictExposed, model.TryShut},
	} {
		t.Run(c.name, func(t *testing.T) {
			set := withAdded(t, contentSet(t), detection(t, "CVE-2099-0001", automatically, withKV("/etc/sysctl.d/demo.conf", "space")))
			test, issues := realtest.Lint(bytes.Replace(kernelTest("kernel-bpf", true, "CVE-2099-0001"), []byte(`"reviewed_by":[]`), []byte(`"reviewed_by":["Jane Example"]`), 1))
			if model.HasErrors(issues) {
				t.Fatal(issues)
			}
			set.Added.Tests = append(set.Added.Tests, realtest.Loaded{Test: test, Added: true, Signed: true})
			tr, _, _ := tryHost(t, set, c.conf, func(h *loginHost) { h.kernel = c.kernel })
			f := findingOf(tr, "CVE-2099-0001")
			if f == nil || f.Verdict != c.want || f.Reviewed || f.Review != model.AutomaticReview || f.Automatic == nil || len(f.Tried) != 1 || f.Tried[0].Result != c.result || f.Tried[0].Reviewed {
				t.Errorf("%+v", f)
			}
		})
	}
}

// TestNoFindingNoQuestion: a machine without the flaw is not asked anything.
func TestNoFindingNoQuestion(t *testing.T) {
	set := withRealTests(t, contentSet(t, detection(t, "CVE-2099-0001", forPackage("other"))), true, kernelTest("kernel-bpf", true, "CVE-2099-0001", "CVE-2099-0009"))
	tr, _, ran := tryHost(t, set, "open", nil)
	if len(tr.Tried) != 0 || strings.Contains(strings.Join(ran, " "), "perl") {
		t.Errorf("%+v, ran %v", tr.Tried, ran)
	}
}

// TestSwitches: who can hold a test back, and that it is said.
func TestSwitches(t *testing.T) {
	rules := func(text string) func(*Options) {
		r, err := policy.Parse([]byte("version: provaset-control/1\npolicies:\n  - "+text), true)
		if err != nil {
			t.Fatal(err)
		}
		return func(o *Options) { o.Rules = r }
	}
	for name, c := range map[string]struct {
		opt  func(*Options)
		want string
	}{
		"for this scan": {func(o *Options) { o.NoTests = true }, "switched off for this scan"},
		"everywhere":    {rules(`{at: organisation, set: {tests.ask: false}, reason: "a freeze"}`), "a freeze"},
		"the network":   {rules(`{at: "network:10.0.0.0/24", set: {tests.ask: false}, reason: "old machines"}`), "old machines"},
		"the device":    {rules(`{at: "device:ssh://scan@10.0.0.5", set: {tests.ask: false}, reason: "falls over"}`), "falls over"},
		"old content":   {func(o *Options) { o.Now = func() time.Time { return time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC) } }, "past its expiry"},
	} {
		set := withRealTests(t, conditional(t), true, kernelTest("kernel-bpf", true, "CVE-2099-0001"))
		if name == "old content" {
			set.Index = &model.Index{ContentVersion: 1, GeneratedAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 2, 1, 0, 0, 0, 0, time.UTC)}
		}
		tr, _, ran := tryHost(t, set, "", nil, c.opt)
		if len(tr.Tried) != 1 || tr.Tried[0].Result != model.TryNotChecked || !strings.Contains(tr.Tried[0].Reason, c.want) || strings.Contains(strings.Join(ran, " "), "perl") {
			t.Errorf("%s: %+v, ran %v", name, tr.Tried, ran)
		}
		if f := findingOf(tr, "CVE-2099-0001"); f.Tried[0].Text == "" || f.Verdict != model.VerdictAffectedExposureUnknown {
			t.Errorf("%s: %+v", name, f)
		}
	}
	tr, _, _ := tryHost(t, withRealTests(t, conditional(t), true, kernelTest("kernel-bpf", true, "CVE-2099-0001")), "", nil,
		rules(`{at: "network:10.9.0.0/24", set: {tests.ask: false}, reason: "another network"}`))
	if tr.Tried[0].Result != model.TryOpen {
		t.Errorf("the rule of another network holds here: %+v", tr.Tried)
	}
}

// service starts a server and returns its port.
func service(t *testing.T, f func(net.Conn)) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); f(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func flawsOf(ids ...string) []map[string]any {
	var out []map[string]any
	for _, id := range ids {
		out = append(out, map[string]any{"id": id, "alone": true, "needs": "commands without a login", "source": map[string]any{"url": "https://example.org/a", "quote": "no password is set"}})
	}
	return out
}

func redisTest() []byte {
	return testDoc("redis-open", "asks", map[string]any{"place": "service", "programs": []string{"redis-server"}, "ports": []int{6379}}, flawsOf("CVE-2099-0001"),
		map[string]any{"id": "ask", "step": "tcp-ask", "phrase": "redis-ping"}, "ask.reply", "pong", "login-needed")
}

// TestService: a server on the machine is asked at the address of the login, and only where
// the machine says that it is there.
func TestService(t *testing.T) {
	asked := 0
	port := service(t, func(c net.Conn) {
		asked++
		c.Read(make([]byte, 100))
		io.WriteString(c, "+PONG\r\n")
	})
	const passwd = "root:x:0:0:root:/root:/bin/bash\nredis:x:105:112::/var/lib/redis:/usr/sbin/nologin\n"
	// The server of the test stands on a port of its own, so the way there is bent.
	bent := func(o *Options) {
		o.Open.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "10.0.0.5:6379" {
				return nil, fmt.Errorf("the scanner went to %s", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+strconv.Itoa(port))
		}
	}
	ss := func(line string) func(*loginHost) {
		return func(h *loginHost) { h.h.cmds = map[string]string{"ss -H -lntup": line + "\n"} }
	}
	// owned: the machine does not name the program, and the tables of the kernel have its account.
	owned := func(uid string) func(*loginHost) {
		return func(h *loginHost) {
			ss("tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*")(h)
			h.fakeTransport.Transport = withFiles{h.fakeTransport.Transport, map[string]string{"/etc/passwd": passwd,
				"/proc/net/tcp": "  sl  local_address rem_address   st\n   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   " + uid + "        0 23456 1 0 100 0 0 10 0\n"}}
		}
	}
	for name, c := range map[string]struct {
		edit   func(*loginHost)
		result model.TryResult
		want   string
		sure   bool
	}{
		"on every address":          {ss("tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*"), model.TryOpen, "", false},
		"on its own address":        {ss("tcp LISTEN 0 511 10.0.0.5:6379 0.0.0.0:*"), model.TryOpen, "", false},
		"with its account":          {owned("105"), model.TryOpen, "", true},
		"a container has the port":  {owned("0"), model.TryOpen, "", false},
		"with its name":             {ss(`tcp LISTEN 0 511 *:6379 *:* users:(("redis-server",pid=7,fd=6))`), model.TryOpen, "", true},
		"on this machine only":      {ss("tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:*"), model.TryNotChecked, "other addresses only", false},
		"another program":           {ss(`tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("docker-proxy",pid=7,fd=6))`), model.TryNotChecked, "belongs to another program, docker-proxy", false},
		"nobody listens":            {ss("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*"), model.TryNotChecked, "no server listens on port 6379", false},
		"a translated address":      {func(h *loginHost) { ss("tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*")(h); h.same = false }, model.TryNotChecked, "translates addresses", false},
		"nobody knows what listens": {nil, model.TryNotChecked, "nobody knows on which ports", false},
	} {
		before := asked
		tr, _, _ := tryHost(t, withRealTests(t, conditional(t), true, redisTest()), "", c.edit, bent)
		if len(tr.Tried) != 1 || tr.Tried[0].Result != c.result || !strings.Contains(tr.Tried[0].Reason, c.want) {
			t.Errorf("%s: %+v", name, tr.Tried)
		}
		if c.result == model.TryNotChecked && asked != before {
			t.Errorf("%s: it was asked all the same", name)
		}
		if c.result == model.TryOpen && (tr.Tried[0].To != "10.0.0.5:6379" || tr.Tried[0].From != "the scanner") {
			t.Errorf("%s: %+v", name, tr.Tried[0])
		}
		// An answer of somebody else makes no flaw of this program certain.
		f := findingOf(tr, "CVE-2099-0001")
		if want := map[bool]model.Verdict{true: model.VerdictExposed, false: model.VerdictAffectedExposureUnknown}[c.sure]; f.Verdict != want {
			t.Errorf("%s: the answer became %s, want %s", name, f.Verdict, want)
		}
		if c.result == model.TryOpen && (c.sure == (tr.Tried[0].Doubt != "") || c.sure == strings.Contains(f.Tried[0].Text, "does not say which program has port 6379")) {
			t.Errorf("%s: nobody says who answered: %+v, %+v", name, tr.Tried[0], f.Tried)
		}
	}
}

// TestShutIsNotSaidWhileAnotherPortWasNotAsked: one port is asked. With a second server of the
// same kind on the machine, whose door can be open, "shut" would be a wrong word about it.
func TestShutIsNotSaidWhileAnotherPortWasNotAsked(t *testing.T) {
	reply := "-NOAUTH Authentication required.\r\n"
	port := service(t, func(c net.Conn) {
		c.Read(make([]byte, 100))
		io.WriteString(c, reply)
	})
	bent := func(o *Options) {
		o.Open.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "10.0.0.5:6379" {
				return nil, fmt.Errorf("the scanner went to %s", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+strconv.Itoa(port))
		}
	}
	const usual, second = `tcp LISTEN 0 511 *:6379 *:* users:(("redis-server",pid=7,fd=6))`, `tcp LISTEN 0 511 *:6380 *:* users:(("redis-server",pid=8,fd=6))`
	for _, c := range []struct {
		name, reply, ss string
		want            model.TryResult
	}{
		{"one server", "-NOAUTH Authentication required.\r\n", usual, model.TryShut},
		{"a second one", "-NOAUTH Authentication required.\r\n", usual + "\n" + second, model.TryNotChecked},
		{"a second one for this machine only", "-NOAUTH Authentication required.\r\n", usual + "\n" + strings.Replace(second, "*:6380", "127.0.0.1:6380", 1), model.TryShut},
		{"another program beside it", "-NOAUTH Authentication required.\r\n", usual + "\n" + strings.Replace(second, "redis-server", "nginx", 1), model.TryShut},
		{"an open one and a second", "+PONG\r\n", usual + "\n" + second, model.TryOpen},
	} {
		reply = c.reply
		tr, _, _ := tryHost(t, withRealTests(t, conditional(t), true, redisTest()), "", func(h *loginHost) { h.h.cmds = map[string]string{"ss -H -lntup": c.ss + "\n"} }, bent)
		if len(tr.Tried) != 1 || tr.Tried[0].Result != c.want {
			t.Errorf("%s: %+v", c.name, tr.Tried)
			continue
		}
		if x := tr.Tried[0]; c.want == model.TryNotChecked && (x.Reason != "the door was not open on port 6379, and the machine has such a server on port 6380 too, where nobody has asked" || x.Text != "") {
			t.Errorf("%s: %+v", c.name, x)
		}
	}
}

// withFiles lays a few files over a machine.
type withFiles struct {
	collect.Transport
	files map[string]string
}

func (w withFiles) ReadFile(ctx context.Context, p string, most int64) ([]byte, error) {
	if text, ok := w.files[p]; ok {
		return []byte(text), nil
	}
	return w.Transport.ReadFile(ctx, p, most)
}

// TestPortsOfMachineControls: a program that the machine calls by the right name can listen
// on any port, but for those of controllers and printers.
func TestPortsOfMachineControls(t *testing.T) {
	x, _ := realtest.Lint(redisTest())
	at := netip.MustParseAddr("10.0.0.5")
	named := func(port int) []model.Listener {
		return []model.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: port, Process: "redis-server"}}
	}
	if port, _, _, why := listener(x, named(7000), at); port != 7000 {
		t.Errorf("another port of the program: %d %q", port, why)
	}
	for _, port := range []int{502, 102, 44818, 9100, 515} {
		if got, _, _, why := listener(x, named(port), at); got != 0 || why == "" {
			t.Errorf("port %d: %d %q", port, got, why)
		}
	}
	// A proxy, a web server or Java can speak anything on a port that is none of the web, and
	// behind a proxy can be a machine that never agreed.
	web, issues := realtest.Lint(testDoc("web-h2", "asks", map[string]any{"place": "web", "programs": []string{"haproxy", "java", "nginx"}, "ports": []int{443}}, flawsOf("CVE-2099-0001"),
		map[string]any{"id": "ask", "step": "tls-hello", "alpn": []string{"h2"}}, "ask.alpn", "h2", "http/1.1"))
	if model.HasErrors(issues) {
		t.Fatal(issues)
	}
	for _, c := range []struct {
		program string
		port    int
		asked   bool
	}{{"haproxy", 443, true}, {"haproxy", 8443, true}, {"haproxy", 3306, false}, {"nginx", 5432, false}, {"java", 9300, false}, {"java", 8005, false}, {"java", 8443, true}} {
		got, _, _, why := listener(web, []model.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: c.port, Process: c.program}}, at)
		if (got == c.port) != c.asked || (why == "") != c.asked {
			t.Errorf("%s on port %d: %d %q", c.program, c.port, got, why)
		}
	}
	two := append(named(7000), model.Listener{Proto: "tcp", Address: "::", Port: 6379})
	if port, also, _, _ := listener(x, two, at); port != 6379 || !slices.Equal(also, []int{7000}) {
		t.Errorf("the usual port goes first, and not %d, beside %v", port, also)
	}
	// A web server on port 80 is none that a test about port 443 could have asked. One that listens
	// for both kinds of addresses has one port, and one on 127.0.0.1 none.
	web.At.Ports = []int{443, 8443}
	for want, list := range map[string][]model.Listener{
		"[]":     {{Proto: "tcp", Address: "0.0.0.0", Port: 443, Process: "nginx"}, {Proto: "tcp", Address: "::", Port: 443, Process: "nginx"}, {Proto: "tcp", Address: "0.0.0.0", Port: 80, Process: "nginx"}, {Proto: "tcp", Address: "127.0.0.1", Port: 8443, Process: "nginx"}},
		"[8443]": {{Proto: "tcp", Address: "0.0.0.0", Port: 8443}, {Proto: "tcp", Address: "0.0.0.0", Port: 443, Process: "nginx"}},
	} {
		if port, also, _, _ := listener(web, list, at); port != 443 || fmt.Sprint(also) != want {
			t.Errorf("%d beside %v, want 443 beside %s", port, also, want)
		}
	}
}

// TestTouchesIsOffAndNeedsAReader: unusual input runs only where a person has switched it on,
// and never when no person has read the test.
func TestTouchesIsOffAndNeedsAReader(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "demo/1.5")
		if r.Method == "PROPFIND" {
			requests++
			w.WriteHeader(207)
		}
	}))
	defer srv.Close()
	touch := testDoc("web-dav", "touches", map[string]any{"place": "web", "programs": []string{"nginx"}, "ports": []int{80}}, flawsOf("CVE-2099-0001"),
		map[string]any{"id": "ask", "step": "http", "method": "PROPFIND", "path": "/"}, "ask.status", "207", "405")
	on, err := policy.Parse([]byte("version: provaset-control/1\npolicies:\n  - {at: \"device:"+srv.URL+"\", set: {tests.touch: true}, reason: \"our own\"}"), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		reviewed bool
		rules    *policy.Rules
		result   model.TryResult
		want     string
	}{
		{"nobody has switched it on", true, nil, model.TryNotChecked, "only where a person has switched it on"},
		{"nobody has read it", false, on, model.TryNotChecked, "no person has read it"},
		{"read and switched on", true, on, model.TryOpen, ""},
	} {
		before := requests
		set := withRealTests(t, contentSet(t, detection(t, "CVE-2099-0001", withProbe("/"))), c.reviewed, touch)
		rep := run(t, set, &lab{}, []string{srv.URL}, func(o *Options) { o.Rules, o.testLedger, o.testRest = c.rules, &ask.Ledger{}, -1 })
		tr := rep.Targets[0]
		if len(tr.Tried) != 1 || tr.Tried[0].Result != c.result || !strings.Contains(tr.Tried[0].Reason, c.want) || (requests > before) != (c.result == model.TryOpen) {
			t.Errorf("%s: %d requests, %+v", c.name, requests-before, tr.Tried)
		}
		// A banner is no proof of a version, and a door is none either.
		if f := findingOf(tr, "CVE-2099-0001"); f == nil || f.Verdict != model.VerdictPotential {
			t.Errorf("%s: %+v", c.name, f)
		}
	}
	// A caller that limits where the scanner connects to, and gives no way for tests.
	set := withRealTests(t, contentSet(t, detection(t, "CVE-2099-0001", withProbe("/"))), true, touch)
	rep := run(t, set, &lab{}, []string{srv.URL}, func(o *Options) { o.Rules, o.HTTPClient = on, srv.Client() })
	if x := rep.Targets[0].Tried; len(x) != 1 || !strings.Contains(x[0].Reason, "no connection that it may use") {
		t.Errorf("%+v", x)
	}
}

// TestAttackedFirst: when there are more tests than a scan makes, those for flaws that are
// used in attacks go first.
func TestAttackedFirst(t *testing.T) {
	var raws, tests [][]byte
	for i := range maxTries + 3 {
		id := fmt.Sprintf("CVE-2099-%04d", i+1)
		raws = append(raws, detection(t, id, func(d map[string]any) { d["kev"] = i == maxTries+1 }))
		tests = append(tests, kernelTest(fmt.Sprintf("test-%02d", i), true, id))
	}
	tr, _, _ := tryHost(t, withRealTests(t, contentSet(t, raws...), true, tests...), "", nil)
	late := 0
	for _, x := range tr.Tried {
		if strings.Contains(x.Reason, "at most") {
			late++
			if x.Test == fmt.Sprintf("test-%02d", maxTries+1) {
				t.Error("the one about an attacked flaw was left out")
			}
		}
	}
	if len(tr.Tried) != maxTries+3 || late != 3 {
		t.Errorf("%d tests, %d left out", len(tr.Tried), late)
	}
}

// TestAddedGoesLast: a machine is asked a limited number of questions. Whoever holds the key that
// may only add cannot use them up with tests of their own, so that one that a person has read
// is never put.
func TestAddedGoesLast(t *testing.T) {
	set := withRealTests(t, contentSet(t, detection(t, "CVE-2099-0001", withKV("/etc/sysctl.d/demo.conf", "space")), detection(t, "CVE-2099-0002", func(d map[string]any) { d["kev"] = true })), true,
		kernelTest("z-read", true, "CVE-2099-0001"))
	set.Added = &content.Set{}
	for i := range maxTries + 5 {
		x, issues := realtest.Lint(kernelTest(fmt.Sprintf("a-added-%02d", i), true, "CVE-2099-0001", "CVE-2099-0002"))
		if model.HasErrors(issues) {
			t.Fatal(issues)
		}
		set.Added.Tests = append(set.Added.Tests, realtest.Loaded{Test: x, Added: true, Signed: true})
	}
	tr, _, ran := tryHost(t, set, "", nil)
	for _, x := range tr.Tried {
		if x.Test == "z-read" && x.Result != model.TryOpen {
			t.Errorf("the test that a person has read was pushed out: %+v", x)
		}
	}
	// And all of them together have asked the kernel once.
	if n := strings.Count(strings.Join(ran, " "), "perl"); n != 1 {
		t.Errorf("the same question was put %d times", n)
	}
}

// TestTwoUnreadTests: two statements that nobody has read do not win together against a check
// that a person has read.
func TestTwoUnreadTests(t *testing.T) {
	set := withRealTests(t, conditional(t), false, kernelTest("one", true, "CVE-2099-0001"), kernelTest("two", true, "CVE-2099-0001"))
	tr, _, _ := tryHost(t, set, "closed", nil)
	if f := findingOf(tr, "CVE-2099-0001"); f.Verdict != model.VerdictAffectedExposureUnknown || f.Basis != model.BasisExposureUnknown || len(f.MissingFacts) == 0 || tr.Counts.Get(model.VerdictAffectedExposureUnknown) != 1 {
		t.Errorf("%+v", f)
	}
	// One that a person has read does, whatever its place in the row.
	set = withRealTests(t, set, true, kernelTest("zzz", true, "CVE-2099-0001"))
	tr, _, _ = tryHost(t, set, "closed", nil)
	if f := findingOf(tr, "CVE-2099-0001"); f.Verdict != model.VerdictExposed || len(f.MissingFacts) != 0 {
		t.Errorf("%+v", f)
	}
}

// TestNothingIsSilent: whatever ends the questions, each test that was meant for the machine
// says what became of it.
func TestNothingIsSilent(t *testing.T) {
	tests := [][]byte{kernelTest("one", true, "CVE-2099-0001"), kernelTest("two", true, "CVE-2099-0001"), kernelTest("three", true, "CVE-2099-0001")}
	tr, _, _ := tryHost(t, withRealTests(t, conditional(t), true, tests...), "", func(h *loginHost) { h.kernel = "lost" })
	if len(tr.Tried) != len(tests) || len(findingOf(tr, "CVE-2099-0001").Tried) != len(tests) {
		t.Fatalf("%d of %d tests are named: %+v", len(tr.Tried), len(tests), tr.Tried)
	}
	for _, x := range tr.Tried {
		if x.Result != model.TryNotChecked || x.Reason == "" {
			t.Errorf("%+v", x)
		}
	}
	// Nor when the time of the whole machine ends in the middle of the first one.
	ctx, cancel := context.WithCancel(t.Context())
	s := newScanner(nil, Options{})
	for _, raw := range tests {
		x, _ := realtest.Lint(raw)
		s.tests = append(s.tests, realtest.Loaded{Test: x, Signed: true})
	}
	over := &model.TargetReport{Target: loginTarget, Findings: []model.Finding{{ID: "CVE-2099-0001", Verdict: model.VerdictAffectedExposureUnknown, Severity: model.Severity{Label: model.LevelHigh}}}}
	s.tries(ctx, over, nil, &place{runner: &ask.Runner{Machine: ask.Machine{Run: func(ctx context.Context, _ []string, _ time.Duration) (*ask.Output, error) {
		cancel()
		return nil, ctx.Err()
	}}}})
	if len(over.Tried) != len(tests) || over.Tried[2].Reason != "the time for this machine was over" || over.Findings[0].Verdict != model.VerdictAffectedExposureUnknown {
		t.Errorf("%+v", over.Tried)
	}
	// What a guard held back is no line to type either.
	tr, _, _ = tryHost(t, withRealTests(t, conditional(t), true, tests[0]), "", func(h *loginHost) { h.uid = "0" })
	if x := tr.Tried[0]; x.Repeat != "" {
		t.Errorf("a question that was held back is offered to a person: %q", x.Repeat)
	}
}

// TestOneAddressManyNames: a hundred names of one machine do not get a hundred times the
// connections, and a rule for its network holds for its names.
func TestOneAddressManyNames(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "demo/1.5")
		if r.Method == "OPTIONS" {
			asked++
			w.Header().Set("Allow", "GET, PUT")
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	options := testDoc("web-put", "asks", map[string]any{"place": "web", "programs": []string{"nginx"}, "ports": []int{80}}, flawsOf("CVE-2099-0001"),
		map[string]any{"id": "ask", "step": "http", "method": "OPTIONS", "path": "/"}, "ask.allow", "PUT", "POST")
	ledger := &ask.Ledger{}
	scan := func(name string, rules *policy.Rules) model.Tried {
		set := withRealTests(t, contentSet(t, detection(t, "CVE-2099-0001", withProbe("/"))), true, options)
		rep := run(t, set, &lab{}, []string{"http://" + name + ":" + u.Port()}, func(o *Options) {
			o.testLedger, o.testRest, o.Rules = ledger, -1, rules
			o.HTTPClient = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, u.Host)
			}}}
			o.Lookup = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("127.0.0.1")}, nil
			}
			o.Dial = (&net.Dialer{}).DialContext
		})
		if len(rep.Targets[0].Tried) != 1 {
			t.Fatalf("%+v", rep.Targets[0])
		}
		return rep.Targets[0].Tried[0]
	}
	off, err := policy.Parse([]byte("version: provaset-control/1\npolicies:\n  - {at: \"network:127.0.0.0/8\", set: {tests.ask: false}, reason: \"old machines\"}"), true)
	if err != nil {
		t.Fatal(err)
	}
	if x := scan("name.example", off); x.Result != model.TryNotChecked || !strings.Contains(x.Reason, "old machines") || asked != 0 {
		t.Errorf("the rule of the network does not hold for a name in it: %+v", x)
	}
	for i := range ask.MaxConnections + 5 {
		x := scan(fmt.Sprintf("name-%d.example", i), nil)
		if (x.Result == model.TryOpen) != (i < ask.MaxConnections) {
			t.Errorf("name %d: %+v", i, x)
		}
	}
	if asked != ask.MaxConnections {
		t.Errorf("one machine with ten names was asked %d times", asked)
	}
}

// TestNamesLeadOutside: a name that leads to the scanner itself or to the services of a cloud is
// not asked.
func TestNamesLeadOutside(t *testing.T) {
	for address, want := range map[string]bool{"127.0.0.1": true, "::1": true, "::ffff:127.0.0.1": true, "0.0.0.0": true, "169.254.169.254": true, "fe80::1": true, "fd00:ec2::254": true, "100.100.100.200": true,
		"10.0.0.5": false, "192.0.2.7": false, "2001:db8::1": false} {
		if got := inside(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	s := newScanner(nil, Options{})
	if a := s.address(t.Context(), "169.254.169.254"); !a.IsValid() {
		t.Error("the word of a person does not count")
	}
	p := s.webPlace(t.Context(), "http://no-such-name.invalid")
	x, _ := realtest.Lint(testDoc("web", "asks", map[string]any{"place": "web", "programs": []string{"nginx"}, "ports": []int{80}}, flawsOf("CVE-2099-0001"),
		map[string]any{"id": "ask", "step": "http", "method": "OPTIONS", "path": "/"}, "ask.allow", "PUT", "POST"))
	if _, why, unasked := p.service(t.Context(), x); !strings.Contains(why, "no address") || !unasked {
		t.Errorf("a name without an address: %q", why)
	}
}

// TestTriedInTheTable: a person who reads the table sees what was tried.
func TestTriedInTheTable(t *testing.T) {
	set := withRealTests(t, conditional(t), false, kernelTest("kernel-bpf", true, "CVE-2099-0001"))
	l := &lab{t: t, hosts: map[string]*fakeHost{loginTarget: debianHost("1.0-1", nil)}}
	gone, ran := false, []string{}
	rep := run(t, set, l, []string{loginTarget}, func(o *Options) {
		o.openTransport = func(target string, x collect.OpenOptions) (collect.Transport, error) {
			tr, err := l.open(target, x)
			if err != nil {
				return nil, err
			}
			return &loginHost{fakeTransport: tr.(*fakeTransport), uid: "1000", kernel: "taken", gone: &gone, ran: &ran}, nil
		}
	})
	var table bytes.Buffer
	if err := report.WriteTable(&table, rep); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"tried: open", "The door is open.", "kernel-bpf"} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("the table does not say %q:\n%s", want, table.String())
		}
	}
}

// TestWhatWasOpenCounts: "Scan again" is what people press after a repair. When a test cannot be
// asked then, because of a limit, the time or the network, the door counts as open as before, with
// its time, and nobody reads "Not checked" in the place of a proven Yes. It is no answer for
// another version, and none when a person switched the test off.
func TestWhatWasOpenCounts(t *testing.T) {
	set := func() *content.Set {
		return withRealTests(t, conditional(t), true, kernelTest("kernel-bpf", true, "CVE-2099-0001"), kernelTest("a-later-one", true, "CVE-2099-0001"))
	}
	at := time.Date(2027, 1, 2, 5, 3, 0, 0, time.UTC)
	first, _, _ := tryHost(t, set(), "", nil)
	if f := findingOf(first, "CVE-2099-0001"); f.Applies.AnswerOf() != model.AnswerYes {
		t.Fatalf("%+v", f.Applies)
	}
	before := func(change func(*EarlierTry)) func(*Options) {
		return func(o *Options) {
			o.LastTried = func(target string) []EarlierTry {
				x := EarlierTry{Installed: map[string]string{"CVE-2099-0001": "1.0-1"}}
				for _, y := range first.Tried {
					if y.Test == "kernel-bpf" {
						x.Tried = y
					}
				}
				if x.At = at; change != nil {
					change(&x)
				}
				return []EarlierTry{x}
			}
		}
	}
	lost := func(h *loginHost) { h.kernel = "lost" }
	for _, c := range []struct {
		name string
		edit func(*loginHost)
		opts func(*Options)
		want model.Answer
		kept bool
	}{
		{"the connection was lost", lost, before(nil), model.AnswerYes, true},
		{"nobody knows anything of before", lost, nil, model.AnswerNotChecked, false},
		{"another version is installed now", lost, before(func(x *EarlierTry) { x.Installed["CVE-2099-0001"] = "0.9-1" }), model.AnswerNotChecked, false},
		{"another version of the test", lost, before(func(x *EarlierTry) { x.Version = 2 }), model.AnswerNotChecked, false},
		{"it was shut", lost, before(func(x *EarlierTry) { x.Result = model.TryShut }), model.AnswerNotChecked, false},
		{"another program may have answered", lost, before(func(x *EarlierTry) { x.Doubt = "who knows" }), model.AnswerNotChecked, false},
		{"it is shut now", func(h *loginHost) { h.kernel = "refused 1" }, before(nil), model.AnswerNotChecked, false},
		{"a person switched it off", nil, func(o *Options) { before(nil)(o); o.NoTests = true }, model.AnswerNotChecked, false},
		{"nobody may be asked as root", func(h *loginHost) { h.uid = "0" }, before(nil), model.AnswerYes, true},
	} {
		opts := []func(*Options){}
		if c.opts != nil {
			opts = append(opts, c.opts)
		}
		tr, _, _ := tryHost(t, set(), "", c.edit, opts...)
		f := findingOf(tr, "CVE-2099-0001")
		if f.Applies.AnswerOf() != c.want {
			t.Errorf("%s: %+v, want %s", c.name, f.Applies, c.want)
		}
		var x *model.Tried
		for i := range tr.Tried {
			if tr.Tried[i].Kept != "" {
				x = &tr.Tried[i]
			}
		}
		if (x != nil) != c.kept {
			t.Errorf("%s: %+v", c.name, tr.Tried)
		}
		if c.kept && (!x.At.Equal(at) || x.Result != model.TryOpen || x.Reason != "" || !slices.ContainsFunc(f.Tried, func(d model.TriedDoor) bool {
			return strings.Contains(d.Text, "The door is open. That was on 2 January 2027, 05:03 UTC, and it could not be asked again: ")
		})) {
			t.Errorf("%s: nobody sees that it is from before: %+v, %+v", c.name, x, f.Tried)
		}
		checkReport(t, &model.Report{SchemaVersion: model.ReportSchemaVersion, ScannerVersion: "0.5.0", GeneratedAt: at, Content: model.ContentInfo{DetectionsLoaded: 1, DetectionsSkipped: []model.SkippedDetection{}}, Targets: []model.TargetReport{tr}})
	}
}

// TestATestThatCanOnlySayOpen: a door that can have another path, port or name is never called
// shut. What was open and does not answer any more is "not checked", and not open for ever: a scan
// has asked, and the line of the finding says what is not known.
func TestATestThatCanOnlySayOpen(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(kernelTest("kernel-bpf", true, "CVE-2099-0001"), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "shut_when")
	delete(doc["says"].(map[string]any), "shut")
	for _, e := range doc["examples"].([]any) {
		if x := e.(map[string]any); x["expect"] == "shut" {
			x["expect"] = "not_checked"
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, reviewed := range []bool{true, false} {
		set := func() *content.Set { return withRealTests(t, conditional(t), reviewed, raw) }
		first, _, _ := tryHost(t, set(), "", nil)
		if f := findingOf(first, "CVE-2099-0001"); len(first.Tried) != 1 || first.Tried[0].Result != model.TryOpen || first.Tried[0].ShutBy != "door no" || f.Applies.AnswerOf() != model.AnswerYes {
			t.Fatalf("an open door: %+v", first.Tried)
		}
		tr, _, _ := tryHost(t, set(), "", func(h *loginHost) { h.kernel = "refused 1" }, func(o *Options) {
			o.LastTried = func(string) []EarlierTry {
				return []EarlierTry{{Tried: first.Tried[0], Installed: map[string]string{"CVE-2099-0001": "1.0-1"}}}
			}
		})
		x, f := tr.Tried[0], findingOf(tr, "CVE-2099-0001")
		if x.Result != model.TryNotChecked || x.Kept != "" || !strings.Contains(x.Reason, "nobody knows whether it is shut") || f.Applies.AnswerOf() != model.AnswerNotChecked {
			t.Errorf("a door that did not open: %+v, %+v", x, f.Applies)
		}
		if len(f.Tried) != 1 || !strings.HasPrefix(f.Tried[0].Text, "not checked: ") {
			t.Errorf("the finding says %+v", f.Tried)
		}
		checkReport(t, &model.Report{SchemaVersion: model.ReportSchemaVersion, ScannerVersion: "0.5.0", GeneratedAt: time.Date(2027, 1, 2, 5, 3, 0, 0, time.UTC), Content: model.ContentInfo{DetectionsLoaded: 1, DetectionsSkipped: []model.SkippedDetection{}}, Targets: []model.TargetReport{tr}})
	}
}

// TestWhatWasOpenCountsForItsVersions: an answer from an earlier scan counts for the flaws whose
// version is the one of then, also behind the detections that nobody has read, which can bring
// more flaws of the same test.
func TestWhatWasOpenCountsForItsVersions(t *testing.T) {
	set := func() *content.Set {
		return withRealTests(t, withAdded(t, conditional(t, detection(t, "CVE-2099-0002", withKV("/etc/sysctl.d/demo.conf", "space"))), detection(t, "CVE-2099-0003", automatically, withKV(conf, "space"))),
			true, kernelTest("kernel-bpf", true, "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"))
	}
	first, _, _ := tryHost(t, set(), "", nil)
	for _, c := range []struct{ second, third, want string }{
		{"0.9-1", "0.9-1", "CVE-2099-0001"},
		{"0.9-1", "1.0-1", "CVE-2099-0001 CVE-2099-0003"},
		{"1.0-1", "", "CVE-2099-0001 CVE-2099-0002"},
	} {
		tr, _, _ := tryHost(t, set(), "", func(h *loginHost) { h.kernel = "" }, func(o *Options) {
			o.LastTried = func(string) []EarlierTry {
				return []EarlierTry{{Tried: first.Tried[0], Installed: map[string]string{"CVE-2099-0001": "1.0-1", "CVE-2099-0002": c.second, "CVE-2099-0003": c.third}}}
			}
		})
		if len(tr.Tried) != 1 || tr.Tried[0].Kept == "" || strings.Join(tr.Tried[0].Flaws, " ") != c.want {
			t.Errorf("%+v: %+v", c, tr.Tried)
		}
		for _, id := range []string{"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"} {
			if f := findingOf(tr, id); (f.Applies.AnswerOf() == model.AnswerYes) != strings.Contains(c.want, id) {
				t.Errorf("%+v, %s: %+v", c, id, f.Applies)
			}
		}
	}
}

// TestTheEndOfTheTimeIsNoFaultOfATest: when the time of a machine ends while a test runs, the
// scanner closes the connection itself. A report that blames a harmless test for that makes
// people switch the tests off.
func TestTheEndOfTheTimeIsNoFaultOfATest(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	s := newScanner(nil, Options{})
	for _, id := range []string{"one", "two"} {
		x, _ := realtest.Lint(kernelTest(id, true, "CVE-2099-0001"))
		s.tests = append(s.tests, realtest.Loaded{Test: x, Signed: true})
	}
	tr := &model.TargetReport{Target: loginTarget, Findings: []model.Finding{{ID: "CVE-2099-0001", Verdict: model.VerdictAffectedExposureUnknown, Severity: model.Severity{Label: model.LevelHigh}}}}
	s.tries(ctx, tr, nil, &place{lost: func() error { // closed by the end of the time
		if ctx.Err() != nil {
			return collect.ErrConnectionLost
		}
		return nil
	}, runner: &ask.Runner{Machine: ask.Machine{Run: func(context.Context, []string, time.Duration) (*ask.Output, error) {
		cancel()
		return nil, collect.ErrConnectionLost
	}}}})
	said := strings.Join(tr.Incomplete, " ")
	if strings.Contains(said, "was lost") || strings.Contains(said, "real test one") || !strings.Contains(said, "the time for this machine was over") {
		t.Errorf("%q", said)
	}
	for _, x := range tr.Tried {
		if x.Reason != "the time for this machine was over" {
			t.Errorf("%+v", x)
		}
	}
	// A machine that could not be asked for its address has no other one.
	redis := redisTest()
	for reason, edit := range map[string]func(*loginHost){
		"could not be asked which address it has": func(h *loginHost) { h.same, h.noAddress = false, context.DeadlineExceeded },
		"Somebody translates addresses":           func(h *loginHost) { h.same = false },
	} {
		tr, _, _ := tryHost(t, withRealTests(t, conditional(t), true, redis), "", edit)
		if len(tr.Tried) != 1 || !strings.Contains(tr.Tried[0].Reason, reason) {
			t.Errorf("%s: %+v", reason, tr.Tried)
		}
	}
}
