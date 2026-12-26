package safetest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

const fleet = `
format: provaset-control/1
networks:
  - {name: servers, ranges: [10.2.0.0/16, "2001:db8::/32"]}
  - {name: office, ranges: [10.3.0.0/16]}
  - {name: plant, ranges: [10.60.0.0/20]}
  - {name: core, ranges: [10.2.9.0/24]}
devices:
  - {name: web, address: 10.2.0.7, kind: server, tags: ["env:test"]}
  - {name: slow, address: 10.2.0.8, kind: server, tags: [careful]}
  - {name: marked, address: 10.2.0.9, tags: ["zone:Industrial"]}
  - {name: plc, address: 10.2.0.10, kind: controller}
  - {name: scanner-mr, address: 10.2.0.11, kind: medical, tags: ["env:test"]}
  - {name: desk, address: 10.3.0.7, tags: ["env:test"]}
  - {name: prod, address: 10.2.0.12, tags: ["env:prod"]}
  - {name: weak, address: 10.2.0.13, tags: ["env:test"]}
  - {name: paper, address: 10.2.0.14, kind: printer, tags: ["env:test"]}
  - {name: board, address: 10.2.0.15, kind: management board}
  - {name: ward, address: 10.2.0.16, tags: ["place:Medical devices, floor 2"]}
  - {name: loud, address: 10.2.0.17, tags: ["ENV:Prod"]}
  - {name: words, address: 10.2.0.18, tags: ["owner:industrialist"]}
policies:
  - {name: Servers, applies_to: [{network: servers}], settings: {care.level: normal, ask.safe_tests: on}}
  - {name: Core, applies_to: [{network: core}], settings: {ask.safe_tests: off}}
  - {name: Test systems, applies_to: [{tag: "env:test"}], settings: {care.level: normal, ask.safe_tests: on}}
  - {name: Production, applies_to: [{tag: "env:prod"}], settings: {ask.safe_tests: off}}
  - {name: Weak one, applies_to: [{device: weak}], settings: {care.level: careful}}
  - {name: Plant, applies_to: [{network: plant}], settings: {care.level: lists-only}}
`

func TestWhoMayBeAsked(t *testing.T) {
	r, err := ParseRules([]byte(fleet))
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{
		"10.2.0.7":        "",
		"10.2.5.5":        "", // not in the list, in a network that was switched on
		"::ffff:10.2.5.5": "",
		"2001:db8::5":     "",
		"10.3.0.7":        "", // by its tag
		"10.2.0.8":        "the mark careful",
		"10.2.0.9":        "the mark zone:Industrial",
		"10.2.0.10":       "the kind controller",
		"10.2.0.11":       "the kind medical",
		"10.2.0.12":       `by "Production" at tag`,
		"10.2.0.13":       "the level careful",
		"10.2.0.14":       "the kind printer",
		"10.2.0.15":       "the kind management board",
		"10.2.0.16":       "the mark place:Medical devices",
		"10.2.0.17":       `by "Production" at tag`, // case does not count
		"10.2.0.18":       "",
		"10.2.9.4":        `by "Core" at network`, // two networks, the safer answer
		"10.3.0.8":        "by nobody",
		"10.60.0.4":       "by nobody",
		"192.0.2.1":       "by nobody",
	} {
		got := r.Decide(netip.MustParseAddr(address))
		if got.Allowed != (want == "") || !strings.Contains(got.Reason, want) {
			t.Errorf("%s: %+v, want %q", address, got, want)
		}
	}
	if (*Rules)(nil).Decide(netip.MustParseAddr("10.2.0.7")).Allowed {
		t.Error("allowed without rules")
	}
	raw, err := os.ReadFile("../../examples/safe-tests/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if example, err := ParseRules(raw); err != nil || !example.Decide(netip.MustParseAddr("10.2.0.7")).Allowed || example.Decide(netip.MustParseAddr("10.2.0.9")).Allowed {
		t.Errorf("the example: %v", err)
	}
}

func TestRulesThatAreRefused(t *testing.T) {
	head := "format: provaset-control/1\nnetworks: [{name: n, ranges: [10.0.0.0/8]}]\n"
	for text, want := range map[string]string{
		"format: other": "format has to be",
		head + "policies: [{name: p, applies_to: [{organisation: all}], settings: {ask.safe_tests: on}}]": "for a network or a tag, not for organisation",
		head + "policies: [{name: p, applies_to: [{kind: server}], settings: {ask.safe_tests: on}}]":      "for a network or a tag, not for kind",
		head + "policies: [{name: p, applies_to: [{network: m}], settings: {ask.safe_tests: on}}]":        "no network is called",
		head + "policies: [{name: p, applies_to: [{network: n}], settings: {ask.safe_test: on}}]":         "this version knows",
		head + "policies: [{name: p, applies_to: [{network: n}], settings: {ask.safe_tests: sometimes}}]": "is on or off",
		head + "policies: [{name: p, applies_to: [{network: n}], settings: {care.level: gentle}}]":        "is one of",
		head + "polices: []": "field polices not found",
		// Each of these would leave a protection out, or switch on more than the person has read.
		head + "devices: [{name: d, address: 10.0.0.1, kind: Medical}]":                                      "no kind is called",
		head + "devices: [{name: d, address: 10.0.0.1, kind: controler}]":                                    "no kind is called",
		head + "policies: [{name: p, applies_to: [{organisation: us}], settings: {ask.safe_tests: off}}]":    "always \"all\"",
		head + "policies: [{name: p, applies_to: [{kind: printers}], settings: {ask.safe_tests: off}}]":      "no kind is called",
		head + "policies: [{name: p, settings: {ask.safe_tests: off}}]":                                      "protects nothing",
		head + "policies: [{name: p, applies_to: [{network: n, tag: web}], settings: {ask.safe_tests: on}}]": "names one place",
		head + "policies: [{name: p, applies_to: [{}], settings: {care.level: careful}}]":                    "names one place",
		"format: provaset-control/1\nnetworks: [{name: n, ranges: [10.0.0.0]}]":                              "is no range",
		head + "---\nformat: x": "more than one document",
	} {
		if _, err := ParseRules([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

// Without a rule not one packet leaves, not even to the name server.
func TestSwitchedOffSendsNothing(t *testing.T) {
	touched := 0
	opts := Options{
		Gate:    quick(),
		Resolve: func(context.Context, string) ([]netip.Addr, error) { touched++; return nil, nil },
		Dial:    func(context.Context, string, string) (net.Conn, error) { touched++; return nil, errors.New("no") },
	}
	for _, target := range []string{"outside:db.example.org:22/ssh", "outside:192.0.2.7:22/ssh"} {
		where, _ := ParseTarget(target)
		s, err := Open(t.Context(), where, opts)
		if err != nil {
			t.Fatal(err)
		}
		result, finding, err := s.Test(t.Context(), terrapin())
		if err != nil || finding != nil || result.Outcome != model.SafeNotAsked || !strings.Contains(result.Reason, Function) {
			t.Errorf("%s: %+v, %v, %v", target, result, finding, err)
		}
	}
	// A name that stands for two devices needs both.
	opts.Rules = allowAll(t)
	opts.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("198.51.100.1")}, nil
	}
	where, _ := ParseTarget("outside:db.example.org:22/ssh")
	if s, err := Open(t.Context(), where, opts); err != nil || s.Allowed().Allowed {
		t.Errorf("a name with an address outside of the network is allowed: %v", err)
	}
	if touched != 0 {
		t.Errorf("%d packets", touched)
	}
}

func TestTargets(t *testing.T) {
	for _, good := range []string{"outside:10.0.0.1:22/ssh", "outside:[2001:db8::1]:443/https", "outside:db.example.org:27017/mongodb"} {
		if got, err := ParseTarget(good); err != nil || got.String() != good {
			t.Errorf("%s: %v, %v", good, got, err)
		}
	}
	for bad, want := range map[string]string{
		"outside:10.0.0.1:22": "names no service", "outside:10.0.0.1/ssh": "no host and port", "outside:10.0.0.1:9100/http": "never touched",
		"outside:10.0.0.1:502/http": "never touched", "outside:10.0.0.1:0/http": "no port", "outside:a b:22/ssh": "no name", "outside:-x:22/ssh": "no name",
		"outside:10.0.0.1:22/telnet": "names no service", "ssh://x": "does not begin",
	} {
		if _, err := ParseTarget(bad); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", bad, err, want)
		}
	}
}

// Pause, budget and the device that fell silent, in invented time.
func TestGate(t *testing.T) {
	g := quick()
	begin := g.now()
	for i := range MostInAWhile {
		leave, err := g.enter(t.Context(), "192.0.2.7")
		if err != nil {
			t.Fatal(err)
		}
		if waited := g.now().Sub(begin); waited != time.Duration(i)*Pause {
			t.Errorf("connection %d after %s", i, waited)
		}
		leave(true)
	}
	if _, err := g.enter(t.Context(), "192.0.2.7"); !errors.Is(err, ErrBudget) {
		t.Errorf("one more: %v", err)
	}
	if leave, err := g.enter(t.Context(), "192.0.2.8"); err != nil {
		t.Errorf("another device: %v", err)
	} else {
		leave(false)
	}
	_ = g.sleep(t.Context(), time.Minute)
	if _, err := g.enter(t.Context(), "192.0.2.8"); !errors.Is(err, ErrSilent) {
		t.Errorf("a silent device: %v", err)
	}
	_ = g.sleep(t.Context(), While)
	for _, address := range []string{"192.0.2.7", "192.0.2.8"} {
		if leave, err := g.enter(t.Context(), address); err != nil {
			t.Errorf("%s after a while: %v", address, err)
		} else {
			leave(true)
		}
	}
	if len(g.devices) > 2 {
		t.Errorf("%d devices are remembered", len(g.devices))
	}
}

// One question of two tests costs one connection.
func TestAnswersAreKept(t *testing.T) {
	s, srv := open(t, "outside:192.0.2.7:22/ssh", sshServer("SSH-2.0-x\r\n", offer("curve25519-sha256", "chacha20-poly1305@openssh.com", "hmac-sha2-256")))
	for range 3 {
		if result, _, err := s.Test(t.Context(), terrapin()); err != nil || result.Outcome != model.SafeSeen {
			t.Fatalf("%v, %v", result, err)
		}
	}
	if srv.conns != 1 || s.Asked != 1 {
		t.Errorf("%d connections", srv.conns)
	}
}

func TestLint(t *testing.T) {
	if issues := Lint(terrapin()); len(issues) > 0 {
		t.Fatalf("a good test: %v", issues)
	}
	for _, d := range []*model.Detection{webTest(tomcatQuestions()...), mongoTest(), greetingTest("smtp", "smtp", model.SafeRange{Fixed: "4.92"})} {
		if issues := Lint(d); len(issues) > 0 {
			t.Errorf("a good test: %v", issues)
		}
	}
	page := func(change func(*model.SafeRequest)) *model.Detection {
		q := tomcatQuestions()
		change(q[0].HTTP)
		return webTest(q...)
	}
	path := func(p string) *model.Detection { return page(func(r *model.SafeRequest) { r.Path = p }) }
	pattern := func(p string) *model.Detection { return page(func(r *model.SafeRequest) { r.Version = p }) }
	ssh := func(change func(*model.SafeTest)) *model.Detection {
		d := terrapin()
		change(d.SafeTest)
		return d
	}
	for name, c := range map[string]struct {
		det  *model.Detection
		want string
	}{
		"query":                {path("/?class.module.classLoader.x=1"), "is not on the list"},
		"traversal":            {path("/icons/../../etc/x"), "is not on the list"},
		"escape":               {path("/%2e%2e/x"), "is not on the list"},
		"hidden file":          {path("/.git/config"), "is not on the list"},
		"starts something":     {path("/admin/reboot"), "is not on the list"},
		"switches something":   {path("/relay/0/toggle"), "is not on the list"}, // no list of forbidden words had these three
		"opens a door":         {path("/door/1/open"), "is not on the list"},
		"factory settings":     {path("/set/factory"), "is not on the list"},
		"new line":             {path("/a\r\nX: y"), "is not on the list"},
		"no page":              {path(""), "is not on the list"},
		"POST":                 {page(func(r *model.SafeRequest) { r.Method = "POST" }), "is not GET"},
		"cookie":               {page(func(r *model.SafeRequest) { r.VersionFrom = "Set-Cookie" }), "from one of the headers"},
		"any number":           {pattern(`([0-9.]+)`), "in front of the group"},
		"any text":             {pattern(`.*Tomcat(.*)`), "in front of the group"},
		"two groups":           {pattern(`Tomcat/([0-9]+)([0-9.]+)`), "one group"},
		"unknown kind":         {ssh(func(s *model.SafeTest) { s.Questions[0].Kind = "raw-bytes" }), "no question of the list"},
		"unknown name":         {ssh(func(s *model.SafeTest) { s.Questions[0].Name = "x" }), "no question of the list"},
		"wrong service":        {ssh(func(s *model.SafeTest) { s.Service = "smtp" }), "is not for the service"},
		"unknown service":      {ssh(func(s *model.SafeTest) { s.Service = "printer" }), "no service is called"},
		"unknown field":        {ssh(func(s *model.SafeTest) { s.Flawed.Any[0].All[0].Field = "banner" }), "no answer has the field"},
		"nobody says repaired": {ssh(func(s *model.SafeTest) { s.Repaired.Any[0].Decides = "" }), "only when the vendor"},
		"a blog says repaired": {ssh(func(s *model.SafeTest) { s.Repaired.Any[0].Decides = "research" }), "can say that an answer decides"},
		"a version says repaired": {func() *model.Detection {
			d := greetingTest("smtp", "smtp", model.SafeRange{Fixed: "4.92"})
			d.SafeTest.Repaired = &model.SafeCondition{Evidence: says("4.92 is repaired"), Any: []model.SafeAlternative{{Decides: "vendor", All: []model.SafeClause{{Question: "says", Field: "version", Op: OpInRange, Ranges: []model.SafeRange{{Introduced: "4.92", Fixed: "99"}}}}}}}
			return d
		}(), "never means repaired"},
		"no sentence":     {ssh(func(s *model.SafeTest) { s.Flawed.Evidence = nil }), "needs a sentence"},
		"nothing is open": {ssh(func(s *model.SafeTest) { s.CannotTell = nil }), "leave open"},
		"no upper bound":  {greetingTest("smtp", "smtp", model.SafeRange{Introduced: "4.87"}), "needs the version with the repair"},
		"four questions": {ssh(func(s *model.SafeTest) {
			q := s.Questions[0]
			s.Questions = []model.SafeQuestion{q, q, q, q}
		}), "has 1 to 3"},
		"tls without an offer": {ssh(func(s *model.SafeTest) { s.Questions[0].TLS = &model.SafeOffer{} }), "tls goes with"},
	} {
		text := errorsAll(Lint(c.det))
		if !strings.Contains(text, c.want) {
			t.Errorf("%s: %q, want %q", name, text, c.want)
		}
		// What breaks a rule is refused before anything is sent.
		where, _ := ParseTarget("outside:192.0.2.7:22/ssh")
		s, err := Open(t.Context(), where, Options{Rules: allowAll(t), Gate: quick(), Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Errorf("%s: a connection was opened", name)
			return nil, errors.New("no")
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Test(t.Context(), c.det); !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func errorsAll(issues []model.Issue) string {
	var parts []string
	for _, i := range issues {
		parts = append(parts, i.String())
	}
	return strings.Join(parts, "\n")
}

// A test whose two sides both hold contradicts itself. The flaw counts then.
func TestContradiction(t *testing.T) {
	d := terrapin()
	d.SafeTest.Repaired.Any[0].All[0] = model.SafeClause{Question: "offer", Field: "ciphers", Op: OpHas, Values: []string{"chacha20-poly1305@openssh.com"}}
	s, _ := open(t, "outside:192.0.2.7:22/ssh", sshServer("SSH-2.0-x\r\n", offer("curve25519-sha256", "chacha20-poly1305@openssh.com", "hmac-sha2-256")))
	result, finding, err := s.Test(t.Context(), d)
	if err != nil || result.Outcome != model.SafeSeen || finding == nil || finding.Verdict != model.VerdictPotential {
		t.Errorf("%+v, %+v, %v", result, finding, err)
	}
}

// The wire holds its limits whatever a question does.
func TestWire(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		for {
			if _, err := b.Write(make([]byte, 8192)); err != nil {
				return
			}
		}
	}()
	w, err := newWire(a, time.Now().Add(Patience))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, MaxSent+1)); !errors.Is(err, ErrTooMuch) || w.sent != 0 {
		t.Errorf("wrote too much: %v", err)
	}
	total := 0
	buf := make([]byte, 5000)
	for {
		n, err := w.Read(buf)
		total += n
		if err != nil {
			break
		}
	}
	if total != MaxRead {
		t.Errorf("read %d", total)
	}
}

// A closed port does not make a device silent, and a TLS test is asked at a web server too.
func TestClosedPortAndTLSOnTheWeb(t *testing.T) {
	g := quick()
	ask := func(port string, dial func() error) model.SafeTestResult {
		where, err := ParseTarget("outside:192.0.2.7:" + port + "/ssh")
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(t.Context(), where, Options{Rules: allowAll(t), Gate: g, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, dial() }})
		if err != nil {
			t.Fatal(err)
		}
		result, _, err := s.Test(t.Context(), terrapin())
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	refused := func() error {
		return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}
	silent := func() error { return context.DeadlineExceeded }
	for i, c := range []struct {
		dial func() error
		want string
	}{{refused, model.SafeNoAnswer}, {silent, model.SafeNoAnswer}, {refused, model.SafeNotAsked}} {
		if got := ask("22", c.dial); got.Outcome != c.want {
			t.Errorf("%d: %+v, want %s", i, got, c.want)
		}
	}
	d := &model.Detection{ID: "X", SafeTest: &model.SafeTest{Service: ServiceTLS}}
	if s := (&Session{target: Target{Service: ServiceHTTPS}}); !s.Understands(d.SafeTest) {
		t.Error("a web server behind TLS is not asked for its offers")
	}
	if s := (&Session{target: Target{Service: ServiceHTTP}}); s.Understands(d.SafeTest) {
		t.Error("a web server without TLS is asked for its offers")
	}
}

// A service that answers one question and is gone at the next may have fallen over from
// it. That is said, and the device is left alone on every port.
func TestServiceThatIsGoneAfterAQuestion(t *testing.T) {
	g := quick()
	conns := 0
	where, _ := ParseTarget("outside:192.0.2.7:8080/http")
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		conns++
		if conns > 1 {
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		}
		ours, theirs := net.Pipe()
		go pages(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Apache Tomcat/9.0.98") })(theirs, theirs)
		return ours, nil
	}
	s, err := Open(t.Context(), where, Options{Rules: allowAll(t), Gate: g, Compare: vercmp.Compare, Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	result, finding, err := s.Test(t.Context(), webTest(tomcatQuestions()...))
	if err != nil || finding != nil || result.Outcome != model.SafeNoAnswer || !strings.Contains(result.Reason, "Have a look at it") || !s.Gone {
		t.Fatalf("%+v, %+v, %v, gone %v", result, finding, err, s.Gone)
	}
	other, _ := ParseTarget("outside:192.0.2.7:22/ssh")
	s, _ = Open(t.Context(), other, Options{Rules: allowAll(t), Gate: g, Dial: dial})
	if result, _, _ := s.Test(t.Context(), terrapin()); conns != 2 || !strings.Contains(result.Reason, "left alone") {
		t.Errorf("asked again, %d connections: %+v", conns, result)
	}
}

// Behind one address can be several servers. What two connections say together is never
// more than "potential", and never "repaired".
func TestTwoConnectionsCanBeTwoServers(t *testing.T) {
	d := terrapin()
	d.SafeTest.Service = ServiceWeb
	d.SafeTest.Questions = []model.SafeQuestion{
		{ID: "first", Kind: KindHTTP, HTTP: &model.SafeRequest{Method: "OPTIONS", Path: "/"}},
		{ID: "second", Kind: KindHTTP, HTTP: &model.SafeRequest{Method: "OPTIONS", Path: NoPage}},
	}
	both := []model.SafeClause{{Question: "first", Field: "allow", Op: OpHas, Values: []string{"PUT"}}, {Question: "second", Field: "allow", Op: OpHas, Values: []string{"DELETE"}}}
	d.SafeTest.Flawed.Any = []model.SafeAlternative{{Decides: "vendor", All: both}}
	d.SafeTest.Repaired = nil
	server := func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Allow", "PUT, DELETE") }
	s, _ := open(t, "outside:192.0.2.7:8080/http", pages(server))
	if result, finding, err := s.Test(t.Context(), d); err != nil || finding == nil || finding.Verdict != model.VerdictPotential {
		t.Errorf("two answers: %+v, %+v, %v", result, finding, err)
	}
	d.SafeTest.Flawed.Any[0].All = both[:1]
	s, _ = open(t, "outside:192.0.2.7:8080/http", pages(server))
	if _, finding, err := s.Test(t.Context(), d); err != nil || finding == nil || finding.Verdict != model.VerdictExposed || !strings.Contains(strings.Join(finding.Notes, " "), "192.0.2.7 port 8080") {
		t.Errorf("one answer: %+v, %v", finding, err)
	}
	repaired := func(service string, q []model.SafeQuestion, all ...model.SafeClause) string {
		c := terrapin()
		c.SafeTest.Service, c.SafeTest.Questions, c.SafeTest.Flawed.Any = service, q, []model.SafeAlternative{{All: all}}
		c.SafeTest.Repaired = &model.SafeCondition{Evidence: says("repaired"), Any: []model.SafeAlternative{{Decides: "vendor", All: all}}}
		return errorsAll(Lint(c))
	}
	if text := repaired(ServiceWeb, d.SafeTest.Questions, both...); !strings.Contains(text, "two connections never mean repaired") {
		t.Errorf("two connections: %q", text)
	}
	if text := repaired(ServiceWeb, d.SafeTest.Questions, model.SafeClause{Question: "first", Field: "status", Op: OpIs, Values: []string{"404"}}); !strings.Contains(text, "the status of a page") {
		t.Errorf("status: %q", text)
	}
	tls := []model.SafeQuestion{{ID: "old", Kind: KindTLS, TLS: &model.SafeOffer{Version: "tls1.2", Ciphers: "3des"}}}
	if text := repaired(ServiceTLS, tls, model.SafeClause{Question: "old", Field: "accepted", Op: OpIs, Values: []string{"no"}}); !strings.Contains(text, "refuses an offer") {
		t.Errorf("refusal: %q", text)
	}
}

// The usual port is not in the header, as with every client.
func TestHostHeader(t *testing.T) {
	for want, c := range map[string]struct {
		service, host string
		port          int
	}{
		"web.example.org": {"https", "web.example.org", 443}, "web.example.org:80": {"https", "web.example.org", 80},
		"192.0.2.7": {"http", "192.0.2.7", 80}, "192.0.2.7:8080": {"http", "192.0.2.7", 8080}, "[2001:db8::1]": {"http", "2001:db8::1", 80},
	} {
		if got := hostHeader(c.service, c.host, c.port); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}
