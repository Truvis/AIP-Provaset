package collect

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"provaset/internal/model"
)

// traceLog keeps the events of a test.
type traceLog struct {
	mu     sync.Mutex
	events []model.TraceEvent
	levels []model.TraceLevel
}

func (l *traceLog) tracer(level model.TraceLevel) *model.Tracer {
	return model.NewTracer(level, func(lv model.TraceLevel, _ time.Time, e model.TraceEvent) {
		l.mu.Lock()
		defer l.mu.Unlock()
		e.N = len(l.events) + 1
		l.events, l.levels = append(l.events, e), append(l.levels, lv)
	})
}

func (l *traceLog) text(t *testing.T) string {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var b strings.Builder
	for _, e := range l.events {
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(data, '\n'))
	}
	return b.String()
}

func (l *traceLog) of(event string) (out []model.TraceEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.events {
		if e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

// openOver opens an ssh target whose connection leads to a server of the test.
func openOver(t *testing.T, srv *testSSHServer, opts OpenOptions) (Transport, error) {
	t.Helper()
	client, server := socketPair(t)
	go srv.serve(server)
	opts.SSHKeyFile, opts.ConnectTimeout, opts.Rest = writeKeyFile(t, ""), 5*time.Second, -1
	opts.Dial = func(context.Context, string, string) (net.Conn, error) { return client, nil }
	tr, err := Open("ssh://scan@host.example.com", opts)
	if err == nil {
		t.Cleanup(func() { tr.Close() })
	}
	return tr, err
}

// TestTraceOfAConnection follows a connection from the first packet to a file
// that this account may not read.
func TestTraceOfAConnection(t *testing.T) {
	host := newSigner(t)
	srv := &testSSHServer{hostKeys: []ssh.Signer{host}}
	kh := writeKnownHosts(t, knownhosts.Line([]string{"host.example.com"}, host.PublicKey()))
	log := &traceLog{}
	tr, err := openOver(t, srv, OpenOptions{SSHKnownHostsFile: kh, SSHKeyName: "fleet", Trace: log.tracer(model.TraceEverything)})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "x.conf")
	if err := os.WriteFile(file, []byte("the content of it"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ReadFile(t.Context(), file, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Stat(t.Context(), file+".not"); err == nil {
		t.Fatal("a file that is not there")
	}
	text := log.text(t)
	for _, want := range []string{
		`"st":"connect","ev":"dial","res":"ok"`,
		`"st":"connect","ev":"host_key","res":"ok"`, `"fp":"SHA256:`, `"state":"trusted"`,
		`"st":"login","ev":"login","res":"ok"`, `"key":"fleet"`, `"server":"SSH-2.0-Go"`, `"ev":"handshake"`,
		`"argv":["head","-c","101","--","` + file + `"]`, `"out":17`, `"res":"absent","why":"not_there"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%s is not in\n%s", want, text)
		}
	}
	if strings.Contains(text, "the content of it") || strings.Contains(text, "scan@") {
		t.Errorf("a content or the account is in the log:\n%s", text)
	}

	// Another host key, and a key that is refused.
	for name, c := range map[string]struct {
		server *testSSHServer
		want   string
		not    string
	}{
		"key changed": {&testSSHServer{hostKeys: []ssh.Signer{newSigner(t)}}, `"ev":"host_key","res":"refused","why":"key_changed"`, `"ev":"login"`},
		"no login":    {&testSSHServer{hostKeys: []ssh.Signer{host}, authorized: newSigner(t).PublicKey()}, `"ev":"login","res":"refused","why":"key_refused"`, `"ev":"command"`},
	} {
		log := &traceLog{}
		if _, err := openOver(t, c.server, OpenOptions{SSHKnownHostsFile: kh, SSHKeyName: "fleet", Trace: log.tracer(model.TraceNormal)}); err == nil {
			t.Fatalf("%s: connected", name)
		}
		if text := log.text(t); !strings.Contains(text, c.want) || strings.Contains(text, c.not) {
			t.Errorf("%s:\n%s", name, text)
		}
	}

	// No connection at all. An error can know its own cause.
	for _, c := range []struct {
		err  error
		want string
	}{{errors.New("no route to host"), "no_answer"}, {ruleError{}, "denied_by_rule"}, {&net.DNSError{Err: "no such host", Name: "x"}, "no_name"}} {
		log := &traceLog{}
		_, err := Open("ssh://scan@host.example.com", OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: writeKeyFile(t, ""), Trace: log.tracer(model.TraceSteps),
			Dial: func(context.Context, string, string) (net.Conn, error) { return nil, c.err }})
		if err == nil || !strings.Contains(log.text(t), `"why":"`+c.want+`","addr":"host.example.com:22"`) && !strings.Contains(log.text(t), `"why":"`+c.want+`"`) {
			t.Errorf("%v: %s", c.err, log.text(t))
		}
	}
}

type ruleError struct{}

func (ruleError) Error() string    { return "refused by a rule" }
func (ruleError) TraceWhy() string { return model.WhyDenied }

// TestTraceChangesNothing collects with and without a log: the facts are the same,
// each request has its line, and the lower level has no path.
func TestTraceChangesNothing(t *testing.T) {
	reqs := []model.FactRequest{{Fact: model.FactSSHD}, unitReq("ssh.service"), kvReq("/etc/cups/cups-browsed.conf", "space"), kvReq("/etc/not/there.conf", "space"),
		{Fact: model.FactNginx}, productReq("nginx"), {Fact: model.FactInstances, Name: "sshd"}, {Fact: model.FactListeners}}
	fixedNow(t)
	without := collectOK(t, openFixture(t, "debian12"), reqs...)
	for level := model.TraceSteps; level <= model.TraceEverything; level++ {
		log := &traceLog{}
		tr, err := Open("rootfs:"+fixtureRoot("debian12"), OpenOptions{Trace: log.tracer(level)})
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		with := collectOK(t, tr, reqs...)
		with.Target, without.Target = nil, nil
		if !reflect.DeepEqual(with, without) {
			t.Errorf("the facts differ at the level %s", level)
		}
		facts := map[string]model.TraceEvent{}
		for _, e := range log.of(model.TraceFact) {
			facts[e.Fact] = e
		}
		for _, r := range append([]model.FactRequest{{Fact: "os"}, {Fact: "pkg"}}, reqs...) {
			if _, ok := facts[FactName(r)]; !ok {
				t.Errorf("%s: no line for %s", level, FactName(r))
			}
		}
		if e := facts["pkg"]; e.Result != model.TraceRead || e.Count != len(without.Pkg) {
			t.Errorf("the packages: %+v", e)
		}
		if e := facts["kv./etc/not/there.conf"]; e.Result != model.TraceAbsent || e.Problem() {
			t.Errorf("a file that is not there: %+v", e)
		}
		if e := facts["listeners"]; e.Result != model.TraceUnknown || e.Why != model.WhyOffline || !slices.Contains(e.Missing, "listeners") {
			t.Errorf("open ports of a mounted disk: %+v", e)
		}
		files := log.of(model.TraceFile)
		if (level == model.TraceSteps) != (len(files) == 0) {
			t.Errorf("%s has %d files", level, len(files))
		}
		for _, f := range files {
			if f.Fact == "" || f.Path == "" {
				t.Errorf("a file without its fact: %+v", f)
			}
		}
		if (level == model.TraceEverything) != (len(log.of(model.TraceStat)) > 0) {
			t.Errorf("%s has %d looks", level, len(log.of(model.TraceStat)))
		}
	}
}

// TestTraceHoldsNoSecret plants a mark in every place of a machine that a
// collector reads: settings, the environment of a unit, arguments, a variable that
// becomes a part of a path, and names with the form of a secret.
func TestTraceHoldsNoSecret(t *testing.T) {
	const mark = "LEAK-MARK"
	files := map[string]string{
		"etc/os-release":                               "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"password=" + mark + "\"\n",
		"var/lib/dpkg/status":                          "Package: nginx\nStatus: install ok installed\nVersion: 1.22.1-9\n\nPackage: apache2\nStatus: install ok installed\nVersion: 2.4.62-1\n",
		"etc/nginx/nginx.conf":                         "http { proxy_set_header Authorization \"Basic " + mark + "\"; include /etc/nginx/conf.d/api_key=" + mark + "/*.conf; include /etc/nginx/x.conf; }\n",
		"etc/nginx/x.conf":                             mark + " on;\n",
		"etc/nginx/conf.d/api_key=" + mark + "/a.conf": "server_name " + mark + ";\n",
		"etc/systemd/system/nginx.service":             "[Service]\nEnvironment=TOKEN=" + mark + " APP_SECRET=" + mark + "\nEnvironmentFile=/etc/default/nginx\nExecStart=/usr/sbin/nginx -c /etc/nginx/${APP_SECRET}.conf --password " + mark + "\n",
		"etc/default/nginx":                            "DB_PASSWORD=" + mark + "\n",
		"etc/nginx/" + mark + ".conf":                  "user x;\n",
		"etc/redis/redis.conf":                         "requirepass " + mark + "\nuser alice on >" + mark + " ~* +@all\n",
		"etc/cups/cups-browsed.conf":                   "Password " + mark + "\nBrowseRemoteProtocols none\n",
		"usr/sbin/nginx":                               "a program",
	}
	reqs := []model.FactRequest{{Fact: model.FactNginx}, {Fact: model.FactInstances, Name: "nginx"}, productReq("nginx"), {Fact: model.FactSSHD}, unitReq("nginx.service"),
		{Fact: model.FactDirectives, Path: "/etc/redis/redis.conf", Format: "redis", Keys: model.Keys("requirepass", "user")}, kvReq("/etc/cups/cups-browsed.conf", "space")}
	log := &traceLog{}
	tr, err := Open("rootfs:"+writeTree(t, files), OpenOptions{Trace: log.tracer(model.TraceEverything)})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if _, err := Collect(t.Context(), tr, reqs); err != nil {
		t.Fatal(err)
	}
	text := log.text(t)
	if !strings.Contains(text, "/etc/nginx/x.conf") || !strings.Contains(text, "/etc/redis/redis.conf") {
		t.Fatalf("the files were not read:\n%s", text)
	}
	for line := range strings.Lines(text) {
		if strings.Contains(line, mark) {
			t.Errorf("a secret is in the log: %s", line)
		}
	}
}

// What a command writes to its standard error becomes a word, at every level.
func TestErrorOutputBecomesAWord(t *testing.T) {
	log := &traceLog{}
	for text, want := range map[string]string{
		"nginx: [emerg] unknown directive \"LEAK\" in /etc/nginx/x.conf:3": model.WhySyntax,
		"cat: /root/LEAK: Permission denied":                               model.WhyPermission,
		"LEAK":                                                             model.WhyExit,
	} {
		log.events = nil
		ran(log.tracer(model.TraceEverything), time.Now(), []string{"nginx", "-t"}, &CommandResult{ExitCode: 1, Stderr: []byte(text), Stdout: []byte("LEAK")}, nil)
		if e := log.events[0]; e.Why != want || strings.Contains(log.text(t), "LEAK") || e.Err != int64(len(text)) || e.Out != 4 {
			t.Errorf("%q: %+v", text, e)
		}
	}
	err := toolError("read", "/etc/x", &CommandResult{ExitCode: 3, Stderr: []byte(`the line "LEAK" of the file` + "\nmore")})
	if got := model.WithoutQuotes(why(err)); strings.Contains(got, "LEAK") || !strings.Contains(got, "exit code 3") {
		t.Errorf("%s", got)
	}
}

// BenchmarkCollect is the cost of the log: the same collection with every level.
func BenchmarkCollect(b *testing.B) {
	reqs := []model.FactRequest{{Fact: model.FactSSHD}, unitReq("ssh.service"), kvReq("/etc/cups/cups-browsed.conf", "space"), {Fact: model.FactNginx}, productReq("nginx"), {Fact: model.FactInstances, Name: "sshd"}}
	for level := model.TraceOff; level <= model.TraceEverything; level++ {
		b.Run(level.String(), func(b *testing.B) {
			lines := 0
			log := model.NewTracer(level, func(model.TraceLevel, time.Time, model.TraceEvent) { lines++ })
			tr, err := Open("rootfs:"+filepath.Join("testdata", "rootfs", "debian12"), OpenOptions{Trace: log})
			if err != nil {
				b.Fatal(err)
			}
			defer tr.Close()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Collect(context.Background(), tr, reqs); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(lines)/float64(b.N), "lines/op")
		})
	}
}
