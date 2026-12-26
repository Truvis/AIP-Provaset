package safetest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// offer is the first message of an SSH server.
func offer(kex, ciphers, macs string) []byte {
	payload := append([]byte{20}, make([]byte, 16)...)
	for _, list := range []string{kex, "ssh-ed25519", ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(list)))
		payload = append(payload, list...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	padding := 16 - (5+len(payload))%8
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	return append(append(append(out, byte(padding)), payload...), make([]byte, padding)...)
}

func sshServer(line string, first []byte) func(io.Reader, net.Conn) {
	return func(r io.Reader, w net.Conn) {
		_, _ = io.WriteString(w, line)
		one := make([]byte, 1)
		for one[0] != '\n' {
			if _, err := io.ReadFull(r, one); err != nil {
				return
			}
		}
		_, _ = w.Write(first)
		rest(r)
	}
}

const strict = "kex-strict-s-v00@openssh.com"

func TestSSHOffer(t *testing.T) {
	for _, c := range []struct {
		name, kex, ciphers, macs string
		outcome                  string
		verdict                  model.Verdict
	}{
		{"flawed by chacha20", "curve25519-sha256", "chacha20-poly1305@openssh.com,aes128-ctr", "hmac-sha2-256", model.SafeSeen, model.VerdictExposed},
		{"flawed by cbc with etm", "curve25519-sha256", "aes128-cbc", "hmac-sha2-256-etm@openssh.com", model.SafeSeen, model.VerdictExposed},
		{"repaired", "curve25519-sha256," + strict, "chacha20-poly1305@openssh.com", "hmac-sha2-256-etm@openssh.com", model.SafeRepaired, ""},
		{"without the ciphers", "curve25519-sha256", "aes128-ctr,aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com", model.SafeNotSeen, ""},
		{"cbc without etm", "curve25519-sha256", "aes128-cbc", "hmac-sha2-256", model.SafeNotSeen, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, srv := open(t, "outside:192.0.2.7:22/ssh", sshServer("SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n", offer(c.kex, c.ciphers, c.macs)))
			result, finding, err := s.Test(t.Context(), terrapin())
			if err != nil || result.Outcome != c.outcome {
				t.Fatalf("outcome %s (%s), err %v, want %s", result.Outcome, result.Reason, err, c.outcome)
			}
			if (finding != nil) != (c.verdict != "") || finding != nil && finding.Verdict != c.verdict {
				t.Fatalf("finding %+v, want %q", finding, c.verdict)
			}
			// Every byte that a server ever gets: who we are, and goodbye.
			want := append([]byte("SSH-2.0-Provaset_"+model.EngineVersion+"\r\n"), 0, 0, 0, 20, 6, 1, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
			if !waitFor(srv, want) {
				t.Errorf("sent %q, want %q", srv.heard(), want)
			}
		})
	}
}

func waitFor(srv *service, want []byte) bool {
	for range 200 {
		if bytes.Equal(srv.heard(), want) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// A server that has lines before its own and one that never says a word.
func TestSSHServersThatAreOdd(t *testing.T) {
	good := offer("curve25519-sha256", "chacha20-poly1305@openssh.com", "hmac-sha2-256")
	for name, c := range map[string]struct {
		talk func(io.Reader, net.Conn)
		want string
	}{
		"lines before":    {sshServer("Welcome\r\nPlease wait\r\nSSH-2.0-x\r\n", good), model.SafeSeen},
		"version 1":       {sshServer("SSH-1.5-old\r\n", good), model.SafeNoAnswer},
		"closes at once":  {func(io.Reader, net.Conn) {}, model.SafeNoAnswer},
		"another service": {func(r io.Reader, w net.Conn) { go rest(r); _, _ = io.WriteString(w, "220 mail ESMTP\r\n") }, model.SafeNoAnswer},
		"endless line": {func(r io.Reader, w net.Conn) {
			go rest(r)
			for {
				if _, err := w.Write(bytes.Repeat([]byte("x"), 4096)); err != nil {
					return
				}
			}
		}, model.SafeNoAnswer},
		"list that lies about its length": {sshServer("SSH-2.0-x\r\n", func() []byte { b := slices.Clone(good); b[5+17] = 0xff; return b }()), model.SafeNoAnswer},
		"huge packet":                     {sshServer("SSH-2.0-x\r\n", []byte{0xff, 0xff, 0xff, 0xff, 4}), model.SafeNoAnswer},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := open(t, "outside:192.0.2.7:22/ssh", c.talk)
			result, finding, err := s.Test(t.Context(), terrapin())
			if err != nil || result.Outcome != c.want {
				t.Fatalf("outcome %s (%s), err %v, want %s", result.Outcome, result.Reason, err, c.want)
			}
			if (finding != nil) != (c.want == model.SafeSeen) {
				t.Errorf("finding %v", finding)
			}
		})
	}
}

func greetingTest(service, name string, r model.SafeRange) *model.Detection {
	kind := KindGreeting
	if service == ServiceMongoDB {
		kind = KindDatabase
	}
	return &model.Detection{ID: "CVE-2099-0002", Title: "Version", SafeTest: &model.SafeTest{
		Service: service, Questions: []model.SafeQuestion{{ID: "says", Kind: kind, Name: name}},
		Flawed: model.SafeCondition{Evidence: says("versions before 4.92 are affected"), Any: []model.SafeAlternative{
			{Decides: "vendor", All: []model.SafeClause{{Question: "says", Field: "version", Op: OpInRange, Ranges: []model.SafeRange{r}}}}}},
		CannotTell: []string{"whether a distribution has repaired it"},
	}}
}

func TestMailGreeting(t *testing.T) {
	for text, want := range map[string]string{
		"220 mx.example.org ESMTP Exim 4.89 Sat, 26 Dec 2026 02:00:00 +0000\r\n":            model.SafeSeen,
		"220-mx.example.org ESMTP Exim 4.91 #2\r\n220-We do not\r\n220 allow bulk mail\r\n": model.SafeSeen,
		"220 mx.example.org ESMTP Exim 4.92\r\n":                                            model.SafeNotSeen,
		"220 mx.example.org ESMTP Postfix (Debian/GNU)\r\n":                                 model.SafeNoAnswer,
		"554 go away\r\n": model.SafeNoAnswer,
	} {
		s, srv := open(t, "outside:192.0.2.7:25/smtp", func(r io.Reader, w net.Conn) {
			go func() { time.Sleep(time.Second); w.Close() }()
			_, _ = io.WriteString(w, text)
			buf := make([]byte, 6)
			_, _ = io.ReadFull(r, buf)
			_, _ = io.WriteString(w, "221 closing\r\n")
		})
		result, finding, err := s.Test(t.Context(), greetingTest("smtp", "smtp", model.SafeRange{Introduced: "4.87", Fixed: "4.92"}))
		if err != nil || result.Outcome != want {
			t.Errorf("%q: %s (%s), err %v, want %s", text, result.Outcome, result.Reason, err, want)
		}
		// A version is what a service says of itself, whoever says that it decides.
		if finding != nil && finding.Verdict != model.VerdictPotential {
			t.Errorf("%q: verdict %s", text, finding.Verdict)
		}
		if got := string(srv.heard()); got != "QUIT\r\n" && !strings.HasPrefix(text, "554") {
			t.Errorf("sent %q", got)
		}
		if finding != nil && strings.Contains(fmt.Sprint(finding.Evidence, result), "example.org") {
			t.Errorf("the name of the machine is kept: %v", finding.Evidence)
		}
	}
}

func openWireGreeting(properties map[string]string, extra []byte) []byte {
	utf := func(s string) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) }
	m := binary.BigEndian.AppendUint32(nil, uint32(len(properties)+1))
	m = append(append(append(m, utf("TcpNoDelayEnabled")...), 1), 1)
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range properties {
			if !yield(k) {
				return
			}
		}
	}) {
		m = append(append(append(m, utf(name)...), 9), utf(properties[name])...)
	}
	m = append(m, extra...)
	body := append([]byte{1}, "ActiveMQ"...)
	body = append(body, 0, 0, 0, 12, 1)
	body = append(binary.BigEndian.AppendUint32(body, uint32(len(m))), m...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func TestOpenWireGreeting(t *testing.T) {
	det := greetingTest("openwire", "openwire", model.SafeRange{Introduced: "5.18.0", Fixed: "5.18.3"})
	for name, c := range map[string]struct {
		say  []byte
		want string
	}{
		"flawed":          {openWireGreeting(map[string]string{"ProviderName": "ActiveMQ", "ProviderVersion": "5.18.2"}, nil), model.SafeSeen},
		"repaired":        {openWireGreeting(map[string]string{"ProviderName": "ActiveMQ", "ProviderVersion": "5.18.3"}, nil), model.SafeNotSeen},
		"no version":      {openWireGreeting(map[string]string{"ProviderName": "ActiveMQ"}, nil), model.SafeNoAnswer},
		"hostile version": {openWireGreeting(map[string]string{"ProviderVersion": "5.18.2\x1b[31m"}, nil), model.SafeNoAnswer},
		"another service": {[]byte("HTTP/1.1 400 Bad Request\r\n\r\n"), model.SafeNoAnswer},
	} {
		s, srv := open(t, "outside:192.0.2.7:61616/openwire", func(r io.Reader, w net.Conn) { _, _ = w.Write(c.say) })
		result, _, err := s.Test(t.Context(), det)
		if err != nil || result.Outcome != c.want {
			t.Errorf("%s: %s (%s), err %v, want %s", name, result.Outcome, result.Reason, err, c.want)
		}
		if got := srv.heard(); len(got) != 0 {
			t.Errorf("%s: sent %q, a listener sends nothing", name, got)
		}
	}
}

func mongoServer(hello, build []byte) func(io.Reader, net.Conn) {
	return func(r io.Reader, w net.Conn) {
		head := make([]byte, 4)
		if _, err := io.ReadFull(r, head); err != nil {
			return
		}
		body := make([]byte, binary.LittleEndian.Uint32(head)-4)
		_, _ = io.ReadFull(r, body)
		answer := build
		if bytes.Contains(body, []byte("isMaster")) {
			answer = hello
		}
		_, _ = w.Write(opMsg(9, answer))
	}
}

func double(name string, f uint64) []byte {
	return field(0x01, name, binary.LittleEndian.AppendUint64(nil, f))
}

const one = 0x3ff0000000000000

func mongoTest() *model.Detection {
	d := greetingTest(ServiceMongoDB, "mongodb-version", model.SafeRange{Introduced: "8.0.0", Fixed: "8.0.17"})
	d.SafeTest.Questions = append(d.SafeTest.Questions, model.SafeQuestion{ID: "hello", Kind: KindDatabase, Name: "mongodb-hello"})
	d.SafeTest.Flawed.Any[0].All = append(d.SafeTest.Flawed.Any[0].All, model.SafeClause{Question: "hello", Field: "compression", Op: OpHas, Values: []string{"zlib"}})
	return d
}

func TestMongoDB(t *testing.T) {
	with := document(yes("helloOk"), field(0x03, "topologyVersion", document(number("counter", 1))), texts("compression", "snappy", "zlib"), double("ok", one))
	without := document(texts("compression", "snappy"), double("ok", one))
	none := document(double("ok", one))
	version := func(v string) []byte {
		return document(word("version", v), field(0x04, "versionArray", document(number("0", 8))), double("ok", one))
	}
	locked := document(word("errmsg", "command buildInfo requires authentication"), number("code", 13), double("ok", 0))
	for name, c := range map[string]struct {
		hello, build []byte
		want         string
		conns        int
	}{
		"flawed":                {with, version("8.0.16"), model.SafeSeen, 2},
		"repaired":              {with, version("8.0.17"), model.SafeNotSeen, 1},
		"flawed, zlib off":      {without, version("8.0.16"), model.SafeNotSeen, 2},
		"flawed, no list":       {none, version("8.0.16"), model.SafeNotSeen, 2},
		"wants a login":         {with, locked, model.SafeNoAnswer, 2},
		"a document that lies":  {with, []byte{9, 0, 0, 0, 2, 'v', 0, 0xff, 0xff}, model.SafeNoAnswer, 1},
		"another maker's build": {with, version("8.0.12-4"), model.SafeNoAnswer, 2},
	} {
		t.Run(name, func(t *testing.T) {
			s, srv := open(t, "outside:192.0.2.7:27017/mongodb", mongoServer(c.hello, c.build))
			result, finding, err := s.Test(t.Context(), mongoTest())
			if err != nil || result.Outcome != c.want || srv.conns != c.conns {
				t.Fatalf("%s (%s), err %v, %d connections, want %s with %d", result.Outcome, result.Reason, err, srv.conns, c.want, c.conns)
			}
			if finding != nil && finding.InstalledVersion != "8.0.16" {
				t.Errorf("version %q", finding.InstalledVersion)
			}
		})
	}
	// The bytes of both questions, so that a change of them is seen in a review.
	if got, want := hex.EncodeToString(buildInfo), "380000000200000000000000dd070000000000000023000000106275696c64496e666f000100000002246462000600000061646d696e0000"; got != want {
		t.Errorf("buildInfo is %s", got)
	}
	if !bytes.Contains(legacyHello, []byte("isMaster")) || len(legacyHello) > 150 {
		t.Errorf("hello has %d bytes", len(legacyHello))
	}
}

func webTest(q ...model.SafeQuestion) *model.Detection {
	return &model.Detection{ID: "CVE-2099-0003", Title: "Pages", SafeTest: &model.SafeTest{
		Service: ServiceWeb, Questions: q,
		Flawed: model.SafeCondition{Evidence: says("9.0.0 to 9.0.98 with writes enabled"), Any: []model.SafeAlternative{{Decides: "vendor", All: []model.SafeClause{
			{Question: "page", Field: "version", Op: OpInRange, Ranges: []model.SafeRange{{Introduced: "9.0.0", Fixed: "9.0.99"}}},
			{Question: "methods", Field: "allow", Op: OpHas, Values: []string{"PUT"}},
		}}}},
		CannotTell: []string{"whether partial PUT is allowed"},
	}}
}

func tomcatQuestions() []model.SafeQuestion {
	return []model.SafeQuestion{
		{ID: "page", Kind: KindHTTP, HTTP: &model.SafeRequest{Method: "GET", Path: "/provaset-no-such-page", VersionFrom: Page, Version: `Apache Tomcat/([0-9.]+)`}},
		{ID: "methods", Kind: KindHTTP, HTTP: &model.SafeRequest{Method: "OPTIONS", Path: "/"}},
	}
}

// pages plays an HTTP server on one connection.
func pages(h http.HandlerFunc) func(io.Reader, net.Conn) {
	return func(r io.Reader, w net.Conn) {
		l := &single{conn: teeConn{w, r}, done: make(chan struct{})}
		srv := &http.Server{Handler: h, ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				l.once.Do(func() { close(l.done) })
			}
		}}
		_ = srv.Serve(l)
	}
}

func TestPages(t *testing.T) {
	secret := "session=4711 and the name of a customer"
	server := func(version string, writes bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == "OPTIONS" && writes:
				w.Header().Set("Allow", "GET, HEAD, POST, PUT, DELETE, OPTIONS")
			case r.Method == "OPTIONS":
				w.Header().Set("Allow", "GET, HEAD, POST, OPTIONS")
			default:
				w.WriteHeader(404)
				fmt.Fprintf(w, "<h1>Not found</h1>%s<h3>Apache Tomcat/%s</h3>", secret, version)
			}
		}
	}
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"flawed":                    {server("9.0.98", true), model.SafeSeen},
		"flawed version, no writes": {server("9.0.98", false), model.SafeNotSeen},
		"repaired, writes":          {server("9.0.99", true), model.SafeNotSeen},
		"another server":            {func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Allow", "PUT") }, model.SafeNoAnswer},
		"sends elsewhere":           {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "http://192.0.2.99/", 302) }, model.SafeNoAnswer},
		"a page without an end": {func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := w.Write(bytes.Repeat([]byte("x"), 4096)); err != nil {
					return
				}
			}
		}, model.SafeNoAnswer},
	} {
		t.Run(name, func(t *testing.T) {
			s, srv := open(t, "outside:192.0.2.7:8080/http", pages(c.h))
			result, finding, err := s.Test(t.Context(), webTest(tomcatQuestions()...))
			if err != nil || result.Outcome != c.want {
				t.Fatalf("%s (%s), err %v, want %s", result.Outcome, result.Reason, err, c.want)
			}
			raw, _ := json.Marshal([]any{result, finding})
			if bytes.Contains(raw, []byte("4711")) || bytes.Contains(raw, []byte("customer")) {
				t.Errorf("text of a page is kept: %s", raw)
			}
			for _, line := range strings.Split(string(srv.heard()), "\r\n") {
				if name, _, isHeader := strings.Cut(line, ":"); isHeader && !slices.Contains([]string{"Host", "User-Agent", "Accept", "Connection"}, name) {
					t.Errorf("sent the header %q", line)
				}
			}
			if srv.conns > 2 {
				t.Errorf("%d connections", srv.conns)
			}
		})
	}
}

func TestPageThroughTLS(t *testing.T) {
	real := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "PUT")
		fmt.Fprint(w, "Apache Tomcat/9.0.98")
	}))
	defer real.Close()
	s, srv := open(t, "outside:192.0.2.7:8443/https", func(r io.Reader, w net.Conn) {
		to, err := net.Dial("tcp", real.Listener.Addr().String())
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(w, to); w.Close() }()
		_, _ = io.Copy(to, r)
		to.Close()
	})
	result, finding, err := s.Test(t.Context(), webTest(tomcatQuestions()...))
	if err != nil || result.Outcome != model.SafeSeen || !slices.Contains(finding.Notes, noteTLS) {
		t.Fatalf("%s (%s), err %v", result.Outcome, result.Reason, err)
	}
	if n := len(srv.heard()); n > 2*MaxSent {
		t.Errorf("%d bytes for two pages", n)
	}
}

func TestTLSOffer(t *testing.T) {
	hello := func(version, cipher uint16) []byte {
		body := binary.BigEndian.AppendUint16([]byte{2, 0, 0, 70}, version)
		body = append(append(body, make([]byte, 32)...), 32)
		body = append(body, make([]byte, 32)...)
		body = append(binary.BigEndian.AppendUint16(body, cipher), 0)
		return append(binary.BigEndian.AppendUint16([]byte{22, 3, 1}, uint16(len(body))), body...)
	}
	det := &model.Detection{ID: "CVE-2099-0004", Title: "Old encryption", SafeTest: &model.SafeTest{
		Service: ServiceTLS, Questions: []model.SafeQuestion{{ID: "old", Kind: KindTLS, TLS: &model.SafeOffer{Version: "tls1.2", Ciphers: "3des"}}},
		Flawed: model.SafeCondition{Evidence: says("servers that accept 3DES are affected"), Any: []model.SafeAlternative{
			{Decides: "vendor", All: []model.SafeClause{{Question: "old", Field: "accepted", Op: OpIs, Values: []string{"yes"}}}}}},
		CannotTell: []string{"what other versions of TLS accept"},
	}}
	for name, c := range map[string]struct {
		say  []byte
		want string
	}{
		"accepts it":             {hello(0x0303, 0x000a), model.SafeSeen},
		"takes another one":      {hello(0x0303, 0x1301), model.SafeNotSeen},
		"takes an older version": {hello(0x0301, 0x000a), model.SafeNotSeen},
		"refuses":                {[]byte{21, 3, 3, 0, 2, 2, 40}, model.SafeNotSeen},
		"internal error":         {[]byte{21, 3, 3, 0, 2, 2, 80}, model.SafeNoAnswer},
		"closes":                 {nil, model.SafeNoAnswer},
		"another service":        {[]byte("HTTP/1.1 400 Bad Request\r\n\r\n"), model.SafeNoAnswer},
	} {
		s, srv := open(t, "outside:mail.example.org:443/tls", func(r io.Reader, w net.Conn) {
			head := make([]byte, 5)
			if _, err := io.ReadFull(r, head); err != nil {
				return
			}
			_, _ = io.ReadFull(r, make([]byte, binary.BigEndian.Uint16(head[3:])))
			_, _ = w.Write(c.say)
			if c.say != nil {
				rest(r)
			}
		})
		result, _, err := s.Test(t.Context(), det)
		if err != nil || result.Outcome != c.want {
			t.Errorf("%s: %s (%s), err %v, want %s", name, result.Outcome, result.Reason, err, c.want)
		}
		if !bytes.Contains(srv.heard(), []byte("mail.example.org")) || len(srv.heard()) > 300 {
			t.Errorf("%s: sent %d bytes", name, len(srv.heard()))
		}
	}
	// The standard library of Go accepts the message and answers it.
	real := httptest.NewTLSServer(http.NotFoundHandler())
	defer real.Close()
	s, _ := open(t, "outside:192.0.2.7:443/tls", func(r io.Reader, w net.Conn) {
		to, err := net.Dial("tcp", real.Listener.Addr().String())
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(w, to); w.Close() }()
		_, _ = io.Copy(to, r)
		to.Close()
	})
	det.SafeTest.Questions[0].TLS = &model.SafeOffer{Version: "tls1.2", Ciphers: "usual"}
	if result, _, err := s.Test(t.Context(), det); err != nil || result.Outcome != model.SafeSeen {
		t.Errorf("a real server: %s (%s), err %v", result.Outcome, result.Reason, err)
	}
}

// The pipeline reads the list of questions from a file, because it cannot read Go.
// PROVASET_UPDATE=1 writes it.
func TestCatalogueFile(t *testing.T) {
	const file = "../../pipeline/provaforge/forge/questions.json"
	want, err := json.MarshalIndent(map[string]any{
		"note":            "Written from internal/safetest/catalogue.go by its test. Do not change it here.",
		"pages":           Pages(),
		"questions":       Catalogue(),
		"tls":             map[string]any{"versions": sorted(tlsVersions), "ciphers": sorted(tlsCiphers)},
		"version_headers": versionHeaders,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if os.Getenv("PROVASET_UPDATE") != "" {
		if err := os.WriteFile(file, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, want) {
		t.Errorf("%s is not what the list of the scanner says (err %v). Run with PROVASET_UPDATE=1", file, err)
	}
	// The schema has the same pages, so that a wrong one is refused before the scanner.
	raw, err := os.ReadFile("../../schema/detection.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range Pages() {
		if p.Harmless == "" || !bytes.Contains(raw, []byte(`"`+p.Path+`"`)) {
			t.Errorf("the schema does not know the page %s, or nobody says why it is harmless", p.Path)
		}
	}
	for _, q := range Catalogue() {
		if q.Sends == "" || q.Harmless == "" || len(q.Fields) == 0 || len(q.Services) == 0 {
			t.Errorf("%s %s says not enough about itself", q.Kind, q.Name)
		}
	}
}

func sorted[V any](m map[string]V) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Of two ways to see a flaw only the one whose source decides gives exposed.
func TestOnlyTheWayThatDecides(t *testing.T) {
	d := terrapin()
	d.SafeTest.Flawed.Any[1].Decides = ""
	for ciphers, want := range map[string]model.Verdict{
		"chacha20-poly1305@openssh.com": model.VerdictExposed, "aes128-cbc": model.VerdictPotential,
	} {
		s, _ := open(t, "outside:192.0.2.7:22/ssh", sshServer("SSH-2.0-x\r\n", offer("curve25519-sha256", ciphers, "hmac-sha2-256-etm@openssh.com")))
		if _, finding, err := s.Test(t.Context(), d); err != nil || finding == nil || finding.Verdict != want {
			t.Errorf("%s: %+v, %v, want %s", ciphers, finding, err, want)
		}
	}
}

// A service that waits for its client is left before its own patience ends.
func TestListeningEnds(t *testing.T) {
	s, _ := open(t, "outside:192.0.2.7:61616/openwire", func(r io.Reader, w net.Conn) { rest(r) })
	began := time.Now()
	result, _, err := s.Test(t.Context(), greetingTest("openwire", "openwire", model.SafeRange{Fixed: "5.18.3"}))
	if took := time.Since(began); err != nil || result.Outcome != model.SafeNoAnswer || took > Listening+2*time.Second || took < Listening-time.Second {
		t.Errorf("%+v after %s, %v", result, took, err)
	}
}

// The examples that are shown on real programs pass the rules, and none of them can say
// that something is repaired because of a version.
func TestExamples(t *testing.T) {
	files, _ := filepath.Glob("../../examples/safe-tests/detections/*.json")
	if len(files) < 4 {
		t.Fatalf("%d examples", len(files))
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(schema.DetectionID, raw); err != nil {
			t.Errorf("%s: %v", file, err)
		}
		det, err := model.ParseDetection(raw)
		if err != nil {
			t.Fatal(err)
		}
		if det.SafeTest == nil {
			t.Errorf("%s has no harmless test", file)
		}
		if issues := Lint(det); len(issues) > 0 {
			t.Errorf("%s: %v", file, issues)
		}
	}
}
