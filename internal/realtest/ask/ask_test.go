package ask

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"provaset/internal/realtest"
)

// serve runs f for each connection to a server on this machine.
func serve(t testing.TB, f func(net.Conn)) Spot {
	t.Helper()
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
	return Spot{Address: l.Addr().String()}
}

func runner() *Runner {
	return &Runner{Machine: Machine{Dial: (&net.Dialer{}).DialContext}, Rest: -1}
}

func tcp(phrase string) realtest.Step {
	return realtest.Step{Step: realtest.StepTCPAsk, Phrase: phrase}
}

// says answers every question with one text, after it has read something.
func says(text string) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1024))
		_, _ = io.WriteString(c, text)
	}
}

func TestRedis(t *testing.T) {
	for text, want := range map[string]string{
		"+PONG\r\n": "pong", "-NOAUTH Authentication required.\r\n": "login-needed", "-ERR operation not permitted\r\n": "login-needed",
		"-DENIED Redis is running in protected mode because protected mode is enabled and no password is set.\r\n": "protected-mode",
		"HTTP/1.1 400 Bad Request\r\n": "", "+PONG PONG\r\n": "", "": "", "+PONG" + strings.Repeat("x", 5000) + "\r\n": "",
	} {
		a, sent := runner().Ask(t.Context(), tcp(realtest.PhraseRedisPing), serve(t, says(text)))
		if got := strings.Join(a.Fields["reply"], ","); got != want || (want == "") != (a.Outcome == realtest.Unclear) {
			t.Errorf("%.40q: %+v, want %q", text, a, want)
		}
		if sent != "PING" {
			t.Errorf("sent %q", sent)
		}
	}
}

// mongoReply is an answer of a server with these ways to pack.
func mongoReply(request []byte, packed bool, names ...string) []byte {
	var list []byte
	for i, n := range names {
		list = append(list, bsonText(string(rune('0'+i)), n)...)
	}
	doc := []byte("\x08ismaster\x00\x01\x10maxWireVersion\x00\x15\x00\x00\x00")
	if names != nil {
		doc = slices.Concat(doc, []byte("\x04compression\x00"), bsonDoc(list))
	}
	doc = append(doc, "\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0\x3f"...)
	body, op := slices.Concat([]byte{0, 0, 0, 0, 0}, bsonDoc(doc)), uint32(opMsg)
	if packed {
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		w.Write(body)
		w.Close()
		head := binary.LittleEndian.AppendUint32(nil, opMsg)
		body, op = slices.Concat(binary.LittleEndian.AppendUint32(head, uint32(len(body))), []byte{zlibMongo}, z.Bytes()), opCompressed
	}
	m := binary.LittleEndian.AppendUint32(nil, uint32(16+len(body)))
	m = append(m, 9, 9, 9, 9)
	m = append(m, request[4:8]...)
	return append(binary.LittleEndian.AppendUint32(m, op), body...)
}

func TestMongo(t *testing.T) {
	var request []byte
	ask := func(phrase string, packed bool, names ...string) realtest.Answer {
		a, _ := runner().Ask(t.Context(), tcp(phrase), serve(t, func(c net.Conn) {
			b := make([]byte, 4096)
			n, _ := c.Read(b)
			request = b[:n]
			c.Write(mongoReply(request, packed, names...))
		}))
		return a
	}
	a := ask(realtest.PhraseMongoHello, false, "snappy", "zlib")
	if a.Outcome != realtest.Answered || strings.Join(a.Fields["compressors"], ",") != "snappy,zlib" || a.Fields["wire_version"][0] != "21" {
		t.Errorf("%+v", a)
	}
	// What goes out is one whole message, and a document that a strict reader takes.
	if int(binary.LittleEndian.Uint32(request)) != len(request) || binary.LittleEndian.Uint32(request[12:]) != opMsg || !bsonEach(request[21:], func(byte, string, []byte) {}) {
		t.Errorf("the question is no good message: %q", request)
	}
	if a = ask(realtest.PhraseMongoHello, false); a.Fields["compressors"][0] != "none" {
		t.Errorf("a server without packing: %+v", a)
	}
	a = ask(realtest.PhraseMongoHelloZ, true, "zlib")
	if a.Outcome != realtest.Answered || a.Fields["packed"][0] != "zlib" {
		t.Errorf("packed: %+v", a)
	}
	// The packed question says its true length. A wrong one is the flaw itself.
	z, err := zlib.NewReader(bytes.NewReader(request[25:]))
	if err != nil {
		t.Fatal(err)
	}
	open, err := io.ReadAll(z)
	if err != nil || int(binary.LittleEndian.Uint32(request[20:])) != len(open) || request[24] != zlibMongo || int(binary.LittleEndian.Uint32(request)) != len(request) {
		t.Errorf("the packed question says %d bytes and holds %d", binary.LittleEndian.Uint32(request[20:]), len(open))
	}
	for name, f := range map[string]func([]byte) []byte{
		"another answer":   func(b []byte) []byte { b[8] ^= 1; return b },
		"a length of 4 GB": func(b []byte) []byte { copy(b, "\xff\xff\xff\xff"); return b },
		"a length of 0":    func(b []byte) []byte { copy(b, "\x00\x00\x00\x00"); return b },
		"cut":              func(b []byte) []byte { return b[:len(b)-3] },
		"a text that is too long": func(b []byte) []byte {
			return bytes.Replace(b, []byte("\x07\x00\x00\x00snappy"), []byte("\xff\xff\xff\x7fsnappy"), 1)
		},
		"not ok": func(b []byte) []byte { return bytes.Replace(b, []byte("\xf0\x3f"), []byte("\x00\x00"), 1) },
	} {
		a, _ := runner().Ask(t.Context(), tcp(realtest.PhraseMongoHello), serve(t, func(c net.Conn) {
			b := make([]byte, 4096)
			n, _ := c.Read(b)
			c.Write(f(mongoReply(b[:n], false, "snappy", "zlib")))
		}))
		if a.Outcome == realtest.Answered {
			t.Errorf("%s was taken for an answer: %+v", name, a)
		}
	}
}

// TestPackedBomb: an answer of 60 KB that opens to 30 MB is not opened.
func TestPackedBomb(t *testing.T) {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(make([]byte, 30<<20))
	w.Close()
	var before, after runtime.MemStats
	for _, size := range []uint32{30 << 20, 1 << 31, 400} {
		spot := serve(t, func(c net.Conn) {
			b := make([]byte, 4096)
			c.Read(b)
			body := binary.LittleEndian.AppendUint32(nil, opMsg)
			body = append(binary.LittleEndian.AppendUint32(body, size), zlibMongo)
			body = append(body, z.Bytes()...)
			msg := binary.LittleEndian.AppendUint32(nil, uint32(16+len(body)))
			msg = append(append(msg, 0, 0, 0, 0), b[4:8]...)
			c.Write(append(binary.LittleEndian.AppendUint32(msg, opCompressed), body...))
		})
		runtime.ReadMemStats(&before)
		a, _ := runner().Ask(t.Context(), tcp(realtest.PhraseMongoHelloZ), spot)
		runtime.ReadMemStats(&after)
		if a.Outcome == realtest.Answered || after.TotalAlloc-before.TotalAlloc > 8<<20 {
			t.Errorf("size %d: %d bytes of memory, %+v", size, after.TotalAlloc-before.TotalAlloc, a)
		}
	}
}

func TestSMTP(t *testing.T) {
	var heard []string
	a, _ := runner().Ask(t.Context(), tcp(realtest.PhraseSMTPEhlo), serve(t, func(c net.Conn) {
		io.WriteString(c, "220-one\r\n220 mail.example ESMTP\r\n")
		r := bufio.NewReader(c)
		for _, answer := range []string{"250-mail.example Hello\r\n250-SIZE 52428800\r\n250-auth PLAIN login\r\n250-\x1b[31mBAD\r\n250 CHUNKING\r\n", "221 bye\r\n"} {
			l, _ := r.ReadString('\n')
			heard = append(heard, l)
			io.WriteString(c, answer)
		}
	}))
	if a.Outcome != realtest.Answered || strings.Join(a.Fields["extensions"], ",") != "SIZE,AUTH,CHUNKING" || strings.Join(a.Fields["auth"], ",") != "PLAIN,LOGIN" {
		t.Errorf("%+v", a)
	}
	if strings.Join(heard, "") != "EHLO provaset.invalid\r\nQUIT\r\n" {
		t.Errorf("sent %q", heard)
	}
	for _, text := range []string{"554 no\r\n", "220 x\r\n500 what\r\n", strings.Repeat("220-x\r\n", 200), "SSH-2.0-x\r\n", "2200 x\r\n"} {
		if a, _ := runner().Ask(t.Context(), tcp(realtest.PhraseSMTPEhlo), serve(t, func(c net.Conn) { io.WriteString(c, text); io.Copy(io.Discard, c) })); a.Outcome == realtest.Answered {
			t.Errorf("%.30q was taken for an answer: %+v", text, a)
		}
	}
}

func TestWeb(t *testing.T) {
	var got []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.RequestURI+" depth="+r.Header.Get("Depth")+" cookie="+r.Header.Get("Cookie"))
		switch r.URL.Path {
		case "/away":
			w.Header().Set("Location", "/other")
			w.WriteHeader(302)
			return
		case "/login-page":
			w.Header().Add("WWW-Authenticate", `Basic realm="Jane Example's files"`)
			w.Header().Add("WWW-Authenticate", `Strange secret`)
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Allow", "GET, head,OPTIONS, PUT, <script>")
		w.Header().Set("DAV", "1,2")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "the page with a secret")
	})
	plain, secure := httptest.NewServer(h), httptest.NewUnstartedServer(h)
	secure.EnableHTTP2 = true
	secure.StartTLS()
	defer plain.Close()
	defer secure.Close()
	step := func(method, path string) realtest.Step {
		return realtest.Step{Step: realtest.StepHTTP, Method: method, Path: path}
	}
	for _, spot := range []Spot{{Address: plain.Listener.Addr().String()}, {Address: secure.Listener.Addr().String(), TLS: true}} {
		a, _ := runner().Ask(t.Context(), step("OPTIONS", "/x"), spot)
		if strings.Join(a.Fields["allow_first"], ",") != "GET" {
			t.Errorf("the first of %v is said to be %v", a.Fields["allow"], a.Fields["allow_first"])
		}
		if a.Outcome != realtest.Answered || strings.Join(a.Fields["allow"], ",") != "GET,HEAD,OPTIONS,PUT" || strings.Join(a.Fields["dav"], ",") != "1,2" || a.Fields["type"][0] != "text/html" || a.Fields["auth"][0] != "none" || a.Fields["status"][0] != "200" {
			t.Errorf("%+v", a)
		}
	}
	spot := Spot{Address: plain.Listener.Addr().String()}
	if a, _ := runner().Ask(t.Context(), step("OPTIONS", "*"), spot); a.Outcome != realtest.Answered {
		t.Errorf("OPTIONS *: %+v", a)
	}
	if a, _ := runner().Ask(t.Context(), step("PROPFIND", "/p"), spot); a.Outcome != realtest.Answered || got[len(got)-1] != "PROPFIND /p depth=0 cookie=" {
		t.Errorf("PROPFIND: %+v, the server got %q", a, got)
	}
	n := len(got)
	a, _ := runner().Ask(t.Context(), step("GET", "/away"), spot)
	if a.Fields["status"][0] != "302" || len(got) != n+1 {
		t.Errorf("a redirect was followed: %+v %q", a, got[n:])
	}
	a, _ = runner().Ask(t.Context(), step("GET", "/login-page"), spot)
	if strings.Join(a.Fields["auth"], ",") != "basic,other" || strings.Contains(strings.Join(slices.Concat(slices.Collect(valuesOf(a.Fields))...), " "), "Jane") {
		t.Errorf("the name in a realm: %+v", a)
	}
	// TLS
	hello := realtest.Step{Step: realtest.StepTLSHello, ALPN: []string{"h2", "http/1.1"}}
	a, _ = runner().Ask(t.Context(), hello, Spot{Address: secure.Listener.Addr().String(), TLS: true})
	if a.Outcome != realtest.Answered || a.Fields["alpn"][0] != "h2" || a.Fields["version"][0] != "1.3" || a.Fields["alert"][0] != "none" {
		t.Errorf("%+v", a)
	}
	old := realtest.Step{Step: realtest.StepTLSHello, Versions: []string{"1.0", "1.1"}}
	a, _ = runner().Ask(t.Context(), old, Spot{Address: secure.Listener.Addr().String(), TLS: true})
	if a.Outcome != realtest.Answered || a.Fields["alert"][0] != "protocol-version" || a.Fields["version"] != nil {
		t.Errorf("old versions: %+v", a)
	}
	oldServer := httptest.NewUnstartedServer(h)
	oldServer.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}
	oldServer.StartTLS()
	defer oldServer.Close()
	a, _ = runner().Ask(t.Context(), old, Spot{Address: oldServer.Listener.Addr().String(), TLS: true})
	if a.Outcome != realtest.Answered || a.Fields["version"][0] != "1.0" || a.Fields["alpn"][0] != "none" {
		t.Errorf("a server with TLS 1.0: %+v", a)
	}
	if a, _ = runner().Ask(t.Context(), hello, spot); a.Outcome != realtest.Unclear {
		t.Errorf("TLS to a server without it: %+v", a)
	}
}

func valuesOf(m map[string][]string) func(func([]string) bool) {
	return func(yield func([]string) bool) {
		for _, v := range m {
			if !yield(v) {
				return
			}
		}
	}
}

func TestDNS(t *testing.T) {
	serve := func(change func([]byte) []byte) Spot {
		l, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			b := make([]byte, 512)
			for {
				n, from, err := l.ReadFrom(b)
				if err != nil {
					return
				}
				l.WriteTo([]byte("x"), from) // somebody else's packet comes first
				other := bytes.Clone(b[:n])  // and a good answer to another question, which says the opposite
				other[0], other[2], other[3] = other[0]^1, 0x81, 0x80
				l.WriteTo(other, from)
				l.WriteTo(change(bytes.Clone(b[:n])), from)
			}
		}()
		return Spot{Address: l.LocalAddr().String()}
	}
	ask := func(f func([]byte) []byte) realtest.Answer {
		a, _ := runner().Ask(t.Context(), realtest.Step{Step: realtest.StepUDPAsk, Question: realtest.QuestionDNS}, serve(f))
		return a
	}
	for _, c := range []struct {
		flags           byte
		recursion, code string
	}{{0x80, "yes", "noerror"}, {0x00, "no", "noerror"}, {0x05, "no", "refused"}, {0x8f, "yes", "other"},
		{0x02, "", "servfail"}, {0x01, "", "formerr"}, {0x04, "", "notimp"}} { // an error that says nothing about it
		a := ask(func(b []byte) []byte {
			// Nothing that would make the server ask others, and a name that it has itself.
			if b[2] != 0 || !bytes.Contains(b, []byte("\x03127\x07in-addr\x04arpa\x00\x00\x06\x00\x01")) {
				t.Errorf("the question is %q", b)
			}
			b[2], b[3] = 0x81, c.flags
			return b
		})
		if a.Outcome != realtest.Answered || strings.Join(a.Fields["recursion"], " ") != c.recursion || a.Fields["code"][0] != c.code {
			t.Errorf("%x: %+v", c.flags, a)
		}
	}
	l, _ := net.ListenPacket("udp", "127.0.0.1:0")
	address := l.LocalAddr().String()
	l.Close()
	if a, _ := runner().Ask(t.Context(), realtest.Step{Step: realtest.StepUDPAsk, Question: realtest.QuestionDNS}, Spot{Address: address}); a.Outcome != realtest.Refused {
		t.Errorf("a closed port: %+v", a)
	}
}

// kexInit is the first packet of a server with these ten lists.
func kexInit(lists ...string) []byte {
	body := append([]byte{msgKexInit}, make([]byte, 16)...)
	for i := range 10 {
		s := ""
		if i < len(lists) {
			s = lists[i]
		}
		body = append(binary.BigEndian.AppendUint32(body, uint32(len(s))), s...)
	}
	body = append(body, 0, 0, 0, 0, 0)
	pad := 8 - (len(body)+5)%8 + 4
	p := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1+pad))
	return append(append(append(p, byte(pad)), body...), make([]byte, pad)...)
}

func TestSSHHello(t *testing.T) {
	r := runner()
	step := realtest.Step{Step: realtest.StepSSHHello}
	if a, _ := r.Ask(t.Context(), step, Spot{}); a.Outcome != realtest.NotAsked {
		t.Errorf("without a login: %+v", a)
	}
	packet := kexInit("curve25519-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519", "aes128-ctr", "chacha20-poly1305@openssh.com,aes128-ctr", "", "hmac-sha2-256", "none,zlib@openssh.com", "none")
	r.Machine.Hello = func() (string, []byte) { return "SSH-2.0-OpenSSH_9.2p1 Debian-2", packet }
	a, sent := r.Ask(t.Context(), step, Spot{})
	if a.Outcome != realtest.Answered || a.Fields["software"][0] != "OpenSSH_9.2p1 Debian-2" || strings.Join(a.Fields["ciphers"], ",") != "aes128-ctr,chacha20-poly1305@openssh.com" ||
		strings.Join(a.Fields["compression"], ",") != "none,zlib@openssh.com" || len(a.Fields["kex"]) != 2 || !strings.HasPrefix(sent, "nothing") {
		t.Errorf("%+v, sent %q", a, sent)
	}
	if r.Used().Connections != 0 {
		t.Error("it made a connection")
	}
	for i := range packet {
		if i < len(packet)-9 {
			if _, ok := parseKexInit(packet[:i]); ok {
				t.Fatalf("a packet cut after %d bytes was taken", i)
			}
		}
	}
}

// TestHostileAnswers: a server without an end, one that says a letter now and then, and one
// that says nothing. None of them holds the scanner, and none is an answer.
func TestHostileAnswers(t *testing.T) {
	endless := func(c net.Conn) {
		for {
			if _, err := c.Write(bytes.Repeat([]byte("220-HTTP/1.1 200 OK\r\nX: y\r\n"), 100)); err != nil {
				return
			}
		}
	}
	drip := func(c net.Conn) {
		for {
			if _, err := c.Write([]byte("2")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	silent := func(c net.Conn) { io.Copy(io.Discard, c) }
	steps := []realtest.Step{tcp(realtest.PhraseRedisPing), tcp(realtest.PhraseMongoHello), tcp(realtest.PhraseMongoHelloZ), tcp(realtest.PhraseSMTPEhlo),
		{Step: realtest.StepTLSHello}, {Step: realtest.StepHTTP, Method: "GET", Path: "/"}}
	for name, f := range map[string]func(net.Conn){"endless": endless, "drip": drip, "silent": silent} {
		for _, s := range steps {
			spot := serve(t, f)
			r := runner()
			ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
			began := time.Now()
			a, _ := r.Ask(ctx, s, spot)
			cancel()
			if took := time.Since(began); took > 3*time.Second {
				t.Errorf("%s, %s: took %s", name, describe(s, spot), took)
			}
			if a.Outcome == realtest.Answered {
				t.Errorf("%s, %s: taken for an answer: %+v", name, describe(s, spot), a)
			}
			if n := r.Used().Received; n > MaxRead {
				t.Errorf("%s: read %d bytes", name, n)
			}
		}
	}
}

func TestWhatAMachineSaysIsCleaned(t *testing.T) {
	packet := kexInit("a\x1b[31m\nb,"+strings.Repeat("x", 900), strings.Repeat("k,", 3000)+strings.Join(many(1000), ","))
	r := runner()
	r.Machine.Hello = func() (string, []byte) { return "SSH-2.0-\x07\u202eevil", packet }
	a, _ := r.Ask(t.Context(), realtest.Step{Step: realtest.StepSSHHello}, Spot{})
	for name, list := range a.Fields {
		if len(list) > maxWords {
			t.Errorf("%s has %d words", name, len(list))
		}
		for _, w := range list {
			if len([]rune(w)) > maxWord || strings.ContainsAny(w, "\x1b\n\x07\u202e") {
				t.Errorf("%s: %q", name, w)
			}
		}
	}
}

func many(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "n" + itoa(uint32(i))
	}
	return out
}

func TestLimits(t *testing.T) {
	spot := serve(t, says("+PONG\r\n"))
	other := func(i int) Spot { // the same question twice is put once, so each one is another
		x := spot
		x.Host = fmt.Sprintf("name-%d", i)
		return x
	}
	r := runner()
	for i := range MaxConnections + 2 {
		a, _ := r.Ask(t.Context(), tcp(realtest.PhraseRedisPing), other(i))
		if (a.Outcome == realtest.Answered) != (i < MaxConnections) {
			t.Errorf("connection %d: %+v", i+1, a)
		}
	}
	// Another scan of the same address shares the ledger.
	now := time.Now()
	l := &Ledger{Now: func() time.Time { return now }}
	count := 0
	for range 4 {
		r := runner()
		r.Ledger = l
		for i := range 2 {
			if a, _ := r.Ask(t.Context(), tcp(realtest.PhraseRedisPing), other(i)); a.Outcome == realtest.Answered {
				count++
			} else if !strings.Contains(a.Why, "ten minutes") {
				t.Errorf("%+v", a)
			}
		}
	}
	if count != MaxConnections {
		t.Errorf("%d connections in ten minutes", count)
	}
	// Another port of the same address has five of its own, so that a second scan can ask the same
	// again. Ten are all that one address gets.
	for i := range 7 {
		if err := l.take("127.0.0.1:" + strconv.Itoa(6000+i%2)); (err == nil) != (i < 5) {
			t.Errorf("connection %d to other ports: %v", i+1, err)
		}
	}
	now = now.Add(ledgerSpan)
	if err := l.take("127.0.0.1:6000"); err != nil {
		t.Errorf("after ten minutes: %v", err)
	}
	// The rest between two connections.
	r = runner()
	r.Rest = 150 * time.Millisecond
	began := time.Now()
	r.Ask(t.Context(), tcp(realtest.PhraseRedisPing), other(1))
	r.Ask(t.Context(), tcp(realtest.PhraseRedisPing), other(2))
	if took := time.Since(began); took < 150*time.Millisecond {
		t.Errorf("no rest: %s", took)
	}
}

// TestOneQuestionOnce: a hundred tests with the same question make one connection to a machine,
// and nobody can change the answer that another test got.
func TestOneQuestionOnce(t *testing.T) {
	var asked atomic.Int32
	spot := serve(t, func(c net.Conn) {
		asked.Add(1)
		c.Read(make([]byte, 100))
		io.WriteString(c, "+PONG\r\n")
	})
	r := runner()
	for i := range 100 {
		s := tcp(realtest.PhraseRedisPing)
		s.ID = fmt.Sprintf("step%d", i)
		a, sent := r.Ask(t.Context(), s, spot)
		if a.Outcome != realtest.Answered || strings.Join(a.Fields["reply"], "") != "pong" || sent == "" {
			t.Fatalf("question %d: %+v", i, a)
		}
		delete(a.Fields, "reply")
	}
	if n := asked.Load(); n != 1 || r.Used().Connections != 1 {
		t.Errorf("%d connections", n)
	}
	if a, _ := r.Ask(t.Context(), tcp(realtest.PhraseMongoHello), spot); a.Outcome == realtest.Answered || asked.Load() != 2 {
		t.Errorf("another question got the answer of the first: %+v", a)
	}
}

// TestCommandsHaveALimit: whatever a hundred tests want to know, a machine runs thirty commands.
func TestCommandsHaveALimit(t *testing.T) {
	ran := 0
	r := &Runner{Machine: Machine{Run: func(_ context.Context, argv []string, _ time.Duration) (*Output, error) {
		ran++
		if argv[0] == "cat" {
			return &Output{Stdout: []byte("Uid:\t7\t7\t7\t7\nCapEff:\t0000000000000000\n")}, nil
		}
		return nil, ErrNoCommand // so that each question tries every language, and is put again
	}}}
	for range 100 {
		r.guard = new(string)
		r.Ask(t.Context(), realtest.Step{Step: realtest.StepKernelAsk, Question: realtest.QuestionBPF}, Spot{})
	}
	if a, _ := r.Ask(t.Context(), realtest.Step{Step: realtest.StepKernelAsk, Question: realtest.QuestionBPF}, Spot{}); ran != MaxCommands || a.Outcome == realtest.Answered || a.Why == "" {
		t.Errorf("%d commands, %+v", ran, a)
	}
}

// TestAReaderThatFails: an answer that breaks a reader costs this question and not the scan.
func TestAReaderThatFails(t *testing.T) {
	old := phrases[realtest.PhraseRedisPing]
	defer func() { phrases[realtest.PhraseRedisPing] = old }()
	phrases[realtest.PhraseRedisPing] = func(net.Conn) realtest.Answer { panic("index out of range") }
	if a, _ := runner().Ask(t.Context(), tcp(realtest.PhraseRedisPing), serve(t, says("x"))); a.Outcome != realtest.Unclear || a.Why == "" {
		t.Errorf("%+v", a)
	}
}

func TestRefusedAndStopped(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := Spot{Address: l.Addr().String()}
	l.Close()
	if a, _ := runner().Ask(t.Context(), tcp(realtest.PhraseRedisPing), closed); a.Outcome != realtest.Refused {
		t.Errorf("a closed port: %+v", a)
	}
	// Somebody stops everything while a question waits for its answer.
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	began := time.Now()
	a, _ := runner().Ask(ctx, tcp(realtest.PhraseRedisPing), serve(t, func(c net.Conn) { io.Copy(io.Discard, c) }))
	if took := time.Since(began); took > time.Second || a.Outcome == realtest.Answered {
		t.Errorf("after a stop: %s %+v", took, a)
	}
}

// ordinary runs commands on this machine, as an account without rights.
func ordinary(t *testing.T) func(context.Context, []string, time.Duration) (*Output, error) {
	return func(ctx context.Context, argv []string, _ time.Duration) (*Output, error) {
		// The programs of the system. Whoever runs the tests can have a python of their own first in
		// their PATH, in a directory that this account may not enter.
		dirs := []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
		name := argv[0]
		for _, dir := range dirs {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil && !strings.Contains(name, "/") {
				name = filepath.Join(dir, name)
			}
		}
		if !strings.Contains(name, "/") {
			return nil, ErrNoCommand
		}
		cmd := exec.CommandContext(ctx, name, argv[1:]...)
		cmd.Dir, cmd.Env = "/", []string{"LC_ALL=C", "PATH=" + strings.Join(dirs, ":")}
		if os.Getuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		}
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		err := cmd.Run()
		var exit *exec.ExitError
		switch {
		case errors.Is(err, exec.ErrNotFound), errors.Is(err, os.ErrNotExist):
			return nil, ErrNoCommand
		case err != nil && !errors.As(err, &exit):
			return nil, err
		}
		return &Output{out.Bytes(), errs.Bytes(), cmd.ProcessState.ExitCode()}, nil
	}
}

// TestKernelHere asks the kernel of the machine that runs the tests, whatever it allows. It
// has to understand the answer, and perl and python have to give the same one.
func TestKernelHere(t *testing.T) {
	run := ordinary(t)
	if _, err := run(t.Context(), []string{"true"}, 0); err != nil {
		t.Skip(err)
	}
	for _, q := range []string{realtest.QuestionUserNS, realtest.QuestionUserNet, realtest.QuestionBPF, realtest.QuestionPerf, realtest.QuestionPerfK, realtest.QuestionIOUring, "sctp", "mptcp"} {
		s := realtest.Step{Step: realtest.StepKernelAsk, Question: q}
		if q == "sctp" || q == "mptcp" {
			s.Question, s.Family = realtest.QuestionSocket, q
		}
		said := map[string]string{}
		for _, language := range []string{"perl", "python3"} {
			r := &Runner{Machine: Machine{Run: func(ctx context.Context, argv []string, limit time.Duration) (*Output, error) {
				if (argv[0] == "perl" || argv[0] == "python3" || strings.HasPrefix(argv[0], "/usr/libexec")) && argv[0] != language {
					return nil, ErrNoCommand
				}
				return run(ctx, argv, limit)
			}}}
			a, _ := r.Ask(t.Context(), s, Spot{})
			t.Logf("%s with %s: %+v", q, language, a)
			if a.Outcome != realtest.Answered && a.Outcome != realtest.NotAsked {
				t.Errorf("%s with %s was not understood: %+v", q, language, a)
			}
			if a.Outcome == realtest.Answered {
				said[language] = strings.Join(a.Fields["answer"], "") + strings.Join(a.Fields["errno"], "")
			}
		}
		if len(said) == 2 && said["perl"] != said["python3"] {
			t.Errorf("%s: perl says %s and python %s", q, said["perl"], said["python3"])
		}
	}
}

func TestKernelAnswers(t *testing.T) {
	status := func(uid, caps string) string { return "Uid:\t" + uid + "\nCapEff:\t" + caps + "\nSeccomp:\t0\n" }
	const plain, none = "1001\t1001\t1001\t1001", "0000000000000000"
	type reply struct {
		out, err string
		code     int
		missing  bool
	}
	ask := func(s realtest.Step, replies map[string]reply) (realtest.Answer, []string) {
		var ran []string
		r := &Runner{Machine: Machine{Run: func(_ context.Context, argv []string, _ time.Duration) (*Output, error) {
			ran = append(ran, strings.Join(argv[:min(2, len(argv))], " "))
			x, ok := replies[argv[0]+" "+argv[len(argv)-1]]
			if !ok {
				x, ok = replies[argv[0]]
			}
			if !ok && argv[0] == "ls" { // no program that watches the machine
				x, ok = reply{err: "ls: cannot access '/opt/CrowdStrike': No such file or directory", code: 2}, true
			}
			if !ok || x.missing {
				return nil, ErrNoCommand
			}
			return &Output{[]byte(x.out), []byte(x.err), x.code}, nil
		}}}
		a, _ := r.Ask(t.Context(), s, Spot{})
		return a, ran
	}
	ns := realtest.Step{Step: realtest.StepKernelAsk, Question: realtest.QuestionUserNS}
	bpf := realtest.Step{Step: realtest.StepKernelAsk, Question: realtest.QuestionBPF}
	sctp := realtest.Step{Step: realtest.StepKernelAsk, Question: realtest.QuestionSocket, Family: "sctp"}
	// What kmod says on Debian 12 about the two names that the kernel asks for.
	noName := reply{err: "modprobe: FATAL: Module net-pf-2-proto-132-type-1 not found in directory /lib/modules/6.1.0-13-amd64", code: 1}
	me := reply{out: status(plain, none)}
	missing := reply{err: "cat: " + appArmorUserns + ": No such file or directory", code: 1}
	for _, c := range []struct {
		name    string
		step    realtest.Step
		replies map[string]reply
		outcome realtest.Outcome
		answer  string
		asked   string // a command that must not have run
	}{
		{"taken", ns, map[string]reply{"cat /proc/self/status": me, "cat": missing, "unshare": {}}, realtest.Answered, "taken", ""},
		{"refused", ns, map[string]reply{"cat /proc/self/status": me, "cat": missing, "unshare": {err: "unshare: unshare failed: Operation not permitted", code: 1}}, realtest.Answered, "refused", ""},
		{"a limit of 0", ns, map[string]reply{"cat /proc/self/status": me, "cat": missing, "unshare": {err: "unshare: unshare failed: No space left on device", code: 1}}, realtest.Answered, "refused", ""},
		{"an odd error", ns, map[string]reply{"cat /proc/self/status": me, "cat": missing, "unshare": {err: "Segmentation fault", code: 139}}, realtest.Unclear, "", ""},
		{"root", ns, map[string]reply{"cat /proc/self/status": {out: status("0\t0\t0\t0", none)}, "cat": missing, "unshare": {}}, realtest.NotAsked, "", "unshare"},
		{"an account with a right of root", bpf, map[string]reply{"cat /proc/self/status": {out: status(plain, "0000008000000000")}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"rights that nobody can read", bpf, map[string]reply{"cat /proc/self/status": {out: "x"}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"Ubuntu with its limit", ns, map[string]reply{"cat /proc/self/status": me, "cat": {out: "1\n"}, "unshare": {}}, realtest.NotAsked, "", "unshare"},
		{"Ubuntu without it", ns, map[string]reply{"cat /proc/self/status": me, "cat": {out: "0\n"}, "unshare": {}}, realtest.Answered, "taken", ""},
		{"the switch cannot be read", ns, map[string]reply{"cat /proc/self/status": me, "cat": {err: "Permission denied", code: 1}, "unshare": {}}, realtest.NotAsked, "", "unshare"},
		{"python in the place of perl", bpf, map[string]reply{"cat": me, "python3": {out: "refused 1\n"}}, realtest.Answered, "refused", ""},
		{"a python without its library", bpf, map[string]reply{"cat": me, "python3": {err: "No module named 'ctypes'", code: 1}, "/usr/libexec/platform-python": {out: "refused 13\n"}}, realtest.Answered, "refused", ""},
		{"neither", bpf, map[string]reply{"cat": me}, realtest.NotAsked, "", ""},
		{"no memory says nothing", bpf, map[string]reply{"cat": me, "perl": {out: "refused 12\n"}}, realtest.Unclear, "", ""},
		{"an answer that is none", bpf, map[string]reply{"cat": me, "perl": {out: "taken by me\n"}}, realtest.Unclear, "", ""},
		{"another processor", bpf, map[string]reply{"cat": me, "perl": {out: "processor\n"}}, realtest.NotAsked, "", ""},
		{"a part that is there", sctp, map[string]reply{"cat": me, "modprobe": {}, "perl": {out: "taken\n"}}, realtest.Answered, "taken", ""},
		{"a part that would be loaded", sctp, map[string]reply{"cat": me, "modprobe": {out: "insmod /lib/modules/6.12/kernel/net/sctp/sctp.ko.xz \n"}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"a part with a command of its own", sctp, map[string]reply{"cat": me, "modprobe": {out: "install /usr/local/bin/load-sctp\n"}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"a blocked part", sctp, map[string]reply{"cat": me, "modprobe": {out: "install /bin/false \n"}, "perl": {out: "refused 93\n"}}, realtest.Answered, "refused", ""},
		{"a part with the second name only", sctp, map[string]reply{"cat": me, "modprobe net-pf-2-proto-132-type-1": noName, "modprobe net-pf-2-proto-132": {out: "insmod /lib/modules/6.1.0-13-amd64/kernel/net/sctp/sctp.ko \n"}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"a part with the second name only, blocked", sctp, map[string]reply{"cat": me, "modprobe net-pf-2-proto-132-type-1": noName, "modprobe net-pf-2-proto-132": {out: "install /bin/true \n"}, "perl": {out: "refused 93\n"}}, realtest.Answered, "refused", ""},
		{"a machine that is watched", bpf, map[string]reply{"cat": me, "ls": {out: "/opt/CrowdStrike\n", err: "ls: cannot access '/opt/traps': No such file or directory", code: 2}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"a machine that is watched, namespaces", ns, map[string]reply{"cat /proc/self/status": me, "cat": missing, "ls": {out: "/etc/falco\n", code: 2}, "unshare": {}}, realtest.NotAsked, "", "unshare"},
		{"nobody knows whether it is watched", bpf, map[string]reply{"cat": me, "ls": {missing: true}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"a part that is not built", sctp, map[string]reply{"cat": me, "modprobe": {err: "modprobe: FATAL: Module net-pf-2-proto-132-type-1 not found in directory /lib/modules/6.12", code: 1}, "perl": {out: "refused 93\n"}}, realtest.Answered, "refused", ""},
		{"modprobe cannot say", sctp, map[string]reply{"cat": me, "modprobe": {err: "modprobe: FATAL: odd", code: 1}, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
		{"without modprobe", sctp, map[string]reply{"cat": me, "perl": {out: "taken\n"}}, realtest.NotAsked, "", "perl"},
	} {
		a, ran := ask(c.step, c.replies)
		if a.Outcome != c.outcome || strings.Join(a.Fields["answer"], "") != c.answer {
			t.Errorf("%s: %+v", c.name, a)
		}
		if a.Outcome == realtest.NotAsked && a.Why == "" {
			t.Errorf("%s: nobody says why", c.name)
		}
		if c.asked != "" && slices.ContainsFunc(ran, func(s string) bool { return strings.HasPrefix(s, c.asked) }) {
			t.Errorf("%s: %s ran all the same: %q", c.name, c.asked, ran)
		}
	}
}

// TestCommandsAreConstants: what runs on a machine fits the gate of the transports, and no
// word of a test can change more than the last argument.
func TestCommandsAreConstants(t *testing.T) {
	for _, code := range []string{perlAsk, pythonAsk} {
		if len(code) > 4096 {
			t.Errorf("%d bytes", len(code))
		}
		for i := range len(code) { // the rule of the transports
			if code[i] < 0x20 || code[i] > 0x7e {
				t.Errorf("byte %d is no printable ASCII: %q", i, code[i])
			}
		}
	}
	// On a processor of 64 bits a program of 32 has other numbers for the calls. Tried with the
	// perl of i386 on x86-64: 298 is fchownat there.
	if !strings.Contains(perlAsk, `||length(pack("p",""))<8){print "processor\n";exit}`) || !strings.Contains(pythonAsk, `if S.calcsize("P")==8 else 0;`) {
		t.Error("the programs do not look whether they have 64 bits")
	}
	if strings.ContainsAny(perlAsk, "'\n") {
		t.Error("the line for people puts the program between single quotes")
	}
}

func FuzzReaders(f *testing.F) {
	f.Add(kexInit("a,b", "c"))
	f.Add(mongoReply(make([]byte, 16), false, "zlib"))
	f.Add(mongoReply(make([]byte, 16), true, "zlib"))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseKexInit(b)
		readMongoHello(b)
		for _, phrase := range []func(net.Conn) realtest.Answer{redisPing, func(c net.Conn) realtest.Answer { return mongoHello(c, true) }, smtpEhlo, dnsRecursion} {
			phrase(&canned{in: bytes.NewReader(b)})
		}
	})
}

// canned is a connection whose other side has said everything already.
type canned struct {
	net.Conn
	in *bytes.Reader
}

func (c *canned) Read(p []byte) (int, error)      { return c.in.Read(p) }
func (c *canned) Write(p []byte) (int, error)     { return len(p), nil }
func (c *canned) SetReadDeadline(time.Time) error { return nil }
