package greet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// serve answers one connection with f and gives back what was sent to it.
func serve(t *testing.T, f func(net.Conn)) (netip.AddrPort, func() []byte) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var got bytes.Buffer
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		f(tapped{c, &got, &mu})
		io.Copy(io.Discard, tapped{c, &got, &mu})
	}()
	return l.Addr().(*net.TCPAddr).AddrPort(), func() []byte { <-done; mu.Lock(); defer mu.Unlock(); return got.Bytes() }
}

type tapped struct {
	net.Conn
	got *bytes.Buffer
	mu  *sync.Mutex
}

func (c tapped) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.got.Write(b[:n])
	c.mu.Unlock()
	return n, err
}

func ask(t *testing.T, q Question, to netip.AddrPort) (Heard, error) {
	t.Helper()
	conn, err := net.Dial("tcp", to.String())
	if err != nil {
		t.Fatal(err)
	}
	defer Leave(conn)
	return Ask(t.Context(), q, conn, to)
}

func one(t *testing.T, h Heard, service string) map[string]string {
	t.Helper()
	i := slices.IndexFunc(h.Answers, func(a Answer) bool { return a.Service == service })
	if i < 0 {
		t.Fatalf("no answer of %s in %+v", service, h.Answers)
	}
	for name := range h.Answers[i].Fields {
		if !slices.Contains(Fields()[service], name) {
			t.Errorf("the field %s of %s is not in the table", name, service)
		}
	}
	return h.Answers[i].Fields
}

func mysql(version string) []byte {
	p := append([]byte{10}, version+"\x00\x01\x00\x00\x00saltsalt\x00"...)
	return append([]byte{byte(len(p)), 0, 0, 0}, p...)
}

func TestWhatServersSayByThemselves(t *testing.T) {
	refused := append([]byte{0xff, 0x6a, 0x04}, "#HY000Host '10.0.0.9' is not allowed"...)
	for _, x := range []struct {
		name, service, field, want string
		port                       uint16
		say                        []byte
	}{
		{"ssh", SSH, "line", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", 22, []byte("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")},
		{"ssh after other lines", SSH, "line", "SSH-2.0-x", 22, []byte("hello\r\nthere\r\nSSH-2.0-x\r\n")},
		{"ftp", FTP, "line", "220 (vsFTPd 3.0.5)", 21, []byte("220 (vsFTPd 3.0.5)\r\n")},
		{"ftp of several lines", FTP, "line", "220-Welcome 220 ready", 21, []byte("220-Welcome\r\n220 ready\r\n")},
		{"mail", SMTP, "line", "220 mx ESMTP Postfix", 25, []byte("220 mx ESMTP Postfix\r\n")},
		{"mail on another port", SMTP, "line", "220 mx ESMTP Exim 4.96", 1025, []byte("220 mx ESMTP Exim 4.96\r\n")},
		{"pop", POP3, "line", "+OK Dovecot ready.", 110, []byte("+OK Dovecot ready.\r\n")},
		{"imap", IMAP, "line", "* OK [CAPABILITY IMAP4rev1] ready", 143, []byte("* OK [CAPABILITY IMAP4rev1] ready\r\n")},
		{"vnc", VNC, "line", "RFB 003.008", 5900, []byte("RFB 003.008\n")},
		{"mysql", MySQL, "version", "5.5.5-10.11.6-MariaDB-0+deb12u1", 3306, mysql("5.5.5-10.11.6-MariaDB-0+deb12u1")},
		{"mysql that does not want us", MySQL, "refused", "1130", 3306, append([]byte{byte(len(refused)), 0, 0, 0}, refused...)},
		{"telnet", Telnet, "line", "switch login:", 23, []byte("\xff\xfb\x01\xff\xfd\x18\xff\xfa\x18\x01\xff\xf0switch login: ")},
		{"telnet without words", Telnet, "line", "(asks for options)", 23, []byte("\xff\xfb\x01\xff\xfd\x18")},
		{"control characters", Other, "line", ".[31mred. bell.", 7777, []byte("\x1b[31mred\u202e bell\x07\n")},
		{"nothing whole", Other, "line", "abc", 7777, []byte("abc")},
	} {
		t.Run(x.name, func(t *testing.T) {
			answers := Decode(Listen, x.port, Raw{Bytes: x.say})
			if len(answers) != 1 || answers[0].Service != x.service || answers[0].Fields[x.field] != x.want {
				t.Fatalf("got %+v", answers)
			}
			one(t, Heard{Answers: answers}, x.service)
		})
	}
	if a := Decode(Listen, 22, Raw{}); len(a) != 0 {
		t.Errorf("silence became %+v", a)
	}
}

func TestListeningSendsNothing(t *testing.T) {
	to, got := serve(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.2p1\r\n")) })
	started := time.Now()
	h, err := ask(t, Listen, to)
	if err != nil || one(t, h, SSH)["line"] != "SSH-2.0-OpenSSH_9.2p1" {
		t.Fatal(h, err)
	}
	if time.Since(started) > time.Second {
		t.Error("a whole line does not end the listening")
	}
	if b := got(); len(b) != 0 {
		t.Errorf("%q was sent", b)
	}
}

func TestTheWebQuestion(t *testing.T) {
	page := "<html><head><TITLE>\n Kiln &amp; Oven </TITLE><meta name=\"generator\" content=\"Thing 5\"></head>secret body"
	to, got := serve(t, func(c net.Conn) {
		c.Read(make([]byte, 4096))
		fmt.Fprintf(c, "HTTP/1.1 401 No\r\nServer: Apache/2.4.59 (Debian)\r\nX-Powered-By: PHP/8.2\r\nWWW-Authenticate: Basic realm=\"cam 4\"\r\nSet-Cookie: b=TOPSECRET\r\nSet-Cookie: a=x\r\nContent-Length: %d\r\n\r\n%s", len(page), page)
		c.Close()
	})
	h, err := ask(t, Web, to)
	if err != nil {
		t.Fatal(err)
	}
	f := one(t, h, HTTP)
	want := map[string]string{"status": "401", "server": "Apache/2.4.59 (Debian)", "powered_by": "PHP/8.2", "title": "Kiln & Oven", "generator": "Thing 5", "realm": "cam 4", "cookies": "a b"}
	if fmt.Sprint(f) != fmt.Sprint(want) {
		t.Errorf("got %v", f)
	}
	if s := fmt.Sprint(h.Answers); strings.Contains(s, "TOPSECRET") || strings.Contains(s, "secret body") {
		t.Error("a cookie or the body came along")
	}
	if want := "GET / HTTP/1.1\r\nHost: " + to.String() + "\r\nUser-Agent: provaset\r\nAccept: */*\r\nConnection: close\r\n\r\n"; string(got()) != want {
		t.Errorf("sent %q", got())
	}
}

func testCertificate(t *testing.T) tls.Certificate { return testCertificateFor(t, 0) }

// testCertificateFor makes a certificate with so many names more.
func testCertificateFor(t *testing.T, more int) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	who := pkix.Name{CommonName: "printer-7", Organization: []string{"Example Maker"}}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: who, Issuer: who, NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC), DNSNames: []string{"printer-7.example.internal"}}
	for i := range more {
		c.DNSNames = append(c.DNSNames, fmt.Sprintf("name-%d.example.internal", i))
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A certificate that ended years ago and that nobody signed is a fact here.
func TestTheQuestionThroughTLS(t *testing.T) {
	for _, q := range []Question{WebTLS, Certificate} {
		inside := make(chan string, 1)
		to, _ := serve(t, func(c net.Conn) {
			s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}, MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10})
			buf := make([]byte, 4096)
			n, _ := s.Read(buf)
			inside <- string(buf[:n])
			io.WriteString(s, "HTTP/1.0 200 OK\r\nServer: tiny\r\n\r\n<title>x</title>")
			s.Close()
		})
		h, err := ask(t, q, to)
		if err != nil {
			t.Fatal(q, err)
		}
		f := one(t, h, TLS)
		if f["version"] != "1.1" || f["subject"] != "printer-7" || f["organisation"] != "Example Maker" || f["not_after"] != "2021-01-01" || f["self_signed"] != "yes" || f["names"] != "printer-7.example.internal" || len(f["key_sha256"]) != 64 {
			t.Errorf("got %v", f)
		}
		sent := <-inside
		if q == WebTLS && (one(t, h, HTTP)["title"] != "x" || !strings.HasPrefix(sent, "GET / HTTP/1.1\r\n")) || q == Certificate && (sent != "" || len(h.Answers) != 1) {
			t.Errorf("%s: sent %q, got %+v", q, sent, h.Answers)
		}
	}
}

// ippAnswer is an answer in the form of RFC 8010.
func ippAnswer(attributes ...[2]string) []byte {
	b := []byte{1, 1, 0, 0, 0, 0, 0, 1, 1, 0x47, 0, 18}
	b = append(append(b, "attributes-charset"...), 0, 5)
	b = append(append(b, "utf-8"...), 4)
	for _, a := range attributes {
		b = append(append(b, 0x41, 0, byte(len(a[0]))), a[0]...)
		b = append(append(b, byte(len(a[1])>>8), byte(len(a[1]))), a[1]...)
	}
	return append(b, 3)
}

func TestThePrinterQuestion(t *testing.T) {
	body := ippAnswer([2]string{"printer-make-and-model", "Example LaserThing 400"}, [2]string{"printer-firmware-string-version", "2.7.1"},
		[2]string{"printer-device-id", "MFG:Example;CMD:PS;MDL:LaserThing 400;SN:SERIAL77;"}, [2]string{"printer-uuid", "urn:uuid:1234"}, [2]string{"printer-location", "room of Anna"})
	to, got := serve(t, func(c net.Conn) {
		c.Read(make([]byte, 4096))
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	})
	h, err := ask(t, Printer, to)
	if err != nil {
		t.Fatal(err)
	}
	f := one(t, h, IPP)
	want := map[string]string{"status": "200, 0x0000", "make_and_model": "Example LaserThing 400", "firmware_version": "2.7.1", "id_maker": "Example", "id_model": "LaserThing 400", "uuid": "1234"}
	if fmt.Sprint(f) != fmt.Sprint(want) {
		t.Errorf("got %v", f)
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(got())))
	if err != nil {
		t.Fatal(err)
	}
	sent, _ := io.ReadAll(req.Body)
	if req.Method != "POST" || req.URL.Path != "/ipp/print" || !bytes.HasPrefix(sent, []byte{1, 1, 0, 0x0b}) {
		t.Errorf("sent %s %s %x", req.Method, req.URL, sent)
	}
	for _, a := range printerAttributes {
		if !bytes.Contains(sent, []byte(a)) {
			t.Errorf("%s was not asked for", a)
		}
	}
}

func TestSilenceIsNoAnswer(t *testing.T) {
	to, _ := serve(t, func(c net.Conn) { time.Sleep(200 * time.Millisecond); c.Close() })
	if h, err := ask(t, Listen, to); !errors.Is(err, ErrNoAnswer) || len(h.Answers) != 0 {
		t.Error(h, err)
	}
}

// The switch that ends a run ends a question at once.
func TestTheEndOfTheRunEndsAQuestion(t *testing.T) {
	to, _ := serve(t, func(c net.Conn) { time.Sleep(3 * time.Second) })
	conn, err := net.Dial("tcp", to.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	if _, err := Ask(ctx, Web, conn, to); !errors.Is(err, context.Canceled) || time.Since(started) > time.Second {
		t.Error(err, time.Since(started))
	}
}

func TestAnEndlessAnswerEnds(t *testing.T) {
	line := bytes.Repeat([]byte("x"), 8192)
	to, _ := serve(t, func(c net.Conn) {
		for range 100 {
			if _, err := c.Write(line); err != nil {
				return
			}
		}
	})
	h, err := ask(t, Listen, to)
	if err != nil || len(h.Raw.Bytes) > MaxBytes+4096 || len([]rune(one(t, h, Other)["line"])) > maxField {
		t.Error(err, len(h.Raw.Bytes))
	}
	to, _ = serve(t, func(c net.Conn) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\nServer: endless\r\n\r\n")
		for range 100 {
			if _, err := c.Write(line); err != nil {
				return
			}
		}
	})
	if h, err = ask(t, Web, to); err != nil || len(h.Raw.Bytes) > MaxBytes || one(t, h, HTTP)["server"] != "endless" {
		t.Error(err, len(h.Raw.Bytes))
	}
}

// No question holds anything that opens a door or that a printer would print.
func TestTheQuestionsAreHarmless(t *testing.T) {
	to := netip.MustParseAddrPort("10.0.0.5:8080")
	for _, b := range [][]byte{webRequest(to), printerRequest(to)} {
		for _, bad := range []string{"Authorization", "Cookie", "public", "anonymous", "admin", "Range"} {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%q has %s", b, bad)
			}
		}
	}
	if h := hostHeader(netip.MustParseAddrPort("[fe80::1%eth0]:443")); h != "[fe80::1]" {
		t.Error(h)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(uint16(3306), mysql("10.1"))
	f.Add(uint16(23), []byte("\xff\xfa\x18\x01\xff\xf0login:"))
	f.Add(uint16(631), append([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\n\r\n"), ippAnswer([2]string{"printer-device-id", "MFG:x"})...))
	f.Add(uint16(80), []byte("HTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\n\r\n<title>x"))
	f.Fuzz(func(t *testing.T, port uint16, b []byte) {
		for _, q := range Questions() {
			for _, a := range Decode(q, port, Raw{Bytes: b, Certificate: b}) {
				for name, v := range a.Fields {
					if !slices.Contains(Fields()[a.Service], name) || v != Clean(v) || len([]rune(v)) > maxField {
						t.Fatalf("%s %s: %q", a.Service, name, v)
					}
				}
			}
		}
		greetingEnds(b)
	})
}
