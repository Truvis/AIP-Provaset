package greet

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

// drip never ends a line and never falls silent.
func drip(c net.Conn) {
	for {
		if _, err := c.Write([]byte("x")); err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func dial(t *testing.T, to netip.AddrPort) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", to.String())
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func open(t *testing.T, f func(net.Conn)) netip.AddrPort {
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
	return l.Addr().(*net.TCPAddr).AddrPort()
}

// A device that says one letter now and then held a connection for hours: each
// letter bought it half a second more.
func TestAGreetingWithoutAnEnd(t *testing.T) {
	to := open(t, drip)
	started := time.Now()
	conn := dial(t, to)
	h, err := Ask(t.Context(), Listen, conn, to)
	Leave(conn)
	if took := time.Since(started); took > ListenTime+time.Second {
		t.Errorf("it took %s", took)
	}
	if err != nil || len(h.Answers) != 1 || !strings.HasPrefix(h.Answers[0].Fields["line"], "xxx") {
		t.Errorf("%+v %v", h.Answers, err)
	}
}

// Whoever stops the search does not wait for a device, whatever it says.
func TestTheSwitchEndsEveryQuestion(t *testing.T) {
	flood := func(c net.Conn) {
		for {
			if _, err := c.Write(make([]byte, 100)); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	page := func(c net.Conn) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\nServer: ")
		drip(c)
	}
	for name, x := range map[string]struct {
		q Question
		f func(net.Conn)
	}{"drip": {Listen, drip}, "flood": {Listen, flood}, "page": {Web, page}, "tls": {WebTLS, drip}, "silent": {Certificate, func(c net.Conn) { io.Copy(io.Discard, c) }}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			to := open(t, x.f)
			for _, after := range []time.Duration{0, 250 * time.Millisecond, 730 * time.Millisecond} {
				ctx, stop := context.WithCancel(t.Context())
				conn := dial(t, to)
				time.AfterFunc(after, stop)
				started := time.Now()
				_, err := Ask(ctx, x.q, conn, to)
				Leave(conn)
				if took := time.Since(started) - after; took > 600*time.Millisecond {
					t.Errorf("stopped after %s: %s more", after, took)
				}
				if x.q == Listen && !errors.Is(err, context.Canceled) {
					t.Errorf("stopped after %s: %v", after, err)
				}
			}
		})
	}
}

// A device that speaks another language than its port promises is not broken. Three
// such ports would end the contact with it.
func TestAnotherLanguageIsNoFault(t *testing.T) {
	ssh := func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_9.2p1\r\n"); io.Copy(io.Discard, c) }
	refuses := func(c net.Conn) { // an orderly alert of TLS: handshake failure
		c.Read(make([]byte, 4096))
		c.Write([]byte{21, 3, 1, 0, 2, 2, 40})
		io.Copy(io.Discard, c)
	}
	for name, x := range map[string]struct {
		q Question
		f func(net.Conn)
	}{"web on ssh": {Web, ssh}, "tls on ssh": {WebTLS, ssh}, "printer on ssh": {Printer, ssh}, "alert": {Certificate, refuses}} {
		to := open(t, x.f)
		conn := dial(t, to)
		if h, err := Ask(t.Context(), x.q, conn, to); !errors.Is(err, ErrNoAnswer) || len(h.Answers) != 0 {
			t.Errorf("%s: %+v %v", name, h.Answers, err)
		}
		Leave(conn)
	}
	// And one that tears the connection off is.
	to := open(t, func(c net.Conn) { c.Read(make([]byte, 1)); c.(*net.TCPConn).SetLinger(0) })
	conn := dial(t, to)
	if _, err := Ask(t.Context(), Web, conn, to); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("torn off: %v", err)
	}
	conn.Close()
}

// Nothing of a certificate with thousands of names comes through but the first
// ones and how many there are.
func TestAHugeCertificate(t *testing.T) {
	cert := testCertificateFor(t, 1500)
	to := open(t, func(c net.Conn) {
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		s.Handshake()
		io.Copy(io.Discard, s)
	})
	conn := dial(t, to)
	h, err := Ask(t.Context(), Certificate, conn, to)
	Leave(conn)
	if err != nil {
		t.Fatal(err)
	}
	f := one(t, h, TLS)
	if len([]rune(f["names"])) > maxField || f["key_sha256"] == "" {
		t.Errorf("%d characters: %v", len(f["names"]), f)
	}
}
