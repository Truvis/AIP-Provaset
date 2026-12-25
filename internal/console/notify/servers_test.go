package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/console/vault"
)

var (
	ctx     = context.Background()
	testNow = time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)
	admin   = as(core.RoleAdmin)
)

func as(role core.Role) core.Principal {
	return core.Principal{Kind: core.KindUser, ID: string(role) + "-id", Name: "login-" + string(role), DisplayName: "Person " + string(role), UserID: string(role) + "-id", Roles: core.Roles{role}}
}

// authority signs certificates for the test servers.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newAuthority(t testing.TB) *authority {
	t.Helper()
	a := &authority{pool: x509.NewCertPool()}
	var err error
	if a.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &a.key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	if a.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	a.pool.AddCert(a.cert)
	return a
}

func (a *authority) server(t testing.TB, until time.Time, names ...string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server"}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: until, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// received is one mail as the server got it.
type received struct {
	from, user, password, data string
	to                         []string
	tls                        bool
}

// mailServer speaks enough SMTP for the tests.
type mailServer struct {
	config   *tls.Config
	implicit bool
	noTLS    bool   // it does not offer STARTTLS
	auth     string // the methods it offers
	login    string // "user:password", empty for any
	answer   func(line string) string
	listener net.Listener

	mu    sync.Mutex
	mails []received
	plain []string // what the client said before TLS
	conns int
}

func (s *mailServer) start(t testing.TB) string {
	t.Helper()
	var err error
	if s.listener, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.listener.Close() })
	go func() {
		for {
			c, err := s.listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	return s.listener.Addr().String()
}

func (s *mailServer) got() []received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]received(nil), s.mails...)
}

func (s *mailServer) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	secure := s.implicit
	if s.implicit {
		c = tls.Server(c, s.config)
	}
	r := bufio.NewReader(c)
	say := func(text string) { c.Write([]byte(text + "\r\n")) }
	say("220 mail.test ESMTP")
	var m received
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if !secure {
			s.mu.Lock()
			s.plain = append(s.plain, line)
			s.mu.Unlock()
		}
		if s.answer != nil {
			if a := s.answer(line); a != "" {
				say(a)
				continue
			}
		}
		word, rest, _ := strings.Cut(line, " ")
		switch strings.ToUpper(word) {
		case "EHLO", "HELO":
			text := "250-mail.test\r\n250-8BITMIME"
			if !secure && !s.noTLS {
				text += "\r\n250-STARTTLS"
			}
			if s.auth != "" {
				text += "\r\n250-AUTH " + s.auth
			}
			say(text + "\r\n250 SIZE 20000000")
		case "STARTTLS":
			say("220 go on")
			t := tls.Server(c, s.config)
			if t.Handshake() != nil {
				return
			}
			c, secure = t, true
			r = bufio.NewReader(c)
		case "AUTH":
			how, first, _ := strings.Cut(rest, " ")
			decode := func(x string) string { b, _ := base64.StdEncoding.DecodeString(x); return string(b) }
			if how == "PLAIN" {
				p := strings.Split(decode(first), "\x00")
				if len(p) == 3 {
					m.user, m.password = p[1], p[2]
				}
			} else {
				ask := func(q string) string {
					say("334 " + base64.StdEncoding.EncodeToString([]byte(q)))
					x, _ := r.ReadString('\n')
					return decode(strings.TrimSpace(x))
				}
				m.user = ask("Username:")
				m.password = ask("Password:")
			}
			if s.login != "" && s.login != m.user+":"+m.password {
				say("535 5.7.8 wrong user or password")
				continue
			}
			say("235 welcome")
		case "MAIL":
			m.from, m.to, m.tls = strings.Trim(strings.Fields(strings.TrimPrefix(rest, "FROM:"))[0], "<>"), nil, secure
			say("250 ok")
		case "RCPT":
			m.to = append(m.to, strings.Trim(strings.TrimPrefix(rest, "TO:"), "<>"))
			say("250 ok")
		case "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			m.data = b.String()
			s.mu.Lock()
			s.mails = append(s.mails, m)
			s.mu.Unlock()
			say("250 stored")
		case "RSET":
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("500 what")
		}
	}
}

// bench is the service on a store and a vault of its own.
type bench struct {
	svc   *Service
	store *store.Store
	auth  *authority
	mu    sync.Mutex
	at    time.Time
	log   *strings.Builder
}

func (b *bench) now() time.Time { b.mu.Lock(); defer b.mu.Unlock(); return b.at }

func (b *bench) set(at time.Time) { b.mu.Lock(); defer b.mu.Unlock(); b.at = at }

type lockedLog struct {
	mu sync.Mutex
	b  *strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func newBench(t testing.TB) *bench {
	t.Helper()
	b := &bench{at: testNow, auth: newAuthority(t), log: &strings.Builder{}}
	dir := t.TempDir()
	var err error
	if b.store, err = store.Open(ctx, filepath.Join(dir, "console.db"), store.Options{Now: b.now}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.store.Close() })
	key := make([]byte, 32)
	rand.Read(key)
	name := filepath.Join(dir, "master.key")
	if err := os.WriteFile(name, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(ctx, name, b.store, vault.Options{Now: b.now})
	if err != nil {
		t.Fatal(err)
	}
	b.svc = New(Options{Store: b.store, Vault: v, On: true, PublicURL: &url.URL{Scheme: "https", Host: "scanner.example.com"}, Roots: b.auth.pool, Now: b.now,
		Dialer: core.NewDialer(core.NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Setting: "network.notification_networks"}),
		Log:    slog.New(slog.NewTextHandler(&lockedLog{b: b.log}, nil))})
	return b
}

func (b *bench) update(t testing.TB, f func(tx core.Tx) error) {
	t.Helper()
	if err := b.store.Update(ctx, f); err != nil {
		t.Fatal(err)
	}
}

func (b *bench) notify(t testing.TB, n core.Notice) {
	t.Helper()
	b.update(t, func(tx core.Tx) error { return b.svc.Notify(ctx, tx, n) })
}

func (b *bench) save(t testing.TB, d core.Destination, secret string) core.Destination {
	t.Helper()
	out, err := b.svc.Save(ctx, admin, core.DestinationInput{Destination: d, Secret: []byte(secret)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// round does one round of the worker and waits for it.
func (b *bench) round(t testing.TB) {
	t.Helper()
	w := b.svc.Worker().(*worker)
	if err := w.round(ctx); err != nil {
		t.Fatal(err)
	}
	w.wg.Wait()
}

func (b *bench) deliveries(t testing.TB, id string) []core.Delivery {
	t.Helper()
	l, err := b.svc.Deliveries(ctx, admin, id, core.Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	return l.Items
}

func wantCode(t testing.TB, err error, code core.Code) *core.Error {
	t.Helper()
	e := core.AsError(err)
	if e == nil || e.Code != code {
		t.Fatalf("got error %v, want code %s", err, code)
	}
	return e
}

func mailTo(address string, events ...core.NoticeKind) core.Destination {
	return core.Destination{Name: "Mail to operations", Kind: core.DestinationSMTP, Address: address, From: "Provaset <provaset@example.com>", Recipients: []string{"ops@example.com"}, Events: events, Enabled: true}
}

func failedScan() core.Notice {
	return core.Notice{Kind: core.NoticeScanFailed, At: testNow, Subject: "The scan Nightly failed on 3 machines", Lines: []string{"web-01: no connection", "web-02: no connection"}, Path: "/scans/abc"}
}
