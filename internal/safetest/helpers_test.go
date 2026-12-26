package safetest

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// service is a server of the test. It answers with say and keeps what it was sent.
type service struct {
	mu    sync.Mutex
	got   []byte
	conns int
}

func (s *service) heard() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte{}, s.got...)
}

func (s *service) note(p []byte) {
	s.mu.Lock()
	s.got = append(s.got, p...)
	s.mu.Unlock()
}

// allowAll lets 192.0.2.0/24 be asked.
func allowAll(t *testing.T) *Rules {
	t.Helper()
	r, err := ParseRules([]byte(`
format: provaset-control/1
networks: [{name: lab, ranges: [192.0.2.0/24]}]
policies: [{name: Lab, applies_to: [{network: lab}], settings: {care.level: normal, ask.safe_tests: on}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// quick is a gate whose clock moves only when somebody waits.
func quick() *Gate {
	g := NewGate()
	var mu sync.Mutex
	now := time.Now()
	g.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	g.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
		return ctx.Err()
	}
	return g
}

// open gives a session with a service that is played by talk. talk gets a reader that
// also keeps what the scanner sends.
func open(t *testing.T, target string, talk func(io.Reader, net.Conn)) (*Session, *service) {
	t.Helper()
	srv := &service{}
	where, err := ParseTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.Context(), where, Options{
		Rules: allowAll(t), Compare: vercmp.Compare, Gate: quick(),
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			defer l.Close()
			ours, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				return nil, err
			}
			theirs, err := l.Accept()
			if err != nil {
				return nil, err
			}
			srv.mu.Lock()
			srv.conns++
			srv.mu.Unlock()
			go func() {
				defer theirs.Close()
				talk(io.TeeReader(theirs, writer(srv.note)), theirs)
			}()
			return ours, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, srv
}

type writer func([]byte)

func (w writer) Write(p []byte) (int, error) { w(p); return len(p), nil }

// rest reads until the scanner is gone.
func rest(r io.Reader) { _, _ = io.Copy(io.Discard, r) }

func says(text string) []model.Quote {
	return []model.Quote{{Quote: text, URL: "https://project.example/advisory"}}
}

// terrapin is a test in the form of the one for CVE-2023-48795.
func terrapin() *model.Detection {
	return &model.Detection{ID: "CVE-2099-0001", Title: "Offer", Severity: model.Severity{Label: model.LevelMedium}, SafeTest: &model.SafeTest{
		Service: "ssh", Questions: []model.SafeQuestion{{ID: "offer", Kind: KindSSH}},
		Flawed: model.SafeCondition{Evidence: says("a server without the strict exchange is vulnerable"), Any: []model.SafeAlternative{
			{Decides: "vendor", All: []model.SafeClause{{Question: "offer", Field: "kex", Op: OpHasNot, Values: []string{"kex-strict-s-v00@openssh.com"}},
				{Question: "offer", Field: "ciphers", Op: OpHas, Values: []string{"chacha20-poly1305@openssh.com"}}}},
			{Decides: "vendor", All: []model.SafeClause{{Question: "offer", Field: "kex", Op: OpHasNot, Values: []string{"kex-strict-s-v00@openssh.com"}},
				{Question: "offer", Field: "ciphers", Op: OpHasEnding, Values: []string{"-cbc"}},
				{Question: "offer", Field: "macs", Op: OpHasEnding, Values: []string{"-etm@openssh.com"}}}},
		}},
		Repaired: &model.SafeCondition{Evidence: says("a server that offers it is repaired"), Any: []model.SafeAlternative{
			{Decides: "vendor", All: []model.SafeClause{{Question: "offer", Field: "kex", Op: OpHas, Values: []string{"kex-strict-s-v00@openssh.com"}}}}}},
		CannotTell: []string{"what the client on the same device does"},
	}}
}

// single is a listener with one connection.
type single struct {
	conn net.Conn
	once sync.Once
	gave bool
	done chan struct{}
}

func (l *single) Accept() (net.Conn, error) {
	if !l.gave {
		l.gave = true
		return l.conn, nil
	}
	<-l.done
	return nil, io.EOF
}
func (l *single) Close() error   { return nil }
func (l *single) Addr() net.Addr { return l.conn.LocalAddr() }

type teeConn struct {
	net.Conn
	r io.Reader
}

func (c teeConn) Read(p []byte) (int, error) { return c.r.Read(p) }
