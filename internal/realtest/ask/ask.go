// Package ask puts the questions of real tests (docs/REAL_TESTS.md). What goes out is a
// constant of this package. A test chooses which one, and nothing that a test, a setting or
// a machine says can add a byte to it, except for the path of a web request, which package
// realtest has checked.
//
// Every answer is hostile. It has a limit of bytes and of time, is cut into named fields by
// readers of our own, and only those fields leave the package.
package ask

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"provaset/internal/realtest"
)

// Limits (docs/REAL_TESTS.md section 5).
const (
	StepTime       = 10 * time.Second
	ConnectTime    = 5 * time.Second
	TestTime       = 20 * time.Second
	MaxRead        = 64 << 10
	MaxConnections = 5 // without a login, for one machine in one scan
	MaxCommands    = 30
	// DefaultRest is the pause between two connections to one address.
	DefaultRest = 2 * time.Second
	maxWord     = 200
	maxWords    = 200
)

// Output is what a command on the machine gave.
type Output struct {
	Stdout, Stderr []byte
	ExitCode       int
}

// ErrNoCommand: the machine does not have the program.
var ErrNoCommand = errors.New("the machine does not have the command")

// Machine is the way to one machine. What is nil cannot be asked there.
type Machine struct {
	// Dial opens a connection. All of them go through it, so that whoever owns the scan can
	// limit and stop them.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Hello is the beginning of the login of the scan itself: the first line of the server
	// and its first packet.
	Hello func() (line string, packet []byte)
	// Run starts a command on the machine, as the account of the scan. argv is a constant of
	// this package. An error that wraps ErrNoCommand says that the program is missing.
	Run func(ctx context.Context, argv []string, timeout time.Duration) (*Output, error)
}

// Spot is where the engine has found what a test is about.
type Spot struct {
	// Address is "10.0.0.5:6379", with an IP address. Empty for the kernel and for the login.
	Address string
	// Host is the name for TLS and for web requests, when there is one.
	Host string
	TLS  bool
}

// Runner asks one machine. It counts what it has used up.
type Runner struct {
	Machine Machine
	// Ledger counts the connections to an address over all scans. Nil counts nothing, which
	// is for the lab.
	Ledger *Ledger
	// Rest is the pause between two connections. Zero means DefaultRest, below zero none.
	Rest time.Duration

	connections, commands int
	last                  time.Time
	self                  *identity
	guard                 *string // why nothing is asked on a machine that is watched
	sent, received        int64
	// known are the answers that this machine has given already. The same question is put once,
	// however many tests have it.
	known map[string]realtest.Answer
}

// Used is what the questions have cost.
type Used struct {
	Connections, Commands int
	Sent, Received        int64
}

// Used returns what was used up so far.
func (r *Runner) Used() Used { return Used{r.connections, r.commands, r.sent, r.received} }

// Ask puts one step and returns the answer with a line that says what was sent. It never
// panics and never takes longer than StepTime.
func (r *Runner) Ask(ctx context.Context, s realtest.Step, spot Spot) (a realtest.Answer, sent string) {
	ctx, cancel := context.WithTimeout(ctx, StepTime)
	defer cancel()
	sent = describe(s, spot)
	s.ID = ""
	key := fmt.Sprintf("%+v %+v", s, spot)
	if a, ok := r.known[key]; ok {
		return copied(a), sent
	}
	defer func() {
		if x := recover(); x != nil {
			a = realtest.Answer{Outcome: realtest.Unclear, Why: "the answer could not be read"}
		}
		if a = tidy(a); a.Outcome != realtest.NotAsked && ctx.Err() == nil {
			if r.known == nil {
				r.known = map[string]realtest.Answer{}
			}
			r.known[key] = copied(a)
		}
	}()
	switch s.Step {
	case realtest.StepSSHHello:
		return r.sshHello(), sent
	case realtest.StepKernelAsk:
		return r.kernel(ctx, s), sent
	case realtest.StepTLSHello:
		return r.over(ctx, "tcp", spot, func(ctx context.Context, c net.Conn) realtest.Answer { return tlsHello(ctx, c, s, spot) }), sent
	case realtest.StepHTTP:
		return r.over(ctx, "tcp", spot, func(ctx context.Context, c net.Conn) realtest.Answer { return web(ctx, c, s, spot) }), sent
	case realtest.StepTCPAsk:
		if f := phrases[s.Phrase]; f != nil {
			return r.over(ctx, "tcp", spot, func(_ context.Context, c net.Conn) realtest.Answer { return f(c) }), sent
		}
	case realtest.StepUDPAsk:
		if s.Question == realtest.QuestionDNS {
			return r.over(ctx, "udp", spot, func(_ context.Context, c net.Conn) realtest.Answer { return dnsRecursion(c) }), sent
		}
	}
	return held("this engine has no such step"), sent
}

var phrases = map[string]func(net.Conn) realtest.Answer{
	realtest.PhraseRedisPing:   redisPing,
	realtest.PhraseMongoHello:  func(c net.Conn) realtest.Answer { return mongoHello(c, false) },
	realtest.PhraseMongoHelloZ: func(c net.Conn) realtest.Answer { return mongoHello(c, true) },
	realtest.PhraseSMTPEhlo:    smtpEhlo,
}

func copied(a realtest.Answer) realtest.Answer {
	a.Fields = maps.Clone(a.Fields)
	return a
}

func held(why string) realtest.Answer {
	return realtest.Answer{Outcome: realtest.NotAsked, Why: why}
}

func answered(fields map[string][]string) realtest.Answer {
	return realtest.Answer{Outcome: realtest.Answered, Fields: fields}
}

func unclear(format string, args ...any) realtest.Answer {
	return realtest.Answer{Outcome: realtest.Unclear, Why: fmt.Sprintf(format, args...)}
}

// over opens one connection, puts the question and closes it.
func (r *Runner) over(ctx context.Context, network string, spot Spot, f func(context.Context, net.Conn) realtest.Answer) realtest.Answer {
	if r.Machine.Dial == nil || spot.Address == "" {
		return held("nobody knows an address for it")
	}
	if r.connections >= MaxConnections {
		return held(fmt.Sprintf("this scan has already made %d connections to the machine", MaxConnections))
	}
	if _, _, err := net.SplitHostPort(spot.Address); err != nil {
		return held("nobody knows an address for it")
	}
	if err := r.Ledger.take(spot.Address); err != nil {
		return held(err.Error())
	}
	rest := r.Rest
	if rest == 0 {
		rest = DefaultRest
	}
	if wait := time.Until(r.last.Add(rest)); wait > 0 && !r.last.IsZero() {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return held("the time was over")
		}
	}
	defer func() { r.last = time.Now() }()
	dctx, cancel := context.WithTimeout(ctx, ConnectTime)
	defer cancel()
	r.connections++
	conn, err := r.Machine.Dial(dctx, network, spot.Address)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return realtest.Answer{Outcome: realtest.Silent, Why: "no connection was made in time"}
		}
		return realtest.Answer{Outcome: realtest.Refused, Why: "no connection was made: " + cause(err)}
	}
	c := &counted{Conn: conn, r: r, left: MaxRead}
	defer leave(c)
	if end, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(end)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	return f(ctx, c)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// cause is the last part of an error of the network, without addresses.
func cause(err error) string {
	text := err.Error()
	if i := strings.LastIndex(text, ": "); i >= 0 && errors.As(err, new(*net.OpError)) {
		text = text[i+2:]
	}
	return text
}

// failed says how reading or writing ended.
func failed(err error) realtest.Answer {
	if isTimeout(err) || errors.Is(err, net.ErrClosed) {
		return realtest.Answer{Outcome: realtest.Silent, Why: "nothing was answered in time"}
	}
	if errors.Is(err, errTooMuch) {
		return unclear("the answer is longer than %d KB", MaxRead>>10)
	}
	return unclear("the connection ended without an answer")
}

var errTooMuch = errors.New("the answer is too long")

// counted limits what is read, and counts.
type counted struct {
	net.Conn
	r    *Runner
	left int
}

func (c *counted) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooMuch
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	c.r.received += int64(n)
	return n, err
}

func (c *counted) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.r.sent += int64(n)
	return n, err
}

// leave ends a connection in an orderly way: the other side reads the end before the reset
// that the system sends when something unread is left.
func leave(c *counted) {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok && w.CloseWrite() == nil {
		_ = c.Conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		buf := make([]byte, 4096)
		for c.left > 0 {
			if _, err := c.Read(buf); err != nil {
				break
			}
		}
	}
	c.Conn.Close()
}

// tidy makes every word of an answer one short piece of visible characters, whatever a
// reader let through. Order and case stay.
func tidy(a realtest.Answer) realtest.Answer {
	a.Why = clean(a.Why)
	for name, list := range a.Fields {
		out := make([]string, 0, len(list))
		for _, w := range list {
			if w = clean(w); w != "" && !slices.Contains(out, w) && len(out) < maxWords {
				out = append(out, w)
			}
		}
		a.Fields[name] = out
	}
	return a
}

func clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = '.'
		}
		if n++; n > maxWord {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// Ledger counts the connections without a login that were made to each address, whoever
// asked: five to one port and ten in all in ten minutes (docs/SCAN_CONTROL.md section 5.1).
// Programs that block after failed logins count for each service, and block after five. So a
// second scan, which is what people start after a repair, can ask the same once more.
type Ledger struct {
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	mu   sync.Mutex
	seen map[string][]time.Time
}

// Shared is the ledger of this process.
var Shared = &Ledger{}

const ledgerSpan = 10 * time.Minute

// maxAddress is for one address, whatever its ports.
const maxAddress = 2 * MaxConnections

// take counts one connection. address is "10.0.0.5:6379".
func (l *Ledger) take(address string) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	if l.seen == nil {
		l.seen = map[string][]time.Time{}
	}
	for a, list := range l.seen { // nothing is kept of addresses that nobody asks any more
		if list = slices.DeleteFunc(list, func(t time.Time) bool { return now.Sub(t) >= ledgerSpan }); len(list) == 0 {
			delete(l.seen, a)
		} else {
			l.seen[a] = list
		}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		host, port = address, ""
	}
	if n := len(l.seen[host]); n >= maxAddress {
		return fmt.Errorf("the address was asked %d times without a login in the last ten minutes", n)
	}
	one := net.JoinHostPort(host, port)
	if n := len(l.seen[one]); n >= MaxConnections {
		return fmt.Errorf("port %s was asked %d times without a login in the last ten minutes", port, n)
	}
	l.seen[host], l.seen[one] = append(l.seen[host], now), append(l.seen[one], now)
	return nil
}
