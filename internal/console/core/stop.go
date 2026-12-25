package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Stop is the order of a person that no machine is contacted any more, by
// nothing and for nobody, until a person lifts it (docs/SCAN_CONTROL.md
// section 10.4). It is stored and holds over a restart.
type Stop struct {
	Since  time.Time `json:"since"`
	By     Actor     `json:"by"`
	Reason string    `json:"reason"`
	// Unstored is set while the stop holds and is not in the database, because
	// that could not be written. A restart would lift it.
	Unstored bool `json:"-"`
}

const (
	// MaxStopReason is the most characters of the reason: it stands on every
	// page.
	MaxStopReason = 200
	// stopSetting is the key of the stop in the settings. No key means that
	// nothing is stopped.
	stopSetting = "scan.stop"
)

// ErrStopped is the cause of every error that a stop has made.
var ErrStopped = errors.New("a person has stopped everything")

// Sentence says it for people: "Everything is stopped since 14:02 UTC by
// j.hale: storage alarm", without a dot at the end. now is the time of the
// page. The zero time writes the date in full, for a text that is read later.
func (s Stop) Sentence(now time.Time) string {
	since := s.Since.UTC()
	when := since.Format("2 January 2006, 15:04 UTC")
	if !now.IsZero() {
		short := since.Format("15:04 UTC")
		switch days := int(now.Sub(since) / (24 * time.Hour)); {
		case days > 0:
			when = Plural(days, "day", "days") + " (" + since.Format("2 January, 15:04 UTC") + ")"
		case DayOf(since) == DayOf(now):
			when = short
		default:
			when = "yesterday, " + short
		}
	}
	text := "Everything is stopped"
	if !since.IsZero() {
		text += " since " + when
	}
	if s.By.Name != "" {
		text += " by " + Visible(s.By.Name, 60)
	}
	if reason := strings.TrimRight(Visible(strings.TrimSpace(s.Reason), MaxStopReason), ". "); reason != "" {
		text += ": " + reason
	}
	return text
}

// Err is what somebody gets who wants to contact a machine.
func (s Stop) Err() error {
	return &Error{Code: CodeConflict, Message: s.Sentence(time.Time{}) + ". Nothing is scanned before an operator lifts that.", Err: ErrStopped}
}

// checkStopReason cleans the reason that somebody gave.
func checkStopReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	switch n := utf8.RuneCountInString(reason); {
	case n == 0:
		return "", Invalidf("reason", "Say in a few words why. Everybody who opens the console reads it.")
	case n > MaxStopReason:
		return "", Invalidf("reason", "The reason has at most %d characters.", MaxStopReason)
	}
	return reason, nil
}

// StoredStop reads the stop from the database. It is nil when nothing is
// stopped. A value that cannot be read counts as a stop: nobody knows that it
// was lifted.
func StoredStop(ctx context.Context, r SettingReader) (*Stop, error) {
	x, err := r.Setting(ctx, stopSetting)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Stop
	if err := json.Unmarshal(x.Value, &s); err != nil {
		return &Stop{Since: x.UpdatedAt, By: x.UpdatedBy, Reason: "the stored reason cannot be read"}, nil
	}
	return &s, nil
}

// Gate is the one place that a stop closes. The Dialer for machines asks it
// before each connection and tells it of each one that is open, and whoever
// works on a machine does it inside of Hold. A nil Gate is never closed.
type Gate struct {
	stop atomic.Pointer[Stop]
	// mu orders everything below against Close: what began before it is ended
	// by it, and what comes later finds the gate closed.
	mu   sync.Mutex
	work map[*held]struct{}
	open map[*heldConn]struct{}
}

type held struct{ end context.CancelCauseFunc }

// Stopped is the stop that holds, nil without one.
func (g *Gate) Stopped() *Stop {
	if g == nil {
		return nil
	}
	return g.stop.Load()
}

// Err is the error of the stop that holds, nil without one.
func (g *Gate) Err() error {
	if s := g.Stopped(); s != nil {
		return s.Err()
	}
	return nil
}

// Hold is for work that contacts machines. The context that it returns ends as
// soon as somebody stops everything, and at once when that has happened
// already. StoppedBy then has the error. It stays ended when the stop is
// lifted meanwhile, so what a stop has cut off never looks like the fault of a
// machine. done has to be called at the end of the work.
func (g *Gate) Hold(parent context.Context) (ctx context.Context, done context.CancelFunc) {
	if g == nil {
		return context.WithCancel(parent)
	}
	ctx, end := context.WithCancelCause(parent)
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.stop.Load(); s != nil {
		end(s.Err())
		return ctx, func() {}
	}
	h := &held{end}
	if g.work == nil {
		g.work = map[*held]struct{}{}
	}
	g.work[h] = struct{}{}
	return ctx, func() {
		g.mu.Lock()
		delete(g.work, h)
		g.mu.Unlock()
		end(nil)
	}
}

// StoppedBy returns the error of the stop that has ended a context of Hold, or
// one made from it. It is nil when the context goes on or has ended for
// another reason.
func StoppedBy(ctx context.Context) error {
	if err := context.Cause(ctx); errors.Is(err, ErrStopped) {
		return err
	}
	return nil
}

// Close shuts the gate: from now on nothing gets a connection, and every
// context of Hold has ended when it returns. Connections that are open get the
// chance to end in order. CloseOpen ends them.
func (g *Gate) Close(s Stop) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stop.Store(&s)
	for h := range g.work {
		h.end(s.Err())
	}
	clear(g.work)
}

// Lift opens the gate. Nothing starts by that.
func (g *Gate) Lift() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stop.Store(nil)
}

// Open is the number of connections to machines that are open now.
func (g *Gate) Open() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.open)
}

// CloseOpen closes every connection that is open.
func (g *Gate) CloseOpen() {
	g.mu.Lock()
	list := make([]*heldConn, 0, len(g.open))
	for c := range g.open {
		list = append(list, c)
	}
	g.mu.Unlock()
	for _, c := range list {
		c.Close()
	}
}

// keep puts a new connection on the list. When everything was stopped while it
// was made, it is closed again.
func (g *Gate) keep(conn net.Conn) (net.Conn, error) {
	g.mu.Lock()
	if s := g.stop.Load(); s != nil {
		g.mu.Unlock()
		conn.Close()
		return nil, s.Err()
	}
	defer g.mu.Unlock()
	c := &heldConn{Conn: conn, gate: g}
	if g.open == nil {
		g.open = map[*heldConn]struct{}{}
	}
	g.open[c] = struct{}{}
	return c, nil
}

// heldConn is a connection on the list of a Gate until somebody closes it.
type heldConn struct {
	net.Conn
	gate *Gate
}

func (c *heldConn) Close() error {
	c.gate.mu.Lock()
	delete(c.gate.open, c)
	c.gate.mu.Unlock()
	return c.Conn.Close()
}
