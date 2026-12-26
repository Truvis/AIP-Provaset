package logs

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Ring is the end of the log of the console itself, in memory. The console gives it
// what it writes to standard error, so that an admin sees in the browser why a queue
// stands still. It ends with the process.
type Ring struct {
	mu    sync.Mutex
	lines []core.ConsoleLine
	n     int
	since time.Time
}

// NewRing makes one.
func NewRing(since time.Time) *Ring { return &Ring{since: since} }

// Handler returns a handler that writes to next and remembers each line.
func (r *Ring) Handler(next slog.Handler) slog.Handler { return &ringHandler{ring: r, next: next} }

type ringHandler struct {
	ring  *Ring
	next  slog.Handler
	attrs []slog.Attr
	group string
}

func (h *ringHandler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *ringHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	c.next, c.attrs = h.next.WithAttrs(attrs), append(h.attrs[:len(h.attrs):len(h.attrs)], named(h.group, attrs)...)
	return &c
}

func (h *ringHandler) WithGroup(name string) slog.Handler {
	c := *h
	if c.next = h.next.WithGroup(name); name != "" {
		c.group += name + "."
	}
	return &c
}

func named(group string, attrs []slog.Attr) []slog.Attr {
	if group == "" {
		return attrs
	}
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = slog.Attr{Key: group + a.Key, Value: a.Value}
	}
	return out
}

// scannerText is the name under which the engine writes what the scanner says.
const scannerText = "text"

// maxValue bounds one value of a line. A stack is the longest there is.
const maxValue = 4000

func (h *ringHandler) Handle(ctx context.Context, rec slog.Record) error {
	if rec.Message == "request" && rec.Level < slog.LevelWarn {
		return h.next.Handle(ctx, rec) // one for each page. They would push everything else out
	}
	line := core.ConsoleLine{At: rec.Time.UTC(), Level: strings.ToLower(rec.Level.String()), Text: model.TraceText(rec.Message, 1000), Values: []core.FactRow{}}
	add := func(a slog.Attr) {
		value := a.Value.Resolve().String()
		if a.Key == scannerText {
			// The scanner quotes what a machine has said: a line of a file, for example.
			value = model.WithoutQuotes(value)
		}
		if value = model.TraceText(value, maxValue); model.NamesSecret(a.Key) && value != "" {
			value = model.LeftOut
		}
		line.Values = append(line.Values, core.FactRow{Name: core.Visible(a.Key, 100), Value: value})
	}
	for _, a := range h.attrs {
		add(a)
	}
	var own []slog.Attr
	rec.Attrs(func(a slog.Attr) bool { own = append(own, a); return true })
	for _, a := range named(h.group, own) {
		add(a)
	}
	h.ring.add(line)
	return h.next.Handle(ctx, rec)
}

func (r *Ring) add(l core.ConsoleLine) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	l.N = r.n
	if len(r.lines) >= core.MaxConsoleLines {
		r.lines = append(r.lines[:0], r.lines[1:]...)
	}
	r.lines = append(r.lines, l)
}

// after returns the lines behind a number.
func (r *Ring) after(n int) core.ConsoleLog {
	out := core.ConsoleLog{Lines: []core.ConsoleLine{}}
	if r == nil {
		return out
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out.Last, out.Since, out.Left = r.n, r.since, r.n-len(r.lines)
	for _, l := range r.lines {
		if l.N > n {
			out.Lines = append(out.Lines, l)
		}
	}
	return out
}

func (s *Service) Console(_ context.Context, p core.Principal, after int) (core.ConsoleLog, error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.ConsoleLog{}, err
	}
	return s.opts.Lines.after(after), nil
}
