package safetest

import (
	"errors"
	"io"
	"net"
	"time"
)

// Errors of a question. ErrNoAnswer wraps the cause.
var (
	// ErrNoAnswer: the service did not say anything that can be used.
	ErrNoAnswer = errors.New("no usable answer")
	// ErrTooMuch: a question wanted to send more than MaxSent. It is a mistake of
	// this package, and nothing beyond the limit was sent.
	ErrTooMuch = errors.New("a question wanted to send more than its limit")
)

// wire is the one connection of a question. It ends reading and writing at their
// limits and has one deadline that nothing can move.
type wire struct {
	net.Conn
	sent, read int
}

func newWire(c net.Conn, now time.Time) (*wire, error) {
	if err := c.SetDeadline(now.Add(Patience)); err != nil {
		return nil, err
	}
	return &wire{Conn: c}, nil
}

func (w *wire) Write(p []byte) (int, error) {
	if w.sent+len(p) > MaxSent {
		return 0, ErrTooMuch
	}
	n, err := w.Conn.Write(p)
	w.sent += n
	return n, err
}

func (w *wire) Read(p []byte) (int, error) {
	left := MaxRead - w.read
	if left <= 0 {
		return 0, io.EOF
	}
	if len(p) > left {
		p = p[:left]
	}
	n, err := w.Conn.Read(p)
	w.read += n
	return n, err
}

// The deadline of a wire is set once. The HTTP client of the library would move it.
func (w *wire) SetDeadline(time.Time) error      { return nil }
func (w *wire) SetReadDeadline(time.Time) error  { return nil }
func (w *wire) SetWriteDeadline(time.Time) error { return nil }
