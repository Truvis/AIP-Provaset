package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// A connection that ends in the middle of a scan must not look like a machine
// that has little to say. Every collector turns a command that fails into a fact
// that is not known, and a scan of nothing but such facts would count as good. So
// the transport remembers that it is lost, refuses every further command at once,
// and Collect returns an error in the place of the facts.

var (
	// ErrConnectionLost: the connection to the machine ended before everything was
	// read. What was read until then does not count.
	ErrConnectionLost = errors.New("the connection to the machine was lost while it was being read")
	// ErrNoLongerAnswers is an ErrConnectionLost: the connection holds, and the
	// machine says nothing any more. The scanner has closed it.
	ErrNoLongerAnswers = fmt.Errorf("%w: it no longer answers", ErrConnectionLost)
)

const (
	// maxLate is how many questions in a row may get no answer at all in their time. A
	// command that the target has ended because it took too long is an answer (timelimit.go).
	maxLate = 2
	// lostWait is how long a command that ended in an odd way waits for the news
	// that the connection has ended too. Both come within microseconds, and a
	// server that ends every command like this must not cost a second for each.
	lostWait = 200 * time.Millisecond
)

// watched is the TCP connection below SSH. It knows of its end before the library
// passes it on. The library closes all channels first, and a command whose exit
// code had arrived already then looks complete, although a part of its answer is
// missing: servers send the code before the last bytes.
type watched struct {
	net.Conn
	once  sync.Once
	ended chan struct{}
}

func (w *watched) end() { w.once.Do(func() { close(w.ended) }) }

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if err != nil {
		w.end()
	}
	return n, err
}

// Write knows it too: a line that took a packet not or not as a whole takes no other
// one, and it can say so before the side that reads has looked.
func (w *watched) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	if err != nil {
		w.end()
	}
	return n, err
}

func (w *watched) Close() error {
	w.end()
	return w.Conn.Close()
}

// Lost returns why no further command can work, and nil while the connection
// holds. The error is an ErrConnectionLost.
func (s *sshTransport) Lost() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lost == nil {
		select {
		case <-s.line.ended:
			s.lost = fmt.Errorf("%w: it ended", ErrConnectionLost)
		default:
		}
	}
	return s.lost
}

// silent gives a machine up that no longer answers.
func (s *sshTransport) silent() {
	s.mu.Lock()
	if s.lost == nil {
		s.lost = ErrNoLongerAnswers
	}
	s.mu.Unlock()
	s.Close()
}

// settle looks at how a command came to its end, and returns the error that it has
// after all. A good answer over a connection that is gone may be cut off, and an
// error is that of the connection and not of the command.
func (s *sshTransport) settle(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return err // the caller gave up, which says nothing about the machine
	}
	late := errors.Is(err, context.DeadlineExceeded)
	s.mu.Lock()
	if late {
		s.late++
	} else {
		s.late = 0
	}
	tooLate := s.late >= maxLate
	s.mu.Unlock()
	switch {
	case tooLate:
		s.silent()
	case !late && unclear(err):
		select {
		case <-s.line.ended:
		case <-time.After(lostWait): // only this command went wrong
		case <-ctx.Done():
		}
	}
	if lost := s.Lost(); lost != nil && !late {
		return fmt.Errorf("ssh %s: %w", s.id, lost)
	}
	return err
}

// lineError is an error that can come from the end of the connection as well as
// from the end of one command. The library has no type for most of them: a packet
// that is damaged, a message of the server that it hangs up, a line that takes
// nothing any more.
type lineError struct{ error }

func (e lineError) Unwrap() error { return e.error }

// ofLine marks an error of the library, unless it is a plain no of the server to
// one command. A no that is not known as one costs lostWait and nothing else.
func ofLine(err error) error {
	var refused *ssh.OpenChannelError
	text := err.Error()
	if errors.As(err, &refused) || strings.HasPrefix(text, "ssh: command ") && strings.HasSuffix(text, " failed") {
		return err
	}
	return lineError{err}
}

func unclear(err error) bool { return errors.As(err, new(lineError)) }

// Lost returns an ErrConnectionLost when the connection of a transport has ended by itself,
// for a look that needs no answer. A target that was too slow for a few questions of such a
// look (ErrNoLongerAnswers) has told everything else, and that counts.
func Lost(t Transport) error {
	if x, ok := t.(interface{ Lost() error }); ok {
		if err := x.Lost(); !errors.Is(err, ErrNoLongerAnswers) {
			return err
		}
	}
	return nil
}

// lost returns why the target can answer nothing any more, nil when it can or when
// its transport does not know. The end of ctx closes connections too, so it comes
// first.
func (c *collector) lost(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t, ok := c.t.(interface{ Lost() error }); ok {
		return t.Lost()
	}
	return nil
}
