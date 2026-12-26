package collect

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
)

// brokenLine is a line that breaks on our side: it takes nothing more behind some
// bytes that we send, or damages one that comes.
type brokenLine struct {
	net.Conn
	takes, damages int // -1 for never
	mu             sync.Mutex
	sent, got      int
}

func (l *brokenLine) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.sent += len(p)
	over := l.takes >= 0 && l.sent > l.takes
	l.mu.Unlock()
	if over {
		l.Conn.Close()
		return 0, io.ErrClosedPipe
	}
	return l.Conn.Write(p)
}

func (l *brokenLine) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	l.mu.Lock()
	defer l.mu.Unlock()
	if at := l.damages - l.got; at >= 0 && at < n {
		p[at] ^= 0x55
	}
	l.got += n
	return n, err
}

// overBroken puts a broken line in front of a device.
func overBroken(line *brokenLine) func(*OpenOptions) {
	return func(o *OpenOptions) {
		dial := o.Dial
		o.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := dial(ctx, network, address)
			line.Conn = c
			return line, err
		}
	}
}

// TestLineThatBreaksAnywhere: some hundred places, on the way of the answers and
// on that of the questions, and a packet that is damaged. Whoever notices first,
// the side that reads or the one that writes: there is an error, or everything was
// read. A rest of the questions that fail one after the other within microseconds
// does not pass for a machine that has little to say.
func TestLineThatBreaksAnywhere(t *testing.T) {
	const places = 120
	for _, way := range []string{"answers", "questions", "damage"} {
		t.Run(way, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sound := &brokenLine{takes: -1, damages: -1}
				d := debianDevice(40, 8)
				tr := d.open(t, overBroken(sound))
				count := func() int {
					if way == "questions" {
						return sound.sent
					}
					return sound.got
				}
				login := count()
				want, err := Collect(t.Context(), tr, much)
				if err != nil {
					t.Fatal(err)
				}
				all := count() - login
				tr.Close()
				lost := 0
				for i := range places + 2 { // the last ones are behind the end
					at := login + all*i/places
					line, d := &brokenLine{takes: -1, damages: -1}, debianDevice(40, 8)
					switch way {
					case "answers":
						d.cutAt = at
					case "questions":
						line.takes = at
					case "damage":
						line.damages = at
					}
					tr := d.open(t, overBroken(line))
					facts, err := Collect(t.Context(), tr, much)
					switch {
					case errors.Is(err, ErrConnectionLost):
						lost++
					case err != nil:
						t.Errorf("byte %d of %d: %v", at-login, all, err)
					default:
						if facts.Target = want.Target; !reflect.DeepEqual(facts, want) {
							t.Errorf("byte %d of %d: no error, and %d facts are not known in the place of %d: %+v", at-login, all, len(facts.Unknown), len(want.Unknown), facts.Unknown)
						}
					}
					tr.Close()
				}
				if lost < places-5 {
					t.Errorf("only %d of %d lines that broke were noticed", lost, places)
				}
			})
		})
	}
}
