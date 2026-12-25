package engine

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// lateLine is a line in front of a server that says nothing for a while. It tells
// when a connection was made and when the console ended it.
type lateLine struct {
	addr       string
	delay      atomic.Int64
	made, gone chan time.Time
}

func newLateLine(t *testing.T, to string) *lateLine {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	no(t, err)
	t.Cleanup(func() { ln.Close() })
	l := &lateLine{addr: ln.Addr().String(), made: make(chan time.Time, 20), gone: make(chan time.Time, 20)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.made <- time.Now()
			go func() {
				defer c.Close()
				server, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer server.Close()
				go func() {
					time.Sleep(time.Duration(l.delay.Load()))
					io.Copy(c, server)
				}()
				io.Copy(server, c) // until the console hangs up
				l.gone <- time.Now()
			}()
		}
	}()
	return l
}

// TestCancelBeforeTheLogin: a machine takes the connection and says nothing yet
// when somebody cancels its scan. The connection ends at once. It must not get a
// user name and a key seconds later, when its answer comes.
func TestCancelBeforeTheLogin(t *testing.T) {
	r := newRealBench(t)
	srv := serveSSH(t, hostKey(t))
	srv.change(func() { srv.authorized = publicKey(t, r.key) })
	line := newLateLine(t, srv.addr)
	m := r.ssh("web-01", line.addr, r.key)
	r.approve(m)
	<-line.made
	<-line.gone
	line.delay.Store(int64(time.Second))
	s := r.queue(m)
	<-line.made
	at := time.Now()
	no(t, r.scans.Cancel(bg, operator, s.ID))
	if took := (<-line.gone).Sub(at); took > 900*time.Millisecond {
		t.Errorf("the connection ended %s after the cancel", took)
	}
	r.done(s.ID)
	time.Sleep(time.Until(at.Add(1200 * time.Millisecond)))
	if n := srv.tried(); n != 0 {
		t.Errorf("%d logins after the cancel", n)
	}
	if x := r.read(m); !x.LastScanAt.IsZero() || x.LastError != "" {
		t.Errorf("the machine: %+v", x)
	}
	line.delay.Store(0)
	if x := r.one(m); x.Error != "" {
		t.Errorf("the next scan: %+v", x)
	}
}
