package core

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

var storageAlarm = Stop{Since: time.Date(2026, 12, 25, 14, 2, 30, 0, time.UTC), By: Actor{Kind: KindUser, ID: "x", Name: "j.hale"}, Reason: "storage alarm."}

func TestStopSentence(t *testing.T) {
	at := func(d time.Duration) time.Time { return storageAlarm.Since.Add(d) }
	for name, x := range map[string]struct {
		stop Stop
		now  time.Time
		want string
	}{
		"today":          {storageAlarm, at(time.Hour), "Everything is stopped since 14:02 UTC by j.hale: storage alarm"},
		"after midnight": {storageAlarm, at(11 * time.Hour), "Everything is stopped since yesterday, 14:02 UTC by j.hale: storage alarm"},
		"forgotten":      {storageAlarm, at(80 * time.Hour), "Everything is stopped since 3 days (25 December, 14:02 UTC) by j.hale: storage alarm"},
		"in an error":    {storageAlarm, time.Time{}, "Everything is stopped since 25 December 2026, 14:02 UTC by j.hale: storage alarm"},
		"not readable":   {Stop{}, at(0), "Everything is stopped"},
		"hostile":        {Stop{Reason: "a\u202eb\nc"}, at(0), "Everything is stopped: a[U+202E]b c"},
	} {
		if got := x.stop.Sentence(x.now); got != x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
	if e := AsError(storageAlarm.Err()); e.Code != CodeConflict || !strings.HasPrefix(e.Message, "Everything is stopped since 25 December 2026") || !errors.Is(e, ErrStopped) {
		t.Errorf("the error: %+v", e)
	}
}

// TestGateOfTheDialer: a stop ends the connections that are open and those that
// are being made, and nothing gets a new one until it is lifted. The dialer for
// mail and webhooks goes on.
func TestGateOfTheDialer(t *testing.T) {
	f := &fakeNet{answers: [][]string{{"10.0.0.5"}}}
	d, notices := f.dialer(NetworkPolicy{Allowed: private}), f.dialer(NetworkPolicy{Allowed: private})
	began := make(chan struct{}, 1)
	quick := func(context.Context, string, string) (net.Conn, error) {
		c, other := net.Pipe()
		t.Cleanup(func() { other.Close() })
		go io.Copy(io.Discard, other)
		return c, nil
	}
	d.dial, notices.dial = quick, quick
	ctx := context.Background()
	dial := func(d *CheckedDialer) (net.Conn, error) { return d.DialContext(ctx, "tcp", "web-01:22") }

	one, err := dial(d)
	if err != nil {
		t.Fatal(err)
	}
	two, err := dial(d)
	if err != nil || d.Gate().Open() != 2 {
		t.Fatalf("%v, %d are open", err, d.Gate().Open())
	}
	if two.Close(); d.Gate().Open() != 1 {
		t.Errorf("a connection that was closed is still on the list: %d", d.Gate().Open())
	}
	two.Close() // twice is no fault

	work, done := d.Gate().Hold(ctx)
	defer done()
	child, end := context.WithTimeout(work, time.Hour)
	defer end()
	d.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		began <- struct{}{}
		<-ctx.Done() // a machine that does not answer
		return nil, ctx.Err()
	}
	half := make(chan error, 1)
	go func() { _, err := dial(d); half <- err }()
	<-began
	d.Gate().Close(storageAlarm)
	if !errors.Is(StoppedBy(child), ErrStopped) || work.Err() == nil {
		t.Error("the work goes on after Close has returned")
	}
	select {
	case err := <-half:
		if !errors.Is(err, ErrStopped) || !errors.Is(err, ErrConflict) {
			t.Errorf("a connection that was being made: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a connection that was being made goes on")
	}
	if _, err := one.Write([]byte("x")); err != nil {
		t.Errorf("a connection has no time to end in order: %v", err)
	}
	d.Gate().CloseOpen()
	if _, err := one.Write([]byte("x")); err == nil || d.Gate().Open() != 0 {
		t.Errorf("after the end a connection is open: %v, %d on the list", err, d.Gate().Open())
	}

	// A connection that the system has made in the same moment is closed.
	d.dial = quick
	if _, err := dial(d); !errors.Is(err, ErrStopped) || !strings.Contains(AsError(err).Message, "by j.hale: storage alarm.") {
		t.Errorf("a new connection: %v", err)
	}
	late, other := net.Pipe()
	defer other.Close()
	if _, err := d.Gate().keep(late); !errors.Is(err, ErrStopped) {
		t.Errorf("a connection that came too late is kept: %v", err)
	}
	if _, err := late.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("a connection that came too late is open: %v", err)
	}
	if c, err := dial(notices); err != nil {
		t.Errorf("the dialer for notices is stopped too: %v", err)
	} else {
		c.Close()
	}

	d.Gate().Lift()
	if !errors.Is(StoppedBy(child), ErrStopped) {
		t.Error("what was cut off looks like something else after the end of the stop")
	}
	c, err := dial(d)
	if err != nil {
		t.Fatalf("after the end of the stop: %v", err)
	}
	c.Close()
	again, over := d.Gate().Hold(ctx)
	if over(); StoppedBy(again) != nil || again.Err() == nil {
		t.Error("work that is done was stopped")
	}
	if n := len(d.Gate().work); n != 0 {
		t.Errorf("%d pieces of work are left on the list", n)
	}
}

// TestNoGate: parts without a gate are never stopped.
func TestNoGate(t *testing.T) {
	var g *Gate
	ctx, done := g.Hold(context.Background())
	if g.Stopped() != nil || g.Err() != nil || g.Open() != 0 || ctx.Err() != nil {
		t.Error("no gate is closed")
	}
	if done(); ctx.Err() == nil {
		t.Error("the end of the work is not the end of its context")
	}
}
