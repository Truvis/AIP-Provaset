package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/scan"
)

func TestHelperStatus(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "status.json")
	if s := helperStatus("", now); s != nil {
		t.Errorf("a console that compose.yaml has not started: %+v", s)
	}
	if s := helperStatus(file, now); s == nil || s.State != core.HelperSilent {
		t.Errorf("no file yet: %+v", s)
	}
	for _, x := range []struct {
		name, text string
		want       core.HelperState
		other      bool
	}{
		{"good", `{"state":"fetching","part":"Packages","written_at":"2027-01-02T11:59:30Z","version":"` + scan.Version() + `"}`, core.HelperFetching, false},
		{"another version", `{"state":"current","written_at":"2027-01-02T11:59:30Z","version":"99.0.0"}`, core.HelperCurrent, true},
		{"old", `{"state":"current","written_at":"2027-01-02T11:00:00Z"}`, core.HelperSilent, false},
		{"no time", `{"state":"current"}`, core.HelperSilent, false},
		{"a state that nobody knows", `{"state":"fine","written_at":"2027-01-02T11:59:30Z"}`, core.HelperSilent, false},
		{"cut off", `{"state":"curr`, core.HelperSilent, false},
		{"too long", `{"state":"current","written_at":"2027-01-02T11:59:30Z","problem":"` + strings.Repeat("x", maxStatus) + `"}`, core.HelperSilent, false},
	} {
		if err := os.WriteFile(file, []byte(x.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if s := helperStatus(file, now); s.State != x.want || s.OtherVersion != x.other {
			t.Errorf("%s: %+v", x.name, s)
		}
	}
	// It comes from lists of others, so it stays one clean line.
	if err := os.WriteFile(file, []byte(`{"state":"failed","written_at":"2027-01-02T11:59:30Z","problem":"a\u001b[31mb`+strings.Repeat("y", 900)+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if s := helperStatus(file, now); strings.ContainsRune(s.Problem, '\x1b') || len([]rune(s.Problem)) > 520 {
		t.Errorf("%q", s.Problem)
	}
}

func TestSourceMark(t *testing.T) {
	dir := t.TempDir()
	c := NewContent(ContentOptions{Source: dir})
	if m := c.sourceMark(); m != "none" {
		t.Errorf("an empty directory: %q", m)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json.sig"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	first := c.sourceMark()
	if err := os.WriteFile(filepath.Join(dir, "index.json.sig"), []byte("ab"), 0o644); err != nil {
		t.Fatal(err)
	}
	if second := c.sourceMark(); first == "none" || first == second {
		t.Errorf("%q and %q", first, second)
	}
	if m := NewContent(ContentOptions{Source: "https://example.com/content"}).sourceMark(); m != "" {
		t.Errorf("an address is not looked at: %q", m)
	}
}

// TestAPersonWaitsForTheConsole: the console looks at a directory by itself when something new is
// there. Somebody who presses "Update now" at that moment gets the new content and no refusal.
func TestAPersonWaitsForTheConsole(t *testing.T) {
	b := newBench(t)
	began, release, n := make(chan struct{}), make(chan struct{}), 0
	b.content.opts.pull = func(context.Context) (*content.Set, error) {
		if n++; n == 1 {
			close(began)
			<-release
		}
		return contentSet(int64(1+n), "CVE-1"), nil
	}
	close(b.content.loaded)
	own, person := make(chan error), make(chan error)
	go func() { own <- b.content.pullOnce(bg, core.System("content")) }()
	<-began
	go func() { _, err := b.content.Pull(bg, operator); person <- err }()
	select {
	case err := <-person:
		t.Fatalf("nobody waited: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	no(t, <-own)
	no(t, <-person)
	if v := b.content.active.Load().version; v != 3 {
		t.Errorf("version %d is in use", v)
	}
}

// TestNewContentInADirectory: nobody waits an hour for what is there already.
func TestNewContentInADirectory(t *testing.T) {
	dir := t.TempDir()
	c := NewContent(ContentOptions{Source: dir})
	sig := filepath.Join(dir, "index.json.sig")
	if err := os.WriteFile(sig, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := sourceWatch
	sourceWatch = 20 * time.Millisecond
	defer func() { sourceWatch = old }()
	if fresh, ok := c.waitFor(bg, 60*time.Millisecond, c.sourceMark()); fresh || !ok {
		t.Error("nothing is new, and it says so")
	}
	seen := c.sourceMark()
	go func() { time.Sleep(50 * time.Millisecond); os.WriteFile(sig, []byte("the second"), 0o644) }()
	if fresh, ok := c.waitFor(bg, time.Minute, seen); !fresh || !ok {
		t.Error("the new content was not seen")
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, ok := c.waitFor(ctx, time.Minute, c.sourceMark()); ok {
		t.Error("it goes on after the end")
	}
}
