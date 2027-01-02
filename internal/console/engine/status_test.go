package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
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
