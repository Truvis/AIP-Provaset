package collect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// running counts the processes of this machine with a command line.
func running(t *testing.T, line string) (n int) {
	t.Helper()
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		t.Skip("no /proc")
	}
	for _, d := range dirs {
		if text, err := os.ReadFile("/proc/" + d.Name() + "/cmdline"); err == nil && strings.TrimSpace(strings.ReplaceAll(string(text), "\x00", " ")) == line {
			n++
		}
	}
	return n
}

// OpenSSH ends no command of root when somebody asks for it, so the command has to end itself.
func TestACommandOfRootEndsItself(t *testing.T) {
	tr, srv := connectTest(t)
	srv.asRoot = true
	const line = "sleep 47.1101"
	for range maxSlow {
		if _, err := tr.Run(bg, strings.Fields(line), time.Second); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%v", err)
		}
	}
	if n := running(t, line); n > 0 {
		t.Errorf("%d commands still run", n)
	}
	before := len(srv.commands())
	_, err := tr.Run(bg, []string{"true"}, time.Second)
	if !errors.Is(err, errTooSlow) || len(srv.commands()) != before || !strings.Contains(why(err), "nothing more was asked") {
		t.Errorf("after %d slow commands: %v", maxSlow, err)
	}
}

func TestATargetWithoutTimeout(t *testing.T) {
	for name, first := range map[string]struct {
		res *CommandResult
		err error
	}{
		"not there":                 {nil, ErrCommandNotFound},
		"an old version of BusyBox": {nil, ErrCommandNotFound}, // it takes "15" for the command
		"another form":              {&CommandResult{ExitCode: 1}, nil},
	} {
		var l timeLimit
		var sent []string
		send := func(_ context.Context, prefix, argv []string, d time.Duration, _ int64) (*CommandResult, error) {
			sent = append(sent, strings.Join(slices.Concat(prefix, argv), " ")+" "+d.String())
			if len(sent) == 1 {
				return first.res, first.err
			}
			return &CommandResult{ExitCode: killedExit}, nil // a command can end like this by itself
		}
		for range 2 {
			if res, err := l.run(bg, []string{"stat", "/"}, 15*time.Second, 0, send); err != nil || res.ExitCode != killedExit {
				t.Errorf("%s: %+v, %v", name, res, err)
			}
		}
		if want := []string{"timeout -s KILL 15 true 18s", "stat / 15s", "stat / 15s"}; !slices.Equal(sent, want) {
			t.Errorf("%s: %q", name, sent)
		}
	}
}

// Behind the third slow command every directory fails for the same reason. It is said
// once, and it holds back "not affected" for all programs.
func TestASlowTargetIsSaidOnce(t *testing.T) {
	p := &programs{kind: model.PartProgram}
	for _, dir := range []string{"/opt", "/srv", "/usr/local"} {
		p.refused("confluence-data-center", dir, fmt.Errorf("find: %w", errTooSlow))
	}
	if len(p.unknown) != 1 || p.unknown[0].Path != model.UnknownParts(model.PartProgram, "") || !strings.Contains(p.unknown[0].Reason, "took too long") {
		t.Fatalf("%+v", p.unknown)
	}
}
