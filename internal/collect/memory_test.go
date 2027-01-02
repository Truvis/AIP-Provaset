package collect

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestMemory: within one scan of a machine the same command is sent once. What is about single
// processes, what failed and what has to be the answer of now is asked again, and an answer out
// of memory costs no ration.
func TestMemory(t *testing.T) {
	sent := map[string]int{}
	fail := error(nil)
	ask := func(ctx context.Context, owner Transport, line string) (string, error) {
		argv := strings.Fields(line)
		res, err := through(ctx, owner, argv, 0, func() (*CommandResult, error) {
			if err := Spend(ctx); err != nil {
				return nil, err
			}
			if sent[line]++; fail != nil {
				return nil, fail
			}
			return &CommandResult{Stdout: []byte("one"), ExitCode: 1}, nil
		})
		if err != nil {
			return "", err
		}
		out := string(res.Stdout)
		res.Stdout[0] = 'X' // whoever gets it may write into it
		return out, nil
	}
	a, b := &localTransport{}, &localTransport{}
	ctx := WithMemory(t.Context())
	for line, want := range map[string]int{
		"stat -L -- /usr/sbin/nginx":                 1,
		"head -c 9 -- /proc/self/status":             1,
		"head -c 9 -- /proc/stat":                    1,
		"head -c 9 -- /proc/sys/kernel/ostype":       1,
		"ss -H -lntup":                               1,
		"head -c 9 -- /etc/passwd /proc/1/cmdline":   3,
		"find -H /proc -mindepth 2 -name exe":        3,
		"sh-like /proc/[0-9]*/maps":                  3,
		"find -H /procedures -mindepth 2 -name conf": 1,
	} {
		for range 3 {
			if got, err := ask(ctx, a, line); got != "one" || err != nil {
				t.Errorf("%s: %q %v", line, got, err)
			}
		}
		if sent[line] != want {
			t.Errorf("%s was sent %d times, want %d", line, sent[line], want)
		}
	}
	const line = "stat -L -- /etc/motd"
	n := func(want int, why string) {
		t.Helper()
		if sent[line] != want {
			t.Errorf("%s: sent %d times, want %d", why, sent[line], want)
		}
	}
	fail = errors.New("too slow")
	ask(ctx, a, line)
	fail = nil
	ask(ctx, a, line)
	ask(ctx, a, line)
	n(2, "an error is no answer")
	ask(Fresh(ctx), a, line)
	n(3, "the answer of now")
	ask(ctx, b, line)
	n(4, "another machine")
	ask(WithMemory(t.Context()), a, line)
	n(5, "another scan")
	ask(t.Context(), a, line)
	ask(t.Context(), a, line)
	n(7, "nobody wanted a memory")

	r := NewRation(1, now().Add(1<<40))
	rationed := WithRation(ctx, r)
	for range 5 {
		if _, err := ask(rationed, a, line); err != nil || r.Empty() {
			t.Fatalf("an answer that is there costs something: %v", err)
		}
	}
	n(7, "a part on a ration")
}
