package collect

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// counted is a target that counts its commands and the bytes that they print.
type counted struct {
	Transport
	remoteFS
	list  []string
	bytes int
}

func (c *counted) Run(ctx context.Context, argv []string, d time.Duration) (*CommandResult, error) {
	return c.note(argv)(c.Transport.Run(ctx, argv, d))
}

func (c *counted) Stat(ctx context.Context, p string) (FileInfo, error) {
	return c.remoteFS.Stat(ctx, p)
}
func (c *counted) ReadFile(ctx context.Context, p string, n int64) ([]byte, error) {
	return c.remoteFS.ReadFile(ctx, p, n)
}
func (c *counted) ReadDir(ctx context.Context, p string) ([]DirEntry, error) {
	return c.remoteFS.ReadDir(ctx, p)
}
func (c *counted) ReadLink(ctx context.Context, p string) (string, error) {
	return c.remoteFS.ReadLink(ctx, p)
}

func (c *counted) note(argv []string) func(*CommandResult, error) (*CommandResult, error) {
	return func(res *CommandResult, err error) (*CommandResult, error) {
		line := strings.Join(argv, " ")
		c.list = append(c.list, line)
		if res != nil {
			c.bytes += len(res.Stdout) + len(res.Stderr)
		}
		return res, err
	}
}

// countOf puts a counter around a target that is reached by commands.
func countOf(t *testing.T, tr Transport) *counted {
	c := &counted{Transport: tr}
	var inner remoteFS
	switch tr := tr.(type) {
	case *dockerTransport:
		inner = tr.remoteFS
	case *sshTransport:
		inner = tr.remoteFS
	default:
		t.Fatalf("no commands are run on %s", tr.Kind())
	}
	c.remoteFS = remoteFS{run: func(ctx context.Context, argv []string, d time.Duration, most int64) (*CommandResult, error) {
		return c.note(argv)(inner.run(ctx, argv, d, most))
	}}
	return c
}

// TestProgramsOnTarget looks at a real target and prints what it found, with the number of
// commands and bytes. It is for the lab: PROVASET_PROGRAMS_TARGET=docker:<container>.
func TestProgramsOnTarget(t *testing.T) {
	target := os.Getenv("PROVASET_PROGRAMS_TARGET")
	if target == "" {
		t.Skip("PROVASET_PROGRAMS_TARGET names no target")
	}
	tr, err := Open(target, OpenOptions{SSHInsecureHostKey: true, SSHKeyFile: os.Getenv("PROVASET_PROGRAMS_KEY"), Warn: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	c := countOf(t, tr)
	facts, err := Collect(t.Context(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("before: %d commands, %d bytes", len(c.list), c.bytes)
	c.list, c.bytes = nil, 0
	begin := time.Now()
	parts, unknown, err := readPrograms(t.Context(), c, facts, func(string) bool { return true })
	t.Logf("programs: %d commands, %d bytes, %s, error %v", len(c.list), c.bytes, time.Since(begin).Round(time.Millisecond), err)
	for _, l := range c.list {
		t.Log("  $ ", l[:min(170, len(l))])
	}
	for _, p := range parts {
		t.Logf("  %+v", p)
	}
	for _, u := range unknown {
		t.Logf("  unknown %s: %s", u.Path, u.Reason)
	}
}
