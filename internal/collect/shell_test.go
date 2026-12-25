package collect

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// shellRuns reads a script and returns the programs that it starts, and whether
// something about one of them is not known.
func shellRuns(t *testing.T, name, script string, files map[string]string) (runs []shCommand, unknown bool, err error) {
	t.Helper()
	root := writeTree(t, files)
	if err := os.Chmod(root+"/p/x", 0o755); err != nil {
		t.Fatal(err)
	}
	c := &collector{t: openTree(t, root), facts: &model.Facts{}}
	sh := c.newShell(context.Background(), name)
	if _, err := sh.text(script, newWorld(nil)); err != nil {
		return nil, true, err
	}
	for _, cmd := range sh.commands {
		for _, w := range cmd.words {
			unknown = unknown || !w.known
		}
		for name, v := range cmd.env {
			unknown = unknown || !v.known && (name == "A" || name == "B")
		}
	}
	return sh.commands, unknown || sh.conditions > 0, nil
}

// What a script starts is compared with dash and BusyBox, which have run it.
// The engine reads each script without running anything: it has to find every
// command that the shell started, or say that something is not known.
func TestShellOracle(t *testing.T) {
	type run struct {
		Args []string
		Env  map[string]string
	}
	var oracle struct {
		Lib   string
		Cases []struct {
			Script  string
			Runs    []run
			Busybox []run
		}
	}
	readOracle(t, "shell.json", &oracle)
	files := map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/sh\n", "/p/x": "#!/bin/sh\n", "/p/lib": oracle.Lib, "/bin/cat": "x", "/bin/sh": "x", "/etc/hosts": "", "/etc/hostname": ""}
	known, unsure := 0, 0
	for n, c := range oracle.Cases {
		commands, unknown, err := shellRuns(t, "/s/"+strconv.Itoa(n)+".sh", c.Script, files)
		if err != nil {
			unsure++
			t.Logf("case %d cannot be read: %v\n%s", n, err, c.Script)
			continue
		}
		text := func(args []string, env map[string]string) string {
			return fmt.Sprintf("%q A=%q B=%q", args, env["A"], env["B"])
		}
		var got []string
		for _, cmd := range commands {
			if len(cmd.words) == 0 || cmd.words[0].text != "/p/x" && cmd.words[0].known {
				continue
			}
			var args []string
			for _, w := range cmd.words[1:] {
				args = append(args, w.text)
			}
			env := map[string]string{}
			for name, v := range cmd.env {
				env[name] = v.text
			}
			got = append(got, text(args, env))
		}
		if strings.Contains(c.Script, "nohup") {
			continue // commands that start others are followed by places.go
		}
		if unknown {
			unsure++
			t.Logf("case %d has something that is not known\n%s", n, c.Script)
			// The command must be there, whatever is known of it.
			if len(c.Runs) > 0 && len(commands) == 0 {
				t.Errorf("case %d: no command, the shell starts %d\n%s", n, len(c.Runs), c.Script)
			}
			continue
		}
		known++
		var want []string
		for _, r := range c.Runs {
			if w := text(r.Args, r.Env); !slices.Contains(want, w) {
				want = append(want, w)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("case %d: the engine finds\n%s\nthe shell starts\n%s\n%s", n, strings.Join(got, "\n"), strings.Join(want, "\n"), c.Script)
		}
	}
	if known < 95 {
		t.Errorf("%d of %d scripts are known, %d are not", known, len(oracle.Cases), unsure)
	}
}

// A script that would keep the engine busy ends with an error, and what it
// starts is then not understood.
func TestShellLimits(t *testing.T) {
	const depth = 60
	many := func(n int, part func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(part(i))
		}
		return b.String()
	}
	for name, text := range map[string]string{
		"defaults inside defaults": "/p/x " + strings.Repeat("${a:-", depth) + "x" + strings.Repeat("}", depth),
		"commands inside defaults": "/p/x " + strings.Repeat("${a:-$(", depth) + "echo x" + strings.Repeat(")}", depth),
		"commands in commands":     "/p/x " + strings.Repeat("$(echo ", depth) + "x" + strings.Repeat(")", depth),
		"brackets":                 strings.Repeat("(", 4000),
		"many conditions":          many(depth, func(i int) string { return fmt.Sprintf("if x; then a%d=1; fi; ", i) }) + "/p/x",
		"functions that double":    many(depth, func(i int) string { return fmt.Sprintf("f%d() { f%d; f%d; }; ", i, i+1, i+1) }) + "f0",
		"a function in itself":     "f() { f; f; }; f",
		"a value that grows":       "a=xxxxxxxx; " + strings.Repeat("a=$a$a; ", depth) + "/p/x $a",
		"loops in loops":           strings.Repeat("for i in 1 2 3 4 5 6 7 8 9; do ", 20) + "/p/x $i; " + strings.Repeat("done; ", 20),
	} {
		start := time.Now()
		c := &collector{t: openTree(t, t.TempDir()), facts: &model.Facts{}}
		sh := c.newShell(context.Background(), "/s")
		_, err := sh.text(text, newWorld(nil))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %s", name, d)
		}
		if err == nil && !slices.ContainsFunc(sh.commands, func(c shCommand) bool { return c.words[0].text == "/p/x" }) {
			t.Errorf("%s: no error, and the command is not found", name)
		}
	}
}
