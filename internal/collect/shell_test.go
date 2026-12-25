package collect

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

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
