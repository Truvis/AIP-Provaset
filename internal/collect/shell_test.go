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
	files := map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/sh\n", "/p/x": "#!/bin/sh\n", "/p/lib": oracle.Lib, "/bin/cat": "x", "/bin/sh": "x", "/etc/hosts": "", "/etc/hostname": "", "/etc/host.conf": ""}
	known, unsure := 0, 0
	for n, c := range oracle.Cases {
		commands, unknown, err := shellRuns(t, "/s/"+strconv.Itoa(n)+".sh", c.Script, files)
		if err != nil {
			unsure++
			t.Logf("case %d cannot be read: %v\n%s", n, err, c.Script)
			continue
		}
		text := func(args []string, env map[string]string) string {
			if len(args) == 1 && args[0] == "" {
				args = nil // the recording does not tell no argument from an empty one
			}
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

// Each script was run by bash 5.2 with a program /p/x that writes down its
// arguments, and those of the last group by dash 0.5.12 as well.
func TestShellOfScripts(t *testing.T) {
	files := map[string]string{"/p/x": "#!/bin/sh\n", "/bin/sh": "x", "/bin/cat": "x", "/opt/w/web": "-> /p/x", "/opt/cmd": "/p/x -c /srv/bad\n",
		"/etc/web.d/a": "ARGS='-c /srv/a'\n", "/etc/web.d/b": "ARGS=\"$ARGS -c /srv/b\"\n", "/srv/one.conf": "x", "/srv/two.conf": "x", "/usr/bin/x9": "x"}
	for _, c := range []struct{ script, want string }{
		{"A=(/p/x -c \"/srv/a b\")\n\"${A[@]}\"", "/p/x|-c|/srv/a b"},
		{"ARGS=(-c /srv/bad)\nARGS+=(-q)\nexec /p/x \"${ARGS[@]}\"", "/p/x|-c|/srv/bad|-q"},
		{"A=(a \"b c\")\n/p/x ${A[*]}", "/p/x|a|b|c"},
		{"A=()\n/p/x \"${A[@]}\" y", "/p/x|y"},
		{"O=\"-c /srv/a\"\nO+=\" -c /srv/bad\"\n/p/x $O", "/p/x|-c|/srv/a|-c|/srv/bad"},
		{"X=9/p/x\n${X:1} -c /srv/bad", "/p/x|-c|/srv/bad"},
		{"X=9/p/x9\n${X:1:4} a", "/p/x|a"},
		{"shopt -s expand_aliases\nalias w='/p/x -c'\nw /srv/bad", "/p/x|-c|/srv/bad"},
		{"set --\n/p/x \"$@\" y", "/p/x|y"},
		{"set -- a b\nalias x=ls\n/p/x \"$@\"", "/p/x|a|b"},

		{"for f in /etc/web.d/*; do . $f; done\n/p/x $ARGS", "/p/x|-c|/srv/a|-c|/srv/b"},
		{"for f in /srv/*.conf; do /p/x -c $f; done", "/p/x|-c|/srv/one.conf / /p/x|-c|/srv/two.conf"},
		{"/p/x /srv/o*.conf \"/srv/*\"", "/p/x|/srv/one.conf|/srv/*"},
		{"/p/x /srv/*.none", "/p/x|/srv/*.none"},
		{"$(cat /opt/cmd)", "/p/x|-c|/srv/bad"},
		{"trap '/p/x -c /srv/bad' EXIT\nexit 0", "/p/x|-c|/srv/bad"},
		{"trap - INT; trap '' HUP; /p/x a", "/p/x|a"},
		{"echo '/p/x -c /srv/bad' | sh", "/p/x|-c|/srv/bad"},
		{"printf '%s\\n' '/p/x a' | sh -s", "/p/x|a"},
		{"sh <<EOF\n/p/x -c /srv/bad\nEOF\n/p/x b", "/p/x|-c|/srv/bad / /p/x|b"},
		{"cat <<'EOF' | sh\n/p/x a\nEOF", "/p/x|a"},
		{"PATH=/opt/w:$PATH\nweb -c /srv/bad", "/opt/w/web|-c|/srv/bad"},
		{"export PATH=$PATH:/opt/w\nweb a", "/opt/w/web|a"},
		{"cat <<EOF\n/p/x no\nEOF\n/p/x yes", "/p/x|yes"},
	} {
		commands, unknown, err := shellRuns(t, "/s.sh", c.script, files)
		var got []string
		for _, cmd := range commands {
			var words []string
			for _, w := range cmd.words {
				words = append(words, w.text)
			}
			if words[0] != "cat" && words[0] != "shopt" {
				got = append(got, strings.Join(words, "|"))
			}
		}
		if text := strings.Join(got, " / "); text != c.want || unknown || err != nil {
			t.Errorf("%q: %q, unknown %v, %v, want %q", c.script, text, unknown, err, c.want)
		}
	}
	// What cannot be known leaves a program without a name, never nothing.
	for _, script := range []string{"date | sh", "x=$(date); sh <<EOF\n$x\nEOF", "trap \"$x\" EXIT; trap $(date) EXIT", "A[0]=/p/x\n\"${A[0]}\" a", "A=([1]=/p/x)\n${A[1]}", "$(command -v gone) a", "for f in /run/x/*; do $f; done"} {
		commands, _, err := shellRuns(t, "/s.sh", script, files)
		if err == nil && !slices.ContainsFunc(commands, func(c shCommand) bool { return !c.words[0].known }) {
			t.Errorf("%q: %v", script, commands)
		}
	}
}
