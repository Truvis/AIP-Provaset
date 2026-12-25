package collect

import (
	"context"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"provaset/internal/model"
)

// systemdOracle is what a running systemd has started for some units: the
// arguments and the variables that a program got.
type systemdOracle struct {
	Version     int
	Environment string
	Show        string
	Cases       []struct {
		Unit, Program string
		Files         map[string]string
		Runs          []struct {
			Args []string
			Env  map[string]string
		}
	}
}

// The units, drop-ins and environment files are read as systemd reads them.
// What the engine does not follow is unknown and never something else.
func TestSystemdOracle(t *testing.T) {
	files, _ := filepath.Glob("testdata/oracle/systemd-*.json")
	if len(files) == 0 {
		t.Fatal("no recorded answers")
	}
	for _, file := range files {
		name := filepath.Base(file)
		t.Run(strings.TrimSuffix(name, ".json"), func(t *testing.T) {
			var oracle systemdOracle
			readOracle(t, name, &oracle)
			tree := map[string]string{"/usr/lib/systemd/systemd": "x", "/lib": "-> usr/lib", "/run/systemd/system/": ""}
			for _, c := range oracle.Cases {
				for p, text := range c.Files {
					tree[p] = text
				}
				tree[c.Program] = "#!/bin/sh\n"
			}
			cmds := booted("")
			cmds["systemctl --no-pager show --property=UnitPath,Version"] = fakeCmd{stdout: "Version=" + strconv.Itoa(oracle.Version) + "\nUnitPath=" + strings.Join(systemdPath, " ") + "\n"}
			cmds["systemctl --no-pager show-environment"] = fakeCmd{stdout: oracle.Environment}
			cmds[systemctlShow] = fakeCmd{stdout: oracle.Show}
			c := &collector{t: liveTree(t, writeTree(t, tree), cmds), live: true, facts: &model.Facts{}}
			s, err := c.loadSystemd(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			unknown, compared := 0, 0
			for n, want := range oracle.Cases {
				u := s.units[want.Unit]
				if u == nil {
					t.Errorf("case %d: no unit", n)
					continue
				}
				text := want.Files["/etc/systemd/system/"+want.Unit]
				var got []sdCommand
				unsure := false
				for _, cmd := range s.commands(u) {
					if cmd.why != "" || cmd.envWhy != "" {
						unsure = true
					}
					got = append(got, cmd)
				}
				if why := s.compare(u, got); why != "" && !unsure && len(want.Runs) > 0 {
					t.Errorf("case %d: %s\n%s", n, why, text)
				}
				if unsure {
					unknown++
					t.Logf("case %d is unknown: %q %v", n, text, want.Files)
					continue
				}
				if len(want.Runs) == 0 {
					continue // systemd refuses the unit, so nothing starts
				}
				compared++
				if len(got) > len(want.Runs) && !strings.HasPrefix(got[len(want.Runs)].argv[0], "/") {
					got = got[:len(want.Runs)] // there is no such program, so systemd stops here
				}
				if len(got) != len(want.Runs) {
					t.Errorf("case %d: %d commands, systemd starts %d\n%s", n, len(got), len(want.Runs), text)
					continue
				}
				for i, run := range want.Runs {
					args := got[i].argv[1:]
					if len(args) != len(run.Args) || len(args) > 0 && !reflect.DeepEqual(args, run.Args) {
						t.Errorf("case %d: the arguments %q, systemd gives %q\n%s%v", n, args, run.Args, text, want.Files)
					}
					for _, name := range []string{"A", "B", "SP", "Q", "GLOBAL", "Z"} {
						a, set := got[i].env[name]
						b, wants := run.Env[name]
						if a != b || set != wants {
							t.Errorf("case %d: %s=%q (%v), systemd gives %q (%v)\n%s%v", n, name, a, set, b, wants, text, want.Files)
						}
					}
				}
			}
			if compared < 200 || unknown > 12 {
				t.Errorf("%d compared, %d unknown", compared, unknown)
			}
		})
	}
}
