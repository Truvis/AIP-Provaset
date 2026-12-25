package collect

import (
	"reflect"
	"strings"
	"testing"
)

func launchCollector(t *testing.T, files map[string]string) *collector {
	t.Helper()
	return &collector{t: openTree(t, writeTree(t, files))}
}

var testProgram = program{names: []string{"demod"}, units: []string{"demod.service"}, env: "DEMO_"}

const (
	libUnit = "/lib/systemd/system/demod.service"
	etcUnit = "/etc/systemd/system/demod.service"
)

// The rules are those of systemd.service(5) and systemd.exec(5).
func TestUnitLaunches(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		argv  string // words joined by "|", "" for no launch
		env   map[string]string
	}{
		{"plain", map[string]string{libUnit: "[Unit]\nExecStart=/no\n[Service]\nExecStart=/usr/sbin/demod -a 'b c' \"d\\\"e\"\n"},
			`/usr/sbin/demod|-a|b c|d"e`, nil},
		{"prefixes and lines", map[string]string{libUnit: "[Service]\n; no\nExecStart=-@/usr/sbin/demod a \\\n  # inside\n  b\\\n\n"},
			"/usr/sbin/demod|a|b", nil},
		{"etc hides lib", map[string]string{libUnit: "[Service]\nExecStart=/usr/sbin/demod lib\n", etcUnit: "[Service]\nExecStart=/usr/sbin/demod etc\n"},
			"/usr/sbin/demod|etc", nil},
		{"drop-in replaces", map[string]string{
			libUnit:               "[Service]\nExecStart=/usr/sbin/demod lib\n",
			etcUnit + ".d/b.conf": "[Service]\nExecStart=\nExecStart=/usr/sbin/demod b\n",
			"/usr/lib/systemd/system/demod.service.d/a.conf": "[Service]\nExecStart=\nExecStart=/usr/sbin/demod a\n",
			etcUnit + ".d/ignored":                           "[Service]\nExecStart=\n",
		}, "/usr/sbin/demod|b", nil},
		{"drop-in of the same name", map[string]string{
			libUnit:               "[Service]\nExecStart=/usr/sbin/demod $A\n",
			etcUnit + ".d/x.conf": "[Service]\nEnvironment=A=etc\n",
			libUnit + ".d/x.conf": "[Service]\nEnvironment=A=lib\n",
		}, "/usr/sbin/demod|etc", nil},
		{"drop-in for all services", map[string]string{
			libUnit:                                "[Service]\nExecStart=/usr/sbin/demod ${A}\n",
			"/etc/systemd/system/service.d/x.conf": "[Service]\nEnvironment=A=all\n",
		}, "/usr/sbin/demod|all", nil},
		{"environment", map[string]string{
			libUnit: "[Service]\nEnvironment=DEMO_A=1 \"DEMO_B=x y\" OTHER=z\nEnvironmentFile=-/etc/default/demod\n" +
				"EnvironmentFile=-/etc/default/nosuch\nExecStart=/usr/sbin/demod $OPTS ${OPTS} $NONE x$OPTS $$HOME\n",
			"/etc/default/demod": "# c\nOPTS=\"-a -b\"\nDEMO_A=2\nexport DEMO_C='q'\nDEMO_D=a b\n",
		}, "/usr/sbin/demod|-a|-b|-a -b|x$OPTS|$HOME", map[string]string{"DEMO_A": "2", "DEMO_B": "x y", "DEMO_C": "q", "DEMO_D": "a b"}},
		{"masked", map[string]string{libUnit: "[Service]\nExecStart=/usr/sbin/demod\n", etcUnit: "-> /dev/null"}, "", nil},
		{"no unit", map[string]string{"/etc/": ""}, "", nil},
	}
	for _, c := range cases {
		l, err := launchCollector(t, c.files).launches(bg, testProgram)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.argv == "" {
			if len(l) != 0 {
				t.Errorf("%s: %+v", c.name, l)
			}
			continue
		}
		if len(l) != 1 || strings.Join(l[0].argv, "|") != c.argv {
			t.Errorf("%s: got %+v, want %s", c.name, l, c.argv)
			continue
		}
		if c.env != nil && !reflect.DeepEqual(l[0].env, c.env) {
			t.Errorf("%s: environment %v, want %v", c.name, l[0].env, c.env)
		}
	}
}

func TestLaunchesWithoutSystemd(t *testing.T) {
	c := launchCollector(t, map[string]string{
		"/etc/init.d/demod": "#!/sbin/openrc-run\n# --commented\ncommand_args=\"$DEMO_OPTS\"\n",
		"/etc/conf.d/demod": "DEMO_OPTS=\"--x\"\n",
	})
	l, err := c.launches(bg, testProgram)
	if err != nil || len(l) != 1 || l[0].argv != nil || !strings.Contains(l[0].text, "--x") || strings.Contains(l[0].text, "commented") {
		t.Errorf("got %+v, %v", l, err)
	}
	// A command that is started by a shell is only text.
	c = launchCollector(t, map[string]string{etcUnit: "[Service]\nExecStart=/bin/sh -c 'exec demod --x'\n"})
	if l, err = c.launches(bg, testProgram); err != nil || len(l) != 1 || l[0].argv != nil || !strings.Contains(l[0].text, "exec demod --x") {
		t.Errorf("a shell: %+v, %v", l, err)
	}
}

func TestLaunchErrors(t *testing.T) {
	files := map[string]string{
		libUnit:               "[Service]\nEnvironmentFile=/etc/demo.env\nExecStart=/usr/sbin/demod\n",
		"/etc/demo.env":       "A=1\n",
		etcUnit + ".d/x.conf": "[Service]\n",
	}
	for _, denied := range []string{libUnit, "/etc/demo.env", etcUnit + ".d", etcUnit + ".d/x.conf"} {
		tr := liveTree(t, writeTree(t, files), nil)
		tr.fail[denied] = permissionDenied
		c := &collector{t: tr, live: true}
		if l, err := c.launches(bg, testProgram); err == nil {
			t.Errorf("%s cannot be read, and the start is %+v", denied, l)
		}
	}
	tr := liveTree(t, writeTree(t, map[string]string{"/etc/": ""}), map[string]fakeCmd{
		"ps -e -o pid=,comm=": {stdout: "    1 init\n    5 demod\n"},
	})
	tr.fail["/proc/5/cmdline"] = permissionDenied
	if l, err := (&collector{t: tr, live: true}).launches(bg, testProgram); err == nil {
		t.Errorf("the command line cannot be read, and the start is %+v", l)
	}
}

func TestRunningProcesses(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tr := liveTree(t, writeTree(t, map[string]string{"/etc/": ""}), map[string]fakeCmd{
		"ps -e -o pid=,comm=": {stdout: " 1 init\n 10 demod\n 11 demod\n 12 demod\n 13 demod\n 14 demod\n 20 demod\n"},
		"ps -e -o pid=,ppid=": {stdout: " 1 0\n 10 1\n 11 10\n 12 10\n 13 12\n 14 10\n 20 9\n"},
	})
	tr.overlay["/proc/10/cmdline"] = "/usr/sbin/demod\x00-a\x00"
	tr.overlay["/proc/10/environ"] = "DEMO_X=1\x00HOME=/\x00"
	tr.overlay["/proc/20/cmdline"] = "/usr/sbin/demod\x00--in-container\x00"
	tr.overlay["/proc/20/environ"] = "HOME=/\x00"
	tr.overlay["/proc/20/cgroup"] = "0::/system.slice/docker-" + id + ".scope\n"
	tr.overlay["/proc/self/cgroup"] = "0::/user.slice\n"
	l, err := (&collector{t: tr, live: true}).launches(bg, testProgram)
	if err != nil || len(l) != 1 || strings.Join(l[0].argv, "|") != "/usr/sbin/demod|-a" || !reflect.DeepEqual(l[0].env, map[string]string{"DEMO_X": "1"}) {
		t.Errorf("got %+v, %v", l, err)
	}
	// The scan of the container itself sees its own processes.
	tr.overlay["/proc/self/cgroup"] = tr.overlay["/proc/20/cgroup"]
	if l, err = (&collector{t: tr, live: true}).launches(bg, testProgram); err != nil || len(l) != 2 {
		t.Errorf("inside the container: %+v, %v", l, err)
	}
}
