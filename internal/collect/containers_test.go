package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

// A machineList is a file of testdata/containers.
type machineList struct {
	want  string
	files map[string]string // below /proc
	ps    string            // what "ps -e -o pid=,ppid=" prints
}

var (
	oldGroupsRE = regexp.MustCompile(`v1\(([^)]*)\)`)
	letterRE    = regexp.MustCompile(`\{([a-z])\}`)
)

// longID is a number as engines give them.
func longID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// groupsOf writes the file cgroup of a process.
func groupsOf(text string) string {
	text = letterRE.ReplaceAllStringFunc(text, longID)
	text = oldGroupsRE.ReplaceAllStringFunc(text, func(s string) string {
		var out []string
		for i, name := range []string{"cpu", "cpuacct", "cpuset", "memory", "devices", "freezer", "blkio", "pids", "name=systemd"} {
			out = append([]string{fmt.Sprintf("%d:%s:%s", i+1, name, s[3:len(s)-1])}, out...)
		}
		return strings.Join(out, " ")
	})
	return strings.Join(strings.Fields(text), "\n") + "\n"
}

func statusWith(name, numbers string, parent ...int) string {
	out := "Name:\t" + name + "\nUid:\t0\t0\t0\t0\n"
	for _, p := range parent {
		out += fmt.Sprintf("PPid:\t%d\n", p)
	}
	if numbers = strings.TrimSpace(numbers); numbers != "-" {
		out += "NSpid:\t" + strings.Join(strings.Fields(numbers), "\t") + "\n"
	}
	return out + "Threads:\t1\n"
}

func readMachine(t *testing.T, name string) machineList {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	m := machineList{files: map[string]string{}}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		key, rest, _ := strings.Cut(line, ":")
		switch key {
		case "source", "kind":
			seen[key] = strings.TrimSpace(rest) != ""
			continue
		case "want":
			seen[key], m.want = true, strings.TrimSpace(rest)
			continue
		}
		f := strings.SplitN(line, " | ", 3)
		if key == "self" {
			f = strings.SplitN(rest, " | ", 2)
			m.files["/proc/self/cgroup"], m.files["/proc/self/status"] = groupsOf(f[1]), statusWith("head", f[0])
			seen[key] = true
			continue
		}
		var pid, parent int
		var comm string
		if _, err := fmt.Sscan(f[0], &pid, &parent, &comm); err != nil || len(f) != 3 {
			t.Fatalf("%s: %q", name, line)
		}
		flags := 4194560
		if pid == 2 && comm == "kthreadd" || parent == 2 {
			flags = kernelThread
		}
		dir := fmt.Sprintf("/proc/%d/", pid)
		m.files[dir+"stat"] = fmt.Sprintf("%d (%s) S %d 1 1 0 -1 %d 1 1 1 1 1 1 1 1 20 0 1 0 500 1 1 1\n", pid, comm, parent, flags)
		m.files[dir+"cgroup"], m.files[dir+"status"] = groupsOf(f[2]), statusWith(comm, f[1], parent)
		m.files[dir+"cmdline"] = comm + "\x00"
		m.ps += fmt.Sprintf("%7d %7d\n", pid, parent)
	}
	for _, key := range []string{"source", "kind", "want", "self"} {
		if !seen[key] {
			t.Errorf("%s has no line %q", name, key)
		}
	}
	return m
}

// device makes the machine reachable over SSH. Without ps the names below /proc
// are all there is.
func (m machineList) device(ps bool) *device {
	d := &device{links: map[string]string{}, files: map[string]string{"/etc/os-release": "ID=debian\nVERSION_ID=12\n", "/var/lib/dpkg/status": ""}}
	for name, text := range m.files {
		d.files[name] = text
	}
	if ps {
		d.special = listing(m.ps)
	}
	return d
}

func listing(ps string) func([]string, ssh.Channel) bool {
	return func(argv []string, ch ssh.Channel) bool {
		if strings.Join(argv, " ") != strings.Join(psParentsArgv, " ") {
			return false
		}
		fmt.Fprint(ch, ps)
		exitStatus(ch, 0)
		return true
	}
}

func last(t *testing.T, tr Transport, reqs ...model.FactRequest) *model.Containers {
	t.Helper()
	got, err := Last(t.Context(), tr, &model.Facts{}, reqs)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestContainersOfEachEngine reads the machines of testdata/containers in every
// way there is: with ps and without it, after the fact instances has read the
// processes, and as an account that is not told what others run.
func TestContainersOfEachEngine(t *testing.T) {
	names, _ := filepath.Glob("testdata/containers/*.txt")
	if len(names) < 20 {
		t.Fatalf("%d machines", len(names))
	}
	for _, name := range names {
		m := readMachine(t, name)
		for _, way := range []string{"ps", "without ps", "after instances", "after instances, plain account"} {
			t.Run(strings.TrimSuffix(filepath.Base(name), ".txt")+"/"+way, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					d := m.device(way == "ps")
					var reqs []model.FactRequest
					if strings.HasPrefix(way, "after") {
						for p := range m.files { // only a process with this link is in the table
							if dir, ok := strings.CutSuffix(p, "/stat"); ok && m.files[dir+"/cgroup"] != "" {
								d.links[dir+"/exe"] = "/usr/bin/x"
							}
						}
						d.plain = strings.HasSuffix(way, "account")
						reqs = []model.FactRequest{{Fact: model.FactInstances, Name: "sshd"}}
					}
					if got := last(t, d.open(t), reqs...).Reason(); got != m.want {
						t.Errorf("%q, want %q", got, m.want)
					}
				})
			})
		}
	}
}

// TestContainersNotKnown: what cannot be read is never shown as "no containers".
func TestContainersNotKnown(t *testing.T) {
	docker := "0::/system.slice/docker-" + longID("a") + ".scope\n"
	for name, c := range map[string]struct {
		change func(d *device)
		want   string
	}{
		"nothing": {func(*device) {}, ""},
		"process 1 is hidden": {func(d *device) { d.special = listing("300 1\n") },
			"it is not known whether containers run here: this account cannot see every process: process 1 is not visible"},
		"process 1 is hidden, and one runs": {func(d *device) {
			d.special = listing("300 1\n")
			d.files["/proc/300/cgroup"] = docker
		}, "at least 1 container runs here (Docker). This scan did not look into it. There can be more: this account cannot see every process: process 1 is not visible"},
		"no list": {func(d *device) {
			for p := range d.files {
				if strings.HasPrefix(p, "/proc/") {
					delete(d.files, p)
				}
			}
		}, "it is not known whether containers run here: the processes cannot be listed: /proc: does not exist"},
		"a list that is no list": {func(d *device) { d.special = listing("PID PPID\n1 0\n") }, ""}, // /proc has it
		"no groups at all": {func(d *device) {
			for p := range d.files {
				if strings.HasSuffix(p, "/cgroup") {
					delete(d.files, p)
				}
			}
		}, "it is not known whether containers run here: the group of a process (/proc/self/cgroup) cannot be read: does not exist"},
		"empty groups": {func(d *device) { d.files["/proc/self/cgroup"] = "\n" },
			"it is not known whether containers run here: the group of a process (/proc/self/cgroup) cannot be read: it is empty"},
		"a process that ended": {func(d *device) { d.special = listing("1 0\n300 1\n4711 1\n") }, ""},
		"a group that is too long": {func(d *device) { d.files["/proc/300/cgroup"] = "0::/" + strings.Repeat("a/", shortProcFile) },
			"it is not known whether containers run here: the group of the process 300 is too long to read"},
		"a dead process of a container that is gone": {func(d *device) { d.files["/proc/300/cgroup"] = "0::/lxc.payload.web (deleted)\n" }, ""},
		"a group without a form":                     {func(d *device) { d.files["/proc/300/cgroup"] = "docker\n::\n/docker/\n" }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &device{links: map[string]string{}, files: map[string]string{
					"/proc/1/cgroup": "0::/init.scope\n", "/proc/1/status": statusWith("systemd", "1"), "/proc/300/cgroup": "0::/system.slice/web.service\n", "/proc/300/status": statusWith("web", "300"),
					"/proc/self/cgroup": "0::/user.slice\n", "/proc/self/status": statusWith("head", "999"),
				}}
				c.change(d)
				got := last(t, d.open(t))
				if got.Reason() != c.want || got.Open() != (c.want != "") {
					t.Errorf("%q, want %q", got.Reason(), c.want)
				}
			})
		})
	}
}

// TestGroupsThatCannotBeRead: a file that is there and tells nothing is no
// answer. A process that ended (302) is none.
func TestGroupsThatCannotBeRead(t *testing.T) {
	files := withProcs(nil, fakeProc{pid: 300, ppid: 1, comm: "web"}, fakeProc{pid: 301, ppid: 1, comm: "web"})
	tr := fakeHost(t, files, map[string]fakeCmd{strings.Join(psParentsArgv, " "): {stdout: "1 0\n300 1\n301 1\n302 1\n"}})
	tr.fail["/proc/300/cgroup"] = os.ErrPermission
	want := "it is not known whether containers run here: the groups of 1 of 4 processes cannot be read"
	if got := last(t, tr).Reason(); got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

// TestNoCommandListsTheProcesses: the reason names both commands, because one of
// them is enough.
func TestNoCommandListsTheProcesses(t *testing.T) {
	tr := fakeHost(t, withProcs(nil), nil)
	tr.fail["/proc"] = ErrCommandNotFound
	want := "it is not known whether containers run here: the processes cannot be listed: neither ps nor find is installed there"
	if got := last(t, tr).Reason(); got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

// TestContainersOfATargetThatDoesNotRun: nobody is told that containers may run in
// an image. The disk of a machine with an engine is another thing: what is stored
// there was not checked, and nobody knows what runs.
func TestContainersOfATargetThatDoesNotRun(t *testing.T) {
	if got := last(t, openFixture(t, "debian12")); got != nil {
		t.Errorf("%+v", got)
	}
	system := func(files map[string]string) map[string]string { return baseSystem(files) }
	for _, c := range []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{"/var/lib/docker/containers/" + longID("a") + "/config.v2.json": "{}"}, "it is not known whether containers run here: some are stored here (Docker in /var/lib/docker/containers), and a file system does not tell which of them run"},
		{map[string]string{"/var/lib/lxc/web/config": "", "/var/lib/machines/db/etc/os-release": ""}, "it is not known whether containers run here: some are stored here (LXC, systemd-nspawn in /var/lib/lxc), and a file system does not tell which of them run"},
		// An engine without a container.
		{map[string]string{"/var/lib/containers/storage/overlay-containers/containers.json": "[]", "/var/lib/docker/buildkit/x": ""}, ""},
	} {
		if got := last(t, openTree(t, writeTree(t, system(c.files)))); got.Reason() != c.want {
			t.Errorf("%q, want %q", got.Reason(), c.want)
		}
	}
}

// TestContainersCostLittle: a machine with 300 processes and 400 threads of the
// kernel is asked with the commands that the engine had before, and with few of
// them. When the fact instances has read the processes, there is next to nothing
// left to ask.
func TestContainersCostLittle(t *testing.T) {
	for _, c := range []struct {
		name string
		reqs []model.FactRequest
		most int
	}{{"alone", nil, 16}, {"after instances", []model.FactRequest{{Fact: model.FactInstances, Name: "sshd"}}, 2}} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := busyDevice()
				inContainer(d, 150, "0::/system.slice/docker-"+longID("a")+".scope", "Name:\tsshd\nNSpid:\t150\t1\n")
				var ps strings.Builder
				for i := range 400 {
					d.process(2000+i, "kworker", "", "", "0::/")
				}
				for p := range d.files {
					var pid int
					if n, _ := fmt.Sscanf(p, "/proc/%d/stat", &pid); n == 1 && strings.HasSuffix(p, "/stat") {
						parent := 1
						if pid >= 2000 {
							parent = 2
						} else if pid <= 2 {
							parent = 0
						}
						fmt.Fprintf(&ps, "%d %d\n", pid, parent)
					}
				}
				d.special = listing(ps.String())
				tr := d.open(t)
				if c.reqs != nil {
					if err := Extend(t.Context(), tr, &model.Facts{}, c.reqs); err != nil {
						t.Fatal(err)
					}
				}
				before := len(d.asked())
				if got := last(t, tr, c.reqs...); got.Count != 1 || got.Unknown != "" {
					t.Errorf("%+v", got)
				}
				asked := d.asked()[before:]
				more := len(asked)
				if c.reqs != nil {
					more -= before
				}
				t.Logf("%d commands", more)
				if more > c.most {
					t.Errorf("%d commands, at most %d", more, c.most)
				}
				for _, argv := range asked {
					if !strings.Contains(" ps find stat head readlink systemctl env ", " "+argv[0]+" ") {
						t.Errorf("a command of its own: %q", argv)
					}
				}
			})
		})
	}
}

// TestContainersEndNoScan: the facts are whole when the search begins. A machine
// that is slow then leaves an open question and no failed scan.
func TestContainersEndNoScan(t *testing.T) {
	groups := func(argv []string) bool { return argv[0] == "head" && strings.HasSuffix(argv[len(argv)-1], "/cgroup") }
	for name, c := range map[string]struct {
		change func(d *device)
		time   time.Duration // of the target
		want   string        // "" for an error
	}{
		"slow": {func(d *device) {
			d.takes = func(argv []string) time.Duration {
				if groups(argv) {
					return 14 * time.Second
				}
				return 0
			}
		}, 10 * time.Minute, "it took too long to look at every process"},
		"little time left": {func(d *device) {
			d.takes = func(argv []string) time.Duration {
				if groups(argv) {
					return 5 * time.Second
				}
				return 0
			}
		}, 30 * time.Second, "it took too long to look at every process"},
		"the line ends": {func(d *device) {
			d.special = func(argv []string, ch ssh.Channel) bool {
				if groups(argv) {
					d.cutAt = 1
				}
				return false
			}
		}, 10 * time.Minute, ""},
		"no answer": {func(d *device) {
			d.takes = func(argv []string) time.Duration {
				if argv[0] == "ps" || argv[0] == "find" {
					return time.Hour
				}
				return 0
			}
		}, 10 * time.Minute, "the processes cannot be listed: "},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := busyDevice()
				c.change(d)
				ctx, cancel := context.WithTimeout(t.Context(), c.time)
				defer cancel()
				got, err := Last(ctx, d.open(t), &model.Facts{}, nil)
				if c.want == "" {
					if got != nil || !errors.Is(err, ErrConnectionLost) {
						t.Errorf("%+v, %v", got, err)
					}
					return
				}
				if err != nil || got == nil || !strings.Contains(got.Unknown, c.want) || ctx.Err() != nil {
					t.Errorf("%+v, %v, %v", got, err, ctx.Err())
				}
			})
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Last(ctx, fakeHost(t, withProcs(nil), nil), &model.Facts{}, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a scan that was stopped: %v", err)
	}
	if _, err := Last(context.Background(), fakeHost(t, withProcs(nil), nil), nil, nil); err == nil {
		t.Error("no facts")
	}
}

// TestManyProcesses: the number of commands has a bound, and the answer says so.
func TestManyProcesses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := busyDevice()
		ps := "1 0\n2 0\n"
		for i := range maxTableProcs + 500 {
			ps += fmt.Sprintf("%d 1\n", 10000+i)
		}
		d.special = listing(ps)
		got := last(t, d.open(t))
		if got.Unknown != "only 6000 of 6501 processes were looked at" {
			t.Errorf("%+v", got)
		}
	})
}

// FuzzContainersIn: a user of the machine can choose the name of a group.
func FuzzContainersIn(f *testing.F) {
	f.Add("0::/docker/" + longID("a") + "\n")
	f.Add("0::/lxc/\n1:name=systemd:/lxc//x\n")
	f.Add("0::/machine.slice/.scope\n0::/machine-.scope\n")
	f.Fuzz(func(t *testing.T, text string) {
		c := model.Containers{}
		for _, x := range containersIn(text) {
			if x.key == "" {
				t.Errorf("no key in %q", text)
			}
			c.Add(x.engine)
		}
		for _, e := range c.Engines {
			if !strings.Contains("|"+strings.Join(model.ContainerEngines(), "|")+"|", "|"+e.Name+"|") {
				t.Errorf("%q is no engine", e.Name)
			}
		}
	})
}
