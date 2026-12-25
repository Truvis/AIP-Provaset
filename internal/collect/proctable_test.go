package collect

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// answering is a target on which every command prints the same.
func answering(res CommandResult) remoteFS {
	return remoteFS{run: func(context.Context, []string, time.Duration, int64) (*CommandResult, error) { return &res, nil }}
}

func TestExeLinks(t *testing.T) {
	// GNU and BusyBox, as root and as another account. The second form is what
	// BusyBox prints for a link that it cannot read.
	out := "/proc/1/exe '/proc/1/exe' -> '/usr/lib/systemd/systemd'\n" +
		"/proc/2/exe '/proc/2/exe'\n" +
		"/proc/3/exe \n" +
		"/proc/4/exe '/proc/4/exe' -> '/usr/sbin/sshd (deleted)'\n" +
		"/proc/5/exe '/proc/5/exe' -> '/srv/my prog'\n" +
		"nonsense\n"
	got, err := answering(CommandResult{Stdout: []byte(out), ExitCode: 1}).exeLinks(t.Context())
	want := map[int]string{1: "/usr/lib/systemd/systemd", 2: "", 3: "", 4: "/usr/sbin/sshd (deleted)", 5: "/srv/my prog"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := answering(CommandResult{ExitCode: 1}).exeLinks(t.Context()); err == nil {
		t.Error("no line at all is no list")
	}
	// A program whose name has a line of this form in it does not speak for
	// another process. The two are read on their own.
	asked := []string{}
	odd := remoteFS{run: func(_ context.Context, argv []string, _ time.Duration, _ int64) (*CommandResult, error) {
		if argv[0] == "find" {
			return &CommandResult{Stdout: []byte("/proc/7/exe \"/proc/7/exe\" -> \"/tmp/it's\"\n/proc/8/exe '/proc/8/exe' -> '/tmp/x\n/proc/9/exe '/proc/9/exe' -> '/bin/true'\n'\n/proc/9/exe '/proc/9/exe' -> '/usr/sbin/sshd'\n")}, nil
		}
		asked = append(asked, argv[len(argv)-1])
		return &CommandResult{Stdout: []byte("/real" + strings.TrimSuffix(argv[len(argv)-1], "/exe") + "\n")}, nil
	}}
	got, err = odd.exeLinks(t.Context())
	if err != nil || got[7] != "/real/proc/7" || got[9] != "/real/proc/9" || !slices.Contains(asked, "/proc/9/exe") {
		t.Errorf("%v, %v, asked for %v", got, err, asked)
	}
}

func TestHeadMany(t *testing.T) {
	paths := []string{"/proc/1/cmdline", "/proc/2/cmdline", "/proc/3/cmdline"}
	head := func(out string, paths ...string) map[string][]byte {
		return answering(CommandResult{Stdout: []byte(out), ExitCode: 1}).headMany(t.Context(), paths, 100)
	}
	got := head("==> /proc/1/cmdline <==\n/sbin/init\x00\n==> /proc/3/cmdline <==\nb\nc\x00", paths...)
	if len(got) != 2 || string(got[paths[0]]) != "/sbin/init\x00" || string(got[paths[2]]) != "b\nc\x00" {
		t.Errorf("%q", got)
	}
	if got := head("==> /proc/1/cmdline <==\n", paths...); len(got) != 1 || len(got[paths[0]]) != 0 {
		t.Errorf("an empty file: %q", got)
	}
	// A process writes the heading of another one into its command line. The
	// batch is given up, and each file is read on its own.
	for name, out := range map[string]string{
		"the next one":  "==> /proc/1/cmdline <==\nx\n==> /proc/2/cmdline <==\nfake\n==> /proc/2/cmdline <==\nreal",
		"a later one":   "==> /proc/1/cmdline <==\nx\n==> /proc/3/cmdline <==\nfake\n==> /proc/2/cmdline <==\nreal\n==> /proc/3/cmdline <==\nreal",
		"another path":  "==> /proc/1/cmdline <==\nx\n==> /etc/shadow <==\nfake\n==> /proc/2/cmdline <==\nreal",
		"its own again": "==> /proc/1/cmdline <==\nx\n==> /proc/1/cmdline <==\nfake\n==> /proc/2/cmdline <==\nreal",
	} {
		if got := head(out, paths...); got != nil {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := head("==> /proc/1/cmdline <==\nx\n==> /proc/2/cmdline <==\ny", paths[0]); string(got[paths[0]]) != "x\n==> /proc/2/cmdline <==\ny" {
		t.Errorf("one file: %q", got)
	}
}

func TestParseStat(t *testing.T) {
	const tail = " S 1 355 355 0 -1 4194368 24 0 0 0 0 0 0 0 20 0 1 0 12300 10493952 369 18446744073709551615 1 1 1 0 0 0 0 1073745920 402745863 1 0 0 17 0 0 0 0 0 0 1 1 1 1000 1041 1041 1041 0\n"
	for name, c := range map[string]struct {
		text, comm string
		ok         bool
	}{
		"usual":             {"355 (nginx)" + tail, "nginx", true},
		"a bracket":         {"355 (a) S 9 (b)" + tail, "a) S 9 (b", true},
		"a line end":        {"355 (a\nb)" + tail, "a\nb", true},
		"nothing":           {"", "", false},
		"without a bracket": {"355 nginx S 1", "", false},
		"cut":               {"355 (nginx) S 1 355", "", false},
	} {
		p := &procEntry{}
		if ok := p.parseStat(c.text, fakeBoot); ok != c.ok || ok && (p.comm != c.comm || p.ppid != 1 || p.start != fakeBoot+123 || p.region != 41 || p.thread || p.zombie) {
			t.Errorf("%s: %v %+v", name, ok, p)
		}
	}
	p := &procEntry{}
	p.parseStat("8 (kworker/0:0) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 20 0 1 0 9 0 0", 0)
	if !p.thread || p.start != 0 {
		t.Errorf("a thread of the kernel: %+v", p)
	}
}

func TestLocate(t *testing.T) {
	const text = "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"22 21 0:20 / /proc rw - proc proc rw\n" +
		"30 21 8:2 / /srv rw - ext4 /dev/sdb1 rw\n" +
		"31 30 8:1 /data/web /srv/web rw - ext4 /dev/sda1 rw\n" +
		"32 21 0:30 / /my\\040dir rw - tmpfs tmpfs rw\n" +
		"40 21 8:3 / /etc rw - ext4 /dev/sdc1 rw\n" + // covered by the next one
		"41 40 8:4 /b /etc rw - ext4 /dev/sdd1 rw\n"
	mounts := parseMounts(text)
	for p, want := range map[string]string{
		"/var/x": "8:1:/var/x", "/srv/a": "8:2:/a", "/srv": "8:2:/", "/srv/web/x": "8:1:/data/web/x", "/srvx": "8:1:/srvx", "/my dir/a": "0:30:/a",
		"/etc/nginx/nginx.conf": "8:4:/b/nginx/nginx.conf",
	} {
		if got := locate(mounts, p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	if got := locate(parseMounts("x\n1 2\n"), "/a"); got != "" {
		t.Errorf("no mounts: %s", got)
	}
}

// viaCommands is this machine as a remote target would see it: every answer
// comes from a command.
type viaCommands struct {
	remoteFS
	l *localTransport
}

func (v viaCommands) Kind() string { return v.l.Kind() }
func (v viaCommands) ID() string   { return "commands" }
func (v viaCommands) Live() bool   { return true }
func (v viaCommands) Close() error { return nil }
func (v viaCommands) Run(ctx context.Context, argv []string, d time.Duration) (*CommandResult, error) {
	return v.run(ctx, argv, d, 0)
}

func commandFS(count *int) remoteFS {
	return remoteFS{run: func(ctx context.Context, argv []string, d time.Duration, _ int64) (*CommandResult, error) {
		*count++
		return (&localTransport{}).Run(ctx, argv, d)
	}}
}

// The process list and the files of processes come from commands on a remote
// target and from system calls on this one. Both must say the same.
func TestProcessTableOfThisMachine(t *testing.T) {
	if _, err := os.Stat("/proc/self/mountinfo"); err != nil {
		t.Skip("no /proc")
	}
	count := 0
	ids := map[string]fileID{}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	for name, tr := range map[string]Transport{"local": &localTransport{}, "commands": viaCommands{commandFS(&count), &localTransport{}}} {
		c := &collector{t: tr, live: true, facts: &model.Facts{}}
		table, err := c.processTable(t.Context())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		p := table.byPID[os.Getpid()]
		if p == nil || p.exe != exe || len(p.argv) == 0 || p.argv[0] != os.Args[0] || p.start == 0 || p.start > time.Now().Unix()+2 || p.id.ino == 0 {
			t.Errorf("%s: %+v", name, p)
			continue
		}
		ids[name] = p.id
	}
	if ids["local"] != ids["commands"] {
		t.Errorf("%+v", ids)
	}
	if count > 40 {
		t.Errorf("%d commands for the process table", count)
	}
}

func TestOpenFiles(t *testing.T) {
	got, err := answering(CommandResult{Stdout: []byte("'/proc/9/fd/0' -> '/dev/null'\n'/proc/9/fd/3' -> 'socket:[123]'\n")}).openFiles(t.Context(), "9")
	if err != nil || !slices.Equal(got, []string{"/dev/null", "socket:[123]"}) {
		t.Errorf("%q, %v", got, err)
	}
	for _, msg := range []string{"find: '/proc/9/fd': Permission denied\n", "find: /proc/9/fd: Permission denied\n", "find: ‘/proc/9/fd’: Permission denied\n"} {
		if _, err := answering(CommandResult{Stderr: []byte(msg), ExitCode: 1}).openFiles(t.Context(), "9"); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%q: %v", msg, err)
		}
	}
}
