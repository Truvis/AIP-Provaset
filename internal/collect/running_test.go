package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/kernelparts"
	"provaset/internal/model"
)

// scripted is a live target that answers command lines. The first answer whose pattern fits
// counts, and a command without one is not installed.
type scripted struct {
	remoteFS
	answers []scriptedAnswer
	calls   []string
}

type scriptedAnswer struct {
	pattern string
	out     string
	stderr  string
	exit    int
}

func newScript(answers ...scriptedAnswer) *scripted {
	s := &scripted{answers: answers}
	s.remoteFS = remoteFS{run: func(_ context.Context, argv []string, _ time.Duration, _ int64) (*CommandResult, error) {
		if err := validateArgv(argv); err != nil {
			return nil, err
		}
		line := strings.Join(argv, " ")
		s.calls = append(s.calls, line)
		for _, a := range s.answers {
			if regexp.MustCompile(a.pattern).MatchString(line) {
				return &CommandResult{Stdout: []byte(a.out), Stderr: []byte(a.stderr), ExitCode: a.exit}, nil
			}
		}
		return nil, ErrCommandNotFound
	}}
	return s
}

func (s *scripted) Kind() string { return model.TransportSSH }
func (s *scripted) ID() string   { return "scripted" }
func (s *scripted) Live() bool   { return true }
func (s *scripted) Close() error { return nil }
func (s *scripted) Run(ctx context.Context, argv []string, d time.Duration) (*CommandResult, error) {
	return s.run(ctx, argv, d, 0)
}

// statLine is /proc/<n>/stat of a process that began seconds after the machine.
func statLine(pid int, comm string, flags, seconds int) string {
	return fmt.Sprintf("%d (%s) S 1 1 1 0 -1 %d 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0 0\n", pid, comm, flags, seconds*clockTicks)
}

const testBoot = 1766700000

// aServer is a machine with systemd: sshd that waits for its socket, nginx with a worker, a
// script in Python, a program that somebody built in his own directory and that runs since
// before an update of a library, and a container.
func aServer(root bool) []scriptedAnswer {
	links := `/proc/1/exe '/proc/1/exe' -> '/usr/lib/systemd/systemd'
/proc/2/exe '/proc/2/exe'
/proc/200/exe '/proc/200/exe' -> '/usr/sbin/nginx'
/proc/201/exe '/proc/201/exe' -> '/usr/sbin/nginx'
/proc/300/exe '/proc/300/exe' -> '/usr/bin/python3.13'
/proc/400/exe '/proc/400/exe' -> '/usr/sbin/mysqld'
/proc/500/exe '/proc/500/exe' -> '/home/jane/bin/tool'
/proc/999/exe '/proc/999/exe' -> '/usr/bin/find'
`
	maps := `> /proc/1/maps
/usr/lib/systemd/systemd
/usr/lib/x86_64-linux-gnu/libc.so.6
> /proc/200/maps
/usr/sbin/nginx
/usr/lib/x86_64-linux-gnu/libssl.so.3
/usr/lib/x86_64-linux-gnu/libc.so.6
> /proc/201/maps
/usr/sbin/nginx
/usr/lib/x86_64-linux-gnu/libssl.so.3
> /proc/300/maps
/usr/bin/python3.13
/usr/lib/x86_64-linux-gnu/libc.so.6
> /proc/400/maps
/usr/lib/x86_64-linux-gnu/libaio.so.1
> /proc/500/maps
/usr/lib/x86_64-linux-gnu/libz.so.1.3.1 (deleted)
`
	ss := `tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=201,fd=6),("nginx",pid=200,fd=6))
tcp LISTEN 0 4096 *:22 *:* users:(("systemd",pid=1,fd=42))
tcp LISTEN 0 5 127.0.0.1:8099 0.0.0.0:* users:(("python3",pid=300,fd=3))
udp UNCONN 0 0 10.0.0.5:5353 0.0.0.0:*
`
	if !root {
		links = regexp.MustCompile(` -> '/usr/(sbin/nginx|lib/systemd/systemd|sbin/mysqld)'`).ReplaceAllString(links, "")
		maps = "> /proc/300/maps\n/usr/bin/python3.13\n/usr/lib/x86_64-linux-gnu/libc.so.6\n> /proc/500/maps\n/usr/lib/x86_64-linux-gnu/libz.so.1.3.1 (deleted)\n"
		ss = regexp.MustCompile(`users:\(\("(nginx|systemd)".*`).ReplaceAllString(ss, "")
	}
	stats := statLine(1, "systemd", 0, 0) + statLine(2, "kthreadd", kernelThread, 0) + statLine(200, "nginx", 0, 20) + statLine(201, "nginx", 0, 10) +
		statLine(300, "backup report", 0, 30) + statLine(400, "mysqld", 0, 40) + statLine(500, "tool", 0, 50)
	box := strings.Repeat("ab", 32)
	return []scriptedAnswer{
		{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/usr/sbin/nginx\n/usr/sbin/sshd\n/usr/sbin/logrotate\n/usr/bin/python3.13\n/usr/bin/sudo\n/usr/bin/find\n/usr/bin/sh\n/bin/sh\n/usr/bin/ls\n/bin/ls\n/usr/bin/cat\n/bin/cat\n"},
		{pattern: `^head .* /proc/self/mountinfo`, out: "==> /proc/self/mountinfo <==\n22 28 0:20 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n28 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,errors=remount-ro\n" +
			"\n==> /proc/self/status <==\nCapEff:\t000001ffffffffff\n\n==> /proc/uptime <==\n8640000.10 1.0\n"},
		{pattern: `-name exe -exec stat`, out: links, exit: 1},
		{pattern: `^head .* /proc/stat$`, out: "==> /proc/stat <==\nbtime 1766700000\n"},
		{pattern: `-name stat -exec cat`, out: stats},
		{pattern: `^find -H /proc/999 -maxdepth 0 -print$`, stderr: "find: '/proc/999': No such file or directory\n", exit: 1},
		{pattern: `-exec stat -c %n %U %u`, out: "/proc/1 root 0\n/proc/200 root 0\n/proc/201 www-data 33\n/proc/300 backup 34\n/proc/400 999 999\n/proc/500 UNKNOWN 1000\n"},
		{pattern: `-name cgroup -exec awk`, out: "/proc/1/cgroup 0::/init.scope\n/proc/200/cgroup 0::/system.slice/nginx.service\n/proc/201/cgroup 0::/system.slice/nginx.service\n/proc/300/cgroup 0::/system.slice/backup.service\n" +
			"/proc/400/cgroup 0::/system.slice/docker-" + box + ".scope\n/proc/500/cgroup 0::/user.slice/user-1000.slice/session-3.scope\n"},
		{pattern: `^head .* /proc/self/cgroup$`, out: "==> /proc/self/cgroup <==\n0::/user.slice/user-0.slice/session-1.scope\n"},
		{pattern: `-name maps -exec awk`, out: maps, exit: 1},
		{pattern: `^stat -L -c %s %f -- /run/systemd/system$`, out: "40 41ed\n"},
		{pattern: `^systemctl --no-pager show`, out: `Id=nginx.service
ActiveState=active
UnitFileState=enabled
ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g secret=hunter2 ; ignore_errors=no ; start_time=[n/a] }

Id=ssh.service
ActiveState=inactive
UnitFileState=disabled
ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }

Id=ssh.socket
ActiveState=active
UnitFileState=enabled
Triggers=ssh.service
Listen=[::]:22 (Stream)

Id=logrotate.service
ActiveState=inactive
UnitFileState=static
ExecStart={ path=/usr/sbin/logrotate ; argv[]=/usr/sbin/logrotate /etc/logrotate.conf ; ignore_errors=no }

Id=logrotate.timer
ActiveState=active
UnitFileState=enabled
Triggers=logrotate.service

Id=rescue.service
ActiveState=inactive
UnitFileState=static
ExecStart={ path=/usr/bin/rescue ; argv[]=x ; ignore_errors=no }
`},
		{pattern: `^find -L /etc/crontab `, stderr: "find: '/etc/anacrontab': No such file or directory\n", exit: 1},
		{pattern: `^head .* /proc/sys/kernel/core_pattern`, out: "==> /proc/sys/kernel/core_pattern <==\ncore\n\n==> /etc/passwd <==\nroot:x:0:0:root:/root:/usr/bin/sh\njane:x:1000:1000::/home/jane:/usr/sbin/nologin\n"},
		{pattern: `-perm -4001 .* -print$`, out: "/usr/bin/sudo\n", exit: 1},
		{pattern: `^getcap -r `},
		{pattern: `^ss -H -lntup$`, out: ss},
		{pattern: `^find /var/lib/dpkg/info -name \*\.list -exec grep -HxE -e`, out: `/var/lib/dpkg/info/nginx.list:/usr/sbin/nginx
/var/lib/dpkg/info/libssl3t64:amd64.list:/usr/lib/x86_64-linux-gnu/libssl.so.3
/var/lib/dpkg/info/libc6:amd64.list:/lib/x86_64-linux-gnu/libc.so.6
/var/lib/dpkg/info/zlib1g:amd64.list:/usr/lib/x86_64-linux-gnu/libz.so.1.3.1
/var/lib/dpkg/info/python3.13-minimal.list:/usr/bin/python3.13
/var/lib/dpkg/info/openssh-server.list:/usr/sbin/sshd
/var/lib/dpkg/info/logrotate.list:/usr/sbin/logrotate
/var/lib/dpkg/info/systemd.list:/lib/systemd/systemd
/var/lib/dpkg/info/sudo.list:/usr/bin/sudo
`},
	}
}

func debianWith(names ...string) *model.Facts {
	f := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "13"}, Pkg: map[string]model.PkgFact{}}
	for _, name := range names {
		f.Pkg[name] = model.PkgFact{Version: "1-1", Manager: model.ManagerDpkg}
	}
	return f
}

func programNamed(t *testing.T, r *model.RunningFact, name, account string) model.RunningProgram {
	t.Helper()
	for _, p := range r.Programs {
		if p.Name == name && p.Account == account {
			return p
		}
	}
	t.Fatalf("no program %s of %s in %+v", name, account, r.Programs)
	return model.RunningProgram{}
}

func TestRunning(t *testing.T) {
	s := newScript(aServer(true)...)
	r := Running(context.Background(), s, debianWith("nginx", "openssh-server"), nil)
	if !r.Complete || len(r.NotKnown) != 0 {
		t.Errorf("complete %v, not known %q", r.Complete, r.NotKnown)
	}
	master := programNamed(t, r, "nginx", "root")
	if master.Package != "nginx" || master.Version != "1-1" || master.Unit != "nginx.service" || master.Processes != 1 || !master.Since.Equal(time.Unix(testBoot+20, 0)) || master.Reach() != model.ReachAll {
		t.Errorf("nginx: %+v", master)
	}
	if w := programNamed(t, r, "nginx", "www-data"); w.Since.Unix() != testBoot+10 {
		t.Errorf("the worker: %+v", w)
	}
	script := programNamed(t, r, "backup report", "backup")
	if script.With != "python3.13" || script.Package != "python3.13-minimal" || script.Reach() != model.ReachLocal {
		t.Errorf("the script: %+v", script)
	}
	own := programNamed(t, r, "tool", "1000")
	if own.Place != "~/tool" || own.Package != "" || !own.Old {
		t.Errorf("a program of a person: %+v", own)
	}
	ssh := programNamed(t, r, "sshd", "")
	if ssh.Processes != 0 || ssh.Starts != model.HowOnDemand || ssh.Unit != "ssh.service" || !slices.Equal(ssh.Ports, []model.OpenPort{{Proto: "tcp", Address: "::", Port: 22}}) {
		t.Errorf("sshd behind its socket: %+v", ssh)
	}
	if p := programNamed(t, r, "logrotate", ""); p.Starts != model.HowScheduled {
		t.Errorf("a service with a timer: %+v", p)
	}
	for _, p := range r.Programs {
		if p.Name == "mysqld" || p.Name == "find" || p.Name == "kthreadd" || p.Name == "rescue" {
			t.Errorf("%s belongs to a container, to the scan, to the kernel or to nobody: %+v", p.Name, p)
		}
	}
	if !slices.Equal(r.Ports, []model.OpenPort{{Proto: "udp", Address: "10.0.0.5", Port: 5353}}) {
		t.Errorf("ports of unknown programs: %+v", r.Ports)
	}
	uses := map[string]model.PackageUse{}
	for _, u := range r.Packages {
		uses[u.Package] = u
	}
	for name, want := range map[string]model.PackageUse{
		"libssl3t64":     {How: model.HowRuns, Programs: []string{"nginx"}, Reach: model.ReachAll},
		"libc6":          {How: model.HowRuns, Programs: []string{"backup report", "nginx", "systemd"}, Reach: model.ReachAll},
		"zlib1g":         {How: model.HowRuns, Programs: []string{"tool"}, Reach: model.ReachNone},
		"openssh-server": {How: model.HowOnDemand, Programs: []string{"sshd"}, Reach: model.ReachAll},
		"logrotate":      {How: model.HowScheduled, Programs: []string{"logrotate"}, Reach: model.ReachNone},
		"sudo":           {How: model.HowAnyAccount, Programs: []string{"sudo"}},
	} {
		got := uses[name]
		if got.How != want.How || !slices.Equal(got.Programs, want.Programs) || got.Reach != want.Reach {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if !slices.Equal(r.Interpreters, []string{"python"}) {
		t.Errorf("languages %v", r.Interpreters)
	}
	text, _ := json.Marshal(r)
	for _, secret := range []string{"hunter2", "jane", "logrotate.conf"} {
		if strings.Contains(string(text), secret) {
			t.Errorf("%q is in what the scan keeps: %s", secret, text)
		}
	}
	if len(s.calls) > 21 {
		t.Errorf("%d commands:\n%s", len(s.calls), strings.Join(s.calls, "\n"))
	}
}

// An ordinary account sees the names of all processes and the files of its own. What it
// does not see is not known, and what systemd tells everybody counts.
func TestRunningWithoutRights(t *testing.T) {
	r := Running(context.Background(), newScript(aServer(false)...), debianWith("nginx", "openssh-server"), nil)
	if r.Complete || !strings.Contains(strings.Join(r.NotKnown, "\n"), "may not look into 3 of 5 programs") {
		t.Errorf("complete %v, %q", r.Complete, r.NotKnown)
	}
	web := programNamed(t, r, "nginx", "www-data")
	if web.Package != "nginx" || web.Reach() != model.ReachNone {
		t.Errorf("the service that systemd names: %+v", web)
	}
	for _, u := range r.Packages {
		switch u.Package {
		case "nginx":
			if u.How != model.HowRuns || u.Reach != model.ReachUnknown {
				t.Errorf("nobody told whose the ports are: %+v", u)
			}
		case "libssl3t64":
			t.Errorf("nobody could see who has it: %+v", u)
		}
	}
	if len(r.Ports) < 2 {
		t.Errorf("the ports without a program are missing: %+v", r.Ports)
	}
}

// Where the target has none of the tools, nothing is claimed.
func TestRunningNothingTold(t *testing.T) {
	r := Running(context.Background(), newScript(), debianWith("nginx"), nil)
	if r.Complete || len(r.Programs) != 0 || len(r.NotKnown) == 0 {
		t.Errorf("%+v", r)
	}
	if off := Running(context.Background(), &fakeTransport{rootfsTransport: &rootfsTransport{}, live: false}, debianWith(), nil); off != nil {
		t.Errorf("nothing runs on a file system: %+v", off)
	}
}

// A line that a process writes with its own name cannot take the place of another one.
func TestRunningHostileName(t *testing.T) {
	answers := aServer(true)
	for i := range answers {
		if strings.Contains(answers[i].pattern, "-name stat") {
			answers[i].out = statLine(500, "a\n1 (init) S 0", 0, 5) + answers[i].out
		}
	}
	r := Running(context.Background(), newScript(answers...), debianWith("nginx"), nil)
	if p := programNamed(t, r, "nginx", "root"); p.Processes != 1 {
		t.Errorf("%+v", p)
	}
	for _, p := range r.Programs {
		if strings.ContainsAny(p.Name, "\n\x1b") {
			t.Errorf("the name %q", p.Name)
		}
	}
}

func TestKernelParts(t *testing.T) {
	const rel, dir = "6.12.90+deb13.1-amd64", "/lib/modules/6.12.90+deb13.1-amd64/"
	config := strings.Repeat("CONFIG_FILLER=y\n", 1)
	for i := range 120 {
		config += fmt.Sprintf("CONFIG_X%d=y\n", i)
	}
	config += "CONFIG_NF_TABLES=m\n# CONFIG_BCACHE is not set\nCONFIG_NAME=\"m\"\nCONFIG_HZ=250\n"
	heads := "==> /proc/modules <==\nnf_tables 1 0 - Live 0x0\nsnd-hda 1 0 - Live 0x0\n\n==> /proc/sys/kernel/modules_disabled <==\n0\n\n==> " + dir + "modules.builtin <==\nkernel/fs/ext4/ext4.ko\n\n" +
		"==> /proc/sys/dev/tty/ldisc_autoload <==\n0\n\n==> /proc/sys/kernel/unprivileged_userns_clone <==\n0\n\n==> /boot/config-" + rel + " <==\n" + config
	answers := []scriptedAnswer{
		{pattern: `^head -v -c [0-9]+ -- /proc/modules /proc/sys`, out: heads, exit: 1},
		{pattern: `^find -H ` + regexp.QuoteMeta(strings.TrimSuffix(dir, "/")) + ` -maxdepth 1 .* -exec awk`, out: "D nf_tables:\nD sctp: libcrc32c udp-tunnel\nD tipc:\nD foo-bar:\nA net-pf-2-proto-132 sctp\nA net-pf-30 tipc\nA net-pf-9 x25\nA devname:fuse fuse\nS softdep sctp pre: crc-t10dif\n"},
		{pattern: `^find -H /dev -type c`, out: "/dev/null\n/dev/fuse\n/dev/pts/0\n", exit: 1},
		{pattern: `^stat -L -c %s %f %n -- /etc/modprobe\.d`, out: "4096 41ed /etc/modprobe.d\n", stderr: "stat: cannot statx '/run/modprobe.d': No such file or directory\nstat: cannot statx '/usr/local/lib/modprobe.d': No such file or directory\nstat: cannot statx '/usr/lib/modprobe.d': No such file or directory\nstat: cannot statx '/lib/modprobe.d': No such file or directory\n", exit: 1},
		{pattern: `^find -H /etc/modprobe\.d `, out: "81a4 /etc/modprobe.d/hard.conf\n"},
		{pattern: `^readlink -f -- /etc/modprobe\.d/hard\.conf$`, out: "/etc/modprobe.d/hard.conf\n"},
		{pattern: `^stat -L -c %s %f -- /etc/modprobe\.d/hard\.conf$`, out: "82 81a4\n"},
		{pattern: `^head -c [0-9]+ -- /etc/modprobe\.d/hard\.conf$`, out: "install sctp /bin/false\nblacklist tipc\nalias net-pf-9 off\nalias net_pf_77 own\n"},
		{pattern: `^stat -L -c %s %f -- ` + regexp.QuoteMeta(dir) + `modules\.order$`, out: "50 81a4\n"},
		{pattern: `^head -c [0-9]+ -- ` + regexp.QuoteMeta(dir) + `modules\.order$`, out: "kernel/drivers/extra/extra.ko\nkernel/fs/ntfs3/ntfs3.o\n"},
	}
	facts := func(running, onDisk string) *model.Facts {
		f := debianWith()
		f.Pkg["linux-image-"+rel] = model.PkgFact{Version: onDisk, Source: "linux-signed-amd64", SourceVersion: strings.Replace(onDisk, "-", "+", 1), Manager: model.ManagerDpkg}
		f.Pkg["kmod"] = model.PkgFact{Version: "34.2-2", Manager: model.ManagerDpkg}
		f.Kernel = &model.KernelFact{Release: rel, Package: "linux-image-" + rel, PackageVersion: running}
		return f
	}
	asked := false
	m, fact := KernelParts(context.Background(), newScript(answers...), facts("6.12.90-2", "6.12.90-2"), func(k *kernelparts.Machine) bool { asked = true; return k.Built == nil })
	if !asked || !m.Loaded["nf_tables"] || !m.Loaded["snd_hda"] || m.Loaded["ext4"] || !m.BuiltIn["ext4"] || !m.OnDisk["sctp"] || !m.OnDisk["foo_bar"] || !m.Built["ntfs3"] || !m.SameBuild {
		t.Errorf("the lists: %+v", m)
	}
	if m.Settings["NF_TABLES"] != 'm' || m.Settings["BCACHE"] != 'n' || m.Settings["NAME"] != 'n' || m.Settings["HZ"] != 'n' || m.Settings["X7"] != 'y' || m.Settings["GONE"] != 0 {
		t.Errorf("the settings: %v", m.Settings["NF_TABLES"])
	}
	if !m.Blocked("sctp") || m.Blocked("tipc") || m.Blocked("nf_tables") {
		t.Error("what modprobe does not load")
	}
	if a := m.Asks; a == nil || a.Disciplines || a.Namespaces || !a.Nodes["fuse"] || a.Nodes["pts/0"] || !a.Ignored("tipc") || a.Ignored("sctp") || !slices.Equal(a.Needs["sctp"], []string{"libcrc32c", "udp_tunnel", "crc_t10dif"}) {
		t.Errorf("what an account can have loaded: %+v", a)
	} else if slices.ContainsFunc(a.Names, func(x kernelparts.Ask) bool { return x.Part == "x25" }) || !slices.Contains(a.Names, kernelparts.Ask{Name: "net_pf_77", Part: "own"}) || !slices.Contains(a.Names, kernelparts.Ask{Name: "net-pf-30", Part: "tipc"}) {
		t.Errorf("the configuration gives other names: %+v", a.Names)
	}
	if fact.Release != rel || !slices.Equal(fact.Loaded, []string{"nf_tables", "snd_hda"}) || fact.OnDisk != 4 || fact.BuiltIn != 1 || fact.Blocked != 1 || len(fact.NotKnown) != 0 {
		t.Errorf("for the report: %+v", fact)
	}
	if fact.Settings != SettingsDigest(config) {
		t.Errorf("the number of the settings: %q", fact.Settings)
	}
	if other, fact := KernelParts(context.Background(), newScript(answers...), facts("6.12.90-2", "6.12.90-3"), nil); other.SameBuild || other.Built != nil || fact.Settings != "" {
		t.Errorf("another build of the same name lies on the disk: %+v %+v", other, fact)
	}
	none, fact := KernelParts(context.Background(), newScript(), facts("6.12.90-2", "6.12.90-2"), nil)
	if none.Loaded != nil || none.BuiltIn != nil || none.OnDisk != nil || none.Settings != nil || len(fact.NotKnown) != 5 {
		t.Errorf("a machine that tells nothing: %+v %q", none, fact.NotKnown)
	}
}

// The pipeline makes the same number from the package with the settings. The test
// test_the_number_of_the_settings_is_the_one_of_the_scanner there has this text too.
func TestSettingsDigest(t *testing.T) {
	text := "#\n# Linux/x86 6.12.122 Kernel Configuration\n#\nCONFIG_CC_VERSION_TEXT=\"gcc (Debian 14.2.0-19) 14.2.0\"\nCONFIG_B=m\n# CONFIG_A is not set\nCONFIG_A1=12\nCONFIG_A=y\n\n# end of it\n"
	if got := SettingsDigest(text); got != "bccea718fdde280450995c237eebb2237a99418ce80ac8c8870b2c2f98cbf7de" {
		t.Errorf("%s", got)
	}
	if SettingsDigest(text) == SettingsDigest(strings.Replace(text, "CONFIG_B=m", "CONFIG_B=y", 1)) || SettingsDigest(text) != SettingsDigest(strings.TrimSpace(text)) {
		t.Error("another setting makes another number, and nothing else does")
	}
}

// The search in the lists of dpkg has to find a file under both of its names, and nothing
// that only begins like it.
func TestDpkgOwnersPattern(t *testing.T) {
	var argv []string
	s := newScript()
	s.remoteFS.run = func(_ context.Context, a []string, _ time.Duration, _ int64) (*CommandResult, error) {
		argv = append(argv, a...)
		return &CommandResult{Stdout: []byte("/var/lib/dpkg/info/libstdc++6:amd64.list:/lib/x86_64-linux-gnu/libstdc++.so.6\n")}, nil
	}
	c := &collector{t: s, live: true, facts: &model.Facts{}}
	files := []string{"/usr/lib/x86_64-linux-gnu/libstdc++.so.6", "/lib/x86_64-linux-gnu/libstdc++.so.6"}
	for i := range 300 {
		files = append(files, fmt.Sprintf("/usr/lib/x86_64-linux-gnu/a-library-with-a-long-name-%d.so.1", i))
	}
	owner, err := c.dpkgOwners(context.Background(), files)
	if err != nil || owner[files[0]] != "libstdc++6" || owner[files[1]] != "libstdc++6" || len(owner) != 2 {
		t.Fatalf("%v, %v", owner, err)
	}
	found := false
	for _, a := range argv {
		if strings.HasPrefix(a, "(/usr)?(") {
			re := regexp.MustCompile("^(?:" + a + ")$")
			found = found || re.MatchString("/lib/x86_64-linux-gnu/libstdc++.so.6") && re.MatchString("/usr/lib/x86_64-linux-gnu/libstdc++.so.6")
			if re.MatchString("/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.33") || re.MatchString("/usr/lib/x86_64-linux-gnu/libstdcxx.so.6") {
				t.Errorf("the pattern is too wide: %.80s", a)
			}
		}
	}
	if !found {
		t.Error("no pattern has the file")
	}
}
