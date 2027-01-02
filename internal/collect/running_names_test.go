package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// loggedIn is a scripted target with the account of a login.
type loggedIn struct {
	*scripted
	account string
}

func (l loggedIn) loginAs() string { return l.account }

// aDatabase is a server as an ordinary account sees it: no file of a program and no owner of a
// port. MariaDB starts with a shell, PostgreSQL with a program of its own.
func aDatabase() []scriptedAnswer {
	units := "0::/system.slice/"
	return []scriptedAnswer{
		{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/usr/sbin/sshd\n/usr/sbin/mariadbd\n/usr/bin/redis-check-rdb\n/usr/bin/redis-server\n/usr/sbin/cron\n/usr/bin/sh\n/bin/sh\n/usr/bin/ls\n/bin/ls\n/usr/bin/cat\n/bin/cat\n"},
		{pattern: `^head .* /proc/self/mountinfo`, out: "==> /proc/self/mountinfo <==\n22 28 0:20 / /proc rw,nosuid shared:12 - proc proc rw\n\n==> /proc/self/status <==\nCapEff:\t0000000000000000\n\n==> /proc/uptime <==\n8640000.10 1.0\n"},
		{pattern: `-name exe -exec stat`, out: "/proc/1/exe '/proc/1/exe'\n/proc/20/exe '/proc/20/exe'\n/proc/30/exe '/proc/30/exe'\n/proc/40/exe '/proc/40/exe'\n/proc/50/exe '/proc/50/exe'\n/proc/60/exe '/proc/60/exe'\n/proc/61/exe '/proc/61/exe'\n", exit: 1},
		{pattern: `^head .* /proc/stat$`, out: "==> /proc/stat <==\nbtime 1766700000\n"},
		{pattern: `-name stat -exec cat`, out: statLine(1, "systemd", 0, 0) + statLine(20, "sshd", 0, 5) + statLine(30, "mariadbd", 0, 6) + statLine(40, "postgres", 0, 7) + statLine(50, "systemd-journal", 0, 1) + statLine(60, "sshd", 0, 900) + statLine(61, "odd", 0, 9)},
		{pattern: `-exec stat -c %n %U %u`, out: "/proc/1 root 0\n/proc/20 root 0\n/proc/30 mysql 101\n/proc/40 postgres 102\n/proc/50 root 0\n/proc/60 provaset 998\n/proc/61 root 0\n"},
		{pattern: `-name cgroup -exec awk`, out: "/proc/1/cgroup 0::/init.scope\n/proc/20/cgroup " + units + "ssh.service\n/proc/30/cgroup " + units + "mariadb.service\n/proc/40/cgroup " + units + "system-postgresql.slice/postgresql@15-main.service\n/proc/50/cgroup " + units + "systemd-journald.service\n/proc/60/cgroup 0::/user.slice/user-998.slice/session-3.scope\n/proc/61/cgroup 0::/x\n"},
		{pattern: `^head .* /proc/self/cgroup$`, out: "==> /proc/self/cgroup <==\n0::/user.slice/user-998.slice/session-3.scope\n"},
		{pattern: `-name maps -exec awk`, exit: 1},
		{pattern: `^stat -L -c %s %f -- /run/systemd/system$`, out: "40 41ed\n"},
		{pattern: `^systemctl --no-pager show`, out: `Id=ssh.service
ActiveState=active
UnitFileState=enabled
ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }

Id=mariadb.service
ActiveState=active
UnitFileState=enabled
ExecStart={ path=/bin/sh ; argv[]=/bin/sh -c exec mariadbd --secret=hunter2 ; ignore_errors=no }

Id=postgresql@15-main.service
ActiveState=active
UnitFileState=enabled-runtime
ExecStart={ path=/usr/bin/pg_ctlcluster ; argv[]=pg_ctlcluster start ; ignore_errors=no }

Id=postgresql.service
ActiveState=active
UnitFileState=enabled
ExecStart={ path=/bin/true ; argv[]=/bin/true ; ignore_errors=no }
`},
		{pattern: `^find -L /etc/crontab `, exit: 1},
		{pattern: `^head .* /proc/sys/kernel/core_pattern`, out: "==> /etc/passwd <==\nroot:x:0:0:root:/root:/usr/bin/sh\n"},
		{pattern: `-perm -4001 .* -print$`},
		{pattern: `^getcap -r `},
		{pattern: `^ss -H -lntup$`, out: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 80 0.0.0.0:3306 0.0.0.0:*\n"},
		{pattern: `^find /var/lib/dpkg/info -name \*\.list -exec grep -HxE -e \(/usr\)\?/\(lib\|libexec\)/\[\^ \]\*/\(.*postgres`, out: "/var/lib/dpkg/info/postgresql-15.list:/usr/lib/postgresql/15/bin/postgres\n/var/lib/dpkg/info/systemd.list:/lib/systemd/systemd-journald\n/var/lib/dpkg/info/systemd.list:/lib/systemd/systemd\n"},
		{pattern: `^find /var/lib/dpkg/info -name \*\.list -exec grep -HxE -e`, out: `/var/lib/dpkg/info/openssh-server.list:/usr/sbin/sshd
/var/lib/dpkg/info/mariadb-server-core.list:/usr/sbin/mariadbd
/var/lib/dpkg/info/postgresql-15.list:/usr/lib/postgresql/15/bin/postgres
/var/lib/dpkg/info/systemd.list:/lib/systemd/systemd-journald
/var/lib/dpkg/info/systemd.list:/lib/systemd/systemd
`},
	}
}

// What this account may not look into is found by the name of its process, which is for
// everybody: the one package that has such a program. That it is a name alone is said, and so
// is that nobody sees whether it has a port. No command line is asked for.
func TestProgramsByTheirNames(t *testing.T) {
	s := loggedIn{newScript(aDatabase()...), "provaset"}
	r := Running(context.Background(), s, debianWith("openssh-server", "mariadb-server-core", "postgresql-15", "systemd"), nil)
	for _, want := range []struct{ name, account, pkg string }{{"mariadbd", "mysql", "mariadb-server-core"}, {"postgres", "postgres", "postgresql-15"}, {"systemd-journald", "root", "systemd"}} {
		if p := programNamed(t, r, want.name, want.account); p.Package != want.pkg || p.Version != "1-1" || !p.ByName || !p.PortsHidden || p.Place != "" {
			t.Errorf("%s: %+v", want.name, p)
		}
	}
	if p := programNamed(t, r, "sshd", "root"); p.Package != "openssh-server" || p.ByName || !p.PortsHidden { // its service names the file
		t.Errorf("sshd: %+v", p)
	}
	if p := programNamed(t, r, "odd", "root"); p.Package != "" || p.ByName || p.NoPackage {
		t.Errorf("a name that no package has: %+v", p)
	}
	for _, p := range r.Programs {
		if p.Name == "sshd" && p.Account == "provaset" {
			t.Errorf("the login of the scan is no program of the machine: %+v", p)
		}
		if p.Name == "true" {
			t.Errorf("a service that starts nothing: %+v", p)
		}
	}
	if r.Complete {
		t.Error("the list says that it is complete")
	}
	for _, call := range s.calls {
		if strings.Contains(call, "cmdline") {
			t.Errorf("a command line was asked for: %s", call)
		}
	}
	if text, _ := json.Marshal(r); strings.Contains(string(text), "hunter2") {
		t.Errorf("a secret: %s", text)
	}
	// Two packages with such a program: nobody knows which one it is.
	answers := aDatabase()
	for i := range answers {
		answers[i].out = strings.ReplaceAll(answers[i].out, "/var/lib/dpkg/info/mariadb-server-core.list:/usr/sbin/mariadbd\n", "/var/lib/dpkg/info/mariadb-server-core.list:/usr/sbin/mariadbd\n/var/lib/dpkg/info/other-server.list:/usr/local/sbin/mariadbd\n")
		answers[i].out = strings.ReplaceAll(answers[i].out, "/usr/sbin/mariadbd\n/usr/bin/redis-check", "/usr/sbin/mariadbd\n/usr/local/sbin/mariadbd\n/usr/bin/redis-check")
	}
	r = Running(context.Background(), loggedIn{newScript(answers...), "provaset"}, debianWith("openssh-server", "mariadb-server-core", "other-server"), nil)
	if p := programNamed(t, r, "mariadbd", "mysql"); p.Package != "" {
		t.Errorf("one of two: %+v", p)
	}
}

// with puts other answers in the place of those of a machine.
func withAnswers(answers []scriptedAnswer, change map[string]func(string) string) []scriptedAnswer {
	for i := range answers {
		for word, f := range change {
			if strings.Contains(answers[i].pattern, word) {
				answers[i].out = f(answers[i].out)
			}
		}
	}
	return answers
}

// A file that is not there any more is an update only when another one is in its place. A
// library that was replaced leaves the version of the program as it is.
func TestProgramsWithoutTheirFile(t *testing.T) {
	gone := func(there string) *model.RunningFact {
		answers := withAnswers(aServer(true), map[string]func(string) string{"-name exe -exec stat": func(s string) string {
			s = strings.ReplaceAll(s, "'/usr/sbin/nginx'", "'/usr/sbin/nginx (deleted)'")
			return strings.Replace(s, "'/home/jane/bin/tool'", "'/opt/app/tool (deleted)'", 1)
		}})
		answers = append([]scriptedAnswer{{pattern: `^find -H /opt/app/tool /usr/sbin/nginx -maxdepth 0 -print$`, out: there, exit: 1}}, answers...)
		return Running(context.Background(), newScript(answers...), debianWith("nginx", "zlib1g", "libssl3t64"), nil)
	}
	r := gone("/usr/sbin/nginx\n")
	if p := programNamed(t, r, "nginx", "root"); !p.Old || !p.OldFile || p.Gone {
		t.Errorf("after an update: %+v", p)
	}
	tool := programNamed(t, r, "tool", "1000")
	if !tool.Old || !tool.OldFile || !tool.Gone || tool.Place != "/opt/app/tool" || !tool.NoPackage {
		t.Errorf("its file was deleted: %+v", tool)
	}
	uses := map[string]bool{}
	for _, u := range r.Packages {
		uses[u.Package] = u.Old
	}
	if !uses["zlib1g"] || !uses["nginx"] || uses["libssl3t64"] {
		t.Errorf("packages with an old file in use: %v", uses)
	}
	// The library alone: the program is the installed one.
	r = Running(context.Background(), newScript(aServer(true)...), debianWith("nginx"), nil)
	if p := programNamed(t, r, "tool", "1000"); !p.Old || p.OldFile || p.Gone {
		t.Errorf("an old library: %+v", p)
	}
}

// The name of an account in a path is no home directory when the machine says that its home is
// another one.
func TestPlaceOfAProgram(t *testing.T) {
	run := func(passwd string) string {
		r := Running(context.Background(), newScript(withAnswers(aServer(true), map[string]func(string) string{
			"-name exe -exec stat": func(s string) string {
				return strings.Replace(s, "'/home/jane/bin/tool'", "'/opt/app/worker'", 1)
			},
			`%n %U %u`:     func(s string) string { return strings.Replace(s, "/proc/500 UNKNOWN 1000", "/proc/500 app 1000", 1) },
			"core_pattern": func(s string) string { return s + passwd },
			"-name stat":   func(s string) string { return strings.Replace(s, "(tool)", "(worker)", 1) },
		})...), debianWith("nginx"), nil)
		return programNamed(t, r, "worker", "app").Place
	}
	for passwd, want := range map[string]string{
		"app:x:1000:1000::/home/app:/bin/sh\n": "/opt/app/worker", // its home is elsewhere
		"app:x:1000:1000::/opt/app:/bin/sh\n":  "~/worker",
		"":                                     "~/worker", // nobody has told: the careful guess
	} {
		if got := run(passwd); got != want {
			t.Errorf("with %q: %q, want %q", passwd, got, want)
		}
	}
}

// A machine can write any number into the time of a process. One that cannot be is not known,
// and the answer can still be stored.
func TestStartThatCannotBe(t *testing.T) {
	for _, ticks := range []string{"9000000000000000000", "-500", "3000000000000"} {
		r := Running(context.Background(), newScript(withAnswers(aServer(true), map[string]func(string) string{
			"-name stat": func(s string) string {
				return strings.Replace(s, fmt.Sprintf("0 20 0 1 0 %d 0", 20*clockTicks), "0 20 0 1 0 "+ticks+" 0", 1)
			},
		})...), debianWith("nginx"), nil)
		if p := programNamed(t, r, "nginx", "root"); !p.Since.IsZero() {
			t.Errorf("%s: since %v", ticks, p.Since)
		}
		if _, err := json.Marshal(r); err != nil {
			t.Errorf("%s: %v", ticks, err)
		}
	}
}

// A list of ports that is cut says so, and what everybody reaches stays in it.
func TestTooManyPorts(t *testing.T) {
	var ss strings.Builder
	for i := range 700 {
		fmt.Fprintf(&ss, "tcp LISTEN 0 5 127.0.0.1:%d 0.0.0.0:*\n", 1000+i)
	}
	ss.WriteString("tcp LISTEN 0 5 0.0.0.0:60000 0.0.0.0:*\n")
	r := Running(context.Background(), newScript(withAnswers(aServer(true), map[string]func(string) string{"^ss -H": func(string) string { return ss.String() }})...), debianWith("nginx"), nil)
	if len(r.Ports) != maxShownPorts || !slices.ContainsFunc(r.Ports, func(p model.OpenPort) bool { return p.Port == 60000 }) {
		t.Errorf("%d ports, the last one is %+v", len(r.Ports), r.Ports[len(r.Ports)-1])
	}
	if !slices.Contains(r.NotKnown, "701 ports are open, and only 500 of them are listed") {
		t.Errorf("not known: %q", r.NotKnown)
	}
}
