package collect

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// before puts answers in front of those of aServer, so that they count.
func before(answers ...scriptedAnswer) *scripted {
	return newScript(append(answers, aServer(true)...)...)
}

func usesOf(r *model.RunningFact) map[string]model.PackageUse {
	out := map[string]model.PackageUse{}
	for _, u := range r.Packages {
		out[u.Package] = u
	}
	return out
}

// Most of what the network or an account can start is no process while the scan looks: a job of
// cron, a server behind inetd or behind a socket with a process for each connection, a service
// that D-Bus starts for everybody, a program with capabilities or the rights of a group, the
// shell of a login, and what the kernel starts for a program that crashes.
func TestWhatStartsPrograms(t *testing.T) {
	list := func(pkg, file string) string { return "/var/lib/dpkg/info/" + pkg + ".list:" + file + "\n" }
	s := before(
		scriptedAnswer{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/usr/bin/curl\n/usr/bin/sh\n/usr/bin/find\n/usr/sbin/cron\n"},
		scriptedAnswer{pattern: `-name exe -exec stat`, out: "/proc/1/exe '/proc/1/exe' -> '/usr/lib/systemd/systemd'\n/proc/20/exe '/proc/20/exe' -> '/usr/sbin/cron'\n/proc/21/exe '/proc/21/exe' -> '/usr/sbin/inetd'\n/proc/22/exe '/proc/22/exe' -> '/usr/bin/dbus-daemon'\n"},
		scriptedAnswer{pattern: `-name stat -exec cat`, out: statLine(1, "systemd", 0, 0) + statLine(20, "cron", 0, 1) + statLine(21, "inetd", 0, 1) + statLine(22, "dbus-daemon", 0, 1)},
		scriptedAnswer{pattern: `-name maps -exec awk`, out: "> /proc/1/maps\n> /proc/20/maps\n> /proc/21/maps\n> /proc/22/maps\n"},
		scriptedAnswer{pattern: `^systemctl .* -- \*\.service`, out: "Id=git.socket\nActiveState=active\nUnitFileState=enabled\nTriggers=\nListen=[::]:9418 (Stream)\nAccept=yes\n\nId=boot.service\nActiveState=inactive\nUnitFileState=static\n" +
			"ExecMainStartTimestampMonotonic=5000000\nExecStart={ path=/usr/sbin/once ; argv[]=/usr/sbin/once ; ignore_errors=no }\nExecStartPre={ path=/usr/bin/checker ; argv[]=/usr/bin/checker -q ; ignore_errors=no }\n\n" +
			"Id=never.service\nActiveState=inactive\nUnitFileState=static\nExecMainStartTimestampMonotonic=0\nExecStart={ path=/usr/sbin/never ; argv[]=x ; ignore_errors=no }\n"},
		scriptedAnswer{pattern: `^systemctl .* -- git@connection\.service packagekit\.service$`, out: "Id=git@connection.service\nActiveState=inactive\nExecStart={ path=/usr/lib/git-core/git-daemon ; argv[]=x ; ignore_errors=no }\n\n" +
			"Id=pk.service\nActiveState=inactive\nUnitFileState=static\nExecStart={ path=/usr/libexec/packagekitd ; argv[]=x ; ignore_errors=no }\n"},
		scriptedAnswer{pattern: `^find -L /etc/crontab `, out: "J /etc/cron.d/check curl\nR /etc/cron.daily/tidy\nI telnet/tcp /usr/sbin/telnetd\nI 79/tcp4 /usr/sbin/fingerd\nD /usr/share/dbus-1/system-services/a.service Exec /usr/libexec/realmd\n" +
			"D /usr/share/dbus-1/system-services/b.service Exec /bin/false\nD /usr/share/dbus-1/system-services/b.service SystemdService packagekit.service\n"},
		scriptedAnswer{pattern: `^head .* /etc/services$`, out: "==> /etc/services <==\n# a list\nftp\t21/tcp\ntelnet\t\t23/tcp\n"},
		scriptedAnswer{pattern: `^head .* /proc/sys/kernel/core_pattern`, out: "==> /proc/sys/kernel/core_pattern <==\n|/usr/share/apport/apport -p%p\n\n==> /proc/sys/kernel/modprobe <==\n/sbin/modprobe\n\n==> /etc/passwd <==\nroot:x:0:0::/root:/usr/bin/sh\nwww:x:33:33::/var/www:/usr/sbin/nologin\n"},
		scriptedAnswer{pattern: `-perm -2001 `, out: "/usr/bin/wall\n"},
		scriptedAnswer{pattern: `^getcap -r `, out: "/usr/bin/mtr-packet cap_net_raw=ep\n/usr/bin/old-form = cap_net_raw+ep\n"},
		scriptedAnswer{pattern: `^ss -H`, out: "tcp LISTEN 0 5 0.0.0.0:23 0.0.0.0:* users:((\"inetd\",pid=21,fd=4))\ntcp LISTEN 0 5 127.0.0.1:79 0.0.0.0:* users:((\"inetd\",pid=21,fd=5))\n"},
		scriptedAnswer{pattern: `^find /var/lib/dpkg/info -name \*\.list -exec grep`, out: list("curl", "/usr/bin/curl") + list("tidy", "/etc/cron.daily/tidy") + list("telnetd", "/usr/sbin/telnetd") + list("fingerd", "/usr/sbin/fingerd") + list("realmd", "/usr/libexec/realmd") +
			list("packagekit", "/usr/libexec/packagekitd") + list("git", "/usr/lib/git-core/git-daemon") + list("apport", "/usr/share/apport/apport") + list("kmod", "/sbin/modprobe") + list("bash", "/usr/bin/sh") + list("bsdutils", "/usr/bin/wall") +
			list("mtr", "/usr/bin/mtr-packet") + list("old", "/usr/bin/old-form") + list("once", "/usr/sbin/once") + list("checker", "/usr/bin/checker") + list("never", "/usr/sbin/never")},
	)
	r := Running(context.Background(), s, debianWith("curl"), nil)
	if !r.Complete || r.JobsHidden || len(r.NotKnown) != 0 {
		t.Errorf("complete %v, jobs hidden %v, %q", r.Complete, r.JobsHidden, r.NotKnown)
	}
	uses := usesOf(r)
	for name, want := range map[string]model.PackageUse{
		"curl": {How: model.HowScheduled, Programs: []string{"curl"}}, "tidy": {How: model.HowScheduled, Programs: []string{"tidy"}},
		"telnetd": {How: model.HowOnDemand, Programs: []string{"telnetd"}, Reach: model.ReachAll}, "fingerd": {How: model.HowOnDemand, Programs: []string{"fingerd"}, Reach: model.ReachLocal},
		"git": {How: model.HowOnDemand, Programs: []string{"git-daemon"}, Reach: model.ReachAll}, "realmd": {How: model.HowAnyAccount, Programs: []string{"realmd"}}, "packagekit": {How: model.HowAnyAccount, Programs: []string{"packagekitd"}},
		"apport": {How: model.HowAnyAccount, Programs: []string{"apport"}}, "kmod": {How: model.HowAnyAccount, Programs: []string{"modprobe"}}, "bash": {How: model.HowAtLogin, Programs: []string{"sh"}}, "bsdutils": {How: model.HowAnyAccount, Programs: []string{"wall"}},
		"mtr": {How: model.HowAnyAccount, Programs: []string{"mtr-packet"}}, "old": {How: model.HowAnyAccount, Programs: []string{"old-form"}}, "once": {How: model.HowStarts, Programs: []string{"once"}, Reach: model.ReachNone}, "checker": {How: model.HowStarts, Programs: []string{"checker"}, Reach: model.ReachNone},
	} {
		if got := uses[name]; got.How != want.How || !slices.Equal(got.Programs, want.Programs) || got.Reach != want.Reach {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if u, ok := uses["never"]; ok {
		t.Errorf("a service that a person starts, and nobody has: %+v", u)
	}
	// A service of a timer or a socket is listed, what has done its work at the start is not.
	if p := programNamed(t, r, "git-daemon", ""); p.Starts != model.HowOnDemand || p.Unit != "git@.service" {
		t.Errorf("git-daemon: %+v", p)
	}
	if slices.ContainsFunc(r.Programs, func(p model.RunningProgram) bool { return p.Name == "once" || p.Name == "packagekitd" }) {
		t.Errorf("what nobody waits for is in the list: %+v", r.Programs)
	}
	telnet := programNamed(t, r, "telnetd", "")
	if telnet.Starts != model.HowOnDemand || telnet.Processes != 0 || !slices.Equal(telnet.Ports, []model.OpenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 23}}) {
		t.Errorf("telnetd: %+v", telnet)
	}
}

// Without cron or D-Bus their files start nothing, as in most containers.
func TestStartersThatDoNotRun(t *testing.T) {
	r := Running(context.Background(), before(
		scriptedAnswer{pattern: `^find -L /etc/crontab `, out: "J /etc/cron.d/check /usr/bin/curl\nD /usr/share/dbus-1/system-services/a.service Exec /usr/libexec/realmd\n"},
		scriptedAnswer{pattern: `^find /var/lib/dpkg/info -name \*\.list -exec grep`, out: "/var/lib/dpkg/info/curl.list:/usr/bin/curl\n/var/lib/dpkg/info/realmd.list:/usr/libexec/realmd\n"},
	), debianWith("curl"), nil)
	if uses := usesOf(r); uses["curl"].How != "" || uses["realmd"].How != "" {
		t.Errorf("%+v", uses)
	}
	// Then the files of cron are not searched for names either. They are when it can run unseen.
	for blind, s := range map[bool]*scripted{false: before(), true: before(scriptedAnswer{pattern: `^find -H /proc/999 -maxdepth 0`, out: "/proc/999\n"})} {
		Running(context.Background(), s, debianWith("curl"), []string{"curl"})
		at := slices.IndexFunc(s.calls, func(c string) bool { return strings.HasPrefix(c, "find -L /etc (") })
		if at < 0 || strings.Contains(s.calls[at], "-name cron* ") == blind {
			t.Errorf("blind %v: %d", blind, at)
		}
	}
}

// One thing that could not be looked at, and the look is not complete.
func TestIncompleteLooks(t *testing.T) {
	links := "/proc/300/exe '/proc/300/exe' -> '/usr/bin/python3.13'\n"
	hidden := "==> /proc/self/mountinfo <==\n22 28 0:20 / /proc rw,relatime shared:12 - proc proc rw,hidepid=%s\n\n==> /proc/self/status <==\nCapEff:\t%s\n"
	option := func(hidepid, caps string) scriptedAnswer {
		return scriptedAnswer{pattern: `^head .* /proc/self/mountinfo`, out: strings.Replace(strings.Replace(hidden, "%s", hidepid, 1), "%s", caps, 1)}
	}
	for what, c := range map[string]struct {
		answers        []scriptedAnswer
		complete, jobs bool
		says           string
	}{
		"everything can be seen":                          {nil, true, true, ""},
		"process 1 is not in the list (hidepid=2)":        {[]scriptedAnswer{{pattern: `-name exe -exec stat`, out: links}}, false, true, "hides the processes"},
		"a process is there and says nothing (hidepid=1)": {[]scriptedAnswer{{pattern: `^find -H /proc/999 -maxdepth 0`, out: "/proc/999\n"}}, false, true, "hides the processes"},
		"a silent process is gone at the second look":     {[]scriptedAnswer{{pattern: `^find -H /proc/999 -maxdepth 0`, out: ""}}, true, true, ""},
		"the option is set, and the account has no right": {[]scriptedAnswer{option("invisible", "0000000000000000")}, false, true, "hides the processes"},
		"the option is set, and root may look":            {[]scriptedAnswer{option("2", "000001ffffffffff")}, true, true, ""},
		"the option is off":                               {[]scriptedAnswer{option("0", "0000000000000000")}, true, true, ""},
		"the crontabs of others":                          {[]scriptedAnswer{{pattern: `^find -L /etc/crontab `, stderr: "find: '/var/spool/cron/crontabs': Permission denied\n", exit: 1}}, true, false, "not read all jobs"},
		"no awk":                                          {[]scriptedAnswer{{pattern: `^find -L /etc/crontab `, stderr: "find: 'awk': Is no program\n", exit: 1}}, true, false, "jobs of this machine cannot be read"},
		"the services of systemd":                         {[]scriptedAnswer{{pattern: `^systemctl`, exit: 1}}, false, true, "systemd does not tell"},
	} {
		r := Running(context.Background(), before(c.answers...), debianWith("nginx"), nil)
		if r.Complete != c.complete || r.JobsHidden == c.jobs {
			t.Errorf("%s: complete %v, jobs hidden %v, %q", what, r.Complete, r.JobsHidden, r.NotKnown)
		}
		if text := strings.Join(r.NotKnown, "\n"); c.says == "" && text != "" || !strings.Contains(text, c.says) {
			t.Errorf("%s: it says %q", what, text)
		}
	}
}

// A process that ends while the scan looks has no libraries any more. That is no doubt about
// the others. One that is there and tells nothing is.
func TestProcessThatEnds(t *testing.T) {
	maps := scriptedAnswer{pattern: `-name maps -exec awk`, out: "> /proc/1/maps\n> /proc/200/maps\n> /proc/201/maps\n> /proc/500/maps\n"} // 300 is missing
	there := scriptedAnswer{pattern: `^find -H /proc/300 -maxdepth 0`, out: "/proc/300\n"}
	zombie := strings.Replace(statLine(300, "python3", 0, 30), ") S ", ") Z ", 1)
	for what, c := range map[string]struct {
		answers  []scriptedAnswer
		complete bool
	}{
		"gone at the second look":         {[]scriptedAnswer{maps, {pattern: `^find -H /proc/300 -maxdepth 0`, exit: 1}}, true},
		"a zombie at the second look":     {[]scriptedAnswer{maps, there, {pattern: `^head .* /proc/300/stat$`, out: "==> /proc/300/stat <==\n" + zombie}}, true},
		"it tells when it is asked again": {[]scriptedAnswer{maps, there, {pattern: `^head .* /proc/300/stat$`, out: "==> /proc/300/stat <==\n" + statLine(300, "python3", 0, 30)}, {pattern: `^head .* /proc/300/maps$`, out: "==> /proc/300/maps <==\n7f00-7f01 r-xp 0 0 0 /usr/bin/python3.13\n"}}, true},
		"it is there and tells nothing":   {[]scriptedAnswer{maps, there, {pattern: `^head .* /proc/300/stat$`, out: "==> /proc/300/stat <==\n" + statLine(300, "python3", 0, 30)}}, false},
	} {
		if r := Running(context.Background(), before(c.answers...), debianWith("nginx"), nil); r.Complete != c.complete {
			t.Errorf("%s: complete %v, %q", what, r.Complete, r.NotKnown)
		}
	}
}

// BusyBox leaves the "timeout" of the scanner behind for a moment. It is no program of the
// machine, and that it is gone at the next look makes nothing unknown.
func TestOwnCommandsAreLeftOut(t *testing.T) {
	r := Running(context.Background(), newScript(
		scriptedAnswer{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/bin/sleep\n/bin/busybox\n"},
		scriptedAnswer{pattern: `-name exe -exec stat`, out: "/proc/1/exe '/proc/1/exe' -> '/bin/busybox'\n/proc/70/exe '/proc/70/exe' -> '/bin/busybox'\n/proc/71/exe '/proc/71/exe' -> '/bin/busybox'\n"},
		scriptedAnswer{pattern: `-name stat -exec cat`, out: statLine(1, "sleep", 0, 0) + statLine(70, "timeout", 0, 1000) + statLine(71, "sh", 0, 1000)},
		scriptedAnswer{pattern: `^head .* /proc/stat$`, out: "==> /proc/stat <==\nbtime 1766700000\n"},
		scriptedAnswer{pattern: `-name maps -exec awk`, out: "> /proc/1/maps\n/lib/ld-musl-x86_64.so.1\n"},
		scriptedAnswer{pattern: `^find -H /proc/71 -maxdepth 0`, exit: 1},
		scriptedAnswer{pattern: `^find -L /etc/crontab `},
		scriptedAnswer{pattern: `-perm -2001 `},
		scriptedAnswer{pattern: `^getcap -r `},
		scriptedAnswer{pattern: `^ss -H`},
		scriptedAnswer{pattern: `^apk info -W`, out: "/bin/busybox is owned by busybox-1.36.1-r15\n"},
	), &model.Facts{OS: &model.OSFact{ID: "alpine"}, Pkg: map[string]model.PkgFact{"busybox": {Version: "1.36.1-r15", Manager: model.ManagerAPK}}}, nil)
	if !r.Complete || len(r.NotKnown) != 0 || slices.ContainsFunc(r.Programs, func(p model.RunningProgram) bool { return p.Name == "timeout" }) || r.OthersRun != "" {
		t.Errorf("complete %v, others %q, %q, %+v", r.Complete, r.OthersRun, r.NotKnown, r.Programs)
	}
}

// A script is found by the name of its process, and by the service that it belongs to. A
// server with an interpreter in its memory runs the scripts of others.
func TestScriptsAndTheirPackages(t *testing.T) {
	r := Running(context.Background(), before(
		scriptedAnswer{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/usr/bin/glances\n/usr/bin/unattended-upgrade-shutdown\n"},
		scriptedAnswer{pattern: `-name exe -exec stat`, out: "/proc/1/exe '/proc/1/exe' -> '/usr/lib/systemd/systemd'\n/proc/30/exe '/proc/30/exe' -> '/usr/bin/python3.13'\n/proc/31/exe '/proc/31/exe' -> '/usr/lib/erlang/beam.smp'\n/proc/32/exe '/proc/32/exe' -> '/usr/sbin/apache2'\n/proc/33/exe '/proc/33/exe' -> '/usr/bin/python3.13'\n"},
		scriptedAnswer{pattern: `-name stat -exec cat`, out: statLine(1, "systemd", 0, 0) + statLine(30, "glances", 0, 1) + statLine(31, "beam.smp", 0, 1) + statLine(32, "apache2", 0, 1) + statLine(33, "unattended-upgr", 0, 1)},
		scriptedAnswer{pattern: `-name cgroup -exec awk`, out: "/proc/31/cgroup 0::/system.slice/rabbitmq-server.service\n"},
		scriptedAnswer{pattern: `-name maps -exec awk`, out: "> /proc/1/maps\n> /proc/30/maps\n> /proc/31/maps\n> /proc/32/maps\n/usr/lib/x86_64-linux-gnu/libpython3.13.so.1.0\n> /proc/33/maps\n"},
		scriptedAnswer{pattern: `^systemctl`, out: "Id=rabbitmq-server.service\nActiveState=active\nUnitFileState=enabled\nExecStart={ path=/usr/sbin/rabbitmq-server ; argv[]=x ; ignore_errors=no }\n"},
		scriptedAnswer{pattern: `^ss -H`, out: "tcp LISTEN 0 5 *:5672 *:* users:((\"beam.smp\",pid=31,fd=4))\n"},
		scriptedAnswer{pattern: `^find /var/lib/dpkg/info -name \*\.list -exec grep`, out: "/var/lib/dpkg/info/glances.list:/usr/bin/glances\n/var/lib/dpkg/info/python3.13-minimal.list:/usr/bin/python3.13\n/var/lib/dpkg/info/rabbitmq-server.list:/usr/sbin/rabbitmq-server\n" +
			"/var/lib/dpkg/info/erlang-base.list:/usr/lib/erlang/beam.smp\n/var/lib/dpkg/info/apache2-bin.list:/usr/sbin/apache2\n/var/lib/dpkg/info/systemd.list:/usr/lib/systemd/systemd\n/var/lib/dpkg/info/unattended-upgrades.list:/usr/bin/unattended-upgrade-shutdown\n"},
	), debianWith("glances"), nil)
	uses := usesOf(r)
	for name, reach := range map[string]model.Reach{"glances": model.ReachNone, "python3.13-minimal": model.ReachNone, "rabbitmq-server": model.ReachAll, "erlang-base": model.ReachAll, "unattended-upgrades": model.ReachNone} {
		if u := uses[name]; u.How != model.HowRuns || u.Reach != reach {
			t.Errorf("%s: %+v, want it to run and %s", name, u, reach)
		}
	}
	if !slices.Equal(r.Interpreters, []string{"erlang", "python"}) || r.OthersRun != "apache2" {
		t.Errorf("languages %v, runs what nobody knows: %q", r.Interpreters, r.OthersRun)
	}
	if p := programNamed(t, r, "glances", ""); p.Package != "glances" || p.With != "python3.13" {
		t.Errorf("%+v", p)
	}
}

// Nothing of the list may say who works at the machine: no directory of a person, whatever the
// place of these directories, nothing below one, and no address in the name of a service.
func TestPrivateNames(t *testing.T) {
	homes := []string{"/root", "/srv/accounts/eva"}
	for file, want := range map[string]string{
		"/home/jane/clients/acme/agent": "~/agent", "/srv/home/bernd.meier/bin/agent": "~/agent", "/data/users/clara.vogt/bin/agent": "~/agent", "/mnt/nas/homes/doris/agent": "~/agent", "/srv/accounts/eva/x/agent": "~/agent",
		"/root/acme/agent": "~/agent", "/mnt/disk/worker/app/agent": "~/agent", "/opt/app/bin/agent": "/opt/app/bin/agent", "/usr/local/bin/agent": "/usr/local/bin/agent", "/srv/shop/agent": "/srv/shop/agent", "/usr/lib/worker/agent": "/usr/lib/worker/agent",
	} {
		if got := withoutPerson(file, homes, "worker"); got != want {
			t.Errorf("%s: %s, want %s", file, got, want)
		}
	}
	for unit, want := range map[string]string{`mailsync@anna.schmidt\x40example.com.service`: "mailsync@.service", "nginx.service": "nginx.service", "": ""} {
		if got := template(unit); got != want {
			t.Errorf("%s: %s, want %s", unit, got, want)
		}
	}
}

// What a script names is looked through too, until nothing new comes. The own configuration
// of a program names it without starting it.
func TestNamedPrograms(t *testing.T) {
	r := Running(context.Background(), before(
		scriptedAnswer{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/usr/bin/vim\n/usr/bin/git\n/usr/bin/helper\n/usr/bin/rsync\n/usr/bin/gdb\n/usr/sbin/nginx\n/usr/bin/find\n"},
		scriptedAnswer{pattern: `^find -L /etc \(`, out: "N /etc/vim/vimrc\tvim\nP /etc/vim/vimrc\t/usr/bin/vim\nN /etc/supervisor/a.conf\thelper\n"},
		scriptedAnswer{pattern: `^find -L /usr/lib/udev/rules\.d`, stderr: "find: '/usr/lib/pm-utils': No such file or directory\n", exit: 1},
		scriptedAnswer{pattern: `^find -L /var/www`, exit: 1},
		scriptedAnswer{pattern: `^find -L .*/usr/bin/helper`, out: "N /usr/bin/helper\tgit\nP /usr/bin/helper\t/opt/tools/deploy.sh\n"},
		scriptedAnswer{pattern: `^find -L .*/opt/tools/deploy\.sh`, out: "N /opt/tools/deploy.sh\trsync\n"},
		scriptedAnswer{pattern: `^find -L .* -maxdepth 0 \(`},
		scriptedAnswer{pattern: `-exec awk -v a=.*want\[w\[i\]\]=1\}function out`, out: "> vim\n/usr/bin/vim\n/etc/vim/vimrc\n> git\n/usr/bin/git\n> rsync\n/usr/bin/rsync\n> gdb\n/usr/bin/gdb\n> doc\n/usr/share/doc/x\n"},
	), debianWith("vim", "git", "rsync", "gdb", "doc", "broken"), []string{"vim", "git", "rsync", "gdb", "doc", "broken", "not-installed"})
	if r.JobsHidden {
		t.Errorf("%q", r.NotKnown)
	}
	for name, want := range map[string]string{"git": "helper", "rsync": "deploy.sh", "vim": "", "gdb": ""} {
		if x := r.Looks[name]; !x.Read || !x.Programs || x.NamedBy != want {
			t.Errorf("%s: %+v, want it named by %q", name, x, want)
		}
	}
	if x := r.Looks["doc"]; !x.Read || x.Programs || x.Data || x.Libraries {
		t.Errorf("a package with a manual alone: %+v", x)
	}
	if x := r.Looks["broken"]; x.Read {
		t.Errorf("no list: %+v", x)
	}
	if _, ok := r.Looks["not-installed"]; ok || !slices.Contains(r.Started, "/opt/tools/deploy.sh") {
		t.Errorf("%v", r.Started)
	}
}

// Pages lie in a package, and the configuration of the web server or a link leads to them.
func TestServedPages(t *testing.T) {
	r := Running(context.Background(), before(
		scriptedAnswer{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/usr/sbin/nginx\n/usr/bin/find\n"},
		scriptedAnswer{pattern: `^find -L /etc \(`, out: "P /etc/nginx/a.conf\t/usr/share/phpmyadmin\nP /etc/apache2/apache2.conf\t/usr/share\n"},
		scriptedAnswer{pattern: `^find -H /var/www .* -type l `, out: "'/var/www/html/blog' -> '/usr/share/wordpress/'\n"},
		scriptedAnswer{pattern: `^find -L `, exit: 1},
		scriptedAnswer{pattern: `want\[w\[i\]\]=1\}function out`, out: "> wordpress\n/usr/share/wordpress/wp-login.php\n> phpmyadmin\n/usr/share/phpmyadmin/libraries/x.php\n> git\n/usr/share/gitweb/gitweb.cgi\n"},
	), debianWith("wordpress", "phpmyadmin", "git"), []string{"wordpress", "phpmyadmin", "git"})
	for name, want := range map[string]bool{"wordpress": true, "phpmyadmin": true, "git": false} {
		if x := r.Looks[name]; !x.Web || x.Served != want {
			t.Errorf("%s: %+v, want it served: %v", name, x, want)
		}
	}
	if r.Web != "nginx" {
		t.Errorf("the web server is %q", r.Web)
	}
}

// --- the programs for awk ------------------------------------------------------------------------

// awks are the versions of awk on this computer. Debian has mawk, Red Hat gawk, Alpine BusyBox.
func awks(t *testing.T) (out [][]string) {
	for _, c := range [][]string{{"mawk"}, {"gawk"}, {"original-awk"}, {"busybox", "awk"}, {"awk"}} {
		if p, err := exec.LookPath(c[0]); err == nil {
			if c[0] = p; exec.Command(c[0], append(slices.Clone(c[1:]), "BEGIN{}")...).Run() == nil {
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		t.Skip("there is no awk")
	}
	return out
}

func runAwk(t *testing.T, awk []string, args ...string) string {
	t.Helper()
	c := exec.Command(awk[0], append(slices.Clone(awk[1:]), args...)...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	var errors strings.Builder
	c.Stderr = &errors
	out, err := c.Output()
	if err != nil || errors.Len() > 0 {
		t.Fatalf("%v: %v %s", awk, err, errors.String())
	}
	return string(out)
}

func TestStartersProgram(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"etc/crontab":                                    "SHELL=/bin/sh\n# m h dom\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n25 6 * * * root test -x /usr/sbin/anacron || { cd / && run-parts /etc/cron.daily; }\n@reboot root /opt/x/start.sh --password=geheim\n",
		"etc/cron.d/check":                               "*/5 * * * * root TOKEN=geheim nice -n 10 /usr/bin/curl -s -u anna:geheim http://127.0.0.1/ | /usr/bin/gawk '{print $1}'\n",
		"etc/cron.daily/tidy":                            "#!/bin/sh\nmandb geheim\n",
		"var/spool/cron/crontabs/anna":                   "0 3 * * * rsync -a geheim@host:/x /y; (/usr/bin/git gc)\n",
		"var/spool/cron/atjobs/a0001":                    "#!/bin/sh\nPASSWORD=geheim; export PASSWORD\nvim\n",
		"etc/anacrontab":                                 "1\t5\tcron.daily\trun-parts /etc/cron.daily\n",
		"etc/inetd.conf":                                 "#daytime stream tcp nowait root internal\ntelnet\tstream\ttcp\tnowait\troot\t/usr/sbin/tcpd\t/usr/sbin/telnetd\necho stream tcp nowait root internal\n",
		"etc/xinetd.d/tftp":                              "service tftp\n{\n\tdisable = no\n\tserver = /usr/sbin/in.tftpd\n\tserver_args = -s geheim\n}\n",
		"etc/xinetd.d/rsync":                             "service rsync\n{\n\tdisable = yes\n\tserver = /usr/bin/rsync\n}\n",
		"usr/share/dbus-1/system-services/org.x.service": "[D-BUS Service]\nName=org.x\nExec=/usr/libexec/realmd --geheim\nUser=root\nSystemdService=realmd.service\n",
	}
	want := `A /var/spool/cron/atjobs/a0001
D /usr/share/dbus-1/system-services/org.x.service Exec /usr/libexec/realmd
D /usr/share/dbus-1/system-services/org.x.service SystemdService realmd.service
I telnet/tcp /usr/sbin/tcpd
I telnet/tcp /usr/sbin/telnetd
I tftp/ /usr/sbin/in.tftpd
I rsync/ /usr/bin/rsync
I- rsync/
J /etc/anacrontab run-parts
J /etc/cron.d/check /usr/bin/curl
J /etc/cron.d/check /usr/bin/gawk
J /etc/cron.d/check nice
J /etc/crontab /opt/x/start.sh
J /etc/crontab cd
J /etc/crontab run-parts
J /etc/crontab test
J /var/spool/cron/crontabs/anna /usr/bin/git
J /var/spool/cron/crontabs/anna rsync
R /etc/cron.daily/tidy`
	var names []string
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		names = append(names, p)
	}
	slices.Sort(names)
	for _, awk := range awks(t) {
		out := runAwk(t, awk, append([]string{startersProgram}, names...)...)
		if strings.Contains(out, "geheim") || strings.Contains(out, "TOKEN") || strings.Contains(out, "127.0.0.1") {
			t.Errorf("%v: an argument comes out: %s", awk, out)
		}
		got := uniqueStrings(strings.Split(strings.TrimSpace(strings.ReplaceAll(out, dir, "")), "\n")...)
		slices.Sort(got)
		lines := strings.Split(want, "\n")
		slices.Sort(lines)
		if !slices.Equal(got, lines) {
			t.Errorf("%v:\n%s\nwant\n%s", awk, strings.Join(got, "\n"), want)
		}
	}
}

func TestNamesProgram(t *testing.T) {
	dir := t.TempDir()
	script, elf, list := filepath.Join(dir, "job.sh"), filepath.Join(dir, "program"), filepath.Join(dir, "empty")
	text := "#!/usr/bin/python3\n# git is not started here\nx=1 # nor curl\nif [ -x /usr/bin/vim.basic ]; then \"${TAR:-tar}\" cf - . | gzip; fi\n. /opt/tools/lib.sh\nrm -rf /tmp/x.$$ -perl. nogit gitk\n; rsync in a file of ini\n"
	for name, data := range map[string]string{script: text, elf: "\x7fELF\x02\x01git curl\n", list: ""} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, awk := range awks(t) {
		out := runAwk(t, awk, "-v", "a=git curl tar", "-v", "b=python3 vim.basic perl rsync", "-v", "p=1", namesProgram, list, script, elf)
		got := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, script, "S")), "\n")
		slices.Sort(got)
		if want := []string{"N S\tperl", "N S\tpython3", "N S\ttar", "N S\tvim.basic", "P S\t/opt/tools/lib.sh", "P S\t/usr/bin/python3", "P S\t/usr/bin/vim.basic"}; !slices.Equal(slices.DeleteFunc(got, func(l string) bool { return strings.HasPrefix(l, "P S\t/tmp/") }), want) {
			t.Errorf("%v: %q, want %q", awk, got, want)
		}
	}
}

func TestFilesProgram(t *testing.T) {
	dir := t.TempDir()
	one, two := filepath.Join(dir, "git.list"), filepath.Join(dir, "libx:amd64.list")
	for name, data := range map[string]string{one: "/.\n/usr\n/usr/bin\n/usr/bin/git\n/usr/lib\n/usr/lib/git-core\n/usr/lib/git-core/git-daemon\n/usr/share\n/usr/share/doc\n/usr/share/doc/git\n/usr/share/doc/git/copyright\n", two: "/.\n/usr\n/usr/lib/libx.so.1\n",
		filepath.Join(dir, "other.list"): "/.\n/usr/bin/other\n"} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, awk := range awks(t) {
		if got, want := runAwk(t, awk, "-v", "a=git libx", filesProgram, one, two, filepath.Join(dir, "other.list")), "> git\n/.\n/usr/bin/git\n/usr/lib/git-core/git-daemon\n> libx\n/.\n/usr/lib/libx.so.1\n"; got != want {
			t.Errorf("%v:\n%s\nwant\n%s", awk, got, want)
		}
	}
}

func TestPartsProgram(t *testing.T) {
	dir := t.TempDir()
	var names []string
	for name, data := range map[string]string{
		"modules.dep":     "kernel/net/sctp/sctp.ko.xz: kernel/net/ipv4/udp_tunnel.ko.xz kernel/lib/libcrc32c.ko.xz\nkernel/fs/fuse/fuse.ko.zst:\n",
		"modules.alias":   "# Aliases\nalias pci:v00008086d*sv* e1000\nalias net-pf-2-proto-132 sctp\nalias devname:fuse fuse\nalias ip_set_hash:ip ip_set_hash_ip\nalias usb:v1* x\n",
		"modules.softdep": "# Soft\nsoftdep sctp pre: crc32c\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		names = append(names, p)
	}
	for _, awk := range awks(t) {
		got := strings.Split(strings.TrimSpace(runAwk(t, awk, append([]string{partsProgram}, names...)...)), "\n")
		slices.Sort(got)
		want := []string{"A devname:fuse fuse", "A ip_set_hash:ip ip_set_hash_ip", "A net-pf-2-proto-132 sctp", "B e1000 pci", "B x usb", "D fuse:", "D sctp: udp_tunnel libcrc32c", "S # Soft", "S softdep sctp pre: crc32c"}
		if !slices.Equal(got, want) {
			t.Errorf("%v: %q, want %q", awk, got, want)
		}
	}
}

// find takes "{}" in any word for a place to put the files, and refuses to run.
func TestProgramsHaveNoBraces(t *testing.T) {
	for _, p := range []string{startersProgram, namesProgram, filesProgram, partsProgram, mapsProgram, groupProgram} {
		if strings.Contains(p, "{}") || len(p) > maxArgLen || regexp.MustCompile(`[^\x20-\x7e]`).MatchString(p) {
			t.Errorf("find or the line to the target cannot carry this: %.80s", p)
		}
	}
}

// Busybox is many programs in one file. Started as "busybox httpd" the process has the name of
// busybox, and the word behind it says which one it is. Nothing else of the command line is kept.
// A cron that runs like this starts jobs.
func TestBusyboxStartedByItsName(t *testing.T) {
	line := func(pid int, words ...string) string {
		return "==> /proc/" + strconv.Itoa(pid) + "/cmdline <==\n" + strings.Join(words, "\x00") + "\x00\n"
	}
	look := func(lines string) *model.RunningFact {
		return Running(context.Background(), newScript(
			scriptedAnswer{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/bin/busybox\n"},
			scriptedAnswer{pattern: `-name exe -exec stat`, out: "/proc/1/exe '/proc/1/exe' -> '/bin/busybox'\n/proc/20/exe '/proc/20/exe' -> '/bin/busybox'\n/proc/21/exe '/proc/21/exe' -> '/bin/busybox'\n"},
			scriptedAnswer{pattern: `-name stat -exec cat`, out: statLine(1, "init", 0, 0) + statLine(20, "busybox", 0, 1) + statLine(21, "busybox", 0, 1)},
			scriptedAnswer{pattern: `^head .* /proc/stat$`, out: "==> /proc/stat <==\nbtime 1766700000\n"},
			scriptedAnswer{pattern: `^head -v -c 64 -- /proc/20/cmdline /proc/21/cmdline$`, out: lines},
			scriptedAnswer{pattern: `-name maps -exec awk`, out: "> /proc/1/maps\n> /proc/20/maps\n> /proc/21/maps\n"},
			scriptedAnswer{pattern: `^find -L /etc/crontab `},
			scriptedAnswer{pattern: `-perm -2001 `},
			scriptedAnswer{pattern: `^getcap -r `},
			scriptedAnswer{pattern: `^ss -H`},
			scriptedAnswer{pattern: `^apk info -W`, out: "/bin/busybox is owned by busybox-1.36.1-r15\n"},
		), &model.Facts{OS: &model.OSFact{ID: "alpine"}, Pkg: map[string]model.PkgFact{"busybox": {Version: "1.36.1-r15", Manager: model.ManagerAPK}}}, nil)
	}
	for what, c := range map[string]struct {
		lines string
		httpd string // what the condition about its web server gets
		names []string
	}{
		"its name":                       {line(20, "busybox", "httpd", "-p", "8088") + line(21, "/bin/busybox", "telnetd"), applies.Runs, []string{"httpd", "telnetd"}},
		"a word that is no program":      {line(20, "busybox", "S3cret!", "x") + line(21, "busybox", "crond"), "?", []string{"busybox", "crond"}},
		"a word that was cut off":        {line(20, "busybox", "crond") + "==> /proc/21/cmdline <==\nbusybox\x00htt\n", "?", []string{"busybox", "crond"}},
		"nobody tells the command lines": {"", "?", []string{"busybox"}},
	} {
		r := look(c.lines)
		var names []string
		for _, p := range r.Programs {
			if p.Package != "busybox" {
				t.Errorf("%s: %+v", what, p)
			}
			if p.Name != "init" && !slices.Contains(names, p.Name) {
				names = append(names, p.Name)
			}
		}
		slices.Sort(names)
		if !slices.Equal(names, c.names) {
			t.Errorf("%s: %v, want %v", what, names, c.names)
		}
		got := (&reader{running: r}).applets([]string{"httpd"})
		if v := got.Values; c.httpd == "?" && got.Unread == "" || c.httpd != "?" && !slices.Equal(v, []string{c.httpd}) {
			t.Errorf("%s: its web server: %+v, want %s", what, got, c.httpd)
		}
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), "8088") || strings.Contains(string(raw), "S3cret") {
			t.Errorf("%s: a part of a command line is in the facts: %s", what, raw)
		}
	}
	look20 := func(name string, part string) string {
		r := &runLook{byPID: map[int]*runs{20: {procEntry: &procEntry{pid: 20, comm: name, exe: "/bin/busybox"}, part: part}}}
		return r.runsOne(cronRE)
	}
	for _, c := range [][3]string{{"busybox", "crond", "crond"}, {"busybox", "httpd", ""}, {"busybox", "", "busybox"}, {"sleep", "", ""}, {"crond", "", "crond"}} {
		if got := look20(c[0], c[1]); got != c[2] {
			t.Errorf("a process %q with the part %q: the cron that runs is %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
