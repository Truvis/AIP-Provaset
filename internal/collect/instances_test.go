package collect

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"sort"
	"strings"
	"testing"

	"provaset/internal/model"
)

// programBytes is a program file long enough to be told apart from others by
// its size and its beginning.
func programBytes(name string) string { return strings.Repeat("\x7fELF "+name+" ", 4000) }

// debianHost has the files of a Debian with some servers, and nothing that
// starts them.
func debianHost(more map[string]string) map[string]string {
	files := map[string]string{
		"/etc/os-release":                           "ID=debian\nVERSION_ID=12\n",
		"/usr/sbin/sshd":                            programBytes("sshd"),
		"/usr/sbin/nginx":                           programBytes("nginx"),
		"/usr/sbin/smbd":                            programBytes("smbd"),
		"/usr/sbin/samba":                           programBytes("samba"),
		"/usr/sbin/telnetd":                         programBytes("telnetd"),
		"/usr/bin/redis-server":                     programBytes("redis"),
		"/usr/lib/systemd/systemd":                  programBytes("systemd"),
		"/usr/bin/bash":                             programBytes("bash"),
		"/etc/ssh/sshd_config":                      "Port 22\nPasswordAuthentication no\n",
		"/etc/ssh/mgmt":                             "Port 2222\nPasswordAuthentication yes\n",
		"/etc/nginx/nginx.conf":                     "events {}\nhttp { server { listen 80; } }\n",
		"/etc/nginx/other.conf":                     "events {}\nhttp { server { listen 8080; rewrite ^/a /b; } }\n",
		"/etc/samba/smb.conf":                       "[global]\nserver role = standalone server\n",
		"/etc/samba/dc.conf":                        "[global]\nserver role = dc\n",
		"/etc/redis/redis.conf":                     "port 6379\n",
		"/bin":                                      "-> usr/bin",
		"/sbin":                                     "-> usr/sbin",
		"/lib":                                      "-> usr/lib",
		"/run/systemd/system/":                      "",
		"/etc/systemd/system/":                      "",
		"/usr/lib/systemd/system/":                  "",
		"/etc/systemd/system.conf":                  "[Manager]\n",
		"/usr/share/doc/something/x":                "",
		"/usr/lib/systemd/libsystemd-shared-252.so": "",
	}
	maps.Copy(files, more)
	return files
}

const (
	sshUnit = "[Unit]\nDescription=OpenBSD Secure Shell server\n[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStartPre=/usr/sbin/sshd -t\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n" +
		"ExecReload=/usr/sbin/sshd -t\nExecReload=/bin/kill -HUP $MAINPID\n[Install]\nWantedBy=multi-user.target\nAlias=sshd.service\n"
	wants = "/etc/systemd/system/multi-user.target.wants/"
)

// sshdOn is a running sshd that listens on a port.
func sshdOn(pid int, unit string, port int, argv ...string) fakeProc {
	return fakeProc{pid: pid, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd", unit: unit, listen: []int{port},
		argv: []string{fmt.Sprintf("sshd: %s [listener] 0 of 10-100 startups", strings.Join(argv, " "))}}
}

const systemctlShow = "systemctl --no-pager show --property=Id,ActiveState,UnitFileState,FragmentPath,DropInPaths,ExecStart,ExecStartPre,ExecStartPost,ExecReload,MainPID -- *.service *.socket"

// booted are the answers of a running systemd 252: units are the blocks of the
// units it has loaded, env the lines of its environment.
func booted(env string, units ...string) map[string]fakeCmd {
	return map[string]fakeCmd{
		"systemctl --no-pager show --property=UnitPath,Version": {stdout: "Version=252 (252.39-1~deb12u1)\nUnitPath=" + strings.Join(systemdPath, " ") + "\n"},
		"systemctl --no-pager show-environment":                 {stdout: "LANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n" + env},
		systemctlShow:                                           {stdout: strings.Join(append([]string{"Id=systemd-journald.service\nActiveState=active\nUnitFileState=static\n"}, units...), "\n")},
	}
}

// instText writes the instances of a program, one on a line:
//
//	kind name [enabled] [running] exe args | config | key=value | ?part
//
// A state that is not known is written as "enabled?".
func instText(facts *model.Facts, program string) string {
	list, ok := facts.Instances[program]
	if !ok {
		return "unknown: " + reasonOf(facts, model.UnknownInstances(program))
	}
	var lines []string
	for _, i := range list {
		words := []string{i.Start, i.Name}
		for word, v := range map[string]*bool{"enabled": i.Enabled, "running": i.Running, "replaced": i.Replaced} {
			switch {
			case v == nil:
				words = append(words, word+"?")
			case *v:
				words = append(words, word)
			}
		}
		sort.Strings(words[2:])
		words = append(words, i.Exe)
		words = append(words, i.Args...)
		line := strings.Join(words, " ")
		if len(i.Config) > 0 {
			line += " | " + strings.Join(i.Config, " ")
		}
		for _, key := range sortedKeys(i.Settings) {
			line += " | " + key + "=" + settingText(i.Settings[key])
		}
		for _, u := range i.Unknown {
			if part := u.Path; part != "enabled" && part != "running" && part != "replaced" && part != "listen" {
				line += " | ?" + part
			}
		}
		lines = append(lines, line)
	}
	if reasonOf(facts, model.UnknownInstancesComplete(program)) != "" {
		lines = append(lines, "more?")
	}
	return strings.Join(lines, "\n")
}

type instCase struct {
	name    string
	program string // sshd when empty
	files   map[string]string
	procs   []fakeProc
	cmds    map[string]fakeCmd
	want    string
	// why are pieces that must stand in a reason, "part: text" for the first
	// instance that has the part unknown.
	why []string
}

var instKeys = map[string][]string{
	"sshd": {"passwordauthentication", "port"}, "nginx": {"listen", "rewrite"}, "smbd": {"global/server role"}, "samba": {"global/server role"},
	"redis-server": {"port"}, "httpd": {"listen"},
}

func runInstCases(t *testing.T, base func(map[string]string) map[string]string, cases []instCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			program := c.program
			if program == "" {
				program = "sshd"
			}
			if c.cmds == nil {
				c.cmds = booted("")
			}
			tr := fakeHost(t, withProcs(base(c.files), c.procs...), c.cmds)
			facts := collectOK(t, tr, instReq(program, instKeys[program]...))
			if got := instText(facts, program); got != strings.TrimSpace(c.want) {
				raw, _ := json.MarshalIndent(facts.Instances[program], "", " ")
				t.Errorf("got\n%s\nwant\n%s\nunknown %v\n%s", got, strings.TrimSpace(c.want), facts.Unknown, raw)
			}
			raw, _ := json.Marshal(facts)
			if strings.Contains(string(raw), marker) {
				t.Errorf("a secret is in the facts: %s", raw)
			}
			for _, w := range c.why {
				if !strings.Contains(strings.ReplaceAll(string(raw), `","reason":"`, ": "), w) {
					t.Errorf("no reason %q in %s", w, raw)
				}
			}
		})
	}
}

// The states that the first detections took for "not exposed".
func TestInstancesOfSystemd(t *testing.T) {
	unit := func(more map[string]string) map[string]string {
		files := map[string]string{
			"/usr/lib/systemd/system/ssh.service": sshUnit,
			wants + "ssh.service":                 "-> /usr/lib/systemd/system/ssh.service",
			"/etc/default/ssh":                    "SSHD_OPTS=\n",
		}
		maps.Copy(files, more)
		return files
	}
	packaged := sshdOn(100, "ssh.service", 22, "/usr/sbin/sshd", "-D")
	const usual = "systemd ssh.service enabled running /usr/sbin/sshd -D | /etc/ssh/sshd_config | passwordauthentication=no | port=22"
	runInstCases(t, debianHost, []instCase{
		{name: "nothing at all", want: ""},
		{name: "the packaged service", files: unit(nil), procs: []fakeProc{packaged}, want: usual},
		{name: "enabled and stopped", files: unit(nil),
			want: "systemd ssh.service enabled /usr/sbin/sshd -D | /etc/ssh/sshd_config | passwordauthentication=no | port=22"},
		{name: "not enabled", files: map[string]string{"/usr/lib/systemd/system/ssh.service": sshUnit},
			want: "systemd ssh.service /usr/sbin/sshd -D | /etc/ssh/sshd_config | passwordauthentication=no | port=22"},
		{name: "through a link with another name", files: unit(map[string]string{
			"/usr/sbin/sshd-mgmt":                      "-> sshd",
			"/etc/systemd/system/mgmt-shell.service":   "[Service]\nExecStart=/usr/sbin/sshd-mgmt -D -f /etc/ssh/mgmt\n[Install]\nWantedBy=multi-user.target\n",
			wants + "mgmt-shell.service":               "-> ../mgmt-shell.service",
			"/usr/lib/systemd/system/other.service":    "[Service]\nExecStart=/usr/bin/bash -c true\n",
			"/etc/systemd/system/multi-user.target.d/": "",
		}), procs: []fakeProc{packaged, {pid: 200, ppid: 1, comm: "sshd-mgmt", exe: "/usr/sbin/sshd", unit: "mgmt-shell.service", listen: []int{2222},
			argv: []string{"sshd: /usr/sbin/sshd-mgmt -D -f /etc/ssh/mgmt [listener] 0 of 10-100 startups"}}},
			want: "systemd mgmt-shell.service enabled running /usr/sbin/sshd -D -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222\n" + usual},
		{name: "by hand under another name", files: map[string]string{"/usr/local/sbin/web": "-> /usr/sbin/sshd"},
			procs: []fakeProc{{pid: 200, ppid: 1, comm: "web", exe: "/usr/sbin/sshd", argv: []string{"sshd: /usr/local/sbin/web -f /etc/ssh/mgmt [listener] 0 of 10-100 startups"}}},
			want:  "process web enabled? running /usr/sbin/sshd -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "a copy of the program", files: map[string]string{"/srv/web": programBytes("sshd")},
			procs: []fakeProc{{pid: 200, ppid: 1, comm: "web", exe: "/srv/web", argv: []string{"/srv/web", "-D", "-f", "/etc/ssh/mgmt"}}},
			want:  "process web enabled? running /srv/web -D -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "a socket unit of another name", files: map[string]string{
			"/etc/systemd/system/mgmt.socket":                      "[Socket]\nListenStream=2222\nAccept=yes\n[Install]\nWantedBy=sockets.target\n",
			"/etc/systemd/system/mgmt@.service":                    "[Service]\nExecStart=-/usr/sbin/sshd -i -f /etc/ssh/mgmt\nStandardInput=socket\n",
			"/etc/systemd/system/sockets.target.wants/mgmt.socket": "-> ../mgmt.socket"},
			want: "socket mgmt.socket enabled /usr/sbin/sshd -i -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "options of the environment file", files: unit(map[string]string{"/etc/default/ssh": "SSHD_OPTS=\"-p 2222 -o PasswordAuthentication=yes\"\n"}),
			want: "systemd ssh.service enabled /usr/sbin/sshd -D -p 2222 -o <redacted> | /etc/ssh/sshd_config | passwordauthentication=yes | port=2222"},
		{name: "options of a drop-in in /run", files: unit(map[string]string{"/etc/default/ssh": "#\n",
			"/run/systemd/system/ssh.service.d/x.conf": "[Service]\nEnvironment=SSHD_OPTS=-p2222\n"}),
			want: "systemd ssh.service enabled /usr/sbin/sshd -D -p2222 | /etc/ssh/sshd_config | passwordauthentication=no | port=2222"},
		{name: "a drop-in under an alias", files: unit(map[string]string{
			"/etc/systemd/system/sshd.service":          "-> /usr/lib/systemd/system/ssh.service",
			"/etc/systemd/system/sshd.service.d/x.conf": "[Service]\nExecStart=\nExecStart=/usr/sbin/sshd -D -f /etc/ssh/mgmt\n"}),
			want: "systemd ssh.service enabled /usr/sbin/sshd -D -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "DefaultEnvironment", files: unit(map[string]string{"/etc/default/ssh": "#\n",
			"/etc/systemd/system.conf.d/x.conf": "[Manager]\nDefaultEnvironment=\"SSHD_OPTS=-p 2222\" SECRET=" + marker + "\n"}),
			cmds: booted("SSHD_OPTS=-p 2222\nSECRET=" + marker + "\n"),
			want: "systemd ssh.service enabled /usr/sbin/sshd -D -p 2222 | /etc/ssh/sshd_config | passwordauthentication=no | port=2222"},
		{name: "a unit in /usr/local", files: map[string]string{
			"/usr/local/lib/systemd/system/x.service": "[Service]\nExecStart=/usr/sbin/sshd -D -p 2222\n[Install]\nWantedBy=multi-user.target\n",
			wants + "x.service":                       "-> /usr/local/lib/systemd/system/x.service"},
			want: "systemd x.service enabled /usr/sbin/sshd -D -p 2222 | /etc/ssh/sshd_config | passwordauthentication=no | port=2222"},
		{name: "masked", files: unit(map[string]string{"/etc/systemd/system/ssh.service": "-> /dev/null", wants + "ssh.service": "-> /dev/null"}), want: ""},
		{name: "a timer", files: map[string]string{
			"/etc/systemd/system/t.service":                   "[Service]\nExecStart=/usr/sbin/sshd -D -p 2222\n",
			"/etc/systemd/system/t.timer":                     "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n",
			"/etc/systemd/system/timers.target.wants/t.timer": "-> ../t.timer"},
			want: "systemd t.service enabled /usr/sbin/sshd -D -p 2222 | /etc/ssh/sshd_config | passwordauthentication=no | port=2222"},
		{name: "a shell in front", files: map[string]string{
			"/etc/systemd/system/t.service": "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/sshd -D -p 2222'\n[Install]\nWantedBy=multi-user.target\n",
			wants + "t.service":             "-> ../t.service"},
			want: "systemd t.service enabled /usr/sbin/sshd -D -p 2222 | /etc/ssh/sshd_config | passwordauthentication=no | port=2222"},
		{name: "a socket unit that listens", files: map[string]string{
			"/etc/systemd/system/mgmt.socket":   "[Socket]\nListenStream=2222\nAccept=yes\n",
			"/etc/systemd/system/mgmt@.service": "[Service]\nExecStart=-/usr/sbin/sshd -i\nStandardInput=socket\n"},
			cmds: booted("", "Id=mgmt.socket\nActiveState=active\nUnitFileState=static\nFragmentPath=/etc/systemd/system/mgmt.socket\n"),
			want: "socket mgmt.socket running /usr/sbin/sshd -i | /etc/ssh/sshd_config | passwordauthentication=no | port=22"},
		{name: "systemd has not read the file yet", files: unit(map[string]string{"/etc/systemd/system/ssh.service.d/x.conf": "[Service]\nExecStart=\nExecStart=/usr/sbin/sshd -D -f /etc/ssh/mgmt\n"}),
			cmds: booted("", "Id=ssh.service\nActiveState=active\nUnitFileState=enabled\nFragmentPath=/lib/systemd/system/ssh.service\n"+
				"ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"),
			want: "systemd ssh.service enabled /usr/sbin/sshd | ?args | ?config | ?settings", why: []string{"args: the running systemd has read other changes for ssh.service"}},
		{name: "a program that cannot be followed", files: map[string]string{
			"/usr/bin/wrapper":              programBytes("wrapper"),
			"/etc/systemd/system/t.service": "[Service]\nExecStart=/usr/bin/wrapper --run /usr/sbin/sshd\n[Install]\nWantedBy=multi-user.target\n",
			wants + "t.service":             "-> ../t.service"},
			want: "systemd t.service enabled  | ?exe | ?args | ?config | ?settings", why: []string{"args: it is started by wrapper"}},
		{name: "the process does not have the command line of its unit", files: unit(nil),
			procs: []fakeProc{sshdOn(100, "ssh.service", 2222, "/usr/sbin/sshd", "-D", "-p", "2222")},
			want: "process ssh.service enabled? running /usr/sbin/sshd -D -p 2222 | /etc/ssh/sshd_config | passwordauthentication=no | port=2222\n" +
				"systemd ssh.service enabled /usr/sbin/sshd -D | /etc/ssh/sshd_config | passwordauthentication=no | port=22"},
		{name: "a super-server that is not known", files: map[string]string{"/usr/bin/nc": programBytes("nc")},
			procs: []fakeProc{{pid: 300, ppid: 1, comm: "nc", exe: "/usr/bin/nc", argv: []string{"nc", "-lk", "-p", "2222", "-e", "/usr/sbin/sshd", "-i"}}},
			want:  "process nc enabled? running  | ?exe | ?args | ?config | ?settings"},
		{name: "a child for a connection", files: unit(nil),
			procs: []fakeProc{packaged, {pid: 101, ppid: 100, comm: "sshd", exe: "/usr/sbin/sshd", unit: "ssh.service", argv: []string{"sshd: root@pts/0"}}}, want: usual},
		{name: "in a container", files: unit(nil), procs: []fakeProc{packaged,
			{pid: 400, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/sshd", "-D"}, cgroup: "0::/system.slice/docker-" + strings.Repeat("ab", 32) + ".scope\n"}},
			want: usual},
	})
}

func TestInstancesThatChanged(t *testing.T) {
	host := func() (map[string]string, fakeProc) {
		return debianHost(map[string]string{
			"/usr/lib/systemd/system/ssh.service": sshUnit, wants + "ssh.service": "-> /usr/lib/systemd/system/ssh.service", "/etc/default/ssh": "#\n",
		}), sshdOn(100, "ssh.service", 22, "/usr/sbin/sshd", "-D")
	}
	ask := func(t *testing.T, files map[string]string, p fakeProc, change func(root string)) *model.Facts {
		tr := fakeHost(t, withProcs(files, p), booted(""))
		change(tr.dir)
		return collectOK(t, tr, instReq("sshd", "port"))
	}
	files, p := host()
	p.start = 500
	facts := ask(t, files, p, func(root string) { touch(t, root+"/etc/ssh/sshd_config", fakeBoot+400) })
	if got := instText(facts, "sshd"); !strings.HasSuffix(got, "| port=22") {
		t.Errorf("a file that was there before the start: %s", got)
	}
	facts = ask(t, files, p, func(root string) { touch(t, root+"/etc/ssh/sshd_config", fakeBoot+600) })
	if got := instText(facts, "sshd"); !strings.HasSuffix(got, "| ?settings") {
		t.Errorf("a file that was changed after the start: %s", got)
	}
	facts = ask(t, files, p, func(root string) { touch(t, root+"/usr/lib/systemd/system/ssh.service", fakeBoot+600) })
	if got := instText(facts, "sshd"); !strings.Contains(got, "?config") {
		t.Errorf("a unit that was changed after the start: %s", got)
	}

	// The program file was replaced, or removed.
	files, p = host()
	p.exe = "/usr/sbin/sshd (deleted)"
	files["/usr/sbin/sshd (deleted)"] = programBytes("sshd older")
	if got := instText(ask(t, files, p, func(string) {}), "sshd"); !strings.Contains(got, " replaced running") {
		t.Errorf("a program file that is gone: %s", got)
	}

	// The process sees another file under the same name.
	files, p = host()
	p.mounts = fakeMounts + "30 21 8:1 /srv/other /etc/ssh ro - ext4 /dev/sda1 rw\n"
	facts = ask(t, files, p, func(string) {})
	if got := instText(facts, "sshd"); !strings.Contains(got, "?config") {
		t.Errorf("a file system of its own: %s", got)
	}
	p.mounts = "50 40 8:1 /srv/jail / rw - ext4 /dev/sda1 rw\n"
	if got := instText(ask(t, files, p, func(string) {}), "sshd"); !strings.Contains(got, "?config") {
		t.Errorf("another root directory: %s", got)
	}
	// A mount that has nothing to do with its files.
	p.mounts = fakeMounts + "30 21 0:99 / /var/lib/x rw - tmpfs tmpfs rw\n"
	if got := instText(ask(t, files, p, func(string) {}), "sshd"); strings.Contains(got, "?") {
		t.Errorf("a mount somewhere else: %s", got)
	}
}

// Everything else that starts programs.
func TestInstancesOfOtherManagers(t *testing.T) {
	none := func(files map[string]string) map[string]string {
		out := debianHost(files)
		for name := range out {
			if strings.Contains(name, "systemd") {
				delete(out, name)
			}
		}
		return out
	}
	init := fakeProc{pid: 1, comm: "init", exe: "/sbin/init", argv: []string{"/sbin/init"}}
	script := "#!/bin/sh\n[ -f /etc/default/ssh ] && . /etc/default/ssh\ncase \"$1\" in\nstart)\n\tstart-stop-daemon --start --quiet --pidfile /run/sshd.pid --exec /usr/sbin/sshd -- $SSHD_OPTS\n\t;;\nstop)\n\tkill $(cat /run/sshd.pid);;\nesac\n"
	runInstCases(t, none, []instCase{
		{name: "a script in /etc/init.d", procs: []fakeProc{init}, files: map[string]string{"/etc/init.d/ssh": script, "/etc/rc2.d/S02ssh": "-> ../init.d/ssh",
			"/etc/default/ssh": "SSHD_OPTS='-f /etc/ssh/mgmt'\n", "/etc/inittab": "id:2:initdefault:\n"},
			want: "sysv /etc/init.d/ssh enabled /usr/sbin/sshd -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "a script that is not linked", procs: []fakeProc{init}, files: map[string]string{"/etc/init.d/ssh": script, "/etc/rc2.d/K02ssh": "-> ../init.d/ssh",
			"/etc/inittab": "id:2:initdefault:\n"},
			want: "sysv /etc/init.d/ssh /usr/sbin/sshd | /etc/ssh/sshd_config | passwordauthentication=no | port=22"},
		{name: "inetd", program: "telnetd", procs: []fakeProc{init, {pid: 50, ppid: 1, comm: "inetutils-inetd", exe: "/usr/sbin/inetutils-inetd", argv: []string{"/usr/sbin/inetutils-inetd"}}},
			files: map[string]string{"/usr/sbin/inetutils-inetd": programBytes("inetd"), "/usr/sbin/tcpd": programBytes("tcpd"),
				"/etc/inetd.conf": "#telnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/telnetd -x\ntelnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/telnetd -h\n"},
			want: "inetd /etc/inetd.conf enabled running /usr/sbin/telnetd -h"},
		{name: "inetd without a line", program: "telnetd", procs: []fakeProc{init, {pid: 50, ppid: 1, comm: "inetutils-inetd", exe: "/usr/sbin/inetutils-inetd", argv: []string{"/usr/sbin/inetutils-inetd"}}},
			files: map[string]string{"/usr/sbin/inetutils-inetd": programBytes("inetd"), "/etc/inetd.conf": "#telnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/telnetd\n"}, want: ""},
		{name: "xinetd", program: "telnetd", procs: []fakeProc{init, {pid: 50, ppid: 1, comm: "xinetd", exe: "/usr/sbin/xinetd", argv: []string{"/usr/sbin/xinetd", "-stayalive"}}},
			files: map[string]string{"/usr/sbin/xinetd": programBytes("xinetd"), "/etc/xinetd.conf": "defaults\n{\n}\nincludedir /etc/xinetd.d\n",
				"/etc/xinetd.d/telnet": "service telnet\n{\n disable = no\n socket_type = stream\n wait = no\n user = root\n server = /usr/sbin/telnetd\n server_args = -h\n}\n"},
			want: "xinetd /etc/xinetd.d/telnet enabled running /usr/sbin/telnetd -h"},
		{name: "cron", procs: []fakeProc{init, {pid: 60, ppid: 1, comm: "cron", exe: "/usr/sbin/cron", argv: []string{"/usr/sbin/cron"}}},
			files: map[string]string{"/usr/sbin/cron": programBytes("cron"), "/etc/crontab": "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
				"/etc/cron.d/admin": "TOKEN=" + marker + "\n@reboot root /usr/sbin/sshd -f /etc/ssh/mgmt\n"},
			want: "cron /etc/cron.d/admin enabled /usr/sbin/sshd -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "a domain controller starts smbd", program: "smbd", procs: []fakeProc{init,
			{pid: 70, ppid: 1, comm: "samba", exe: "/usr/sbin/samba", argv: []string{"/usr/sbin/samba", "-D", "--configfile=/etc/samba/dc.conf"}},
			{pid: 71, ppid: 70, comm: "smbd", exe: "/usr/sbin/smbd", argv: []string{"/usr/sbin/smbd", "-D", "--option=server role check:inhibit=yes", "--foreground", "-s", "/etc/samba/dc.conf"}}},
			want: "process smbd enabled? running /usr/sbin/smbd -D --option=<redacted> --foreground -s /etc/samba/dc.conf | /etc/samba/dc.conf | global/server role=active directory domain controller@global"},
	})
}

// An account without root is not told which program a process runs. It gets the
// right answer, or the list is not complete.
func TestInstancesWithoutRoot(t *testing.T) {
	unit := func(more map[string]string) map[string]string {
		files := map[string]string{"/usr/lib/systemd/system/ssh.service": sshUnit, wants + "ssh.service": "-> /usr/lib/systemd/system/ssh.service", "/etc/default/ssh": "#\n"}
		maps.Copy(files, more)
		return files
	}
	hide := func(p fakeProc) fakeProc { p.hidden = true; return p }
	one := hide(fakeProc{pid: 1, comm: "systemd", exe: "/usr/lib/systemd/systemd", argv: []string{"/lib/systemd/systemd", "--system"}})
	packaged := hide(sshdOn(100, "ssh.service", 22, "/usr/sbin/sshd", "-D"))
	const usual = "systemd ssh.service enabled replaced? running /usr/sbin/sshd -D | /etc/ssh/sshd_config | passwordauthentication=no | port=22"
	runInstCases(t, debianHost, []instCase{
		{name: "the packaged service", files: unit(nil), procs: []fakeProc{one, packaged}, want: usual},
		{name: "other programs", files: unit(map[string]string{"/usr/bin/redis-server": "-> redis-check-rdb", "/usr/bin/redis-check-rdb": programBytes("redis"), "/opt/my app/run me": programBytes("mine")}),
			procs: []fakeProc{one, packaged,
				hide(fakeProc{pid: 5, ppid: 1, comm: "redis-server", exe: "/usr/bin/redis-check-rdb", argv: []string{"/usr/bin/redis-server 127.0.0.1:6379"}}),
				hide(fakeProc{pid: 6, ppid: 1, comm: "run me", exe: "/opt/my app/run me", argv: []string{"/opt/my app/run me"}}),
				hide(fakeProc{pid: 7, ppid: 1, comm: "bash", exe: "/usr/bin/bash", argv: []string{"-bash"}}),
				{pid: 8, ppid: 2, comm: "kworker/0:0", thread: true}},
			want: usual},
		{name: "a link with another name", files: map[string]string{"/usr/sbin/remote": "-> sshd"},
			procs: []fakeProc{one, hide(fakeProc{pid: 200, ppid: 1, comm: "remote", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/remote", "-D", "-f", "/etc/ssh/mgmt"}})},
			want:  "process remote enabled? replaced? running /usr/sbin/sshd -D -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "a copy in a directory of its own", files: map[string]string{"/srv/web": programBytes("sshd")},
			procs: []fakeProc{one, hide(fakeProc{pid: 200, ppid: 1, comm: "web", exe: "/srv/web", argv: []string{"/srv/web", "-D", "-f", "/etc/ssh/mgmt"}})},
			want:  "process web enabled? replaced? running /srv/web -D -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "a process that says something else", files: unit(nil),
			procs: []fakeProc{one, packaged, hide(fakeProc{pid: 200, ppid: 1, comm: "web", exe: "/usr/sbin/sshd", argv: []string{"worker 1"}})},
			want:  usual + "\nmore?", why: []string{"instances.sshd.complete: this account is not told which program the process 200 (web) runs"}},
		{name: "a process that has the name of another program and is this one", files: unit(nil),
			procs: []fakeProc{one, packaged, hide(fakeProc{pid: 200, ppid: 1, comm: "bash", exe: "/usr/sbin/sshd", argv: []string{"worker 1"}})},
			want:  usual}, // one who can start it under that name can also hide it from root
		{name: "a title without its end", program: "nginx",
			procs: []fakeProc{one, hide(fakeProc{pid: 300, ppid: 1, comm: "nginx", exe: "/usr/sbin/nginx", argv: []string{"nginx: master process /usr/sbin/nginx -c /etc/ng"}})},
			want:  "process nginx enabled? replaced? running /usr/sbin/nginx | ?args | ?config | ?settings"},
	})

	// A default that is not known is not the same as nothing. As root sshd tells.
	tr := fakeHost(t, withProcs(debianHost(unit(nil)), packaged), booted(""))
	facts := collectOK(t, tr, instReq("sshd", "ciphers", "maxauthtries", "forcecommand"))
	if got := instText(facts, "sshd"); !strings.HasSuffix(got, "| maxauthtries=6 | ?settings#ciphers | ?settings#forcecommand") {
		t.Errorf("without sshd -T: %s", got)
	}
	cmds := booted("")
	cmds["sshd -T"] = fakeCmd{stdout: "port 22\nciphers aes256-ctr\nmaxauthtries 4\nforcecommand none\n"}
	facts = collectOK(t, fakeHost(t, withProcs(debianHost(unit(nil)), packaged), cmds), instReq("sshd", "ciphers", "maxauthtries", "forcecommand", "nosuchthing"))
	if got := instText(facts, "sshd"); !strings.HasSuffix(got, "| ciphers=aes256-ctr | forcecommand=none | maxauthtries=4 | nosuchthing=") {
		t.Errorf("with sshd -T: %s", got)
	}

	// hidepid: only the processes of the account are there.
	tr = fakeHost(t, withProcs(debianHost(unit(nil)), packaged), booted(""))
	tr.fail["/proc/1/stat"] = fs.ErrNotExist
	facts = collectOK(t, tr, instReq("sshd"))
	if reason := reasonOf(facts, model.UnknownInstancesComplete("sshd")); !strings.Contains(reason, "process 1") {
		t.Errorf("a list without process 1 is complete: %q", reason)
	}

	// Files that cannot be read.
	for file, want := range map[string]string{
		"/etc/default/ssh":                    "?args",
		"/usr/lib/systemd/system/ssh.service": "more?",
		"/etc/ssh/sshd_config":                "?settings",
	} {
		tr := fakeHost(t, withProcs(debianHost(unit(nil))), booted(""))
		tr.fail[file] = fs.ErrPermission
		facts := collectOK(t, tr, instReq("sshd", "port"))
		if got := instText(facts, "sshd"); !strings.Contains(got, want) {
			t.Errorf("%s cannot be read: %s, want %s", file, got, want)
		}
	}
	// A directory of another program says nothing about this one.
	tr = fakeHost(t, withProcs(debianHost(map[string]string{"/etc/redis/x": ""})), booted(""))
	tr.fail["/etc/redis/miniserv.conf"] = fs.ErrPermission
	facts = collectOK(t, tr, instReq("sshd"), instReq("miniserv"))
	if got := instText(facts, "sshd") + "|" + instText(facts, "miniserv"); got != "|more?" {
		t.Errorf("a closed directory: %s", got)
	}
}

// Offline nobody knows what runs, so the list is never complete. What starts
// the program is there.
func TestInstancesOffline(t *testing.T) {
	files := debianHost(map[string]string{
		"/usr/lib/systemd/system/ssh.service": sshUnit, wants + "ssh.service": "-> /usr/lib/systemd/system/ssh.service",
		"/etc/default/ssh": "SSHD_OPTS=-p 2222\n",
	})
	delete(files, "/run/systemd/system/")
	facts := collectOK(t, openTree(t, writeTree(t, files)), instReq("sshd", "passwordauthentication", "port"), instReq("telnetd"))
	want := "systemd ssh.service enabled replaced? running? /usr/sbin/sshd -D -p 2222 | /etc/ssh/sshd_config | passwordauthentication=no | port=2222\nmore?"
	if got := instText(facts, "sshd"); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := instText(facts, "telnetd"); got != "more?" {
		t.Errorf("telnetd: %s", got)
	}
}

// The facts about one file and one version are unknown when a process shows
// that they are not the whole truth.
func TestFactsAndASecondServer(t *testing.T) {
	const v = "nginx version: nginx/1.22.1\nconfigure arguments: --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --with-http_v2_module\n"
	cmds := func() map[string]fakeCmd {
		out := booted("")
		out["nginx -V"], out["nginx -v"] = fakeCmd{stderr: v}, fakeCmd{stderr: "nginx version: nginx/1.22.1\n"}
		out["/usr/local/nginx/sbin/nginx -V"] = fakeCmd{stderr: "nginx version: nginx/1.28.3\nconfigure arguments: --prefix=/usr/local/nginx\n"}
		out["sshd -V"] = fakeCmd{stderr: "OpenSSH_9.2p1 Debian-2+deb12u2, OpenSSL 3.0.11 19 Sep 2023\n"}
		return out
	}
	nginx := func(pid int, exe string, args ...string) fakeProc {
		return fakeProc{pid: pid, ppid: 1, comm: "nginx", exe: exe, argv: []string{"nginx: master process " + strings.Join(args, " ")}}
	}
	reqs := []model.FactRequest{nginxReq, sshdReq, productReq(model.ProductNginx), productReq(model.ProductOpenSSH), procReq("nginx"), procReq("sshd"),
		confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, "global/server role")}
	for _, c := range []struct {
		name    string
		files   map[string]string
		procs   []fakeProc
		unknown string // the paths, sorted, and what the first reason has
		reason  string
		change  func(root string)
	}{
		{name: "nothing runs"},
		{name: "the usual ones", procs: []fakeProc{nginx(10, "/usr/sbin/nginx", "/usr/sbin/nginx", "-g", "daemon on; master_process on;"), sshdOn(11, "", 22, "/usr/sbin/sshd", "-D")}},
		{name: "a second nginx (S11)", procs: []fakeProc{nginx(10, "/usr/sbin/nginx", "nginx"), nginx(20, "/usr/sbin/nginx", "nginx", "-c/etc/nginx/other.conf")},
			unknown: "nginx", reason: "different configuration files"},
		{name: "a copy with another name (B9)", files: map[string]string{"/srv/web": programBytes("nginx")},
			procs:   []fakeProc{nginx(10, "/usr/sbin/nginx", "nginx"), {pid: 20, ppid: 1, comm: "web", exe: "/srv/web", argv: []string{"/srv/web", "-c", "/etc/nginx/other.conf"}}},
			unknown: "nginx", reason: "different configuration files"},
		{name: "a title that was cut (B3)", procs: []fakeProc{{pid: 10, ppid: 1, comm: "nginx", exe: "/usr/sbin/nginx", room: 41, argv: []string{"nginx: master process /usr/sbin/nginx -"}}},
			unknown: "nginx", reason: "the end is missing"},
		{name: "a file that is gone (B2)", procs: []fakeProc{nginx(10, "/usr/sbin/nginx", "nginx", "-c", "/etc/nginx/gone.conf")},
			unknown: "nginx", reason: "does not exist"},
		{name: "another file system (B6)", procs: []fakeProc{{pid: 10, ppid: 1, comm: "nginx", exe: "/usr/sbin/nginx", mounts: "50 40 8:1 /srv/jail / rw - ext4 /dev/sda1 rw\n",
			argv: []string{"nginx: master process nginx"}}}, unknown: "nginx", reason: "another file"},
		{name: "changed after the start (B12)", procs: []fakeProc{nginx(10, "/usr/sbin/nginx", "nginx")}, unknown: "nginx", reason: "was changed after",
			change: func(root string) { touch(t, root+"/etc/nginx/nginx.conf", fakeBoot+100) }},
		{name: "another build runs (B4, B14)", files: map[string]string{"/usr/local/nginx/sbin/nginx": programBytes("nginx of its own"), "/usr/local/nginx/conf/nginx.conf": "events {}\n"},
			procs: []fakeProc{nginx(10, "/usr/local/nginx/sbin/nginx", "/usr/local/nginx/sbin/nginx")}, unknown: "nginx.modules nginx.version product.nginx", reason: "more than one build"},
		{name: "directives of -g (B11)", procs: []fakeProc{nginx(10, "/usr/sbin/nginx", "nginx", "-g", "include /srv/more.conf;")}, files: map[string]string{"/srv/more.conf": "env X;\n"},
			unknown: "nginx", reason: "option -g"},
		{name: "an sshd with another name", files: map[string]string{"/usr/sbin/remote": "-> sshd"},
			procs:   []fakeProc{{pid: 20, ppid: 1, comm: "remote", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/remote", "-D", "-f", "/etc/ssh/mgmt"}}},
			unknown: "sshd", reason: "a configuration file of its own, /etc/ssh/mgmt"},
		{name: "an sshd that was updated", files: map[string]string{"/usr/sbin/sshd (deleted)": programBytes("older")},
			procs:   []fakeProc{{pid: 20, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd (deleted)", argv: []string{"/usr/sbin/sshd", "-D"}}},
			unknown: "product.openssh", reason: "an older build"},
		{name: "a Samba with a file of its own", procs: []fakeProc{{pid: 30, ppid: 1, comm: "files", exe: "/usr/sbin/smbd", argv: []string{"/usr/local/sbin/files", "-D", "-s", "/etc/samba/dc.conf"}}},
			files: map[string]string{"/usr/local/sbin/files": "-> /usr/sbin/smbd"}, unknown: "ini./etc/samba/smb.conf", reason: "/etc/samba/dc.conf"},
		{name: "a Samba with options", procs: []fakeProc{{pid: 30, ppid: 1, comm: "files", exe: "/usr/sbin/smbd", argv: []string{"/usr/local/sbin/files", "-D", "--option=server role = dc"}}},
			files: map[string]string{"/usr/local/sbin/files": "-> /usr/sbin/smbd"}, unknown: "ini./etc/samba/smb.conf#global/server role", reason: "a running"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := fakeHost(t, withProcs(debianHost(c.files), c.procs...), cmds())
			if c.change != nil {
				c.change(tr.dir)
			}
			facts := collectOK(t, tr, reqs...)
			var unknown []string
			reason := ""
			for _, u := range facts.Unknown {
				if u.Path != "pkg" {
					unknown = append(unknown, u.Path)
					reason += u.Reason + "\n"
				}
			}
			sort.Strings(unknown)
			if got := strings.Join(unknown, " "); got != c.unknown || !strings.Contains(reason, c.reason) {
				t.Errorf("unknown %q, want %q with %q\n%s", got, c.unknown, c.reason, reason)
			}
			for name, exe := range map[string]string{"nginx": "nginx", "sshd": "sshd"} {
				want := false
				for _, p := range c.procs {
					want = want || strings.HasSuffix(strings.TrimSuffix(p.exe, " (deleted)"), "/"+exe)
				}
				if got := facts.Proc[name].Running; got != want && c.files["/srv/web"] == "" {
					t.Errorf("proc %s running %v, want %v", name, got, want)
				}
			}
		})
	}
	// What an sshd has from its command line is not in the file.
	tr := fakeHost(t, withProcs(debianHost(nil), sshdOn(11, "", 2222, "/usr/sbin/sshd", "-D", "-oPasswordAuthentication=yes", "-p", "2222")), cmds())
	facts := collectOK(t, tr, sshdReq)
	if _, ok := facts.SSHD["passwordauthentication"]; ok || facts.SSHD["permitemptypasswords"] != "no" || facts.SSHD["port"] != "" {
		t.Errorf("sshd = %v, unknown %v", facts.SSHD, facts.Unknown)
	}
}
