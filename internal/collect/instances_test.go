package collect

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"sort"
	"strings"
	"testing"
	"time"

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

// withNginx adds the answer of the nginx of Debian.
func withNginx(cmds map[string]fakeCmd) map[string]fakeCmd {
	cmds["nginx -V"] = fakeCmd{stderr: "nginx version: nginx/1.22.1\nconfigure arguments: --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf\n"}
	return cmds
}

const systemctlShow = "systemctl --no-pager show --property=Id,ActiveState,UnitFileState,FragmentPath,DropInPaths,ExecStart,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,MainPID -- *.service *.socket *.timer *.path"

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
		{name: "an option that is not known", files: map[string]string{
			"/etc/systemd/system/t.service": "[Service]\nExecStart=/usr/sbin/sshd -D -Y\n[Install]\nWantedBy=multi-user.target\n", wants + "t.service": "-> ../t.service"},
			want: "systemd t.service enabled /usr/sbin/sshd | ?args | ?config | ?settings", why: []string{"args: the option -Y is not one"}},
		{name: "a program that is not there", files: map[string]string{
			"/etc/systemd/system/t.service": "[Service]\nExecStart=/opt/gone/sshd -D\n[Install]\nWantedBy=multi-user.target\n", wants + "t.service": "-> ../t.service"}, want: ""},
		{name: "nginx with directives in -g", program: "nginx", files: map[string]string{"/etc/nginx/extra.conf": "stream { server { listen 99; } }\n",
			"/etc/systemd/system/n.service": "[Service]\nExecStart=/usr/sbin/nginx -g 'daemon off; include /etc/nginx/extra.conf;'\n[Install]\nWantedBy=multi-user.target\n", wants + "n.service": "-> ../n.service"},
			cmds: withNginx(booted("")), want: "systemd n.service enabled /usr/sbin/nginx -g <redacted> | /etc/nginx/nginx.conf | listen=99@stream/server | 80@http/server | rewrite="},
		{name: "a file system of its own", files: unit(map[string]string{"/etc/systemd/system/ssh.service.d/x.conf": "[Service]\nBindReadOnlyPaths=/etc/ssh/mgmt:/etc/ssh/sshd_config\n"}),
			want: "systemd ssh.service enabled /usr/sbin/sshd -D | ?config | ?settings", why: []string{"config: ssh.service gives the program a file system of its own (BindReadOnlyPaths)"}},
		{name: "a file in its own /tmp", files: map[string]string{
			"/etc/systemd/system/t.service": "[Service]\nPrivateTmp=yes\nExecStart=/usr/sbin/sshd -D -f /tmp/x\n[Install]\nWantedBy=multi-user.target\n", wants + "t.service": "-> ../t.service", "/tmp/x": "Port 1\n"},
			want: "systemd t.service enabled /usr/sbin/sshd -D -f /tmp/x | ?config | ?settings"},
		{name: "a super-server that is not known", files: map[string]string{"/usr/bin/nc": programBytes("nc")},
			procs: []fakeProc{{pid: 300, ppid: 1, comm: "nc", exe: "/usr/bin/nc", argv: []string{"nc", "-lk", "-p", "2222", "-e", "/usr/sbin/sshd", "-i"}}},
			want:  "process nc enabled? running  | ?exe | ?args | ?config | ?settings"},
		{name: "a child for a connection", files: unit(nil),
			procs: []fakeProc{packaged, {pid: 101, ppid: 100, comm: "sshd", exe: "/usr/sbin/sshd", unit: "ssh.service", argv: []string{"sshd: root@pts/0"}}}, want: usual},
		{name: "another build under another name", files: map[string]string{"/usr/sbin/sshd-legacy": programBytes("sshd of older days")},
			procs: []fakeProc{{pid: 200, ppid: 1, comm: "sshd-legacy", exe: "/usr/sbin/sshd-legacy", argv: []string{"sshd-legacy: /usr/sbin/sshd-legacy -f /etc/ssh/mgmt [listener] 0 of 10-100 startups"}}},
			want:  "process sshd-legacy enabled? running /usr/sbin/sshd-legacy -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "in a container", files: unit(nil), procs: []fakeProc{packaged,
			{pid: 400, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/sshd", "-D"}, cgroup: "0::/system.slice/docker-" + strings.Repeat("ab", 32) + ".scope\n"}},
			want: usual},
	})
}

// The program file of a script is its interpreter, which an update leaves alone.
func TestScriptThatWasReplaced(t *testing.T) {
	const script = "/usr/share/webmin/miniserv.pl"
	files := debianHost(map[string]string{"/usr/bin/perl": programBytes("perl"), script: "#!/usr/bin/perl\n", "/etc/webmin/miniserv.conf": "port=10000\n"})
	p := fakeProc{pid: 10, ppid: 1, start: 500, comm: "miniserv.pl", exe: "/usr/bin/perl", argv: []string{"/usr/bin/perl", script, "/etc/webmin/miniserv.conf"}}
	for changed, want := range map[int64]bool{400: false, 600: true} {
		tr := fakeHost(t, withProcs(files, p), booted(""))
		tr.ctimes = map[string]int64{script: fakeBoot + changed}
		found := collectOK(t, tr, instReq("miniserv")).Instances["miniserv"]
		if len(found) != 1 || found[0].Replaced == nil || *found[0].Replaced != want {
			t.Errorf("changed at %d: %+v, want replaced %t", changed, found, want)
		}
	}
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

	// cp -p, mv, tar and rsync -a leave the time of the content as it was.
	files, p = host()
	p.start = 500
	tr := fakeHost(t, withProcs(files, p), booted(""))
	tr.ctimes = map[string]int64{"/etc/ssh/sshd_config": fakeBoot + 600}
	if got := instText(collectOK(t, tr, instReq("sshd", "port")), "sshd"); !strings.HasSuffix(got, "| ?settings") {
		t.Errorf("a file that was put there with an old time: %s", got)
	}
	tr = fakeHost(t, withProcs(files, p), booted(""))
	tr.ctimes = map[string]int64{"/usr/lib/systemd/system/ssh.service": fakeBoot + 600, "/lib/systemd/system/ssh.service": fakeBoot + 600}
	if got := instText(collectOK(t, tr, instReq("sshd", "port")), "sshd"); !strings.Contains(got, "?config") {
		t.Errorf("a unit that was put there with an old time: %s", got)
	}

	// A new worker is no sign that nginx has read its files again. It starts one
	// for each that has died. A reload by systemd is.
	for worker, want := range map[int64]string{0: "?settings", 550: "?settings", 700: "?settings"} {
		procs := []fakeProc{{pid: 10, ppid: 1, start: 100, comm: "nginx", exe: "/usr/sbin/nginx", argv: []string{"nginx: master process /usr/sbin/nginx"}}}
		if worker != 0 {
			procs = append(procs, fakeProc{pid: 11, ppid: 10, start: worker, comm: "nginx", exe: "/usr/sbin/nginx", argv: []string{"nginx: worker process"}})
		}
		tr := fakeHost(t, withProcs(debianHost(nil), procs...), withNginx(booted("")))
		touch(t, tr.dir+"/etc/nginx/nginx.conf", fakeBoot+600)
		if got := instText(collectOK(t, tr, instReq("nginx", "listen")), "nginx"); !strings.Contains(got, want) {
			t.Errorf("a worker of second %d: %s, want %s", worker, got, want)
		}
	}
	for second, want := range map[int64]string{590: "?settings", 610: "listen=80"} {
		when := time.Unix(fakeBoot+second, 0).UTC().Format("Mon 2006-01-02 15:04:05 MST")
		loaded := "Id=nginx.service\nActiveState=active\nUnitFileState=enabled\nFragmentPath=/usr/lib/systemd/system/nginx.service\n" +
			"ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
			"ExecReload={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -s reload ; ignore_errors=no ; start_time=[" + when + "] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
		tr := fakeHost(t, withProcs(debianHost(map[string]string{"/usr/lib/systemd/system/nginx.service": "[Service]\nExecStart=/usr/sbin/nginx\nExecReload=/usr/sbin/nginx -s reload\n"}),
			fakeProc{pid: 10, ppid: 1, start: 100, comm: "nginx", exe: "/usr/sbin/nginx", unit: "nginx.service", argv: []string{"nginx: master process /usr/sbin/nginx"}}), withNginx(booted("", loaded)))
		touch(t, tr.dir+"/etc/nginx/nginx.conf", fakeBoot+600)
		if got := instText(collectOK(t, tr, instReq("nginx", "listen")), "nginx"); !strings.Contains(got, want) {
			t.Errorf("a reload in second %d: %s, want %s", second, got, want)
		}
	}

	// The program file was replaced, or removed.
	files, p = host()
	p.exe = "/usr/sbin/sshd (deleted)"
	files["/usr/sbin/sshd (deleted)"] = programBytes("sshd older")
	if got := instText(ask(t, files, p, func(string) {}), "sshd"); !strings.Contains(got, " replaced running") {
		t.Errorf("a program file that is gone: %s", got)
	}

	files, p = host()
	p.exe = "/usr/sbin/sshd (deleted)" // and nothing is known about the old one
	delete(files, "/usr/sbin/sshd")
	if got := instText(ask(t, files, p, func(string) {}), "sshd"); !strings.Contains(got, " replaced running") {
		t.Errorf("a program that was removed: %s", got)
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
		{name: "two builds with the same options", procs: []fakeProc{init, {pid: 9, ppid: 1, comm: "sshd", exe: "/opt/ssh/sbin/sshd", argv: []string{"/opt/ssh/sbin/sshd", "-f", "/etc/ssh/mgmt"}}},
			files: map[string]string{"/opt/ssh/sbin/sshd": programBytes("sshd of its own"), "/etc/inittab": "id:2:initdefault:\n",
				"/etc/init.d/a": "#!/bin/sh\n/usr/sbin/sshd -f /etc/ssh/mgmt\n", "/etc/init.d/b": "#!/bin/sh\n/opt/ssh/sbin/sshd -f /etc/ssh/mgmt\n", "/etc/rc2.d/S01a": "-> ../init.d/a", "/etc/rc2.d/S01b": "-> ../init.d/b"},
			want: "sysv /etc/init.d/a enabled /usr/sbin/sshd -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222\n" +
				"sysv /etc/init.d/b enabled running /opt/ssh/sbin/sshd -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "a loop that starts one after the other", procs: []fakeProc{init, {pid: 9, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/sshd"}}},
			files: map[string]string{"/etc/inittab": "id:2:initdefault:\n", "/etc/rc2.d/S01a": "-> ../init.d/a",
				"/etc/init.d/a": "#!/bin/sh\nfor i in $(cat /srv/list); do if [ \"$i\" = a ]; then /usr/sbin/sshd; else /usr/sbin/sshd -f /etc/ssh/mgmt; fi; done\n"},
			want: "sysv /etc/init.d/a enabled running /usr/sbin/sshd | /etc/ssh/sshd_config | passwordauthentication=no | port=22\n" +
				"sysv /etc/init.d/a enabled /usr/sbin/sshd -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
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
		// OpenSSH 9.8 and later: one program waits, another one serves a connection.
		{name: "the connection of this scan", files: unit(nil), procs: []fakeProc{one, packaged,
			hide(fakeProc{pid: 300, ppid: 100, comm: "sshd-session", exe: "/usr/lib/openssh/sshd-session", argv: []string{"sshd-session: scan [priv]"}}),
			hide(fakeProc{pid: 301, ppid: 300, uid: 1000, comm: "sshd-session", exe: "/usr/lib/openssh/sshd-session", argv: []string{"sshd-session: scan@notty"}}),
			hide(fakeProc{pid: 302, ppid: 100, comm: "sshd-session", exe: "/usr/lib/openssh/sshd-session", argv: []string{"sshd-session: [accepted]"}}),
			hide(fakeProc{pid: 303, ppid: 302, uid: 990, comm: "sshd-auth", exe: "/usr/lib/openssh/sshd-auth", argv: []string{"sshd-session: [net]"}})},
			want: usual},
		{name: "the same, asked about another program", program: "nginx", procs: []fakeProc{one, packaged,
			hide(fakeProc{pid: 300, ppid: 100, comm: "sshd-session", exe: "/usr/lib/openssh/sshd-session", argv: []string{"sshd-session: scan [priv]"}}),
			hide(fakeProc{pid: 301, ppid: 300, uid: 1000, comm: "sshd-session", exe: "/usr/lib/openssh/sshd-session", argv: []string{"sshd-session: scan@notty"}})},
			want: ""},
		{name: "a program that goes on as another one", program: "nginx", files: map[string]string{"/usr/bin/pasta": programBytes("pasta"), "/usr/bin/pasta.avx2": programBytes("avx2")}, procs: []fakeProc{one,
			hide(fakeProc{pid: 200, ppid: 1, uid: 1000, comm: "pasta.avx2", exe: "/usr/bin/pasta.avx2", argv: []string{"/usr/bin/pasta", "--config-net"}})},
			want: ""},
		{name: "a process of an account that takes the name", program: "nginx", procs: []fakeProc{one, packaged,
			hide(fakeProc{pid: 200, ppid: 1, uid: 1000, comm: "sshd-session", exe: "/usr/sbin/nginx", argv: []string{"sshd-session: root [priv]"}})},
			want: "more?", why: []string{"instances.nginx.complete: this account is not told which program the process 200 (sshd-session) runs"}},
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
			procs: []fakeProc{nginx(10, "/usr/local/nginx/sbin/nginx", "/usr/local/nginx/sbin/nginx")}, unknown: "nginx.modules nginx.version product.nginx product.nginx.others", reason: "more than one build"},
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
	// With hidepid nothing can be said about any of them.
	tr := fakeHost(t, withProcs(debianHost(nil), sshdOn(11, "", 22, "/usr/sbin/sshd", "-D")), cmds())
	tr.fail["/proc"] = fs.ErrPermission
	facts := collectOK(t, tr, reqs...)
	for _, p := range []string{"nginx", "sshd", "product.nginx", "product.openssh", "proc.nginx", "proc.sshd", "ini./etc/samba/smb.conf"} {
		if !facts.IsUnknown(p) {
			t.Errorf("the processes cannot be listed, and %s is known", p)
		}
	}
	// What an sshd has from its command line is not in the file.
	tr = fakeHost(t, withProcs(debianHost(nil), sshdOn(11, "", 2222, "/usr/sbin/sshd", "-D", "-oPasswordAuthentication=yes", "-p", "2222")), cmds())
	facts = collectOK(t, tr, sshdReq)
	if _, ok := facts.SSHD["passwordauthentication"]; ok || facts.SSHD["permitemptypasswords"] != "no" || facts.SSHD["port"] != "" {
		t.Errorf("sshd = %v, unknown %v", facts.SSHD, facts.Unknown)
	}
}

// openrcScript is a service that chooses between two builds of its program and
// works its options out from several files, as services of OpenRC do.
const openrcScript = `#!/sbin/openrc-run
: "${cfgfile:=${SSHD_CONFIG:-"${SSHD_CONFDIR:-"/etc/ssh"}/sshd_config"}}"
pidfile="/run/$RC_SVCNAME.pid"
command="${SSHD_BINARY:-"/usr/sbin/sshd"}"
command_args="${command_args:-${SSHD_OPTS:-}}"
wants() { [ "$(awk "/^$1/{print \\$2}" "$cfgfile")" = yes ]; }
depend() { use logger dns; after entropy; }
start_pre() {
	if wants UsePAM && [ -r /usr/sbin/sshd.pam ]; then
		command="$command.pam"
	fi
	[ "$cfgfile" != /etc/ssh/sshd_config ] && command_args="$command_args -f $cfgfile"
	"$command" -t $command_args || return 1
}
`

func TestInstancesOfOpenRC(t *testing.T) {
	alpine := func(files map[string]string) map[string]string {
		out := debianHost(map[string]string{
			"/etc/os-release": "ID=alpine\nVERSION_ID=3.19.1\n", "/sbin/openrc-run": programBytes("openrc-run"), "/sbin/openrc": programBytes("openrc"),
			"/run/openrc/softlevel": "default", "/etc/init.d/sshd": openrcScript, "/etc/rc.conf": "# rc\n", "/etc/conf.d/sshd": "# sshd\n",
			"/etc/runlevels/default/": "", "/etc/runlevels/boot/": "", "/etc/runlevels/sysinit/": "", "/usr/sbin/sshd.pam": programBytes("sshd with pam"),
		})
		for name := range out {
			if strings.Contains(name, "systemd") {
				delete(out, name)
			}
		}
		// /sbin is a directory of its own here.
		delete(out, "/sbin")
		maps.Copy(out, files)
		return out
	}
	on := map[string]string{"/etc/runlevels/default/sshd": "-> /etc/init.d/sshd"}
	with := func(files map[string]string) map[string]string { maps.Copy(files, on); return files }
	init := fakeProc{pid: 1, comm: "init", exe: "/bin/busybox", argv: []string{"/sbin/init"}}
	runs := func(args ...string) []fakeProc {
		return []fakeProc{init, sshdOn(40, "", 22, append([]string{"/usr/sbin/sshd"}, args...)...)}
	}
	const rest = " | /etc/ssh/sshd_config | passwordauthentication=no | port="
	runInstCases(t, alpine, []instCase{
		{name: "running", files: with(map[string]string{}), procs: runs(), want: "openrc /etc/init.d/sshd enabled running /usr/sbin/sshd" + rest + "22"},
		{name: "the other build runs", files: with(map[string]string{}),
			procs: []fakeProc{init, {pid: 40, ppid: 1, comm: "sshd.pam", exe: "/usr/sbin/sshd.pam", argv: []string{"sshd: /usr/sbin/sshd.pam [listener] 0 of 10-100 startups"}}},
			want:  "openrc /etc/init.d/sshd enabled running /usr/sbin/sshd.pam" + rest + "22"},
		{name: "stopped, so both can start", files: with(map[string]string{}), procs: []fakeProc{init},
			want: "openrc /etc/init.d/sshd enabled /usr/sbin/sshd.pam" + rest + "22\nopenrc /etc/init.d/sshd enabled /usr/sbin/sshd" + rest + "22"},
		{name: "conf.d", files: with(map[string]string{"/etc/conf.d/sshd": "x=1; if true; then command_args=\"-p 2222\"; fi\n"}), procs: runs("-p", "2222"),
			want: "openrc /etc/init.d/sshd enabled running /usr/sbin/sshd -p 2222" + rest + "2222"},
		{name: "a second assignment on a line of rc.conf (M8B)", files: with(map[string]string{"/etc/rc.conf": "rc_verbose=no SSHD_OPTS=\"-p 2222\"\n"}), procs: runs("-p", "2222"),
			want: "openrc /etc/init.d/sshd enabled running /usr/sbin/sshd -p 2222" + rest + "2222"},
		{name: "rc.conf.d", files: with(map[string]string{"/etc/rc.conf.d/x.conf": "SSHD_OPTS=\"-p 2222\"\n"}), procs: runs("-p", "2222"),
			want: "openrc /etc/init.d/sshd enabled running /usr/sbin/sshd -p 2222" + rest + "2222"},
		{name: "the runlevel boot has a file of its own (M10B)", files: map[string]string{"/etc/runlevels/boot/sshd": "-> /etc/init.d/sshd",
			"/etc/conf.d/sshd.boot": "command_args=\"-p 2222\"\n"}, procs: runs("-p", "2222"),
			want: "openrc /etc/init.d/sshd enabled running /usr/sbin/sshd -p 2222" + rest + "2222"},
		{name: "a second service through a link (M11)", files: map[string]string{"/etc/init.d/sshd.mgmt": "-> sshd", "/etc/conf.d/sshd.mgmt": "cfgfile=/etc/ssh/mgmt\n",
			"/etc/runlevels/default/sshd.mgmt": "-> /etc/init.d/sshd.mgmt", "/usr/sbin/sshd.pam": ""}, procs: runs("-f", "/etc/ssh/mgmt"),
			want: "openrc /etc/init.d/sshd /usr/sbin/sshd.pam" + rest + "22\nopenrc /etc/init.d/sshd /usr/sbin/sshd" + rest + "22\n" +
				"openrc /etc/init.d/sshd.mgmt enabled running /usr/sbin/sshd -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"},
		{name: "the script was changed (M13)", files: with(map[string]string{"/etc/init.d/sshd": "#!/sbin/openrc-run\ncommand=/usr/sbin/sshd\ncommand_args=\"-p 2222\"\n"}), procs: runs("-p", "2222"),
			want: "openrc /etc/init.d/sshd enabled running /usr/sbin/sshd -p 2222" + rest + "2222"},
		{name: "a script that starts it on its own", files: with(map[string]string{"/etc/init.d/sshd": "#!/sbin/openrc-run\nstart() {\n\tebegin x\n\tstart-stop-daemon --start --exec /usr/sbin/sshd --pidfile /run/x -- -p 2222\n\teend $?\n}\n"}),
			procs: []fakeProc{init}, want: "openrc /etc/init.d/sshd enabled /usr/sbin/sshd -p 2222" + rest + "2222"},
		{name: "options that nobody can know", files: with(map[string]string{"/etc/conf.d/sshd": "command_args=\"$(cat /srv/options)\"\n", "/usr/sbin/sshd.pam": ""}),
			procs: []fakeProc{init}, want: "openrc /etc/init.d/sshd enabled  | ?exe | ?args | ?config | ?settings"},
		{name: "a script that cannot be read", files: with(map[string]string{"/etc/init.d/sshd": "#!/sbin/openrc-run\ncommand=/usr/sbin/sshd\nif [ \n"}),
			procs: []fakeProc{init}, want: "openrc /etc/init.d/sshd enabled  | ?exe | ?args | ?config | ?settings"},
		{name: "inittab", files: map[string]string{"/etc/inittab": "::sysinit:/sbin/openrc sysinit\n::respawn:/usr/sbin/sshd -D -p 2222\n"}, procs: runs("-D", "-p", "2222"),
			want: "openrc /etc/init.d/sshd /usr/sbin/sshd.pam" + rest + "22\nopenrc /etc/init.d/sshd /usr/sbin/sshd" + rest + "22\n" +
				"script /etc/inittab enabled running /usr/sbin/sshd -D -p 2222" + rest + "2222"},
		{name: "local.d, a file that is not executable", files: map[string]string{"/etc/local.d/x.start": "#!/bin/sh\n# not executable\n/usr/sbin/sshd -p 2222\n", "/etc/init.d/local": "#!/sbin/openrc-run\n", "/etc/runlevels/default/local": "-> /etc/init.d/local"},
			procs: []fakeProc{init}, want: "openrc /etc/init.d/sshd /usr/sbin/sshd.pam" + rest + "22\nopenrc /etc/init.d/sshd /usr/sbin/sshd" + rest + "22\n" +
				"script /etc/local.d/x.start /usr/sbin/sshd -p 2222" + rest + "2222"},
	})
}

func TestInstancesOfUpstart(t *testing.T) {
	const job = "description \"ssh\"\nstart on runlevel [2345]\nstop on runlevel [!2345]\nrespawn\nenv SSH_SIGSTOP=1\npre-start script\n    test -x /usr/sbin/sshd || { stop; exit 0; }\n    mkdir -p /var/run/sshd\nend script\nexec /usr/sbin/sshd -D\n"
	trusty := func(files map[string]string) map[string]string {
		out := debianHost(map[string]string{"/usr/sbin/init": programBytes("upstart"), "/usr/sbin/initctl": programBytes("initctl"), "/etc/init/ssh.conf": job})
		for name := range out {
			if strings.Contains(name, "systemd") {
				delete(out, name)
			}
		}
		maps.Copy(out, files)
		return out
	}
	init := fakeProc{pid: 1, comm: "init", exe: "/sbin/init", argv: []string{"/sbin/init"}}
	const rest = " | /etc/ssh/sshd_config | passwordauthentication=no | port=22"
	const mgmt = " -f /etc/ssh/mgmt | /etc/ssh/mgmt | passwordauthentication=yes | port=2222"
	plain := fakeProc{pid: 9, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/sshd", "-D"}}
	runInstCases(t, trusty, []instCase{
		{name: "running", procs: []fakeProc{init, plain}, want: "upstart /etc/init/ssh.conf enabled running /usr/sbin/sshd -D" + rest},
		{name: "another command in the override", files: map[string]string{"/etc/init/ssh.override": "exec /usr/sbin/sshd -D -f /etc/ssh/mgmt\n"}, procs: []fakeProc{init},
			want: "upstart /etc/init/ssh.conf enabled /usr/sbin/sshd -D" + mgmt},
		{name: "manual", files: map[string]string{"/etc/init/ssh.override": "manual\n"}, procs: []fakeProc{init}, want: "upstart /etc/init/ssh.conf /usr/sbin/sshd -D" + rest},
		{name: "manual, and started again", files: map[string]string{"/etc/init/ssh.override": "manual\nstart on runlevel [2345]\n"}, procs: []fakeProc{init},
			want: "upstart /etc/init/ssh.conf enabled /usr/sbin/sshd -D" + rest},
		{name: "a second job with a script", files: map[string]string{"/etc/init/remote.conf": "start on runlevel [2345]\nenv OPT=\"-f /etc/ssh/mgmt\"\nscript\n  exec /usr/sbin/sshd -D $OPT\nend script\n"},
			procs: []fakeProc{init, plain}, want: "upstart /etc/init/remote.conf enabled /usr/sbin/sshd -D" + mgmt + "\nupstart /etc/init/ssh.conf enabled running /usr/sbin/sshd -D" + rest},
	})
}

// The settings of an sshd come from its command line, its file with includes,
// and Match blocks, which count for some connections.
func TestSettingsOfAnSSHD(t *testing.T) {
	for _, c := range []struct{ name, conf, args, want string }{
		{"a Match block", "PasswordAuthentication no\nMatch User " + marker + "\n PasswordAuthentication yes\nMatch Address 10.0.0.0/8\n X11Forwarding yes\n", "",
			"allowusers? | ciphers? | passwordauthentication=no | yes@match | port=22 | x11forwarding=no | yes@match"},
		{"Match all is no condition", "PasswordAuthentication no\nMatch all\n PasswordAuthentication yes\n", "",
			"allowusers? | ciphers? | passwordauthentication=yes | port=22 | x11forwarding=no"},
		{"a change to a list", "Ciphers +aes256-cbc\n", "", "allowusers? | ciphers? | passwordauthentication=yes | port=22 | x11forwarding=no"},
		{"a list", "Ciphers aes256-ctr\n", "", "allowusers? | ciphers=aes256-ctr | passwordauthentication=yes | port=22 | x11forwarding=no"},
		{"the command line first", "Ciphers aes256-ctr\nPort 1\nPort 2\nAllowUsers a\n", "-p 7 -o Ciphers=aes128-ctr -oPasswordAuthentication=no",
			"allowusers=a | ciphers=aes128-ctr | passwordauthentication=no | port=7 | x11forwarding=no"},
		{"both add up", "AllowUsers a\nPort 1\n", "-p 7 -o AllowUsers=b", "allowusers? | ciphers? | passwordauthentication=yes | port=7 | x11forwarding=no"},
		{"a port as an option", "Port 1\n", "-o Port=7", "allowusers? | ciphers? | passwordauthentication=yes | port? | x11forwarding=no"},
	} {
		tr := fakeHost(t, withProcs(debianHost(map[string]string{"/etc/ssh/sshd_config": c.conf, wants + "s.service": "-> ../s.service",
			"/etc/systemd/system/s.service": "[Service]\nExecStart=/usr/sbin/sshd -D " + c.args + "\n"})), booted(""))
		facts := collectOK(t, tr, instReq("sshd", "port", "ciphers", "passwordauthentication", "x11forwarding", "allowusers"))
		i := facts.Instances["sshd"][0]
		var got []string
		for _, key := range []string{"allowusers", "ciphers", "passwordauthentication", "port", "x11forwarding"} {
			if i.WhyUnknown(model.InstanceSetting(key)) != "" {
				got = append(got, key+"?")
			} else {
				got = append(got, key+"="+settingText(i.Settings[key]))
			}
		}
		if text := strings.Join(got, " | "); text != c.want {
			t.Errorf("%s: %s, want %s", c.name, text, c.want)
		}
		if raw, _ := json.Marshal(facts); strings.Contains(string(raw), marker) {
			t.Errorf("%s: the name of an account is in the facts", c.name)
		}
	}
}

// Command lines, scripts and environments hold passwords. Nothing of them is
// returned but what the catalogue knows to be harmless, also not in a reason.
func TestNoSecretInInstances(t *testing.T) {
	files := map[string]string{"/usr/bin/env": programBytes("env"), "/usr/bin/x": programBytes("x"), "/etc/rc.local": "#!/bin/sh\nTOKEN=" + marker + "\nexport TOKEN\n/usr/sbin/sshd -o Banner=" + marker + " $(cat /" + marker + ")\n",
		"/etc/cron.d/a":    "PASS=" + marker + "\n@reboot root /usr/sbin/sshd -o 'X " + marker + "' ; echo " + marker + " | x\n",
		"/etc/default/ssh": "SSHD_OPTS=\"-o Banner=" + marker + "\"\nTOKEN=" + marker + "\n"}
	for i, line := range []string{
		"/usr/sbin/sshd -D $SSHD_OPTS", "/usr/sbin/sshd -D --token=" + marker, "/usr/sbin/sshd -D -Y" + marker, "/usr/sbin/sshd -D " + marker + "%Z", "/usr/sbin/sshd -D '" + marker,
		"/usr/bin/env -Z" + marker + " /usr/sbin/sshd -D", "/usr/bin/env --zzz=" + marker + " /usr/sbin/sshd", "/usr/bin/env A=" + marker + " /usr/sbin/sshd -D", "/usr/bin/x --pass " + marker + " /usr/sbin/sshd",
		"/bin/sh -c '/usr/sbin/sshd -D ; fi " + marker + "'", "/bin/sh -c '/usr/sbin/sshd -o Banner=" + marker + "'", "/usr/sbin/sshd -D -- " + marker, "/usr/bin/redis-server --requirepass " + marker,
		"/usr/bin/redis-server '--masterauth " + marker + "'", "/usr/bin/redis-server /etc/redis/redis.conf " + marker, "/usr/sbin/nginx -g 'env X=" + marker + ";'", "/usr/sbin/smbd --option='ldap admin password=" + marker + "'",
	} {
		name := fmt.Sprintf("s%02d.service", i)
		files["/etc/systemd/system/"+name] = "[Service]\nEnvironmentFile=/etc/default/ssh\nEnvironment=PW=" + marker + "\nExecStart=" + line + "\n"
		files[wants+name] = "-> ../" + name
	}
	procs := []fakeProc{sshdOn(90, "", 1, "/usr/sbin/sshd", "-o", "Banner="+marker), {pid: 91, ppid: 1, comm: "x", exe: "/usr/bin/x", argv: []string{"x", "--p=" + marker, "/usr/sbin/sshd"}, environ: "T=" + marker + "\x00"},
		{pid: 92, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/sshd", "-Y" + marker}, environ: "T=" + marker + "\x00"}}
	tr := fakeHost(t, withProcs(debianHost(files), procs...), withNginx(booted("SECRET="+marker+"\n")))
	facts := collectOK(t, tr, instReq("sshd", "port", "banner"), instReq("redis-server", "port"), instReq("nginx", "listen"), instReq("smbd", "global/server role"))
	raw, _ := json.MarshalIndent(facts, "", " ")
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, marker) && !strings.Contains(line, "\"value\"") { // a banner is a setting that was asked for
			t.Error(line)
		}
	}
	if n := len(facts.Instances["sshd"]); n < 12 {
		t.Errorf("only %d instances of sshd", n)
	}
}

// A target that is a container has the name of an engine in every group. A
// process with numbers of its own still belongs to the target.
func TestProcessesInsideOfATarget(t *testing.T) {
	for _, c := range []struct {
		name, self, group, spaces string
		counts                    bool
	}{
		{"numbers of its own", "0::/docker/ab12\n", "0::/docker/ab12\n", "200 1", true},
		{"a group below the one of the target", "0::/docker/ab12\n", "0::/docker/ab12/system.slice/x.service\n", "200 1", true},
		{"a container in the container", "0::/docker/ab12\n", "0::/docker/ab12/docker/cd34\n", "200 1", false},
		{"a container next to it with a longer name", "0::/docker/ab12\n", "0::/docker/ab12x\n", "200 1", false},
		{"older kernels", "3:cpu:/docker/ab12\n0::/\n", "3:cpu:/docker/ab12\n0::/\n", "200 1", true},
		{"a container on a machine", "0::/init.scope\n", "0::/machine.slice/libpod-cd34.scope\n", "200 1", false},
		{"a service with numbers of its own on a machine", "0::/init.scope\n", "0::/system.slice/web.service\n", "200 1", true},
	} {
		files := withProcs(debianHost(nil), fakeProc{pid: 200, ppid: 1, comm: "sshd", exe: "/usr/sbin/sshd", argv: []string{"/usr/sbin/sshd", "-D"}, cgroup: c.group, spaces: c.spaces})
		files["/proc/self/cgroup"] = c.self
		got := instText(collectOK(t, fakeHost(t, files, booted("")), instReq("sshd")), "sshd")
		if strings.HasPrefix(got, "process ") != c.counts {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}
