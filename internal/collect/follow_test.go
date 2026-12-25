package collect

import (
	"maps"
	"strings"
	"testing"

	"provaset/internal/model"
)

// Every case is a way to start nginx with a configuration of its own. On a
// Debian 12 with systemd each of them did, and the engine 0.3.0 did not mention
// it (docs/REVIEW.md, engine).
func TestStartPlacesThatWereMissed(t *testing.T) {
	const (
		conf    = "/etc/nginx/other.conf"
		command = "/usr/sbin/nginx -c " + conf
		found   = " enabled /usr/sbin/nginx -c " + conf + " | " + conf + " | listen=8080@http/server | rewrite=^/a /b@http/server"
		unclear = " enabled  | ?exe | ?args | ?config | ?settings"
	)
	unit := func(exec string, more ...string) map[string]string {
		return map[string]string{"/etc/systemd/system/web.service": "[Service]\nType=forking\nExecStart=" + exec + "\n" + strings.Join(more, "\n") + "\n[Install]\nWantedBy=multi-user.target\n",
			wants + "web.service": "-> ../web.service"}
	}
	and := func(files map[string]string, pairs ...string) map[string]string {
		for i := 0; i < len(pairs); i += 2 {
			files[pairs[i]] = pairs[i+1]
		}
		return files
	}
	script := func(text string) map[string]string {
		return and(unit("/opt/app/run"), "/opt/app/run", "#!/bin/sh\n"+text+"\n")
	}
	cron := func(pairs ...string) map[string]string {
		return and(map[string]string{"/usr/sbin/cron": programBytes("cron")}, pairs...)
	}
	const body = "#!/bin/sh\nexec " + command + "\n"
	daemon := []fakeProc{{pid: 60, ppid: 1, comm: "cron", exe: "/usr/sbin/cron", argv: []string{"/usr/sbin/cron"}}}
	super := func(name, version string) string { return "#!/usr/bin/python3\n# " + name + version + "\n" }
	cases := []instCase{
		// The name of a script says nothing about what it does.
		{name: "start", files: and(unit("/opt/app/start"), "/opt/app/start", body), want: "systemd web.service" + found},
		{name: "restart", files: and(unit("/opt/app/bin/restart"), "/opt/app/bin/restart", body), want: "systemd web.service" + found},
		{name: "service", files: and(unit("/opt/app/service"), "/opt/app/service", body), want: "systemd web.service" + found},
		{name: "ip", files: and(unit("/opt/app/ip"), "/opt/app/ip", body), want: "systemd web.service" + found},
		{name: "env", files: and(unit("/opt/app/env"), "/opt/app/env", body), want: "systemd web.service" + found},
		{name: "startup.sh", files: and(unit("/opt/app/startup.sh"), "/opt/app/startup.sh", body), want: "systemd web.service" + found},
		{name: "apachectl", files: and(unit("/opt/app/apachectl"), "/opt/app/apachectl", body), want: "systemd web.service" + found},
		{name: "a command of the administrator", files: and(unit("/usr/local/bin/start"), "/usr/local/bin/start", body), want: "systemd web.service" + found},
		{name: "called in a script by its name", files: and(script("start now"), "/usr/local/bin/start", body), want: "systemd web.service" + found},

		// Scripts that could not be followed.
		{name: "xargs", files: script("ls " + conf + " | xargs nginx -c"), want: "systemd web.service enabled /usr/sbin/nginx | ?args | ?config | ?settings"},
		{name: "find in a script", files: script("find /etc/nginx -name other.conf -exec nginx -c {} \\;"), want: "systemd web.service enabled /usr/sbin/nginx | ?args | ?config | ?settings"},
		{name: "find in a unit", files: unit(`/usr/bin/find /etc/nginx -name other.conf -exec /usr/sbin/nginx -c {} ;`), want: "systemd web.service enabled /usr/sbin/nginx | ?args | ?config | ?settings"},
		{name: "find with a command that is known", files: script("find /etc/nginx -name other.conf -exec " + command + " \\;"), want: "systemd web.service" + found},
		{name: "a pipe into a shell", files: script("echo '" + command + "' | sh"), want: "systemd web.service" + found},
		{name: "a pipe that is not known", files: script("template nginx | sh"), want: "systemd web.service" + unclear + "\nsystemd web.service" + unclear},
		{name: "a document", files: script("sh <<EOF\n" + command + "\nEOF"), want: "systemd web.service" + found},
		{name: "which", files: script("$(which nginx) -c " + conf), want: "systemd web.service" + found},
		{name: "command -v", files: script("BIN=$(command -v nginx)\n\"$BIN\" -c " + conf), want: "systemd web.service" + found},
		{name: "a name that a program works out", files: script("$(date) -c x\n# nginx"), want: ""}, // only a comment names it
		{name: "a name that is not known", files: script("BIN=$(ls /usr/sbin | grep nginx)\n$BIN -c " + conf), want: "systemd web.service" + unclear},
		{name: "a command in a file", files: and(script("$(cat /opt/cmd)"), "/opt/cmd", command+"\n"), want: "systemd web.service" + found},
		{name: "settings in a loop", files: and(script("for f in /etc/web.d/*; do . $f; done\n$DAEMON $OPTS"), "/etc/web.d/a", "DAEMON=/usr/sbin/nginx\nOPTS='-c "+conf+"'\n"), want: "systemd web.service" + found},
		{name: "an array", files: and(script(""), "/opt/app/run", "#!/bin/bash\nA=(nginx -c "+conf+")\n\"${A[@]}\"\n"), want: "systemd web.service" + found},
		{name: "a part of a value", files: and(script(""), "/opt/app/run", "#!/bin/bash\nX=xnginx\n${X:1} -c "+conf+"\n"), want: "systemd web.service" + found},
		{name: "an alias", files: and(script(""), "/opt/app/run", "#!/bin/bash\nshopt -s expand_aliases\nalias w='"+command+"'\nw\n"), want: "systemd web.service" + found},
		{name: "a trap", files: script("trap '" + command + "' EXIT\nexit 0"), want: "systemd web.service" + found},
		{name: "awk", files: script(`awk 'BEGIN{system("` + command + `")}'`), want: "systemd web.service" + unclear},
		{name: "awk that starts nothing", files: script(`awk '/nginx/ {print $1}' /etc/passwd`), want: ""},
		{name: "env -S", files: and(script(""), "/opt/app/run", "#!/usr/bin/env -S bash -e\n"+command+"\n"), want: "systemd web.service" + found},
		{name: "a script without its first line", files: and(script("/opt/inner"), "/opt/inner", command+"\n"), want: "systemd web.service" + found},
		{name: "one that systemd starts itself, which cannot work", files: and(unit("/opt/inner"), "/opt/inner", command+"\n"), want: ""},
		{name: "a large script", files: and(script(""), "/opt/app/run", "#!/bin/sh\n"+strings.Repeat(strings.Repeat("#", 200)+"\n", 1500)+command+"\n"), want: "more?",
			why: []string{"instances.nginx.complete: the script /opt/app/run cannot be read"}},
		{name: "a changed PATH", files: and(script("PATH=/opt/w:$PATH\nweb -c "+conf), "/opt/w/web", "-> /usr/sbin/nginx"), want: "systemd web.service" + found},
		{name: "a directory", files: and(script("cd /opt/w && ./web"), "/opt/w/web", body), want: "systemd web.service" + found},
		{name: "run-parts", files: and(unit("/usr/bin/run-parts /opt/parts"), "/usr/bin/run-parts", programBytes("run-parts"), "/opt/parts/web", body, "/opt/parts/web.old", body), want: "systemd web.service" + found},
		{name: "ExecCondition", files: unit("/bin/sleep infinity", "ExecCondition="+command), want: "systemd web.service" + found},
		{name: "a script in Perl", files: and(script(""), "/opt/app/run", "#!/usr/bin/perl\nexec '/usr/sbin/nginx','-c','"+conf+"';\n"), want: "systemd web.service" + unclear},
		{name: "a script in Python behind its interpreter", files: and(unit("/usr/bin/python3 -u /opt/start.py"), "/usr/bin/python3", programBytes("python"), "/opt/start.py", "import subprocess\nsubprocess.run(['nginx', '-c', '"+conf+"'])\n"), want: "systemd web.service" + unclear},
		{name: "one that speaks of a service only", files: and(unit("/usr/bin/python3 /opt/start.py"), "/usr/bin/python3", programBytes("python"), "/opt/start.py", "import os\nos.system('systemctl reload nginx')\n# nginx\nprint('nginx-common')\n"), want: ""},
		{name: "the loader of the C library", files: and(unit("/lib64/ld-linux-x86-64.so.2 --library-path /opt "+command), "/lib64/ld-linux-x86-64.so.2", programBytes("ld")), want: "systemd web.service" + found},

		// cron.
		{name: "a directory of cron", procs: daemon, files: cron("/usr/bin/run-parts", programBytes("run-parts"), "/etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n", "/etc/cron.hourly/web", body),
			want: "cron /etc/crontab" + found},
		{name: "the one of the Red Hat family", procs: daemon, files: cron("/usr/bin/run-parts", "#!/bin/bash\n", "/etc/anacrontab", "1 5 cron.daily nice run-parts /etc/cron.daily\n", "/etc/cron.daily/web.cron", body, "/etc/cron.daily/x.rpmsave", body),
			want: "cron /etc/anacrontab" + found},
		{name: "a script without its first line in cron", procs: daemon, files: cron("/etc/crontab", "* * * * * root /opt/run\n", "/opt/run", "#!"), want: ""},
		{name: "a job of at", procs: daemon, files: cron("/usr/sbin/atd", programBytes("atd"), "/var/spool/cron/atjobs/a00001", "#!/bin/sh\n# atrun uid=0 gid=0\numask 22\ncd /root || {\n echo 'Execution directory inaccessible' >&2\n exit 1\n}\n"+command+"\n"),
			want: "cron /var/spool/cron/atjobs/a00001" + found},
		{name: "a job of at on Fedora", procs: daemon, files: cron("/usr/sbin/atd", programBytes("atd"), "/var/spool/at/a00001", "#!/bin/sh\n${SHELL:-/bin/sh} << 'marcinDELIMITER1a2b'\n"+command+"\nmarcinDELIMITER1a2b\n"),
			want: "cron /var/spool/at/a00001" + unclear},

		// Supervisors.
		{name: "supervisord with a file of its own", files: and(unit("/opt/venv/bin/supervisord -n -c /opt/app/supervisord.conf"), "/opt/venv/bin/supervisord", super("supervisor", "4"),
			"/opt/app/supervisord.conf", "[supervisord]\n[include]\nfiles = conf/*.ini %(here)s/more.d/*.conf\n", "/opt/app/more.d/web.conf", "[program:web]\ncommand="+command+" -g \"daemon off;\"\n"),
			want: "script /opt/app/more.d/web.conf" + unclear},
		{name: "the usual one that includes another directory", files: map[string]string{"/usr/bin/supervisord": super("supervisor", "4"), "/etc/supervisor/supervisord.conf": "[include]\nfiles = /opt/app/*.ini\n",
			"/opt/app/web.ini": "[program:web]\ncommand=" + command + "\n"}, want: "script /opt/app/web.ini enabled?  | ?exe | ?args | ?config | ?settings"},
		{name: "runsvdir", files: and(unit("/usr/bin/runsvdir -P /srv/sv"), "/usr/bin/runsvdir", programBytes("runsvdir"), "/srv/sv/web/run", body), want: "script /srv/sv/web/run" + unclear},
		{name: "svscan", files: and(unit("/usr/bin/svscan /etc/other"), "/usr/bin/svscan", programBytes("svscan"), "/etc/other/web/run", body), want: "script /etc/other/web/run" + unclear},
		{name: "a file of a supervisor that names nothing", files: and(unit("/usr/bin/runsvdir /srv/sv"), "/usr/bin/runsvdir", programBytes("runsvdir"), "/srv/sv/web/run", "#!/bin/sh\nexec sleep 1\n"), want: ""},

		// What starts later, or when something happens.
		{name: "a timer that nobody has enabled waits", files: map[string]string{"/run/systemd/transient/foo.timer": "[Timer]\nOnActiveSec=1d\n", "/run/systemd/transient/foo.service": "[Service]\nExecStart=" + command + "\n"},
			cmds: booted("", "Id=foo.timer\nActiveState=active\nUnitFileState=transient\nFragmentPath=/run/systemd/transient/foo.timer\n"), want: "systemd foo.service" + found},
		{name: "a message on the D-Bus", files: map[string]string{"/etc/systemd/system/web.service": "[Service]\nExecStart=" + command + "\n",
			"/usr/share/dbus-1/system-services/org.example.Web.service": "[D-BUS Service]\nName=org.example.Web\nExec=/bin/false\nUser=root\nSystemdService=web.service\n"},
			want: "systemd web.service enabled? /usr/sbin/nginx -c " + conf + " | " + conf + " | listen=8080@http/server | rewrite=^/a /b@http/server", why: []string{"enabled: a message on the D-Bus starts the service"}},
		{name: "a rule for a device", files: map[string]string{"/etc/systemd/system/web.service": "[Service]\nExecStart=" + command + "\n", "/etc/udev/rules.d/9.rules": "ACTION==\"add\", TAG+=\"systemd\", ENV{SYSTEMD_WANTS}+=\"web.service\"\n"},
			want: "systemd web.service enabled? /usr/sbin/nginx -c " + conf + " | " + conf + " | listen=8080@http/server | rewrite=^/a /b@http/server", why: []string{"enabled: a rule for a device"}},
		{name: "a script for network interfaces", files: map[string]string{"/etc/network/if-up.d/web": body},
			want: "script /etc/network/if-up.d/web enabled? /usr/sbin/nginx -c " + conf + " | " + conf + " | listen=8080@http/server | rewrite=^/a /b@http/server"},
		{name: "a service of an account", files: map[string]string{"/var/lib/systemd/linger/web": "", "/etc/passwd": "web:x:1000:1000::/home/web:/bin/sh\n", "/home/web/.config/systemd/user/w.service": "[Service]\nExecStart=" + command + "\n"},
			want: "systemd /home/web/.config/systemd/user/w.service enabled?  | ?exe | ?args | ?config | ?settings"},

		// Another build of the program, or a copy.
		{name: "a copy that is enabled", files: and(unit("/opt/w/web -c "+conf), "/opt/w/web", programBytes("nginx")), want: strings.Replace("systemd web.service"+found, "/usr/sbin/nginx", "/opt/w/web", 1)},
		{name: "another build that is enabled", files: and(unit("/opt/w/web -c "+conf), "/opt/w/web", programBytes("of its own")+"nginx version: "), want: strings.Replace("systemd web.service"+found, "/usr/sbin/nginx", "/opt/w/web", 1)},
		{name: "another build that runs without a title", files: map[string]string{"/usr/local/bin/web": programBytes("of its own") + "nginx version: "},
			procs: []fakeProc{{pid: 70, ppid: 1, comm: "web", exe: "/usr/local/bin/web", argv: []string{"web", "-c", conf}}},
			want:  "process web enabled? running /usr/local/bin/web -c " + conf + " | " + conf + " | listen=8080@http/server | rewrite=^/a /b@http/server"},
		{name: "a program of somebody that is no nginx", files: and(unit("/opt/w/web -c "+conf), "/opt/w/web", programBytes("of its own")), want: ""},
		{name: "a script that waits for connections and starts it", files: map[string]string{"/usr/bin/python3": programBytes("python"), "/srv/l.py": "import socket, subprocess\nsubprocess.Popen(['/usr/sbin/nginx'])\n"},
			procs: []fakeProc{{pid: 70, ppid: 1, comm: "python3", exe: "/usr/bin/python3", argv: []string{"python3", "/srv/l.py"}}},
			want:  "process python3 enabled? running  | ?exe | ?args | ?config | ?settings"},
		{name: "through the loader, running", files: map[string]string{"/lib64/ld-linux-x86-64.so.2": programBytes("ld")},
			procs: []fakeProc{{pid: 70, ppid: 1, comm: "ld-linux-x86-64", exe: "/lib64/ld-linux-x86-64.so.2", argv: []string{"/lib64/ld-linux-x86-64.so.2", "/usr/sbin/nginx", "-c", conf}}},
			want:  "process ld-linux-x86-64 enabled? replaced? running /usr/sbin/nginx -c " + conf + " | " + conf + " | listen=8080@http/server | rewrite=^/a /b@http/server"},
	}
	for i := range cases {
		cases[i].program = "nginx"
		if cases[i].cmds == nil {
			cases[i].cmds = booted("")
		}
		withNginx(cases[i].cmds)
		more := map[string]string{}
		maps.Copy(more, cases[i].files)
		for _, name := range []string{"/usr/bin/find", "/usr/bin/xargs", "/usr/bin/awk", "/usr/bin/sleep", "/usr/bin/env"} {
			if _, ok := more[name]; !ok {
				more[name] = programBytes(name)
			}
		}
		if _, ok := more["/usr/bin/sh"]; !ok {
			more["/usr/bin/sh"] = "-> bash"
		}
		cases[i].files = more
	}
	runInstCases(t, debianHost, cases)
}

// A name anywhere in a text is a doubt, a part of another word is none.
func TestNamedInATextNobodyFollows(t *testing.T) {
	files := &programFiles{paths: map[string]bool{"/usr/sbin/nginx": true}}
	for _, c := range []struct {
		program, text string
		want          bool
	}{
		{"nginx", "subprocess.run(['nginx', '-c', x])", true}, {"nginx", "exec('/usr/sbin/nginx')", true}, {"nginx", "BIN=$(ls | grep nginx)", true}, {"nginx", "nginx", true},
		{"nginx", "import nginx_status", false}, {"nginx", "/etc/nginx/x", false}, {"nginx", "nginx.service", false}, {"nginx", "$nginx", false}, {"nginx", "php-nginx nginx-common mynginx", false},
		{"nginx", "os.system('systemctl reload nginx')", false}, {"nginx", "service nginx restart; nginx -t", true}, {"nginx", "", false},
		{"named", "a file named x", false}, {"named", "Popen(['named', '-c'])", true}, {"named", "$X named -c /etc/x", true}, {"named", "unnamed 'x'", false},
	} {
		if got := servers[c.program].named(c.text, files); got != c.want {
			t.Errorf("%s in %q: %v", c.program, c.text, got)
		}
	}
}

// inetd works with what its files said when it read them.
func TestInetdThatWasNotTold(t *testing.T) {
	const services = "telnet 23/tcp\nftp 21/tcp\ntime 37/tcp timserver\n"
	ask := func(t *testing.T, conf string, ports []int, changed int64) *model.Facts {
		tr := fakeHost(t, withProcs(debianHost(map[string]string{"/etc/services": services, "/etc/inetd.conf": conf, "/usr/sbin/inetutils-inetd": programBytes("inetd")}),
			fakeProc{pid: 50, ppid: 1, start: 100, comm: "inetutils-inetd", exe: "/usr/sbin/inetutils-inetd", argv: []string{"/usr/sbin/inetutils-inetd"}, listen: ports}), booted(""))
		touch(t, tr.dir+"/etc/inetd.conf", fakeBoot+changed)
		return collectOK(t, tr, instReq("telnetd"))
	}
	for _, c := range []struct {
		name, conf string
		ports      []int
		changed    int64
		reason     string
	}{
		{"a line that was taken out", "ftp stream tcp nowait root /usr/sbin/ftpd ftpd\n", []int{21, 23}, 0, "inetd listens on port 23, and its files do not name a service for it any more"},
		{"the same with a comment in its place", "#telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n", []int{23}, 0, "inetd listens on port 23"},
		{"a file that was changed since", "ftp stream tcp nowait root /usr/sbin/ftpd ftpd\n", []int{21}, 200, "the services that inetd has are not known: /etc/inetd.conf was changed after the program was started"},
		{"nothing has changed", "ftp stream tcp nowait root /usr/sbin/ftpd ftpd\ntime stream tcp nowait root internal\n127.0.0.1:8023 stream tcp nowait root /usr/sbin/x x\n", []int{21, 37, 8023}, 0, ""},
		{"a service that nobody can name", "own stream tcp nowait root /usr/sbin/ftpd ftpd\n", []int{4711}, 0, ""},
	} {
		got := reasonOf(ask(t, c.conf, c.ports, c.changed), model.UnknownInstancesComplete("telnetd"))
		if c.reason == "" && got != "" || !strings.Contains(got, c.reason) {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}
