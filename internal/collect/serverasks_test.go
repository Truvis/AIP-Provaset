package collect

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// askHost is a Debian with the four servers, each with a unit that starts it.
func askHost(more map[string]string) map[string]string {
	unit := func(line string) string {
		return "[Service]\nExecStart=" + line + "\n[Install]\nWantedBy=multi-user.target\n"
	}
	files := debianHost(map[string]string{
		"/usr/sbin/rsyslogd":                      programBytes("rsyslogd"),
		"/usr/sbin/dnsmasq":                       programBytes("dnsmasq"),
		"/usr/sbin/avahi-daemon":                  programBytes("avahi"),
		"/usr/sbin/mariadbd":                      programBytes("mariadbd"),
		"/usr/sbin/mysqld":                        "-> mariadbd",
		"/usr/lib/systemd/system/rsyslog.service": unit("/usr/sbin/rsyslogd -n -iNONE"),
		"/usr/lib/systemd/system/dnsmasq.service": unit("/usr/sbin/dnsmasq -k -u dnsmasq -7 /etc/dnsmasq.d,.dpkg-old --local-service"),
		"/usr/lib/systemd/system/avahi.service":   unit("/usr/sbin/avahi-daemon -s"),
		"/usr/lib/systemd/system/mariadb.service": unit("/usr/sbin/mariadbd $MYSQLD_OPTS"),
		"/etc/rsyslog.conf":                       "module(load=\"imuxsock\")\n$IncludeConfig /etc/rsyslog.d/*.conf\n*.* /var/log/syslog\n",
		"/etc/rsyslog.d/":                         "",
		"/etc/dnsmasq.conf":                       "# nothing\n",
		"/etc/dnsmasq.d/":                         "",
		"/etc/avahi/avahi-daemon.conf":            "[server]\nuse-ipv4=yes\n",
		"/etc/mysql/my.cnf":                       "[client-server]\n!includedir /etc/mysql/conf.d/\n",
		"/etc/mysql/conf.d/":                      "",
	})
	for _, u := range []string{"rsyslog", "dnsmasq", "avahi", "mariadb"} {
		files[wants+u+".service"] = "-> /usr/lib/systemd/system/" + u + ".service"
	}
	maps.Copy(files, more)
	for name, text := range files {
		if text == "(gone)" {
			delete(files, name)
		}
	}
	return files
}

// askProcs are the processes of the four servers, as their units start them.
func askProcs() map[string]fakeProc {
	return map[string]fakeProc{
		applies.ServerRsyslog: {pid: 50, ppid: 1, comm: "rsyslogd", exe: "/usr/sbin/rsyslogd", unit: "rsyslog.service", argv: []string{"/usr/sbin/rsyslogd", "-n", "-iNONE"}},
		applies.ServerDnsmasq: {pid: 51, ppid: 1, comm: "dnsmasq", exe: "/usr/sbin/dnsmasq", unit: "dnsmasq.service",
			argv: []string{"/usr/sbin/dnsmasq", "-k", "-u", "dnsmasq", "-7", "/etc/dnsmasq.d,.dpkg-old", "--local-service"}},
		applies.ServerAvahi:   {pid: 52, ppid: 1, comm: "avahi-daemon", exe: "/usr/sbin/avahi-daemon", unit: "avahi.service", argv: []string{"avahi-daemon: running [lab.local]"}},
		applies.ServerMariaDB: {pid: 53, ppid: 1, comm: "mariadbd", exe: "/usr/sbin/mariadbd", unit: "mariadb.service", argv: []string{"/usr/sbin/mariadbd"}, environ: "HOME=/nonexistent\x00"},
	}
}

// loaded is /proc/<pid>/maps of a program with some libraries.
func loaded(program string, libraries ...string) string {
	out := "55d0-55d1 r-xp 00000000 08:01 1 " + program + "\n7ff0-7ff1 rw-p 00000000 00:00 0\n"
	for _, l := range libraries {
		out += "7f00-7f01 r-xp 00000000 08:01 2 /usr/lib/x/" + l + "\n"
	}
	return out
}

func askedFacts() *model.Facts {
	return &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}, Pkg: map[string]model.PkgFact{
		"dpkg": {Version: "1.21", Manager: model.ManagerDpkg}, "mariadb-server": {Version: "1:10.11.19-0+deb12u1", Manager: model.ManagerDpkg}}}
}

func askAll(t *testing.T, tr *fakeTransport, server string) map[string]string {
	t.Helper()
	c := &collector{t: tr, live: true, facts: askedFacts()}
	got := c.askServer(t.Context(), server, applies.ServerKeys(server))
	out := map[string]string{}
	for _, key := range applies.ServerKeys(server) {
		r := got[key]
		if out[key] = strings.Join(r.Values, "+"); len(r.Values) == 0 {
			if out[key] = "?"; r.Unread == "" {
				t.Errorf("%s of %s has no answer and no reason", key, server)
			}
		}
		for _, v := range r.Values {
			if !slices.Contains(applies.ServerValues(server, key), v) {
				t.Errorf("%s of %s has the value %q, which no condition can list", key, server, v)
			}
		}
	}
	return out
}

type askCase struct {
	name  string
	files map[string]string
	// libraries and change work on the process. Without libraries this account cannot see them.
	libraries []string
	change    func(*fakeProc)
	// late are files that were changed when the server was running.
	late []string
	// stopped is a server that does not run, and starts at the next boot.
	stopped bool
	want    string // "key=value ...", with _ for a blank. "all=" stands for every question
}

func runAskCases(t *testing.T, server string, cases []askCase) {
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.name, " ", "-"), func(t *testing.T) {
			p := askProcs()[server]
			if tc.change != nil {
				tc.change(&p)
			}
			files := askHost(tc.files)
			var procs []fakeProc
			if !tc.stopped {
				procs = append(procs, p)
			}
			files = withProcs(files, procs...)
			if tc.libraries != nil {
				files[fmt.Sprintf("/proc/%d/maps", p.pid)] = loaded(p.exe, tc.libraries...)
			}
			tr := fakeHost(t, files, booted(""))
			tr.ctimes = map[string]int64{}
			for _, f := range tc.late {
				tr.ctimes[f] = fakeBoot + 5000
			}
			got := askAll(t, tr, server)
			for _, w := range strings.Fields(tc.want) {
				key, value, _ := strings.Cut(w, "=")
				value = strings.ReplaceAll(value, "_", " ")
				for k, v := range got {
					if (k == key || key == "all") && v != value {
						t.Errorf("%s: %q, want %q", k, v, value)
					}
				}
				if _, ok := got[key]; !ok && key != "all" {
					t.Errorf("%s is no question", key)
				}
			}
			if out, _ := json.Marshal(got); strings.Contains(string(out), marker) {
				t.Errorf("a secret leaked: %s", out)
			}
		})
	}
}

func rs(text string) map[string]string { return map[string]string{"/etc/rsyslog.d/lab.conf": text} }

func TestAskRsyslog(t *testing.T) {
	runAskCases(t, applies.ServerRsyslog, []askCase{
		{name: "as it comes", want: "module.imuxsock=used log-socket=used module.imtcp=not_used listens=nowhere messages-to-users=not_used file-names-from-messages=not_used"},
		{name: "both languages", files: rs("module( load = \"imtcp\" ) # x\ninput(type=\"imtcp\" port=\"514\" /* y */ address=\"127.0.0.1\")\n$ModLoad imudp.so\n$UDPServerAddress 10.0.0.1\n$UDPServerRun 514\n"),
			want: "module.imtcp=used module.imudp=used listens=network listens.tcp=this_machine listens.imptcp=nowhere"},
		{name: "a module that is not loaded listens nowhere", files: rs("input(type=\"imtcp\" port=\"514\")\n"), want: "listens=nowhere module.imtcp=not_used"},
		{name: "switched off", files: rs("module(load=\"imtcp\" config.enabled=\"off\")\nmodule(load=\"imudp\" config.enabled=\"on\")\ninput(type=\"imudp\" port=\"514\" config.enabled=\"yes\")\n"),
			want: "module.imtcp=not_used module.imudp=used listens=nowhere"},
		{name: "a variable decides", files: rs("module(load=\"imtcp\" config.enabled=`echo $TCP`)\n"), want: "all=?"},
		{name: "an address from a variable", files: rs("module(load=\"imtcp\")\ninput(type=\"imtcp\" port=\"514\" address=`echo $A`)\n"), want: "listens=network"},
		{name: "a name that stands twice", files: rs("module(load=\"imtcp\")\ninput(type=\"imtcp\" port=\"514\" address=\"127.0.0.1\" address=\"0.0.0.0\")\n"), want: "listens=network"},
		{name: "a module nobody knows", files: rs("module(load=\"/opt/mine.so\")\nmodule(load=\"imudp\")\n"), want: "module.imudp=used module.imtcp=? listens=? call=not_used"},
		{name: "comments and texts are no settings", files: rs("# module(load=\"imtcp\")\n/* $ModLoad imudp */\n$template T,\"module(load=\\\"imptcp\\\")\"\nif $msg contains \"call x\" then stop\n"),
			want: "module.imtcp=not_used module.imudp=not_used module.imptcp=not_used call=not_used"},
		{name: "a comment goes on over lines", files: rs("/*\nmodule(load=\"imtcp\")\n*/ module(load=\"imudp\")\n"), want: "module.imtcp=not_used module.imudp=used"},
		{name: "a line goes on", files: rs("$ModLoad \\\n  imtcp\n$InputTCPServerRun \\\n514\n"), want: "listens.tcp=network"},
		{name: "a loop of includes", files: map[string]string{"/etc/rsyslog.d/lab.conf": "include(file=\"/etc/more.conf\")\n", "/etc/more.conf": "$IncludeConfig /etc/rsyslog.d/lab.conf\n$ModLoad imudp\n"}, want: "module.imudp=used"},
		{name: "a directory without a slash", files: map[string]string{"/etc/rsyslog.d/lab.conf": "$IncludeConfig /etc/more\n", "/etc/more/a": "$ModLoad imudp\n", "/etc/more-b": "$ModLoad imtcp\n"}, want: "module.imudp=used module.imtcp=used"},
		{name: "text as a file", files: rs("include(text=\"$ModLoad imudp\")\n"), want: "module.imudp=used"},
		{name: "an include from a variable", files: rs("include(file=`echo $F`)\n"), want: "all=?"},
		{name: "a relative include", files: rs("$IncludeConfig more.conf\n"), want: "all=?"},
		{name: "files that are not there", files: rs("include(file=\"/etc/none.conf\" mode=\"optional\")\n$IncludeConfig /etc/none/*.conf\n"), want: "module.imuxsock=used"},
		{name: "blocks of BSD", files: rs("!prog\n+*\n+host.example\n*.* /x\n$ModLoad imudp\n"), want: "module.imudp=used"},
		{name: "a line behind a sign that is none", files: rs("! $ModLoad imudp\n"), want: "all=?"},
		{name: "a text that ends with a backslash", files: rs(":msg, contains, \"x\\\\\" stop\n"), want: "all=?"},
		{name: "YAML", files: map[string]string{"/etc/rsyslog.d/lab.conf": "include(file=\"/etc/a.yaml\")\n", "/etc/a.yaml": "modules: [imtcp]\n"}, want: "all=?"},
		{name: "a bracket without an end", files: rs("module(load=\"imtcp\"\n$ModLoad imudp\n"), want: "all=?"},
		{name: "a quotation mark without an end", files: rs("$ModLoad imudp\nmodule(load=\"imtcp)\n"), want: "all=?"},
		{name: "no text", files: rs("\x00\x01"), want: "all=?"},
		{name: "a long line", files: rs("# " + strings.Repeat("x", 11000) + "\n"), want: "all=?"},
		{name: "scripts", files: rs("ruleset(name=\"r\") { action(type=\"omfile\" dynaFile=\"D\") }\nif ($a == 1 and not (re_match($msg, 'x then \"y'))) then { call r } else { set $.x = wrap($msg, \"<\", \">\"); }\n"),
			want: "call=used file-names-from-messages=used function.replace=used messages-to-users=not_used"},
		{name: "older actions", files: rs("*.emerg *\nmail.* -?PerHost;T\n:msg, contains, \"x \\\" *.* ?y\" ~\nlocal0.=info;local1.none @@10.0.0.1:514\n"), want: "messages-to-users=used file-names-from-messages=used"},
		{name: "names of accounts", files: rs("*.crit root,lab\n"), want: "messages-to-users=used"},
		{name: "escapes in templates", files: rs("$template A,\"x, sql\"\n"), want: "template-escapes=used"}, // the text may hold it, and then it counts
		{name: "no escapes", files: rs("$template A,\"%msg%\"\ntemplate(name=\"b\" type=\"string\" string=\"json\" option.json=\"off\")\n"), want: "template-escapes=not_used"},
		{name: "weekdays", files: rs("template(name=\"b\" type=\"list\") { property(name=\"timereported\" dateFormat=\"wdayname\") }\n"), want: "weekday-names=used"},
		{name: "GnuTLS", files: rs("$DefaultNetstreamDriver gtls\n$InputTCPServerStreamDriverAuthMode x509/name\nmodule(load=\"omfwd\" x=\"y\")\naction(type=\"omfwd\" StreamDriver.PermitExpiredCerts=\"warn\")\n"),
			want: "tls.gtls=used tls.name-check=used tls.expired-certificates=used"},
		{name: "OpenSSL", files: rs("global(DefaultNetstreamDriver=\"ossl\")\naction(type=\"omfwd\" StreamDriver.PermitExpiredCerts=\"off\" StreamDriver.AuthMode=\"anon\")\n"),
			want: "tls.gtls=not_used tls.name-check=not_used tls.expired-certificates=not_used"},
		{name: "TLS that does not say how it checks", files: rs("global(DefaultNetstreamDriver=\"gtls\")\nmodule(load=\"imtcp\" StreamDriver.Mode=\"1\")\n"), want: "tls.name-check=used"},
		{name: "in the older lines", files: rs("$ActionSendStreamDriverMode 1\n"), want: "tls.name-check=used"},
		{name: "the module says it for the input", files: rs("module(load=\"imtcp\" StreamDriver.Mode=\"1\" StreamDriver.AuthMode=\"x509/fingerprint\")\ninput(type=\"imtcp\" port=\"1\" StreamDriver.Mode=\"1\")\n"), want: "tls.name-check=not_used"},
		{name: "one input says nothing", files: rs("module(load=\"imtcp\")\ninput(type=\"imtcp\" port=\"1\" StreamDriver.Mode=\"1\")\n"), want: "tls.name-check=used"},
		{name: "a driver without TLS", files: rs("global(DefaultNetstreamDriver=\"gtls\")\nmodule(load=\"imtcp\" StreamDriver.Mode=\"0\")\n"), want: "tls.name-check=not_used"},
		{name: "a call by a name that is made", files: rs("call_indirect $!x;\n"), want: "call=used"},
		{name: "the log socket is off", files: map[string]string{"/etc/rsyslog.conf": "module(load=\"imuxsock\" SysSock.Use=\"off\" SysSock.UsePIDFromSystem=\"on\")\n*.* /x\n"}, want: "module.imuxsock=used log-socket=not_used log-socket.pid=used"},
		{name: "and another one is there", files: map[string]string{"/etc/rsyslog.conf": "$ModLoad imuxsock\n$OmitLocalLogging on\n$AddUnixListenSocket /run/x\n"}, want: "log-socket=used"},
		{name: "repeated messages", files: rs("$RepeatedMsgReduction on # yes\n"), want: "repeated-messages=used"},
		{name: "repeated messages off", files: rs("$RepeatedMsgReduction off\n"), want: "repeated-messages=not_used"},
		{name: "changed since the start", late: []string{"/etc/rsyslog.conf"}, want: "all=?"},
		{name: "a file that came later", files: rs("$ModLoad imudp\n"), late: []string{"/etc/rsyslog.d/lab.conf"}, want: "all=?"},
		{name: "a named file that went", files: rs("include(file=\"/etc/d/one\" mode=\"optional\")\n"), late: []string{"/etc/d"}, want: "module.imuxsock=used"},
		{name: "a named file that went, and its directory is there", files: map[string]string{"/etc/rsyslog.d/lab.conf": "include(file=\"/etc/d/one\" mode=\"optional\")\n", "/etc/d/two": ""}, late: []string{"/etc/d"}, want: "all=?"},
		{name: "a file that went", late: []string{"/etc/rsyslog.d"}, want: "all=?"},
		// What runs can only add to the files.
		{name: "a library that no file names", libraries: []string{"imudp.so", "imuxsock.so"}, want: "module.imudp=used module.imtcp=not_used"},
		{name: "a library, and the files have changed", libraries: []string{"imudp.so", "lmnsd_gtls.so"}, late: []string{"/etc/rsyslog.conf"}, want: "module.imudp=used tls.gtls=used module.imtcp=? log-socket=?"},
		{name: "a socket that no file names", change: func(p *fakeProc) { p.listen = []int{514} }, want: "listens=network listens.tcp=network listens.imptcp=nowhere"},
		{name: "another file on the command line", files: map[string]string{"/etc/other.conf": "$ModLoad imtcp\n"}, change: func(p *fakeProc) { p.argv = append(p.argv, "-f", "/etc/other.conf"); p.unit = "" }, want: "module.imtcp=used+not_used"},
		{name: "a root directory of its own", change: func(p *fakeProc) { p.argv = append(p.argv, "-T", "/srv"); p.unit = "" }, want: "module.imtcp=not_used+another_server"},
		{name: "it does not run now", stopped: true, files: rs("$ModLoad imudp\n"), want: "module.imudp=used module.imtcp=not_used"},
		{name: "it is not there", stopped: true, files: map[string]string{"/usr/sbin/rsyslogd": "(gone)", "/usr/lib/systemd/system/rsyslog.service": "(gone)", wants + "rsyslog.service": "(gone)"}, want: "all=no_server"},
		{name: "it starts by hand alone", stopped: true, files: map[string]string{wants + "rsyslog.service": "(gone)"}, want: "all=no_server"},
		{name: "a password", files: rs("*.* :ommysql:h,d,u," + marker + "\naction(type=\"omelasticsearch\" pwd=\"" + marker + "\")\n$" + marker + "x y\n"), want: "module.imuxsock=used"},
		{name: "a password in the wrong place", files: rs("module(load=\"" + marker + "\")\ninput(type=" + marker + ")\n"), want: "all=?"},
	})
}

func dm(text string) map[string]string { return map[string]string{"/etc/dnsmasq.d/lab.conf": text} }

// udp are the files of a process of dnsmasq that has one more socket, beside those in more.
func udp(port int, more map[string]string) map[string]string {
	out := map[string]string{"/proc/51/fd/9": "-> socket:[777]",
		"/proc/51/net/udp": fmt.Sprintf("  sl  local_address\n   0: 00000000:%04X 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 777 2 0 0\n", port)}
	maps.Copy(out, more)
	return out
}

func TestAskDnsmasq(t *testing.T) {
	runAskCases(t, applies.ServerDnsmasq, []askCase{
		{name: "as it comes", want: "dns=network dnssec=not_used dhcp4=not_used dhcp6=not_used tftp=not_used split-dns=not_used log-queries=not_used"},
		{name: "this machine", files: dm("interface=lo\nbind-interfaces\n"), want: "dns=this_machine"},
		{name: "this machine, by address", files: dm("listen-address=127.0.0.1, ::1\nbind-dynamic\n"), want: "dns=this_machine"},
		{name: "the socket is open", files: dm("interface=lo\n"), want: "dns=network,_dropped"},
		{name: "one more card", files: dm("interface=lo\ninterface=eth0\nbind-interfaces\n"), want: "dns=network"},
		{name: "no DNS", files: dm("port = 0\n"), want: "dns=nowhere"},
		{name: "the last port counts", files: dm("port=0\nport=53\n"), want: "dns=network"},
		{name: "ranges", files: dm("dhcp-range=tag:x,set:y,10.0.0.5,10.0.0.9,1h\n"), want: "dhcp4=used dhcp6=not_used"},
		{name: "a range for IPv6", files: dm("dhcp-range=::5,::9,constructor:eth0,64,1h\ndhcp-relay=10.0.0.1,10.0.0.2\n"), want: "dhcp4=not_used dhcp6=used dhcp-relay6=not_used"},
		{name: "a relay for IPv6", files: dm("dhcp-relay=fd00::1,fd00::2\n"), want: "dhcp-relay6=used"},
		{name: "a range that nobody can read", files: dm("dhcp-range=set:x,y\n"), want: "dhcp4=? dhcp6=?"},
		{name: "names go elsewhere", files: dm("server=/a.example/b.example/10.0.0.1@eth0\n"), want: "split-dns=used"},
		{name: "names stay here", files: dm("server=/a.example/\nlocal=/b.example/\nserver=/c.example/#\nserver=10.0.0.1\n"), want: "split-dns=not_used"},
		{name: "another word for it", files: dm("local=/b.example/10.0.0.1\n"), want: "split-dns=used"},
		{name: "addresses go elsewhere", files: dm("rev-server=10.0.0.0/8,10.0.0.1\n"), want: "split-dns=used"},
		{name: "a file with servers", files: map[string]string{"/etc/dnsmasq.d/lab.conf": "servers-file=/etc/s\n", "/etc/s": "enable-tftp\nserver=/a/10.0.0.1\n"}, want: "split-dns=used tftp=not_used"},
		{name: "over the bus", files: dm("enable-dbus\n"), want: "split-dns=? dns=network"},
		{name: "what the bus cannot take away", files: dm("enable-dbus\nserver=/a/10.0.0.1\n"), want: "split-dns=used"},
		{name: "quotes", files: dm("server=\"/a.example/10.0.0.1\" # x\nlog-facility=\"/var/log/a # b\"\nenable-tftp # y\n"), want: "split-dns=used tftp=used"},
		{name: "a comma in quotes", files: dm("interface=\"lo,eth0\"\nlisten-address=\"127.0.0.1\"\nbind-interfaces\n"), want: "dns=network"},
		{name: "no quote at the end", files: dm("server=\"/a/10.0.0.1\n"), want: "all=?"},
		{name: "a name nobody knows", files: dm("enable-tfpt\n"), want: "all=?"},
		{name: "a name without its value", files: dm("server\n"), want: "all=?"},
		{name: "a program makes settings", files: dm("conf-script=/opt/x\n"), want: "all=?"},
		{name: "endings", files: map[string]string{"/etc/dnsmasq.d/a.dpkg-old": "enable-tftp\n", "/etc/dnsmasq.d/.b": "enable-tftp\n", "/etc/dnsmasq.d/c~": "enable-tftp\n", "/etc/dnsmasq.d/#d#": "enable-tftp\n", "/etc/dnsmasq.d/e": "dnssec\n"}, want: "tftp=not_used dnssec=used"},
		{name: "a directory and a loop", files: map[string]string{"/etc/dnsmasq.d/a": "conf-dir=/etc/more/,*.conf\nconf-file=/etc/dnsmasq.d/a\n", "/etc/more/x.conf": "conf-dir=/etc/more,*.conf\ndnssec\n", "/etc/more/y": "enable-tftp\n"}, want: "dnssec=used tftp=not_used"},
		{name: "a file that is not there", files: dm("conf-file=/etc/none\n"), want: "all=?"},
		{name: "no main file", files: map[string]string{"/etc/dnsmasq.conf": "(gone)"}, want: "dns=network"},
		{name: "options of the command line", change: func(p *fakeProc) {
			p.argv, p.unit = []string{"/usr/sbin/dnsmasq", "-zC/dev/null", "--enable-tftp", "-a", "127.0.0.1", "--dnssec"}, ""
		}, want: "tftp=used+not_used dnssec=used+not_used dns=this_machine+network"},
		{name: "an option that is cut short", change: func(p *fakeProc) { p.argv, p.unit = []string{"/usr/sbin/dnsmasq", "--enable-tf"}, "" }, want: "tftp=not_used+another_server"},
		{name: "changed since the start", files: dm("enable-tftp\n"), late: []string{"/etc/dnsmasq.d/lab.conf"}, want: "all=?"},
		{name: "a socket for DHCP that no file names", files: udp(67, nil), want: "dhcp4=used dhcp6=not_used tftp=not_used"},
		{name: "a socket for DHCP of IPv6", files: udp(547, nil), want: "dhcp6=used dhcp-relay6=not_used"},
		{name: "the socket is that of a relay", files: udp(547, dm("dhcp-relay=fd00::1,fd00::2\n")), want: "dhcp6=not_used dhcp-relay6=used"},
		{name: "a socket for TFTP, and the files have changed", files: udp(69, nil), late: []string{"/etc/dnsmasq.conf"}, want: "tftp=used dns=? dhcp4=?"},
		{name: "a socket that it asks from", files: udp(40000, nil), want: "dhcp4=not_used dhcp6=not_used tftp=not_used"},
		{name: "a long line", files: dm("server=" + strings.Repeat("x", 1100) + "\n"), want: "all=?"},
		{name: "it does not run now", stopped: true, files: dm("enable-tftp\n"), want: "tftp=used dnssec=not_used"},
	})
}

func av(text string) map[string]string {
	return map[string]string{"/etc/avahi/avahi-daemon.conf": text}
}

func TestAskAvahi(t *testing.T) {
	runAskCases(t, applies.ServerAvahi, []askCase{
		{name: "as it comes", want: "answers=network ipv6=used wide-area=not_used dbus=used user-services=used"},
		{name: "this machine", files: av("[server]\nallow-interfaces=lo\n"), want: "answers=this_machine"},
		{name: "a card too", files: av("[server]\nallow-interfaces=lo , eth0\n"), want: "answers=network"},
		{name: "allowed and forbidden", files: av("[server]\nallow-interfaces=lo,eth0\ndeny-interfaces=ETH0\n"), want: "answers=this_machine"},
		{name: "no card at all", files: av("[server]\nallow-interfaces=\n"), want: "answers=nowhere"},
		{name: "forbidden cards leave others", files: av("[server]\ndeny-interfaces=eth0\n"), want: "answers=network"},
		{name: "a blank means no", files: av("[server]\nuse-ipv6= yes\n[wide-area]\nenable-wide-area= yes\n"), want: "ipv6=not_used wide-area=not_used"},
		{name: "the first line counts", files: av("[SERVER]\nUse-IPv6=no\nuse-ipv6=yes\n[wide-area]\nenable-wide-area=true\n"), want: "ipv6=not_used wide-area=used"},
		{name: "no IP", files: av("[server]\nuse-ipv6=no\nuse-ipv4=no\n"), want: "answers=nowhere"},
		{name: "no bus", files: av("[server]\nenable-dbus=no\n"), want: "dbus=not_used user-services=not_used"},
		{name: "the bus, perhaps", files: av("[server]\nenable-dbus=warn\n[publish]\ndisable-user-service-publishing=yes\n"), want: "dbus=used user-services=not_used"},
		{name: "a name with a blank", files: av("[server]\nuse-ipv6 = no\n"), want: "all=?"},
		{name: "a name in the wrong group", files: av("[publish]\nuse-ipv6=no\n"), want: "all=?"},
		{name: "no group", files: av("use-ipv6=no\n"), want: "all=?"},
		{name: "a group nobody knows", files: av("[serve]\n"), want: "all=?"},
		{name: "a long line", files: av("[server]\n#" + strings.Repeat("x", 300) + "\n"), want: "all=?"},
		{name: "no file", files: map[string]string{"/etc/avahi/avahi-daemon.conf": "(gone)"}, want: "all=?"},
		{name: "changed since the start", late: []string{"/etc/avahi/avahi-daemon.conf"}, want: "all=?"},
		{name: "a password", files: av("[server]\nhost-name=" + marker + "\n" + marker + "=x\n"), want: "all=?"},
	})
}

// avahi-daemon goes into another root directory when it has read its file. A child that stays
// outside shows what it saw.
func TestAvahiInAnotherRoot(t *testing.T) {
	p := askProcs()[applies.ServerAvahi]
	p.mounts = "\n"
	child := fakeProc{pid: 60, ppid: p.pid, comm: p.comm, exe: p.exe, unit: p.unit, argv: []string{"avahi-daemon: chroot helper"}}
	ask := func(procs ...fakeProc) string {
		return askAll(t, fakeHost(t, withProcs(askHost(nil), procs...), booted("")), applies.ServerAvahi)["answers"]
	}
	if got := ask(p, child); got != applies.Network {
		t.Errorf("with the child: %q", got)
	}
	if got := ask(p); got != "?" {
		t.Errorf("without it: %q", got)
	}
	child.mounts = strings.Replace(fakeMounts, "8:1 / /", "8:9 / /", 1)
	if got := ask(p, child); got != "?" {
		t.Errorf("the child sees other files: %q", got)
	}
}

func my(text string) map[string]string { return map[string]string{"/etc/mysql/conf.d/lab.cnf": text} }

func TestAskMariaDB(t *testing.T) {
	none := []string{"libc.so.6"}
	runAskCases(t, applies.ServerMariaDB, []askCase{
		{name: "as it comes", libraries: none, want: "listens=network plugin.connect=not_used galera=not_used performance-schema=not_used"},
		{name: "without the libraries", want: "listens=network plugin.connect=? galera=? performance-schema=not_used"},
		{name: "this machine", files: my("[mysqld]\nbind-address = 127.0.0.1 # x\n"), libraries: none, want: "listens=this_machine"},
		{name: "other ways to write it", files: my("[mariadb-10.11]\nLoose-Bind_Addr='::1'\n"), want: "listens=this_machine"},
		{name: "several addresses", files: my("[mysqld]\nbind-address=127.0.0.1,10.0.0.1\n"), want: "listens=network"},
		{name: "a name of a machine", files: my("[mysqld]\nbind-address=db.example\n"), want: "listens=network"},
		{name: "no network", files: my("[server]\nskip-networking\n"), want: "listens=nowhere"},
		{name: "the last one counts", files: my("[server]\nskip-networking\nbind-address=127.0.0.1\n[mysqld]\nskip_networking=OFF\nbind-address=*\n"), want: "listens=network"},
		{name: "groups of others", files: my("[mysqld]\nbind-address=127.0.0.1\n[client]\nbind-address=0.0.0.0\n[mariadb-10.6]\nbind-address=0.0.0.0\n[mysqld.two]\nskip-networking\n"), want: "listens=this_machine"},
		{name: "the order of the files", files: map[string]string{"/etc/my.cnf": "[mysqld]\nskip-networking\nbind-address=0.0.0.0\n", "/etc/mysql/conf.d/b.cnf": "[mysqld]\nskip-networking=0\n", "/etc/mysql/conf.d/a.cnf": "[mysqld]\nbind-address=127.0.0.1\n", "/etc/mysql/conf.d/c.txt": "[mysqld]\nbind-address=0.0.0.0\n"}, want: "listens=this_machine"},
		{name: "the home directory", files: map[string]string{"/home/db/.my.cnf": "[mysqld]\nbind-address=127.0.0.1\n"}, change: func(p *fakeProc) { p.environ = "HOME=/home/db\x00" }, want: "listens=this_machine"},
		{name: "a home directory that nobody knows", files: map[string]string{"/var/lib/mysql/.my.cnf": "[mysqld]\nbind-address=127.0.0.1\n"}, change: func(p *fakeProc) { p.hidden = true }, want: "listens=?"},
		{name: "the home directory of the account of its unit", files: map[string]string{"/var/lib/mysql/.my.cnf": "[mysqld]\nbind-address=127.0.0.1\n", "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nmysql:x:100:101:MySQL,,,:/var/lib/mysql:/bin/false\n",
			"/usr/lib/systemd/system/mariadb.service": "[Service]\nUser=mysql\nExecStart=/usr/sbin/mariadbd\n[Install]\nWantedBy=multi-user.target\n"}, change: func(p *fakeProc) { p.hidden = true }, want: "listens=this_machine"},
		{name: "a loop", files: my("[mysqld]\nbind-address=127.0.0.1\n!include /etc/mysql/conf.d/lab.cnf\n!include /etc/none.cnf\n"), want: "listens=this_machine"},
		{name: "a directory that is not there", files: my("!includedir /etc/none\n"), want: "listens=?"},
		{name: "no group", files: my("bind-address=127.0.0.1\n"), want: "listens=?"},
		{name: "cut too short", files: my("[mysqld]\nplugin=x\n"), want: "listens=?"},
		{name: "plugins", files: my("[mysqld]\nplugin-load-add=ha_connect\nplugin_load_add=x=server_audit.so;ha_spider.so\nperformance-schema\nwsrep_on=ON\n"), libraries: none,
			want: "plugin.connect=used plugin.server-audit=used plugin.spider=used plugin.query-cache-info=not_used performance-schema=used galera=used"},
		{name: "switches", files: my("[mysqld]\nperformance_schema=ON\nskip-performance-schema\nwsrep_on=0\nwsrep_provider=none\n"), libraries: none, want: "performance-schema=not_used galera=not_used"},
		{name: "a plugin that a table names", libraries: []string{"ha_connect.so", "libgalera_smm.so"}, want: "plugin.connect=used galera=used plugin.spider=not_used"},
		{name: "a socket that the files do not name", files: my("[mysqld]\nskip-networking\n"), change: func(p *fakeProc) { p.listen = []int{3306} }, want: "listens=network"},
		{name: "options of the command line", files: my("[mysqld]\nbind-address=0.0.0.0\n"), change: func(p *fakeProc) {
			p.argv = []string{"/usr/sbin/mariadbd", "--user=mysql", "--bind-address", "127.0.0.1"}
		}, want: "listens=this_machine+network"},
		{name: "another file", files: map[string]string{"/etc/o.cnf": "[mysqld]\nbind-address=127.0.0.1\n[mysqld.a]\nskip-networking\n"}, change: func(p *fakeProc) {
			p.argv = []string{"/usr/sbin/mariadbd", "--defaults-file=/etc/o.cnf", "--defaults-group-suffix=.a"}
		}, want: "listens=nowhere+network"},
		{name: "changed since the start", files: my("[mysqld]\nskip-networking\n"), libraries: none, late: []string{"/etc/mysql/conf.d/lab.cnf"}, want: "all=?"},
		{name: "a link leads to another file now", files: map[string]string{"/etc/mysql/my.cnf": "-> /etc/x.cnf", "/etc/x.cnf": "[mysqld]\nskip-networking\n"}, late: []string{"link:/etc/mysql/my.cnf"}, want: "listens=?"},
		{name: "changed, and the plugin is there", libraries: []string{"ha_connect.so"}, late: []string{"/etc/mysql/my.cnf"}, want: "plugin.connect=used plugin.spider=?"},
		{name: "it does not run now", stopped: true, files: my("[mysqld]\nbind-address=127.0.0.1\n"), want: "listens=this_machine plugin.connect=?"},
		{name: "a password", files: my("[mysqld]\npassword=" + marker + "\n" + marker + "\n[" + marker + "]\nx=" + marker + "\n"), libraries: none, want: "listens=network"},
	})
}

// MySQL has a second protocol with a port of its own, and keeps settings in its data.
func TestAskMySQL(t *testing.T) {
	for _, c := range []struct{ what, text, kept, want string }{
		{"as it comes", "[mysqld]\nbind-address=127.0.0.1\nmysqlx-bind-address=127.0.0.1\n", "", "this machine used"},
		{"the second protocol alone", "[mysqld]\nbind-address=127.0.0.1\n", "", "network used"},
		{"without it", "[mysqld-8.0]\nmysqlx=0\nbind-address=127.0.0.1\nperformance_schema=OFF\n[mariadb]\nskip-networking\n", "", "this machine not used"},
		{"set in the data", "[mysqld]\nbind-address=127.0.0.1\nmysqlx=0\n", `{"mysql_server":{"performance_schema":{"Value":"OFF"}}}`, "? ?"},
		{"another setting in the data", "[mysqld]\nbind-address=127.0.0.1\nmysqlx=0\n", `{"mysql_server":{"max_connections":{"Value":"9"}}}`, "this machine used"},
		{"the data is elsewhere", "[mysqld]\ndatadir=/srv/db\nbind-address=127.0.0.1\nmysqlx=0\n", `{"bind_address":{}}`, "? ?"},
	} {
		files := askHost(my(c.text))
		files["/usr/sbin/mysqld"], files["/usr/sbin/mariadbd"] = programBytes("mysqld"), "-> mysqld"
		if c.kept != "" {
			dir := "/var/lib/mysql"
			if strings.Contains(c.text, "datadir") {
				dir = "/srv/db"
			}
			files[dir+"/mysqld-auto.cnf"] = c.kept
		}
		p := askProcs()[applies.ServerMariaDB]
		p.exe, p.comm = "/usr/sbin/mysqld", "mysqld"
		facts := askedFacts()
		delete(facts.Pkg, "mariadb-server")
		facts.Pkg["mysql-server-8.0"] = model.PkgFact{Version: "8.0.46-0ubuntu0.24.04.6", Manager: model.ManagerDpkg}
		col := &collector{t: fakeHost(t, withProcs(files, p), booted("")), live: true, facts: facts}
		got := col.askServer(t.Context(), applies.ServerMariaDB, []string{"listens", "performance-schema"})
		if s := one(got["listens"]) + " " + one(got["performance-schema"]); s != c.want {
			t.Errorf("%s: %q, want %q (%+v)", c.what, s, c.want, got)
		}
	}
}

// A service and its socket are one start. The address of a socket that systemd opens stands in its
// unit, and not in the files of the server.
func TestSocketsOfSystemd(t *testing.T) {
	socket := map[string]string{"/usr/lib/systemd/system/mariadb.socket": "[Socket]\nListenStream=3306\n[Install]\nWantedBy=sockets.target\n", "/etc/mysql/conf.d/lab.cnf": "[mysqld]\nbind-address=127.0.0.1\n"}
	inUse := maps.Clone(socket)
	inUse["/etc/systemd/system/sockets.target.wants/mariadb.socket"] = "-> /usr/lib/systemd/system/mariadb.socket"
	p := askProcs()[applies.ServerMariaDB]
	for _, c := range []struct {
		what  string
		files map[string]string
		units []string
		want  string
	}{
		{"nobody uses the socket", socket, nil, applies.ThisMachine},
		{"it starts with the machine", inUse, nil, "?"},
		{"somebody has started it", socket, []string{"Id=mariadb.socket\nActiveState=active\nUnitFileState=static\n"}, "?"},
	} {
		if got := askAll(t, fakeHost(t, withProcs(askHost(c.files), p), booted("", c.units...)), applies.ServerMariaDB); got["listens"] != c.want || got["performance-schema"] != applies.NotUsed {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}

// The process of a unit shows how the unit starts the server, when nobody can follow its script.
func TestUnitThatNobodyCanFollow(t *testing.T) {
	line := "ExecStart=/bin/sh -c 'VAR=$(/opt/ask); exec /usr/sbin/mariadbd $VAR'\n"
	unit := func(lines string) map[string]string {
		return map[string]string{"/usr/lib/systemd/system/mariadb.service": "[Service]\n" + lines + "[Install]\nWantedBy=multi-user.target\n"}
	}
	p := askProcs()[applies.ServerMariaDB]
	for _, c := range []struct {
		what  string
		files map[string]string
		procs []fakeProc
		want  string
	}{
		{"it runs", unit(line), []fakeProc{p}, applies.Network},
		{"it does not run", unit(line), nil, "?"},
		{"it starts two, and one runs", unit("Type=oneshot\n" + line + line), []fakeProc{p}, applies.Network + "+" + applies.AnotherServer},
	} {
		if got := askAll(t, fakeHost(t, withProcs(askHost(c.files), c.procs...), booted("")), applies.ServerMariaDB)["listens"]; got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

// A file that everybody may write is left out by MariaDB, but not on a disk that is read only.
func TestMariaDBFileOfEverybody(t *testing.T) {
	for text, want := range map[string]string{"[mysqld]\nbind-address=127.0.0.1\n": "?", "[mysqld]\nmax_connections=9\n": applies.Network} {
		tr := fakeHost(t, withProcs(askHost(my(text)), askProcs()[applies.ServerMariaDB]), booted(""))
		if err := os.Chmod(tr.dir+"/etc/mysql/conf.d/lab.cnf", 0o666); err != nil {
			t.Fatal(err)
		}
		if got := askAll(t, tr, applies.ServerMariaDB)["listens"]; got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Two servers of one kind: each has a say, and one that nobody can read takes every "no" away.
func TestTwoServers(t *testing.T) {
	first, second := askProcs()[applies.ServerMariaDB], askProcs()[applies.ServerMariaDB]
	second.pid, second.unit = 70, ""
	files := askHost(map[string]string{"/etc/two.cnf": "[mysqld]\nskip-networking\n", "/etc/mysql/conf.d/lab.cnf": "[mysqld]\nbind-address=127.0.0.1\n"})
	for file, want := range map[string]string{"/etc/two.cnf": "nowhere+this machine", "/etc/none.cnf": "this machine+another server"} {
		second.argv = []string{"/usr/sbin/mariadbd", "--defaults-file=" + file}
		if got := askAll(t, fakeHost(t, withProcs(files, first, second), booted("")), applies.ServerMariaDB)["listens"]; got != want {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
}

// systemd notes when it has reloaded a unit. These servers read nothing of their settings then.
func TestReloadIsNoNewStart(t *testing.T) {
	files := withProcs(askHost(dm("enable-tftp\n")), askProcs()[applies.ServerDnsmasq])
	unit := "Id=dnsmasq.service\nActiveState=active\nUnitFileState=enabled\nExecReload={ path=/bin/kill ; argv[]=/bin/kill -HUP $MAINPID ; ignore_errors=no ; start_time=[Mon 2026-09-21 20:00:00 UTC] ; stop_time=[Mon 2026-09-21 20:00:01 UTC] ; pid=9 ; code=exited ; status=0 }\n"
	for late, want := range map[bool]string{false: applies.Used, true: "?"} {
		tr := fakeHost(t, files, booted("", unit))
		if late {
			tr.ctimes = map[string]int64{"/etc/dnsmasq.d/lab.conf": fakeBoot + 60}
		}
		if got := askAll(t, tr, applies.ServerDnsmasq)["tftp"]; got != want {
			t.Errorf("changed %v: %q, want %q", late, got, want)
		}
	}
}

// What a file says is data. Nothing in it may stop the scanner or keep it busy.
func FuzzServerFiles(f *testing.F) {
	for _, s := range []string{"module(load=\"imtcp\")\n$ModLoad x\n*.* ?a\n", "if $x then { call y }\n", "/* x", "a\\\n b\n", "interface=lo\nserver=\"/a/1\"\n", "[mysqld]\nbind-address='x\n!include /x\n", "[server]\nallow-interfaces=lo\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		p := &rsParser{c: &collector{}, ctx: t.Context(), conf: rsConf{calls: map[string]bool{}}}
		if joined, err := rsJoined("x", text); err == nil && !strings.Contains(strings.ToLower(text), "include") {
			if p.text("x", joined) == nil {
				if answer, err := p.conf.answers(); err == nil {
					for _, k := range applies.ServerKeys(applies.ServerRsyslog) {
						answer(k)
					}
				}
			}
		}
		var options []dnsmasqOption
		for line := range strings.Lines(text) {
			if o, err := dnsmasqLine(line); err == nil {
				options = append(options, o)
			}
			mariaComment(line)
			mariaOption(line)
		}
		if answer, err := dnsmasqAnswers(options); err == nil {
			for _, k := range applies.ServerKeys(applies.ServerDnsmasq) {
				answer(k)
			}
		}
		if set, err := parseAvahi(text); err == nil {
			answer := avahiAnswers(set)
			for _, k := range applies.ServerKeys(applies.ServerAvahi) {
				answer(k)
			}
		}
		parseMariaArgs(strings.Fields(text))
	})
}
