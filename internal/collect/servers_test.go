package collect

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"strings"
	"testing"
)

// Each program of the catalogue: which command lines serve, with which
// configuration file, and what of them is shown.
func TestCatalogueOfServers(t *testing.T) {
	files := map[string]string{
		"/usr/sbin/apache2": programBytes("apache2"), "/usr/sbin/httpd": programBytes("httpd"), "/etc/apache2/apache2.conf": "Listen 80\n", "/etc/apache2/envvars": "# x\n",
		"/usr/sbin/nmbd": programBytes("nmbd"), "/usr/sbin/winbindd": programBytes("winbindd"),
		"/usr/sbin/php-fpm8.2": programBytes("fpm8.2"), "/etc/php/8.2/fpm/php-fpm.conf": "x\n", "/usr/sbin/php-fpm83": programBytes("fpm83"), "/etc/php83/php-fpm.conf": "x\n",
		"/usr/sbin/php-fpm": programBytes("fpm"), "/etc/php-fpm.conf": "x\n", "/opt/remi/php82/root/usr/sbin/php-fpm": programBytes("fpm remi"),
		"/usr/sbin/squid": programBytes("squid"), "/etc/squid/squid.conf": "http_port 3128\n", "/usr/bin/redis-sentinel": "-> redis-server",
		"/usr/lib/postfix/sbin/master": programBytes("master"), "/etc/postfix/main.cf": "x = 1\n", "/usr/sbin/named": programBytes("named"), "/etc/bind/named.conf": "x\n",
		"/usr/bin/mongod": programBytes("mongod"), "/etc/mongod.conf": "x: 1\n", "/usr/bin/java": programBytes("java"), "/usr/bin/perl": programBytes("perl"),
		"/usr/share/webmin/miniserv.pl": "#!/usr/bin/perl\n", "/etc/webmin/miniserv.conf": "port=10000\n", "/usr/local/samba/sbin/smbd": programBytes("smbd of its own"),
		"/usr/local/samba/etc/smb.conf": "[global]\n", "/usr/sbin/in.telnetd": "-> telnetd", "/usr/local/sbin/nginx-copy": programBytes("nginx"),
		"/srv/jail/etc/named.conf": "x\n", "/etc/redis/sentinel.conf": "port 26379\n",
	}
	proc := func(exe string, argv ...string) fakeProc {
		comm := exe[strings.LastIndexByte(exe, '/')+1:]
		return fakeProc{pid: 10, ppid: 1, comm: comm[:min(len(comm), commLen)], exe: exe, argv: argv}
	}
	var cases []instCase
	for i, c := range []struct {
		program string
		proc    fakeProc
		want    string // behind "process <name> enabled? running "
		env     string
	}{
		{program: "sshd", proc: proc("/usr/sbin/sshd", "/usr/sbin/sshd", "-t"), want: "-"},
		{program: "sshd", proc: proc("/usr/sbin/sshd", "/usr/sbin/sshd", "-?"), want: "-"},
		{program: "sshd", proc: proc("/usr/sbin/sshd", "/usr/sbin/sshd", "-Def", "/etc/ssh/mgmt"), want: "/usr/sbin/sshd -D -e -f /etc/ssh/mgmt | /etc/ssh/mgmt"},
		{program: "sshd", proc: proc("/usr/sbin/sshd", "/usr/sbin/sshd", "-D", "-o", "Banner="+marker), want: "/usr/sbin/sshd -D -o <redacted> | /etc/ssh/sshd_config"},
		{program: "sshd", proc: proc("/usr/sbin/sshd", "/usr/sbin/sshd", "-Y"), want: "/usr/sbin/sshd | ?args | ?config"},
		// Started with "env -i" and a long name of the file: the title is cut, and a byte of the old text stands behind it.
		{program: "sshd", proc: proc("/usr/sbin/sshd", "sshd: /usr/sbin/sshd -f /etc/ssh/lon", "f"), want: "/usr/sbin/sshd | ?args | ?config"},
		{program: "sshd", proc: proc("/usr/sbin/sshd", "sshd: /usr/sbin/sshd -f /etc/ssh/lon"), want: "/usr/sbin/sshd | ?args | ?config"},
		{program: "nginx", proc: proc("/usr/sbin/nginx", "/usr/sbin/nginx", "-qc", "alt.conf"), want: "/usr/sbin/nginx -q -c alt.conf | /usr/share/nginx/alt.conf"},
		{program: "nginx", proc: proc("/usr/sbin/nginx", "nginx", "-s", "reload"), want: "-"},
		{program: "nginx", proc: proc("/usr/local/sbin/nginx-copy", "/usr/local/sbin/nginx-copy"), want: "/usr/local/sbin/nginx-copy | /etc/nginx/nginx.conf"},
		{program: "httpd", proc: proc("/usr/sbin/apache2", "/usr/sbin/apache2", "-k", "start"), want: "/usr/sbin/apache2 -k start | /etc/apache2/apache2.conf"},
		{program: "httpd", proc: proc("/usr/sbin/apache2", "/usr/sbin/apache2", "-k", "stop"), want: "-"},
		{program: "httpd", proc: proc("/usr/sbin/apache2", "/usr/sbin/apache2", "-d", "/srv/a", "-k", "start"), want: "/usr/sbin/apache2 -d /srv/a -k start | /srv/a/apache2.conf"},
		{program: "httpd", proc: proc("/usr/sbin/apache2", "/usr/sbin/apache2", "-f", "/srv/x.conf"), want: "/usr/sbin/apache2 -f /srv/x.conf | /srv/x.conf"},
		{program: "smbd", proc: proc("/usr/sbin/smbd", "/usr/sbin/smbd", "-D"), env: "SMB_CONF_PATH=/etc/samba/dc.conf\x00TOKEN=" + marker + "\x00", want: "/usr/sbin/smbd -D | /etc/samba/dc.conf"},
		{program: "smbd", proc: proc("/usr/sbin/smbd", "/usr/sbin/smbd", "-D", "-s/etc/samba/x.conf"), env: "SMB_CONF_PATH=/etc/samba/dc.conf\x00", want: "/usr/sbin/smbd -D -s/etc/samba/x.conf | /etc/samba/x.conf"},
		{program: "smbd", proc: proc("/usr/local/samba/sbin/smbd", "/usr/local/samba/sbin/smbd"), want: "/usr/local/samba/sbin/smbd | /usr/local/samba/etc/smb.conf"},
		{program: "smbd", proc: proc("/usr/sbin/smbd", "smbd: root process"), want: "/usr/sbin/smbd | ?args | ?environment | ?config"},
		{program: "nmbd", proc: proc("/usr/sbin/nmbd", "/usr/sbin/nmbd", "--foreground", "--no-process-group"), want: "/usr/sbin/nmbd --foreground --no-process-group | /etc/samba/smb.conf"},
		{program: "winbindd", proc: proc("/usr/sbin/winbindd", "/usr/sbin/winbindd", "--configfile", "/etc/samba/x.conf"), want: "/usr/sbin/winbindd --configfile /etc/samba/x.conf | /etc/samba/x.conf"},
		{program: "samba", proc: proc("/usr/sbin/samba", "samba: root process"), want: "/usr/sbin/samba | ?args | ?environment | ?config"},
		{program: "php-fpm", proc: proc("/usr/sbin/php-fpm8.2", "php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"), want: "/usr/sbin/php-fpm8.2 | /etc/php/8.2/fpm/php-fpm.conf | ?args | ?environment"},
		{program: "php-fpm", proc: proc("/usr/sbin/php-fpm8.2", "/usr/sbin/php-fpm8.2", "-F"), want: "/usr/sbin/php-fpm8.2 -F | /etc/php/8.2/fpm/php-fpm.conf"},
		{program: "php-fpm", proc: proc("/usr/sbin/php-fpm83", "/usr/sbin/php-fpm83", "-F"), want: "/usr/sbin/php-fpm83 -F | /etc/php83/php-fpm.conf"},
		{program: "php-fpm", proc: proc("/usr/sbin/php-fpm", "/usr/sbin/php-fpm", "--nodaemonize"), want: "/usr/sbin/php-fpm --nodaemonize | /etc/php-fpm.conf"},
		{program: "php-fpm", proc: proc("/opt/remi/php82/root/usr/sbin/php-fpm", "/opt/remi/php82/root/usr/sbin/php-fpm", "--nodaemonize"), want: "/opt/remi/php82/root/usr/sbin/php-fpm --nodaemonize | ?config"},
		{program: "php-fpm", proc: proc("/usr/sbin/php-fpm", "php-fpm", "-y", "/srv/f.conf", "-d", "x="+marker), want: "/usr/sbin/php-fpm -y /srv/f.conf -d <redacted> | /srv/f.conf"},
		{program: "squid", proc: proc("/usr/sbin/squid", "/usr/sbin/squid", "--foreground", "-sYC"), want: "/usr/sbin/squid --foreground -s -Y -C | /etc/squid/squid.conf"},
		{program: "squid", proc: proc("/usr/sbin/squid", "/usr/sbin/squid", "-f", "/etc/squid/b.conf", "-N"), want: "/usr/sbin/squid -f /etc/squid/b.conf -N | /etc/squid/b.conf"},
		{program: "squid", proc: proc("/usr/sbin/squid", "/usr/sbin/squid", "-k", "parse"), want: "-"},
		{program: "redis-server", proc: proc("/usr/bin/redis-server", "/usr/bin/redis-server 127.0.0.1:6379"), want: "/usr/bin/redis-server | ?args | ?config"},
		{program: "redis-server", proc: proc("/usr/bin/redis-server", "redis-server", "/etc/redis/redis.conf", "--requirepass", marker), want: "/usr/bin/redis-server /etc/redis/redis.conf --requirepass <redacted> | /etc/redis/redis.conf"},
		{program: "redis-server", proc: proc("/usr/bin/redis-server", "redis-server"), want: "/usr/bin/redis-server"},
		{program: "redis-server", proc: proc("/usr/bin/redis-server", "/usr/bin/redis-sentinel", "/etc/redis/sentinel.conf"), want: "/usr/bin/redis-server /etc/redis/sentinel.conf | /etc/redis/sentinel.conf"},
		{program: "redis-server", proc: proc("/usr/bin/redis-server", "redis-check-rdb", "/x"), want: "-"},
		{program: "postfix", proc: proc("/usr/lib/postfix/sbin/master", "/usr/lib/postfix/sbin/master", "-w"), want: "/usr/lib/postfix/sbin/master -w | /etc/postfix/main.cf"},
		{program: "postfix", proc: proc("/usr/lib/postfix/sbin/master", "/usr/lib/postfix/sbin/master", "-w"), env: "MAIL_CONFIG=/etc/postfix-b\x00", want: "/usr/lib/postfix/sbin/master -w | /etc/postfix-b/main.cf"},
		{program: "named", proc: proc("/usr/sbin/named", "/usr/sbin/named", "-f", "-u", "bind"), want: "/usr/sbin/named -f -u <redacted> | /etc/bind/named.conf"},
		{program: "named", proc: proc("/usr/sbin/named", "/usr/sbin/named", "-t", "/srv/jail", "-c", "/etc/named.conf"), want: "/usr/sbin/named -t /srv/jail -c /etc/named.conf | /srv/jail/etc/named.conf"},
		{program: "mongod", proc: proc("/usr/bin/mongod", "/usr/bin/mongod", "--config", "/etc/mongod.conf"), want: "/usr/bin/mongod --config /etc/mongod.conf | /etc/mongod.conf"},
		{program: "mongod", proc: proc("/usr/bin/mongod", "mongod", "-port", "27018", "--auth"), want: "/usr/bin/mongod --port 27018 --auth"},
		{program: "mongod", proc: proc("/usr/bin/mongod", "mongod", "--newOption"), want: "/usr/bin/mongod | ?args | ?config"},
		{program: "tomcat", proc: proc("/usr/bin/java", "/usr/bin/java", "-Dsecret="+marker, "-Dcatalina.base=/srv/t", "-Dcatalina.home=/usr/share/tomcat9", tomcatClass, "start"),
			want: "/usr/bin/java -Dcatalina.base=/srv/t -Dcatalina.home=/usr/share/tomcat9 | /srv/t/conf/server.xml"},
		{program: "tomcat", proc: proc("/usr/bin/java", "/usr/bin/java", "-jar", "app.jar"), want: "-"},
		{program: "telnetd", proc: proc("/usr/sbin/telnetd", "/usr/sbin/in.telnetd", "-h", "-a", "user"), want: "/usr/sbin/telnetd -h -a user"},
		{program: "miniserv", proc: proc("/usr/bin/perl", "/usr/bin/perl", "/usr/share/webmin/miniserv.pl", "/etc/webmin-b/miniserv.conf"), want: "/usr/bin/perl /etc/webmin-b/miniserv.conf | /etc/webmin-b/miniserv.conf"},
		{program: "miniserv", proc: proc("/usr/bin/perl", "/usr/bin/perl", "/srv/other.pl"), want: "-"},
	} {
		c.proc.environ = c.env
		want := ""
		if c.want != "-" {
			want = "process " + c.proc.comm + " enabled? running " + c.want
		}
		cmds := booted("")
		cmds["nginx -V"] = fakeCmd{stderr: "nginx version: nginx/1.22.1\nconfigure arguments: --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf\n"}
		cases = append(cases, instCase{name: fmt.Sprint(i, " ", strings.Join(c.proc.argv, " ")), program: c.program, procs: []fakeProc{c.proc}, want: want, cmds: cmds})
	}
	saved := instKeys
	instKeys = map[string][]string{}
	defer func() { instKeys = saved }()
	runInstCases(t, func(more map[string]string) map[string]string {
		out := debianHost(files)
		maps.Copy(out, more)
		return out
	}, cases)
}

// nginx joins its arguments with single spaces and writes them over the command
// line. They are told apart again as far as that can be done.
func TestTitleArguments(t *testing.T) {
	s := servers["nginx"]
	for text, want := range map[string]string{
		"nginx":                               "nginx",
		"nginx -c /a.conf":                    "nginx|-c|/a.conf",
		"nginx -g  -c /a.conf":                "nginx|-g||-c|/a.conf", // -g "" (B1)
		"nginx -c /my conf/a.conf":            "nginx|-c|/my conf/a.conf",
		"nginx -g daemon off; -c /a.conf":     "nginx|-g|daemon off;|-c|/a.conf",
		"nginx -c/a b.conf -g daemon off;":    "nginx|-c/a b.conf|-g|daemon off;",
		"nginx -qc /a.conf -p /x":             "nginx|-qc|/a.conf|-p|/x",
		"nginx -g worker_processes 1; user a": "nginx|-g|worker_processes 1; user a",
	} {
		if got := strings.Join(s.titleArgs(text), "|"); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}

// A build of somebody's own under another name is known by a text that only
// this program has, and a copy of the packaged one by its content. The texts
// were read from Squid 5.7, and from Samba 4.1, 4.7 and 4.17.
func TestBuildUnderAnotherName(t *testing.T) {
	const own = "/opt/web/bin/front"
	for program, text := range map[string]string{"squid": "Squid Cache: Version %s\n", "smbd": "smbd version %s started.\n", "nmbd": "nmbd version %s started.\n"} {
		for what, files := range map[string]map[string]string{
			"build": {own: programBytes(text)},
			"copy":  {own: programBytes(program), "/usr/sbin/" + program: programBytes(program)},
		} {
			p := fakeProc{pid: 10, ppid: 1, comm: "front", exe: own, argv: []string{own}}
			found := collectOK(t, fakeHost(t, withProcs(debianHost(files), p), booted("")), instReq(program)).Instances[program]
			if len(found) != 1 || found[0].Exe != own {
				t.Errorf("%s of %s: %+v", what, program, found)
			}
		}
	}
}

// opening is a transport that reads a part of a file, as those for this machine
// and for an unpacked image do.
type opening struct{ *fakeTransport }

func (o opening) openFile(_ context.Context, p string) (io.ReadCloser, int64, error) {
	f, err := os.Open(o.dir + p)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	return f, fi.Size(), err
}

// Squid has 7.5 MB. A copy was compared by reading both files whole, with room
// for 4 MB, and so it was no copy.
func TestCopyOfALargeProgram(t *testing.T) {
	const own = "/opt/web/bin/front"
	large := strings.Repeat("\x7fELF a large program ", 5<<20/20)
	files := debianHost(map[string]string{own: large, "/usr/sbin/squid": large, "/etc/squid/other.conf": "email_err_data on\n"})
	p := fakeProc{pid: 10, ppid: 1, comm: "front", exe: own, argv: []string{own, "-f", "/etc/squid/other.conf"}}
	found := collectOK(t, opening{fakeHost(t, withProcs(files, p), booted(""))}, instReq("squid")).Instances["squid"]
	if len(found) != 1 || found[0].Exe != own {
		t.Errorf("%+v", found)
	}
}
