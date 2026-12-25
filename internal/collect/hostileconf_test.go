package collect

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// Configurations that are small on disk and stand for a lot: variables that
// hold others twice, files that include one file many times, names that every
// element repeats. Reading each of them once took gigabytes or did not end. One
// target that does this must cost its own fact and nothing else.
func TestHostileConfigurationsStaySmall(t *testing.T) {
	double := func(n int, first, line string) string {
		var b strings.Builder
		b.WriteString(first)
		for i := 1; i <= n; i++ {
			b.WriteString(strings.NewReplacer("NEXT", fmt.Sprint(i), "LAST", fmt.Sprint(i-1)).Replace(line))
		}
		return b.String()
	}
	const postfix, master = "/etc/postfix/main.cf", "smtp inet n - y - - smtpd\n"
	postfixReq := confReq(model.FactDirectives, postfix, model.DirectivesPostfix, "smtpd_forbid_bare_newline")
	// 60 to the power of 9 steps for an empty value.
	deep := "smtpd_forbid_bare_newline = " + strings.Repeat("$x1 ", 60) + "\nx9 =\n"
	for i := 1; i < 9; i++ {
		deep += fmt.Sprintf("x%d = %s\n", i, strings.Repeat(fmt.Sprintf("$x%d", i+1), 60))
	}
	var samba strings.Builder
	samba.WriteString("[global]\n")
	for i := range 40000 {
		fmt.Fprintf(&samba, "p%d = 1\n", i)
	}
	for i := range 4900 {
		fmt.Fprintf(&samba, "[s%d]\nq=1\n", i)
	}
	for _, c := range []struct {
		name   string
		files  map[string]string
		req    model.FactRequest
		path   string // unknown path
		reason string
	}{
		{"Define", debianHTTPD(double(40, "Define v0 aaaaaaaaaaaaaaaa\n", "Define vNEXT ${vLAST}${vLAST}\n"), nil), httpdReq("alias"), "httpd", "variables that hold other variables"},
		{"a variable in many lines", debianHTTPD("Define v0 "+strings.Repeat("a", 16000)+"\n"+strings.Repeat("Alias ${v0} /\n", 50000), nil), httpdReq("alias"), "httpd", "variables that hold other variables"},
		{"envvars", debianHTTPD("", map[string]string{"/etc/apache2/envvars": double(40, "export v0=aaaaaaaaaaaaaaaa\n", "export vNEXT=$vLAST$vLAST\n")}), httpdReq("alias"), "httpd", "variables that hold other variables"},
		{"parameters of Postfix, wide", map[string]string{"/etc/postfix/master.cf": master, postfix: "smtpd_forbid_bare_newline = " + strings.Repeat("$x1 ", 200) + "\nx1 = " + strings.Repeat("$x2 ", 200) +
			"\nx2 = " + strings.Repeat("$x3 ", 200) + "\nx3 = " + strings.Repeat("a", 16000) + "\n"}, postfixReq, "directives." + postfix + "#smtpd_forbid_bare_newline", "refers to too many others"},
		{"parameters of Postfix, deep", map[string]string{"/etc/postfix/master.cf": master, postfix: deep},
			postfixReq, "directives." + postfix + "#smtpd_forbid_bare_newline", "refers to too many others"},
		{"long names of elements", map[string]string{serverXML: strings.Repeat("<"+strings.Repeat("n", 8000)+">", 30) + strings.Repeat("<b/>", 120000) + strings.Repeat("</"+strings.Repeat("n", 8000)+">", 30)},
			confReq(model.FactXMLConf, serverXML, model.XMLTomcatServer, "Connector@port"), "", ""},
		{"too many elements of one name", map[string]string{serverXML: strings.Repeat("<a>", 40) + strings.Repeat(`<Connector port=""/>`, 40000) + strings.Repeat("</a>", 40)},
			confReq(model.FactXMLConf, serverXML, model.XMLTomcatServer, "Connector@port"), "xmlconf." + serverXML + "#Connector@port", "more than 2000 places"},
		{"the environment of a unit", map[string]string{redisConf: "port 1\n", "/lib/systemd/system/redis-server.service": "[Service]\nEnvironment=A=" + strings.Repeat("a", 400000) + "\nExecStart=/usr/bin/redis-server " + strings.Repeat("${A} ", 100000) + "\n"},
			confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "port"), "directives." + redisConf, "variables that hold other variables"},
		{"sections of Samba", map[string]string{"/etc/samba/smb.conf": samba.String()}, confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, "*/p1", "*/q"), "ini./etc/samba/smb.conf#*/p1", "more than 2000 places"},
		{"one section again and again", map[string]string{"/etc/samba/smb.conf": samba.String() + strings.Repeat("[s4800]\n", 60000)}, confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, "s1/q"), "", ""},
		{"a file of Redis included often", map[string]string{redisConf: strings.Repeat("include /etc/redis/b\n", 250), "/etc/redis/b": strings.Repeat("a", 1000000) + "\n"},
			confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "port"), "directives." + redisConf, "size cap"},
		{"short lines of Redis", map[string]string{redisConf: strings.Repeat("include /etc/redis/b\n", 250), "/etc/redis/b": strings.Repeat("a 1\n", 250000)},
			confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "a"), "directives." + redisConf, "size cap"},
		{"a file of Squid included often", map[string]string{"/etc/squid/squid.conf": strings.Repeat("include /etc/squid/b\n", 250), "/etc/squid/b": strings.Repeat("x y\n", 250000)},
			confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, "http_port", "x"), "directives./etc/squid/squid.conf", "size cap"},
		{"a quote over many lines", map[string]string{"/usr/bin/php8.2": "", "/etc/php/8.2/cli/php.ini": "a = \"" + strings.Repeat("\n", 900000) + "\"\nmemory_limit = 1\n"}, phpReq("memory_limit"), "", ""},
		{"text of Grafana over many lines", map[string]string{"/etc/grafana/grafana.ini": "[a]\nb = \"\"\"x" + strings.Repeat("\n", 900000) + "\"\"\"\nc = 1\n"}, confReq(model.FactIni, "/etc/grafana/grafana.ini", model.IniGrafana, "a/c"), "", ""},
		{"a line of Grafana that goes on", map[string]string{"/etc/grafana/grafana.ini": "[a]\nb = x\\\n" + strings.Repeat("y\\\n", 300000) + "\nc = 1\n"}, confReq(model.FactIni, "/etc/grafana/grafana.ini", model.IniGrafana, "a/c"), "", ""},
		{"a line of Apache that goes on", debianHTTPD("# x\\\n"+strings.Repeat("y\\\n", 300000)+"\nAlias /a /b\n", nil), httpdReq("alias"), "", ""},
		{"a line of Samba that goes on", map[string]string{"/etc/samba/smb.conf": "[global]\na = x\\\n" + strings.Repeat("y\\\n", 300000) + "\nq = 1\n"}, confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, "global/q"), "", ""},
		{"a line of Squid that goes on", map[string]string{"/etc/squid/squid.conf": "a x\\\n" + strings.Repeat("y\\\n", 300000) + "\nvia on\n"}, confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, "via"), "", ""},
		{"a line of Postfix that goes on", map[string]string{"/etc/postfix/master.cf": master, postfix: "a = x\n" + strings.Repeat(" y\n", 300000) + "smtpd_forbid_bare_newline = yes\n"}, postfixReq, "", ""},
		{"a line of a unit that goes on", map[string]string{redisConf: "port 1\n", "/lib/systemd/system/redis-server.service": "[Service]\nX=1\\\n" + strings.Repeat("y\\\n", 300000) + "\nExecStart=/usr/bin/redis-server " + redisConf + "\n"},
			confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "port"), "", ""},
		{"many pools of PHP", map[string]string{"/usr/sbin/php-fpm8.2": "", "/etc/php/8.2/fpm/": "", "/etc/php/8.2/fpm/php-fpm.conf": double(100000, "", "[pNEXT]\n")}, phpReq("memory_limit"), "php", "size cap"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := c.files
			if _, ok := files["/var/lib/dpkg/status"]; !ok {
				files = baseSystem(files)
			}
			tr := openTree(t, writeTree(t, files))
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			start := time.Now()
			facts, err := Collect(context.Background(), tr, []model.FactRequest{c.req})
			spent := time.Since(start)
			runtime.ReadMemStats(&after)
			if err != nil {
				t.Fatal(err)
			}
			// Everything that was ever allocated, which is more than was in use.
			if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 700 || spent > 20*time.Second {
				t.Errorf("%d MB allocated in %s", mb, spent)
			}
			if c.path == "" {
				for _, u := range facts.Unknown {
					if ref, ok := model.ParseUnknownPath(u.Path); ok && ref.Fact == c.req.Fact {
						t.Errorf("%s is unknown: %s", u.Path, u.Reason)
					}
				}
				return
			}
			wantUnknown(t, facts, c.path, c.reason)
		})
	}
}

// Of the module lists only the modules that were asked for are kept. A target
// can have 64 kernels with a list of 16 MB each.
func TestModuleListsAreNotKept(t *testing.T) {
	files := moduleTree(nil)
	var dep strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&dep, "kernel/x%d.ko: kernel/a.ko\n", i)
	}
	files["/lib/modules/6.2.0-1-amd64/modules.builtin"] = "kernel/net/ipv6/esp6.ko\n"
	files["/lib/modules/6.2.0-1-amd64/modules.dep"] = dep.String()
	c := &collector{t: openTree(t, writeTree(t, files)), facts: &model.Facts{}}
	if err := c.serve("test", bg, []model.FactRequest{kmodReq("esp6"), kmodReq("x17"), kmodReq("nosuch")}); err != nil {
		t.Fatal(err)
	}
	wantUnknown(t, c.facts, "kmod.esp6.available", "the installed kernels differ")
	if len(c.kmods.kernels) != 2 {
		t.Fatalf("%d kernels", len(c.kmods.kernels))
	}
	for _, k := range c.kmods.kernels {
		if len(k.available) > 2 || len(k.builtin) > 1 {
			t.Errorf("kept %d and %d names", len(k.available), len(k.builtin))
		}
	}
	// A list without a wanted module is a list, and an empty one is none.
	files["/lib/modules/6.2.0-1-amd64/modules.dep"], files["/lib/modules/6.2.0-1-amd64/modules.builtin"] = "", ""
	wantUnknown(t, collectOK(t, openTree(t, writeTree(t, files)), kmodReq("nosuch")), "kmod.nosuch.available", "index is empty")
}

// A jar with many entries of the name that is looked for, each a small file
// that needs a decompressor of its own.
func TestHostileCatalinaJar(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for range maxCatalinaEntries + 1 {
		w, err := z.CreateHeader(&zip.FileHeader{Name: "a", Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("x"))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	files := func(jar string) map[string]string {
		return baseSystem(map[string]string{"/usr/share/tomcat10/lib/catalina.jar": jar})
	}
	req := model.FactRequest{Fact: model.FactProduct, Name: model.ProductTomcat}
	wantUnknown(t, collectOK(t, openTree(t, writeTree(t, files(b.String()))), req), "product.tomcat", "entries")
	wantUnknown(t, collectOK(t, openTree(t, writeTree(t, files(strings.Repeat("x", maxCatalinaJar+1)))), req), "product.tomcat", "size cap")
	// The first entry decides, and it says nothing.
	b.Reset()
	z = zip.NewWriter(&b)
	for _, text := range []string{"nothing\n", "server.number=10.1.1.0\n"} {
		w, _ := z.Create(serverInfoFile)
		w.Write([]byte(text))
	}
	z.Close()
	wantUnknown(t, collectOK(t, openTree(t, writeTree(t, files(b.String()))), req), "product.tomcat", "does not tell a version")
}

// A reader stops when the time of its target is over. It used to go on, and
// every round of a service left one more behind.
func TestReadersStopWithTheirTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := &collector{t: openTree(t, writeTree(t, baseSystem(map[string]string{redisConf: "port 1\n", debianApache: "Alias /a /b\n"}))), facts: &model.Facts{}}
	cancel()
	if err := c.countText(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Errorf("counting text: %v", err)
	}
	c.memo.files = map[string][]byte{redisConf: []byte("port 1\n")} // no transport is asked any more
	if _, err := c.readText(ctx, redisConf); !errors.Is(err, context.Canceled) {
		t.Errorf("reading text that is in memory: %v", err)
	}
}

// Any account can start a process with the name of a server and a file of its
// own. That must not put the file in the place of the one the service reads.
func TestProcessesOfOrdinaryAccounts(t *testing.T) {
	const exposed = "LoadModule rewrite_module mod_rewrite.so\nRewriteRule ^/(.*)$ http://backend/$1 [P]\n"
	apache := func(more map[string]string) map[string]string {
		files := debianHTTPD(exposed, nil)
		delete(files, "/lib/systemd/system/apache2.service")
		for p, content := range more {
			files[p] = content
		}
		files["/home/joe/x.conf"] = "ServerName x\n"
		files["/srv/web.conf"] = "ServerRoot /srv\nRewriteRule ^/own$ /x\n"
		return files
	}
	unit := map[string]string{"/lib/systemd/system/apache2.service": "[Service]\nExecStart=/usr/sbin/apachectl start\n"}
	booted := map[string]string{"/lib/systemd/system/apache2.service": "[Service]\nExecStart=/usr/sbin/apachectl start\n", "/run/systemd/system/": ""}
	type process struct {
		name, cmdline, env string
		uid                int
	}
	run := func(files map[string]string, init int, req model.FactRequest, list ...process) *model.Facts {
		ps := "    1 init\n"
		tr := liveTree(t, writeTree(t, files), nil)
		tr.overlay["/proc/1/status"] = statusOf(init)
		for i, p := range list {
			pid := fmt.Sprint(10 + i)
			ps += "   " + pid + " " + p.name + "\n"
			tr.overlay["/proc/"+pid+"/cmdline"] = strings.ReplaceAll(p.cmdline, " ", "\x00") + "\x00"
			if strings.HasPrefix(p.cmdline, "php-fpm: ") {
				tr.overlay["/proc/"+pid+"/cmdline"] = p.cmdline
			}
			tr.overlay["/proc/"+pid+"/environ"] = p.env
			tr.overlay["/proc/"+pid+"/status"] = statusOf(p.uid)
		}
		tr.cmds["ps -e -o pid=,comm="] = fakeCmd{stdout: ps}
		return collectOK(t, tr, req)
	}
	server := process{"apache2", "/usr/sbin/apache2 -k start", "", 0}
	worker := process{"apache2", "/usr/sbin/apache2 -k start", "", 33}
	own := process{"apache2", "/home/joe/apache2 -f /home/joe/x.conf", "", 1000}
	custom := process{"apache2", "/usr/sbin/apache2 -f /srv/web.conf -k start", "", 0}
	for _, c := range []struct {
		name  string
		files map[string]string
		init  int
		list  []process
		want  string // value of rewriterule, or a reason after "?"
		file  string
	}{
		{"the server alone", apache(nil), 0, []process{server, worker}, "^/(.*)$ http://backend/$1 [P]", debianApache},
		{"the server and the process of an account", apache(nil), 0, []process{server, worker, own}, "?two different configurations", ""},
		{"only the process of an account", apache(nil), 0, []process{own}, "?two different configurations", ""},
		{"the server is stopped, its unit is there", apache(unit), 0, []process{own}, "?two different configurations", ""},
		{"the server has a file of its own, as in an image", apache(nil), 0, []process{custom}, "^/own$ /x", "/srv/web.conf"},
		{"the same, and a unit that nothing uses", apache(unit), 0, []process{custom, {"apache2", custom.cmdline, "", 33}}, "^/own$ /x", "/srv/web.conf"},
		{"the same on a machine with systemd", apache(booted), 0, []process{custom}, "?two different configurations", ""},
		{"an image that runs as an ordinary user", apache(nil), 1001, []process{{"apache2", custom.cmdline, "", 1001}}, "^/own$ /x", "/srv/web.conf"},
	} {
		facts := run(c.files, c.init, httpdReq("rewriterule"), c.list...)
		if reason, bad := strings.CutPrefix(c.want, "?"); bad {
			wantUnknown(t, facts, "httpd", reason)
			continue
		}
		if facts.HTTPD == nil || settingText(facts.HTTPD.Directives["rewriterule"]) != c.want || facts.HTTPD.Config != c.file {
			t.Errorf("%s: %+v, unknown %v", c.name, facts.HTTPD, facts.Unknown)
		}
	}
	// An option of such a process is not an option of the server.
	files := apache(map[string]string{debianApache: "<IfDefine X>\nAlias /x /x\n</IfDefine>\n<IfDefine !X>\nAlias /y /y\n</IfDefine>\n"})
	facts := run(files, 0, httpdReq("alias"), process{"apache2", "/home/joe/apache2 -D X", "", 1000})
	wantUnknown(t, facts, "httpd.directives.alias", "option -D X")

	php := debianPHP(map[string]string{"/home/joe/x.conf": "[www]\n", "/srv/fpm.conf": "[own]\n", "/usr/lib/apache2/modules/libphp8.2.so": "", "/usr/bin/php8.2": ""})
	master := process{"php-fpm8.2", "php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)", "", 0}
	pool := process{"php-fpm8.2", "php-fpm: pool www", "", 33}
	joe := process{"php-fpm8.2", "/home/joe/php-fpm8.2 -y /home/joe/x.conf", "", 1000}
	fpm := func(facts *model.Facts) string {
		if facts.PHP == nil {
			return reasonOf(facts, "php")
		}
		var out []string
		for _, s := range facts.PHP.SAPIs {
			if s.Name == sapiFPM {
				out = append(out, s.Pool+"="+settingText(s.Settings["memory_limit"])+"@"+s.Config)
			}
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		name string
		list []process
		want string
	}{
		{"FPM alone", []process{master, pool}, "big=512M@/etc/php/8.2/fpm/php-fpm.conf www=128M@/etc/php/8.2/fpm/php-fpm.conf"},
		{"FPM and the process of an account", []process{master, pool, joe}, "two different configurations"},
		{"only the process of an account", []process{joe}, "two different configurations"},
		{"a title that names another file", []process{master, {"php-fpm8.2", "php-fpm: master process (/home/joe/x.conf)", "", 1000}}, "two different configurations"},
		{"FPM with a file of its own", []process{{"php-fpm8.2", "php-fpm: master process (/srv/fpm.conf)", "", 0}}, "own=128M@/srv/fpm.conf"},
	} {
		if got := fpm(run(php, 0, phpReq("memory_limit"), c.list...)); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s", c.name, got)
		}
	}

	const cfg = "/etc/airflow/airflow.cfg"
	airflow := baseSystem(map[string]string{cfg: "[api]\nauth_backend = airflow.api.auth.backend.default\n"})
	req := confReq(model.FactIni, cfg, model.IniAirflow, "api/auth_backend")
	deny := process{"gunicorn", "gunicorn airflow", "AIRFLOW__API__AUTH_BACKEND=airflow.api.auth.backend.deny_all", 1000}
	wantUnknown(t, run(airflow, 0, req, deny), "ini."+cfg+"#api/auth_backend", "taken from somewhere else")
	wantUnknown(t, run(airflow, 0, req, process{"airflow", "airflow webserver", "", 0}, deny), "ini."+cfg+"#api/auth_backend", "taken from somewhere else")
	facts = run(airflow, 0, req, process{"airflow", "airflow webserver", deny.env, 0}, process{"gunicorn", "gunicorn other.app", "", 1000})
	if got := settingText(facts.Ini[cfg]["api/auth_backend"]); got != "airflow.api.auth.backend.deny_all@api" {
		t.Errorf("the environment of Airflow itself: %q %v", got, facts.Unknown)
	}

	const ini = "/etc/grafana/grafana.ini"
	grafana := baseSystem(map[string]string{ini: "[auth.anonymous]\nenabled = true\n"})
	facts = run(grafana, 0, confReq(model.FactIni, ini, model.IniGrafana, "auth.anonymous/enabled"), process{"grafana", "grafana server --config=" + ini, "GF_AUTH_ANONYMOUS_ENABLED=false", 1000})
	wantUnknown(t, facts, "ini."+ini+"#auth.anonymous/enabled", "more than one way")

	facts = run(baseSystem(nil), 0, confReq(model.FactJSONConf, daemonJSON, model.JSONDocker, "icc"), process{"dockerd", "/home/joe/dockerd --icc=false", "", 1000})
	wantUnknown(t, facts, "jsonconf."+daemonJSON, "two ways")
}

// Nothing here may pass because a fact is empty.
func TestFactsNameTheFile(t *testing.T) {
	facts := collectOK(t, openTree(t, writeTree(t, debianPHP(nil))), phpReq("memory_limit"))
	raw, _ := json.Marshal(facts.PHP)
	for _, want := range []string{`"config":"/etc/php/8.2/cli/php.ini"`, `"config":"/etc/php/8.2/apache2/php.ini"`, `"config":"/etc/php/8.2/fpm/php-fpm.conf"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s is not in %s", want, raw)
		}
	}
}
