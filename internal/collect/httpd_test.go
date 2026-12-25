package collect

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"provaset/internal/model"
)

func httpdReq(keys ...string) model.FactRequest {
	return model.FactRequest{Fact: model.FactHTTPD, Keys: model.Keys(keys...)}
}

// httpdTree is where each layout of the recorded cases keeps its files, the
// unit that starts the server and its static modules.
var httpdTree = map[string]struct{ root, config, binary, static string }{
	"deb": {"/etc/apache2", "/etc/apache2/apache2.conf", "/usr/sbin/apache2", "core.c mod_so.c mod_watchdog.c http_core.c mod_log_config.c mod_logio.c mod_version.c mod_unixd.c"},
	"rpm": {"/etc/httpd", "/etc/httpd/conf/httpd.conf", "/usr/sbin/httpd", "core.c mod_so.c http_core.c"},
	"src": {"/usr/local/apache2", "/usr/local/apache2/conf/httpd.conf", "/usr/local/apache2/bin/httpd", "core.c mod_so.c http_core.c"},
}

// What the server makes of the same files, from "-t -D DUMP_CONFIG" and "-M".
func TestHTTPDOracle(t *testing.T) {
	var recorded struct {
		Shared map[string]string
		Cases  []struct {
			Layout, Config string
			Args           []string
			Error          bool
			Directives     [][]string // name, arguments as written, context
			Modules        []string
		}
	}
	readOracle(t, "httpd.json", &recorded)
	keys := []string{"rewriterule", "proxypass", "alias", "setenv", "allowoverride", "directory", "directorymatch", "virtualhost", "location"}
	compared, unknown, refused := 0, 0, 0
	for i, c := range recorded.Cases {
		l := httpdTree[c.Layout]
		files := baseSystem(map[string]string{
			l.config:                                c.Config,
			"/usr/lib/systemd/system/httpd.service": "[Service]\nExecStart=" + l.binary + " " + strings.Join(c.Args, " ") + " -k start\n",
		})
		for p, content := range recorded.Shared {
			files[strings.Replace(p, "@ROOT", l.root, 1)] = content
		}
		tr := liveTree(t, writeTree(t, files), map[string]fakeCmd{
			"httpd -v": {stdout: "Server version: Apache/2.4.62 (Unix)\n"},
			"httpd -l": {stdout: "Compiled in modules:\n  " + strings.ReplaceAll(l.static, " ", "\n  ") + "\n"},
		})
		facts := collectOK(t, tr, httpdReq(keys...))
		if c.Error {
			// The first cases of each layout are written by hand: a missing
			// include, sections that do not match. The random ones break
			// rules that say nothing about the structure, such as an Alias
			// inside a directory.
			if n := i % 86; n < 16 && facts.HTTPD != nil && n != 8 && n != 15 {
				t.Errorf("case %d (%s): the server refuses this and the collector reads it\n%s", i, c.Layout, c.Config)
			} else if facts.HTTPD == nil {
				refused++
			}
			continue
		}
		if facts.HTTPD == nil {
			t.Errorf("case %d (%s): %v\n%s", i, c.Layout, facts.Unknown, c.Config)
			continue
		}
		want := map[string][]string{}
		for _, d := range c.Directives {
			context := d[2]
			if last := context[strings.LastIndexByte(context, '/')+1:]; last == d[0] {
				context = strings.TrimSuffix(strings.TrimSuffix(context, last), "/") // the section itself
			}
			want[d[0]] = append(want[d[0]], renderArgs(d[1])+"@"+context)
		}
		for _, key := range keys {
			list, known := facts.HTTPD.Directives[key]
			if !known {
				unknown++
				if reason := reasonOf(facts, "httpd.directives."+key); c.Layout == "deb" || !strings.Contains(reason, "it uses the variable") {
					t.Errorf("case %d (%s): %s is unknown: %s\n%s", i, c.Layout, key, reason, c.Config)
				}
				continue
			}
			var got []string
			for _, s := range list {
				got = append(got, fmt.Sprintf("%q@%s", s.Args, s.Context))
			}
			if compared++; !reflect.DeepEqual(got, want[key]) {
				t.Errorf("case %d (%s) %s:\ngot  %v\nwant %v\n%s", i, c.Layout, key, got, want[key], c.Config)
			}
		}
		if mods := facts.HTTPD.Modules; mods == nil || !reflect.DeepEqual(mods, sortedCopy(c.Modules)) {
			t.Errorf("case %d (%s): modules %v, want %v", i, c.Layout, mods, c.Modules)
		}
	}
	if compared < 1500 || unknown > 40 || refused < 15 {
		t.Errorf("%d compared, %d unknown, %d refused", compared, unknown, refused)
	}
}

// renderArgs splits the arguments as DUMP_CONFIG prints them.
func renderArgs(raw string) string {
	args := []string{}
	for strings.TrimSpace(raw) != "" {
		var w string
		w, raw = httpdWord(raw)
		args = append(args, w)
	}
	return fmt.Sprintf("%q", args)
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

const debianApache = "/etc/apache2/apache2.conf"

// debianHTTPD is a Debian tree with the unit of the package.
func debianHTTPD(conf string, more map[string]string) map[string]string {
	files := map[string]string{
		debianApache:                          "ServerRoot \"/etc/apache2\"\n" + conf,
		"/etc/apache2/envvars":                "# envvars\nunset HOME\nif [ \"${APACHE_CONFDIR##/etc/apache2-}\" != \"${APACHE_CONFDIR}\" ] ; then\n\tSUFFIX=\"-x\"\nelse\n\tSUFFIX=\nfi\nexport APACHE_RUN_USER=www-data\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n: ${APACHE_X:=/x}\nexport LANG=C\n#export APACHE_ARGUMENTS=''\n",
		"/etc/os-release":                     "ID=debian\nVERSION_ID=\"12\"\n",
		"/var/lib/dpkg/status":                dpkgEntries("apache2=2.4.62-1~deb12u2"),
		"/lib/systemd/system/apache2.service": "[Service]\nType=forking\nEnvironment=APACHE_STARTED_BY_SYSTEMD=true\nExecStart=/usr/sbin/apachectl start\n",
	}
	for p, content := range more {
		files[p] = content
	}
	return files
}

func offlineHTTPD(t *testing.T, conf string, more map[string]string, keys ...string) *model.Facts {
	t.Helper()
	facts := collectOK(t, openTree(t, writeTree(t, debianHTTPD(conf, more))), httpdReq(keys...))
	noMarker(t, facts)
	return facts
}

func TestHTTPDOffline(t *testing.T) {
	facts := offlineHTTPD(t, "IncludeOptional mods-enabled/*.load\nErrorLog ${APACHE_LOG_DIR}/error.log\nCustomLog ${APACHE_X}/${NOPE} combined\n<IfModule mod_version.c>\nAlias /v /v\n</IfModule>\n<IfDefine X>\nAlias /x /x\n</IfDefine>\n",
		map[string]string{
			"/etc/apache2/mods-available/rewrite.load": "LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so\n",
			"/etc/apache2/mods-enabled/rewrite.load":   "-> ../mods-available/rewrite.load",
		}, "errorlog", "customlog", "alias", "proxypass")
	h := facts.HTTPD
	if h == nil || h.Version != "2.4.62" {
		t.Fatalf("got %+v, %v", h, facts.Unknown)
	}
	if got := settingText(h.Directives["errorlog"]) + ";" + settingText(h.Directives["customlog"]) + ";" + settingText(h.Directives["alias"]) + ";" + settingText(h.Directives["proxypass"]); got !=
		"/var/log/apache2/error.log;/x/${NOPE} combined;/v /v;" {
		t.Errorf("directives: %s", got)
	}
	if got := strings.Join(h.Modules, " "); got != "core_module http_module log_config_module logio_module rewrite_module so_module unixd_module version_module watchdog_module" {
		t.Errorf("modules: %s", got)
	}
}

func TestHTTPDDoubt(t *testing.T) {
	aliasUnknown := func(name string, facts *model.Facts, reason string) {
		t.Helper()
		if facts.HTTPD == nil {
			t.Errorf("%s: %v", name, facts.Unknown)
			return
		}
		if got := reasonOf(facts, "httpd.directives.alias"); !strings.Contains(got, reason) || got == "" {
			t.Errorf("%s: reason %q, want %q", name, got, reason)
		}
		if _, known := facts.HTTPD.Directives["setenv"]; !known {
			t.Errorf("%s: a directive outside is unknown too", name)
		}
	}
	unit := map[string]string{"/lib/systemd/system/apache2.service": "[Service]\nExecStart=/usr/local/bin/start-web -D X\n"}
	conf := "SetEnv A 1\n<IfDefine X>\nAlias /x /x\n</IfDefine>\n"
	aliasUnknown("the start is a script", offlineHTTPD(t, conf, unit, "alias", "setenv"), "option -D X")
	aliasUnknown("nothing starts the server", offlineHTTPD(t, conf, map[string]string{"/lib/systemd/system/apache2.service": "-> /dev/null"}, "alias", "setenv"), "option -D X")
	two := map[string]string{"/lib/systemd/system/httpd.service": "[Service]\nExecStart=/usr/sbin/httpd -D X\n"}
	aliasUnknown("two units differ", offlineHTTPD(t, conf, two, "alias", "setenv"), "option -D X")
	aliasUnknown("an unknown source name", offlineHTTPD(t, "SetEnv A 1\nLoadModule odd_module /opt/odd/handler.so\n<IfModule mod_odd.c>\nAlias /x /x\n</IfModule>\n", nil, "alias", "setenv"), "module mod_odd.c")
	aliasUnknown("a module that may be loaded", offlineHTTPD(t, "SetEnv A 1\n<IfDirective Foo>\nLoadModule rewrite_module mod_rewrite.so\n</IfDirective>\n<IfModule !rewrite_module>\nAlias /x /x\n</IfModule>\n", nil, "alias", "setenv"), "module rewrite_module")
	aliasUnknown("a macro", offlineHTTPD(t, "SetEnv A 1\n<Macro M $x>\n<Directory $x>\nAlias $x /x\n</Directory>\n</Macro>\nUse M /y\n", nil, "alias", "setenv"), "macro")
	aliasUnknown("a variable that may be set", offlineHTTPD(t, "SetEnv A 1\n<IfSection Foo>\nDefine V /v\n</IfSection>\nAlias ${V} /x\n", nil, "alias", "setenv"), "variable V")

	facts := offlineHTTPD(t, "<IfDirective Foo>\nLoadModule rewrite_module mod_rewrite.so\n</IfDirective>\n", nil, "alias")
	wantUnknown(t, facts, "httpd.modules", "LoadModule")

	// The arguments in envvars reach the server through apachectl.
	facts = offlineHTTPD(t, conf, map[string]string{"/etc/apache2/envvars": "export APACHE_ARGUMENTS='-D X'\n"}, "alias")
	if facts.HTTPD == nil || settingText(facts.HTTPD.Directives["alias"]) != "/x /x" {
		t.Errorf("APACHE_ARGUMENTS: %+v %v", facts.HTTPD, facts.Unknown)
	}
	// They can also come from the environment that systemd gives apachectl.
	dropin := map[string]string{"/etc/systemd/system/apache2.service.d/x.conf": "[Service]\nEnvironment=\"APACHE_ARGUMENTS=-D X\"\n"}
	facts = offlineHTTPD(t, conf, dropin, "alias")
	if facts.HTTPD == nil || settingText(facts.HTTPD.Directives["alias"]) != "/x /x" {
		t.Errorf("APACHE_ARGUMENTS of the unit: %+v %v", facts.HTTPD, facts.Unknown)
	}
	dropin["/etc/apache2/envvars"] = "export APACHE_ARGUMENTS=''\n" // read later, so it wins
	facts = offlineHTTPD(t, conf, dropin, "alias")
	if facts.HTTPD == nil || settingText(facts.HTTPD.Directives["alias"]) != "" {
		t.Errorf("APACHE_ARGUMENTS of both: %+v %v", facts.HTTPD, facts.Unknown)
	}
	// Directives of the command line.
	facts = offlineHTTPD(t, "", map[string]string{"/lib/systemd/system/apache2.service": "[Service]\nExecStart=/usr/sbin/apache2 -C 'Define P /p' -c \"Alias $${P} /srv\"\n"}, "alias")
	if facts.HTTPD == nil || settingText(facts.HTTPD.Directives["alias"]) != "/p /srv" {
		t.Errorf("-C and -c: %+v %v", facts.HTTPD, facts.Unknown)
	}
}

func TestHTTPDWhole(t *testing.T) {
	cases := []struct {
		name, conf string
		more       map[string]string
		reason     string
	}{
		{"two layouts", "", map[string]string{"/etc/httpd/conf/httpd.conf": "\n"}, "two configurations"},
		{"perl", "<Perl>\n1;\n</Perl>\n", nil, "<Perl>"},
		{"loop", "Include apache2.conf\n", nil, "too many"},
		{"include by a variable", "Include ${X}/a\n", nil, "variable"},
		{"another root", "", map[string]string{"/lib/systemd/system/apache2.service": "[Service]\nExecStart=/usr/sbin/apache2 -d /srv/web\n"}, "/srv/web"},
		{"two files", "", map[string]string{"/lib/systemd/system/apache2.service": "[Service]\nExecStart=/usr/sbin/apache2 -f /a.conf\n", "/lib/systemd/system/httpd.service": "[Service]\nExecStart=/usr/sbin/httpd -f /b.conf\n"}, "two different"},
		{"not text", "\x00", nil, "not a text file"},
	}
	for _, c := range cases {
		wantUnknown(t, offlineHTTPD(t, c.conf, c.more, "alias"), "httpd", c.reason)
	}
	facts := collectOK(t, openTree(t, writeTree(t, baseSystem(nil))), httpdReq("alias"))
	wantUnknown(t, facts, "httpd", "no configuration")
	tr := liveTree(t, writeTree(t, debianHTTPD("Include x/*.conf\n", map[string]string{"/etc/apache2/x/a.conf": ""})), nil)
	tr.fail["/etc/apache2/x"] = permissionDenied
	wantUnknown(t, collectOK(t, tr, httpdReq("alias")), "httpd", "permission denied")
	// The server is started with a file of its own.
	facts = offlineHTTPD(t, "Alias /wrong /x\n", map[string]string{
		"/lib/systemd/system/apache2.service": "[Service]\nExecStart=/usr/sbin/apache2 -f /opt/web/httpd.conf\n",
		"/opt/web/httpd.conf":                 "ServerRoot /opt/web\nInclude a.inc\n", "/opt/web/a.inc": "Alias /right /x\n"}, "alias")
	if facts.HTTPD == nil || settingText(facts.HTTPD.Directives["alias"]) != "/right /x" {
		t.Errorf("-f: %+v %v", facts.HTTPD, facts.Unknown)
	}
}

func TestHTTPDSecrets(t *testing.T) {
	facts := offlineHTTPD(t, `ProxyPass "/a" "http://admin:`+marker+`@back.example.test/"
ProxyPass /b ajp://127.0.0.1:8009/ secret=`+marker+` timeout=5
SetEnv DB_PASSWORD "`+marker+`"
SetEnv PLAIN value
RequestHeader set Authorization "Basic `+marker+`"
AuthLDAPBindPassword `+marker+`
DBDParams "host=db user=x pass=`+marker+`"
php_admin_value smtp_password `+marker+`
Define TOKEN `+marker+`
SetEnvIf Authorization "`+marker+`" x=1
`, nil, "proxypass", "setenv", "requestheader", "authldapbindpassword", "dbdparams", "php_admin_value", "define", "setenvif")
	h := facts.HTTPD
	if h == nil {
		t.Fatal(facts.Unknown)
	}
	want := map[string]string{
		"proxypass": "/a http://back.example.test/ | /b ajp://127.0.0.1:8009/ secret=<redacted> timeout=5",
		"setenv":    "DB_PASSWORD <redacted> | PLAIN value", "requestheader": "set Authorization <redacted>",
		"authldapbindpassword": "<secret>", "dbdparams": "host=db user=x pass=<redacted>",
		"php_admin_value": "smtp_password <redacted>", "define": "TOKEN <redacted>", "setenvif": "Authorization <redacted> <redacted>",
	}
	for key, text := range want {
		if got := settingText(h.Directives[key]); got != text {
			t.Errorf("%s = %s, want %s", key, got, text)
		}
	}
}

func TestHTTPDVersionSections(t *testing.T) {
	cases := map[string]answer3{
		">= 2.4": isYes, "2.4": isNo, "2.4.62": isYes, "= 2.4.62": isYes, "!= 2.4.62": isNo, "< 2.4.63": isYes, "<= 2.4.62": isYes,
		"> 2.4.62": isNo, "!< 2.4.10": isYes, "~ ^2\\.4\\.": isYes, "/^2.2/": isNo, "!/^2.2/": isYes, ">= 3": isNo, ">= x": isMaybe, "?? 2": isMaybe,
	}
	for rest, want := range cases {
		if got := httpdVersionMatches("2.4.62", rest); got != want {
			t.Errorf("IfVersion %s = %v, want %v", rest, got, want)
		}
	}
	if httpdVersionMatches("", ">= 2.4") != isMaybe {
		t.Error("an unknown version decides a section")
	}
}
