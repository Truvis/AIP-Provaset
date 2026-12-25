package eval

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"

	"provaset/internal/model"
	"provaset/schema"
)

// markerSecret stands for a password. No facts document may hold it, and no
// output may repeat it.
const markerSecret = "MARKER-d41d8cd98f"

// settingFacts is one target with every fact of settings.go.
func settingFacts() *model.Facts {
	f := newFacts(func(f *model.Facts) {
		f.Kernel = &model.KernelFact{
			Release: "6.1.0-21-amd64", Package: "linux-image-6.1.0-21-amd64", PackageVersion: "6.1.90-1",
			NewerInstalled: model.Bool(true),
			Args:           map[string][]string{"initcall_blacklist": {"algif_aead_init", "x_init"}, "nokaslr": {}},
		}
		f.Kmod = map[string]model.KmodFact{
			"esp4":    {Loaded: model.Bool(false), Builtin: model.Bool(false), Available: model.Bool(true), Blocked: model.Bool(false), Blacklisted: model.Bool(true)},
			"esp6":    {Loaded: model.Bool(false), Builtin: model.Bool(false), Available: model.Bool(true), Blocked: model.Bool(true), Blacklisted: model.Bool(false)},
			"overlay": {Loaded: model.Bool(true)},
			"tls":     {Builtin: model.Bool(false), Available: model.Bool(true), Blocked: model.Bool(false)},
			"gone":    {Loaded: model.Bool(false), Builtin: model.Bool(false), Available: model.Bool(false)},
		}
		f.Ini = map[string]model.Settings{"/etc/samba/smb.conf": {
			"global/server role": {{Value: "Active Directory Domain Controller", Context: "global", Block: 1}},
			"global/wins hook":   {},
			"*/vfs objects": {
				{Value: "fruit streams_xattr", Context: "mac", Block: 2},
				{Value: "acl_xattr", Context: "win", Block: 3},
			},
			"*/fruit:metadata": {{Value: "stream", Context: "win", Block: 3}},
			"*/by hand":        {{Value: "a", Context: "mac"}, {Value: "b", Context: "win"}},
			"global/password":  {{Redacted: true, Context: "global", Block: 1}},
		}}
		f.Directives = map[string]model.Settings{"/etc/redis/redis.conf": {
			"rename-command": {{Value: "EVAL", Args: []string{"EVAL", ""}}, {Value: "EVALSHA x", Args: []string{"EVALSHA", "x"}}},
			"bind":           {{Value: "127.0.0.1 -::1"}},
			"requirepass":    {{Redacted: true}},
			"port":           {},
			"protected-mode": {{Value: "Yes"}},
			"odd":            {{Value: "maybe"}},
		}}
		f.HTTPD = &model.HTTPDFact{Config: "/srv/web.conf", Modules: []string{"rewrite_module"}, Directives: model.Settings{
			"rewriterule": {{Value: "^/(.*) /$1", Args: []string{"^/(.*)", "/$1"}, Context: "virtualhost/directory", Block: 7, Blocks: []int{4, 7}}},
			"directory":   {{Value: "/", Args: []string{"/"}, Block: 2}, {Value: "/srv", Args: []string{"/srv"}, Context: "virtualhost", Block: 7, Blocks: []int{4, 7}}},
			"virtualhost": {{Value: "*:80", Block: 4}},
			"proxypass":   {},
		}}
		f.PHP = &model.PHPFact{SAPIs: []model.PHPSAPI{
			{Name: "cli", Config: "/etc/php/8.2/cli/php.ini", Version: "8.2", Settings: model.Settings{"memory_limit": {{Value: "-1"}}, "session.upload_progress.enabled": {}}},
			{Name: "fpm-fcgi", Pool: "www", Version: "8.2", Settings: model.Settings{"memory_limit": {}, "session.upload_progress.enabled": {{Value: "0"}}}},
		}}
		f.JSONConf = map[string]model.Settings{"/etc/docker/daemon.json": {"authorization-plugins": {{Value: "opa x", Args: []string{"opa", "x"}}}}}
		f.YAMLConf = map[string]model.Settings{"/etc/mongod.conf": {"net.compression.compressors": {{Value: "snappy,zstd"}}}}
		f.XMLConf = map[string]model.Settings{"/etc/tomcat10/server.xml": {
			"Connector@protocol": {{Value: "AJP/1.3", Context: "Server/Service/Connector", Block: 5, Blocks: []int{1, 2, 5}}},
			"Connector@secret":   {{Redacted: true, Context: "Server/Service/Connector", Block: 5, Blocks: []int{1, 2, 5}}},
		}}
	})
	f.AddUnknown(model.UnknownKmod("overlay", "blocked"), "permission denied")
	f.AddUnknown(model.UnknownConfKey("ini", "/etc/samba/smb.conf", "global/other"), "set on the command line")
	f.AddUnknown(model.UnknownHTTPDVersion, "offline")
	f.AddUnknown(model.UnknownHTTPDDirective("alias"), "in a block whose condition is unknown")
	f.AddUnknown(model.UnknownConf("directives", "/etc/postfix/main.cf"), "permission denied")
	return f
}

func TestSettingFactsFitTheSchema(t *testing.T) {
	raw, err := json.Marshal(settingFacts())
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.FactsID, raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"ini":{"/etc/x":{"a/b":[{"value":"x","redacted":true}]}}}`, // a secret with a value
		`{"ini":{"/etc/x":{"a/b":[{"value":"","args":["x"],"redacted":true}]}}}`,
		`{"ini":{"/etc/x":{"a/b":null}}}`,
		`{"ini":{"/root/x":{}}}`,
		`{"kernel":{"args":{"root":"x"}}}`,
		`{"php":{"sapis":[{"name":"other","settings":{}}]}}`,
	} {
		if err := schema.Validate(schema.FactsID, []byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestSettingExpressions(t *testing.T) {
	const smb = `ini["/etc/samba/smb.conf"]`
	const redis = `directives["/etc/redis/redis.conf"]`
	cases := []struct {
		expr    string
		want    truth
		missing string // one path, for an unknown result
	}{
		// "in" means set, an unset key reads as an empty list.
		{`"global/server role" in ` + smb, isTrue, ""},
		{`"global/wins hook" in ` + smb, isFalse, ""},
		{`size(` + smb + `["global/wins hook"]) == 0`, isTrue, ""},
		{smb + `["global/wins hook"].exists(s, s.value == "x")`, isFalse, ""},
		{smb + `["*/vfs objects"].exists(s, "fruit" in s.args)`, isTrue, ""},
		{smb + `["*/vfs objects"].exists(s, "frui" in s.args)`, isFalse, ""},
		// Two settings of the same section, by block number.
		{smb + `["*/vfs objects"].exists(s, "fruit" in s.args && !` + smb + `["*/fruit:metadata"].exists(m, m.block == s.block))`, isTrue, ""},
		{smb + `["*/vfs objects"].exists(s, "acl_xattr" in s.args && !` + smb + `["*/fruit:metadata"].exists(m, m.block == s.block))`, isFalse, ""},
		// A key that was not asked for is unknown, whatever the test.
		{`"global/never asked" in ` + smb, isUnknown, `ini./etc/samba/smb.conf#global/never asked`},
		{`size(` + smb + `["global/never asked"]) == 0`, isUnknown, `ini./etc/samba/smb.conf#global/never asked`},
		{smb + `["global/never asked"].exists(s, true)`, isUnknown, `ini./etc/samba/smb.conf#global/never asked`},
		{smb + `["global/other"].exists(s, true)`, isUnknown, `ini./etc/samba/smb.conf#global/other`},
		{`"a/b" in ini["/etc/other.ini"]`, isUnknown, `ini./etc/other.ini`},
		// Places in a section without a number never share one.
		{smb + `["*/by hand"].exists(a, ` + smb + `["*/by hand"].exists(b, a.block == b.block && a.context != b.context))`, isUnknown, `ini./etc/samba/smb.conf#*/by hand`},
		// A secret is set or not set. A comparison with it is unknown.
		{`"requirepass" in ` + redis, isTrue, ""},
		{`size(` + redis + `["requirepass"]) > 0`, isTrue, ""},
		{redis + `["requirepass"].exists(s, s.value == "foobared")`, isUnknown, `directives./etc/redis/redis.conf#requirepass`},
		{redis + `["requirepass"].exists(s, "a" in s.args)`, isUnknown, `directives./etc/redis/redis.conf#requirepass`},
		{`setting(` + redis + `["requirepass"], "") == ""`, isUnknown, `directives./etc/redis/redis.conf#requirepass`},
		// setting and setting_on.
		{`setting(` + redis + `["port"], "6379") == "6379"`, isTrue, ""},
		{`setting(` + redis + `["bind"], "*") == "127.0.0.1 -::1"`, isTrue, ""},
		{`setting(` + redis + `["rename-command"], "") == ""`, isUnknown, `directives./etc/redis/redis.conf#rename-command`},
		{`setting_on(` + redis + `["protected-mode"], false)`, isTrue, ""},
		{`setting_on(` + redis + `["port"], true)`, isTrue, ""},
		{`setting_on(` + redis + `["port"], false)`, isFalse, ""},
		{`setting_on(` + redis + `["odd"], false)`, isUnknown, `directives./etc/redis/redis.conf#odd`},
		{`setting_on(` + redis + `["asked"], false)`, isUnknown, `directives./etc/redis/redis.conf#asked`},
		{`setting_on(directives["/etc/postfix/main.cf"]["smtpd_forbid_bare_newline"], true)`, isUnknown, `directives./etc/postfix/main.cf`},
		{redis + `["rename-command"].exists(s, s.args == ["EVAL", ""])`, isTrue, ""},
		// Kleene logic holds with all of them.
		{`true || setting_on(` + redis + `["odd"], false)`, isTrue, ""},
		{`false && ` + redis + `["requirepass"].exists(s, s.value == "x")`, isFalse, ""},
		// httpd.
		{`"rewrite_module" in httpd.modules`, isTrue, ""},
		{`"rewriterule" in httpd.directives`, isTrue, ""},
		{`"proxypass" in httpd.directives`, isFalse, ""},
		{`httpd.version == "2.4.1"`, isUnknown, "httpd.version"},
		{`size(httpd.directives["alias"]) == 0`, isUnknown, "httpd.directives.alias"},
		{`"alias" in httpd.directives`, isUnknown, "httpd.directives.alias"},
		{`httpd.directives["rewriterule"].exists(r, httpd.directives["directory"].exists(d, d.args == ["/srv"] && d.block in r.blocks))`, isTrue, ""},
		{`httpd.directives["rewriterule"].exists(r, httpd.directives["directory"].exists(d, d.args == ["/"] && d.block in r.blocks))`, isFalse, ""},
		{`httpd.directives["rewriterule"].exists(r, httpd.directives["virtualhost"].exists(v, v.block in r.blocks))`, isTrue, ""},
		// php: the key follows a comprehension variable.
		{`php.sapis.exists(s, s.name != "cli" && setting_on(s.settings["session.upload_progress.enabled"], true))`, isFalse, ""},
		{`php.sapis.exists(s, s.name == "cli" && setting_on(s.settings["session.upload_progress.enabled"], true))`, isTrue, ""},
		{`php.sapis.exists(s, s.name != "cli" && setting(s.settings["memory_limit"], "128M") != "-1")`, isTrue, ""},
		{`php.sapis.exists(s, "memory_limit" in s.settings)`, isTrue, ""},
		{`php.sapis.exists(s, size(s.settings["other"]) == 0)`, isUnknown, "php"},
		{`php.sapis.exists(s, "other" in s.settings)`, isUnknown, "php"},
		// jsonconf, yamlconf, xmlconf.
		{`jsonconf["/etc/docker/daemon.json"]["authorization-plugins"].exists(s, size(s.args) > 0)`, isTrue, ""},
		{`setting(yamlconf["/etc/mongod.conf"]["net.compression.compressors"], "snappy,zstd,zlib").contains("zlib")`, isFalse, ""},
		{`xmlconf["/etc/tomcat10/server.xml"]["Connector@protocol"].exists(c, c.value.startsWith("AJP") && !xmlconf["/etc/tomcat10/server.xml"]["Connector@secret"].exists(s, s.block == c.block))`, isFalse, ""},
		// kernel.
		{`kernel.release.startsWith("6.1.0-21")`, isTrue, ""},
		{`kernel.newer_installed`, isTrue, ""},
		{`vercmp("deb", kernel.package_version, "6.1.94-1") < 0`, isTrue, ""},
		{`"algif_aead_init" in kernel.args["initcall_blacklist"]`, isTrue, ""},
		{`"nf_tables" in kernel.args["module_blacklist"]`, isFalse, ""},
		{`"nokaslr" in kernel.args`, isTrue, ""},
		{`"nosmt" in kernel.args`, isFalse, ""},
		// kmod.
		{`kmod_usable("esp4")`, isTrue, ""},
		{`kmod_usable("esp6")`, isFalse, ""},
		{`kmod_usable("gone")`, isFalse, ""},
		{`kmod_usable("overlay")`, isTrue, ""}, // loaded: nothing else matters
		{`kmod_usable("tls")`, isTrue, ""},     // loaded is unknown, available and not blocked is enough
		{`kmod["overlay"].blocked`, isUnknown, "kmod.overlay.blocked"},
		{`kmod["tls"].loaded`, isUnknown, "kmod.tls.loaded"},
		{`kmod_usable("other")`, isUnknown, "kmod.other.loaded"},
		{`kmod["esp4"].blacklisted`, isTrue, ""},
		// nginx blocks.
		{`nginx.directives.exists(d, d.name == "x" && d.block > 0)`, isUnknown, "nginx"},
	}
	for _, c := range cases {
		got := evalExpr(t, c.expr, settingFacts())
		if got.value != c.want {
			t.Errorf("%s\n  = %s (%v, %s), want %s", c.expr, got.value, got.missing, got.reason, c.want)
			continue
		}
		if c.missing != "" && !strings.Contains("\n"+strings.Join(got.missing, "\n")+"\n", "\n"+c.missing+"\n") {
			t.Errorf("%s\n  missing %v, want %s", c.expr, got.missing, c.missing)
		}
		for _, p := range got.missing {
			if !model.ValidUnknownPath(p) {
				t.Errorf("%s: missing path %q is not canonical", c.expr, p)
			}
		}
	}
}

func TestNginxBlockNumbers(t *testing.T) {
	f := newFacts(func(f *model.Facts) {
		f.Nginx = &model.NginxFact{Directives: []model.NginxDirective{
			{Name: "user", Args: []string{"www"}, Context: "main"},
			{Name: "location", Args: []string{"/dav"}, Context: "http/server", Block: 3, Blocks: []int{1, 2, 3}},
			{Name: "alias", Args: []string{"/srv"}, Context: "http/server/location", Block: 3, Blocks: []int{1, 2, 3}},
			{Name: "location", Args: []string{"/up"}, Context: "http/server", Block: 4, Blocks: []int{1, 2, 4}},
			{Name: "dav_methods", Args: []string{"MOVE"}, Context: "http/server/location", Block: 4, Blocks: []int{1, 2, 4}},
		}}
	})
	same := `nginx.named["dav_methods"].exists(d, "MOVE" in d.args && nginx.named["alias"].exists(a, a.block == d.block))`
	if got := evalExpr(t, same, f); got.value != isFalse {
		t.Errorf("two locations look like one: %v", got)
	}
	f.Nginx.Directives[4].Block, f.Nginx.Directives[4].Blocks = 3, []int{1, 2, 3}
	if got := evalExpr(t, same, f); got.value != isTrue {
		t.Errorf("one location is not seen as one: %v", got)
	}
	for expr, want := range map[string]truth{
		`"alias" in nginx.named`:                                        isTrue,
		`"proxy_pass" in nginx.named`:                                   isFalse,
		`nginx.named["proxy_pass"].exists(p, true)`:                     isFalse,
		`size(nginx.named["location"]) == 2`:                            isTrue,
		`nginx.named["location"].exists(l, l.block == 99)`:              isFalse,
		`nginx.named["alias"].exists(a, 2 in a.blocks)`:                 isTrue,
		`nginx.named["user"].all(u, u.block == 0)`:                      isTrue,
		`nginx.named["user"].exists(u, size(u.blocks) != 0)`:            isFalse,
		`nginx.directives.exists(d, d.name == "alias" && d.block == 3)`: isTrue,
	} {
		if got := evalExpr(t, expr, f); got.value != want {
			t.Errorf("%s = %v, want %s", expr, got, want)
		}
	}
	// Without numbers the answer is unknown.
	for i := range f.Nginx.Directives {
		f.Nginx.Directives[i].Block, f.Nginx.Directives[i].Blocks = 0, nil
	}
	if got := evalExpr(t, same, f); got.value != isUnknown {
		t.Errorf("directives without numbers: %v", got)
	}
}

func TestSettingExpressionsThatDoNotCompile(t *testing.T) {
	cases := []struct{ expr, want string }{
		{`size(ini["/etc/x"]) > 0`, "literal key"},
		{`ini["/etc/x"].exists(k, k == "a/b")`, "literal key"},
		{`ini["/etc/x"][os.id].exists(s, true)`, "literal key"},
		{`os.id in ini["/etc/x"]`, "literal key"},
		{`size(httpd.directives) > 0`, "literal directive name"},
		{`httpd.directives.exists(k, true)`, "literal directive name"},
		{`size(httpd.directives[os.id]) > 0`, "literal directive name"},
		{`php.sapis.exists(s, size(s.settings) > 0)`, "literal key"},
		{`php.sapis.exists(s, size(s.settings[s.name]) > 0)`, "literal key"},
		{`php.sapis.exists(s, s.name in s.settings)`, "literal key"},
		{`php.sapis.exists(s, has(s.settings.memory_limit))`, "has()"},
		{`has(httpd.directives.rewriterule)`, "has()"},
		{`has(kernel.args.nokaslr)`, "has()"},
		{`php.sapis.exists(s, [s.settings][0]["a"] == [])`, "literal key"},
		{`has(nginx.named.alias)`, "has()"},
		{`"quiet" in kernel.args`, "does not tell"},
		{`size(kernel.args["password"]) > 0`, "does not tell"},
		{`size(kernel.args) > 0`, "literal name"},
		{`kmod_usable(os.id)`, "literal"},
		{`kmod_usable("nf-tables")`, "underscores"},
		{`setting(ini["/etc/x"]["a/b"], 1) == "x"`, "no matching overload"},
		{`setting_on(ini["/etc/x"]["a/b"], "no")`, "no matching overload"},
		{`setting(ini["/etc/x"]["a/b"], "") == "x" && ini["/etc/x"]["a/b"][0].nosuch == ""`, "undefined field"},
	}
	for _, c := range cases {
		compiled, err := compile(c.expr)
		if err == nil {
			t.Errorf("%s compiled: %+v", c.expr, compiled.refs)
			continue
		}
		if !strings.Contains(err.msg, c.want) {
			t.Errorf("%s: %q does not contain %q", c.expr, err.msg, c.want)
		}
	}
}

// The evidence of a finding shows the settings the condition read, and a
// secret only as redacted.
func TestSettingEvidence(t *testing.T) {
	det := newDetection(func(d *model.Detection) {
		d.Exposure = condition(`size(directives["/etc/redis/redis.conf"]["requirepass"]) == 1 && ` +
			`setting(directives["/etc/redis/redis.conf"]["bind"], "") != "" && size(directives["/etc/redis/redis.conf"]["port"]) == 0 && ` +
			`ini["/etc/samba/smb.conf"]["*/vfs objects"].exists(s, "fruit" in s.args) && kmod["esp4"].available && kernel.newer_installed && ` +
			`"nokaslr" in kernel.args && php.sapis.exists(s, setting(s.settings["memory_limit"], "") == "-1") && size(httpd.directives["rewriterule"]) == 1`)
	})
	f := mustEvaluate(t, det, settingFacts(), Options{})
	if f.Verdict != model.VerdictExposed {
		t.Fatalf("verdict %s, missing %v, notes %v", f.Verdict, f.MissingFacts, f.Notes)
	}
	want := map[string]string{
		"directives./etc/redis/redis.conf#requirepass": `[<redacted>]`,
		"directives./etc/redis/redis.conf#bind":        `[127.0.0.1 -::1]`,
		"directives./etc/redis/redis.conf#port":        `false`,
		"ini./etc/samba/smb.conf#*/vfs objects":        `[fruit streams_xattr [another section] acl_xattr [another section]]`,
		"kmod.esp4.available":                          `true`,
		"kernel.newer_installed":                       `true`,
		"kernel.args.nokaslr":                          `true`,
		"php.memory_limit (cli 8.2)":                   `[-1]`,
		"php.memory_limit (fpm-fcgi 8.2 pool www)":     `false`,
		"httpd.directives.rewriterule":                 `[^/(.*) /$1 [virtualhost/directory]]`,
		"httpd.config":                                 `/srv/web.conf`,
		"php.config (cli 8.2)":                         `/etc/php/8.2/cli/php.ini`,
	}
	got := map[string]string{}
	for _, e := range f.Evidence {
		got[e.Path] += fmt.Sprint(e.Value) + ";"
	}
	for path, value := range want {
		if !strings.Contains(";"+got[path], ";"+value+";") {
			t.Errorf("evidence %s = %s, want %s", path, got[path], value)
		}
	}
}

func TestLintSettingKeys(t *testing.T) {
	smb := func(keys ...string) model.FactRequest {
		return model.FactRequest{Fact: model.FactIni, Path: "/etc/samba/smb.conf", Format: model.IniSamba, Keys: model.Keys(keys...)}
	}
	cases := []struct {
		name     string
		expr     string
		requires []model.FactRequest
		code     string // "" for no error
	}{
		{"asked for", `"global/a" in ini["/etc/samba/smb.conf"]`, []model.FactRequest{smb("global/a")}, ""},
		{"in a second entry", `"global/a" in ini["/etc/samba/smb.conf"]`, []model.FactRequest{smb("global/b"), smb("global/a")}, ""},
		{"not asked for", `"global/a" in ini["/etc/samba/smb.conf"]`, []model.FactRequest{smb("global/b")}, model.IssueRequiresMissing},
		{"no entry", `"global/a" in ini["/etc/samba/smb.conf"]`, []model.FactRequest{}, model.IssueRequiresMissing},
		{"two formats", `"global/a" in ini["/etc/samba/smb.conf"]`, []model.FactRequest{smb("global/a"),
			{Fact: model.FactIni, Path: "/etc/samba/smb.conf", Format: model.IniGrafana, Keys: model.Keys("global/a")}}, model.IssueRequiresCatalogue},
		{"php", `php.sapis.exists(s, "b" in s.settings)`, []model.FactRequest{{Fact: model.FactPHP, Keys: model.Keys("a")}}, model.IssueRequiresMissing},
		{"httpd", `"alias" in httpd.directives`, []model.FactRequest{{Fact: model.FactHTTPD, Keys: model.Keys("rewriterule")}}, model.IssueRequiresMissing},
		{"httpd modules need no key", `"x" in httpd.modules`, []model.FactRequest{{Fact: model.FactHTTPD, Keys: model.Keys("rewriterule")}}, ""},
		{"kernel", `kernel.newer_installed`, []model.FactRequest{{Fact: model.FactKernel}}, ""},
		{"kmod", `kmod_usable("tls")`, []model.FactRequest{}, model.IssueRequiresMissing},
	}
	for _, c := range cases {
		issues := lintDetectionJSON(t, lintable(c.expr, c.requires...))
		var codes []string
		for _, i := range issues {
			if i.Severity == model.SeverityError && i.Code != model.IssueTestFailed {
				codes = append(codes, i.Code)
			}
		}
		if c.code == "" && len(codes) > 0 || c.code != "" && (len(codes) == 0 || codes[0] != c.code) {
			t.Errorf("%s: codes %v, want %q\n%s", c.name, codes, c.code, formatIssues(issues))
		}
	}

	warn := lintDetectionJSON(t, lintable(`setting(ini["/etc/samba/smb.conf"]["global/ldap admin password"], "") == ""`, smb("global/ldap admin password")))
	if _, ok := findIssue(warn, model.IssueRedactedValue); !ok {
		t.Errorf("no warning about the value of a secret:\n%s", formatIssues(warn))
	}
	warn = lintDetectionJSON(t, lintable(`"global/ldap admin password" in ini["/etc/samba/smb.conf"]`, smb("global/ldap admin password")))
	if _, ok := findIssue(warn, model.IssueRedactedValue); ok {
		t.Error("testing whether a secret is set is what an author should do")
	}
}

func TestLintRefusesKVForOtherFormats(t *testing.T) {
	refused := []string{
		"/etc/samba/smb.conf", "/etc/mysql/mariadb.conf.d/50-server.cnf", "/etc/my.cnf", "/etc/my.cnf.d/x.conf",
		"/etc/grafana/grafana.ini", "/opt/airflow/airflow.cfg", "/etc/php.ini", "/etc/php/8.2/fpm/pool.d/www.conf",
		"/etc/php.d/10-x.ini", "/etc/redis/redis.conf", "/etc/redis/redis-cache.conf", "/etc/valkey/valkey.conf",
		"/etc/postfix/main.cf", "/etc/squid/squid.conf", "/etc/squid/conf.d/x.conf", "/etc/proftpd/proftpd.conf",
		"/etc/proftpd.conf", "/etc/apache2/ports.conf", "/etc/httpd/conf/httpd.conf", "/etc/nginx/nginx.conf",
		"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10.conf", "/etc/mongod.conf", "/etc/docker/daemon.json",
		"/etc/tomcat9/server.xml", "/etc/app/config.yml", "/etc/app/x.toml", "/etc/dnsmasq.conf", "/etc/dnsmasq.d/x",
		"/etc/haproxy/haproxy.cfg", "/etc/memcached.conf", "/etc/bind/named.conf.options", "/etc/sudoers", "/etc/sudoers.d/x",
		"/usr/lib/systemd/system/cups.service", "/etc/systemd/system/x.service.d/override.conf",
	}
	allowed := []string{
		"/etc/cups/cups-browsed.conf", "/etc/default/ssh", "/etc/needrestart/needrestart.conf", "/etc/sysctl.conf",
		"/etc/ssh/ssh_config", "/etc/webmin/miniserv.conf", "/etc/vsftpd.conf", "/etc/login.defs",
	}
	for _, p := range refused {
		det := lintable(`"a" in kv["`+p+`"]`, model.FactRequest{Fact: model.FactKV, Path: p, Format: model.KVSpace})
		if i, ok := findIssue(lintDetectionJSON(t, det), model.IssueKVUnfit); !ok || i.Severity != model.SeverityError {
			t.Errorf("kv on %s is not refused", p)
		}
	}
	for _, p := range allowed {
		if why := kvUnfit(p); why != "" {
			t.Errorf("kv on %s is refused: %s", p, why)
		}
	}
}

// The map behind settings refuses a key that was not asked for on its own,
// whatever the checks in front of it do.
func TestAskedMap(t *testing.T) {
	m := settingsValue(model.Settings{"set": {{Value: "x"}}, "unset": {}}).(*askedMap)
	str := func(s string) ref.Val { return types.String(s) }
	if m.Contains(str("set")) != types.True || m.Contains(str("unset")) != types.False {
		t.Error("in is wrong for a key that was asked for")
	}
	if !types.IsError(m.Contains(str("other"))) || !types.IsError(m.Get(str("other"))) || !types.IsError(m.Contains(types.Int(1))) {
		t.Error("a key that was not asked for has an answer")
	}
	if v, found := m.Find(str("other")); found || !types.IsError(v) {
		t.Error("Find answers for a key that was not asked for")
	}
	if n := m.Get(str("unset")).(traits.Sizer).Size(); n != types.Int(0) {
		t.Errorf("an unset key has %v places", n)
	}
}
