package model_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/spectest"
	"provaset/schema"
)

// The allowlist exists twice: as Go code (FactRequest.Validate) and as JSON
// Schema (facts.schema.json). Both must give the same answer for every case
// in schema/testdata/cases.json.
func TestCatalogueAgreesWithSchema(t *testing.T) {
	cases := spectest.CasesFor(t, "#/$defs/fact_request")
	accepted, rejected := 0, 0
	for _, c := range cases {
		var r model.FactRequest
		err := model.DecodeStrict(c.Doc, &r)
		if err == nil {
			err = r.Validate()
		}
		if got := err == nil; got != c.Valid {
			t.Errorf("case %q: Go says valid=%v (%v), schema fixture says valid=%v", c.Name, got, err, c.Valid)
		}
		if schemaErr := schema.Validate(schema.FactRequestRef, c.Doc); (schemaErr == nil) != c.Valid {
			t.Errorf("case %q: schema disagrees with its own fixture: %v", c.Name, schemaErr)
		}
		if c.Valid {
			accepted++
		} else {
			rejected++
		}
	}
	if accepted < 15 || rejected < 40 {
		t.Errorf("too few fact request cases: %d accepted, %d rejected", accepted, rejected)
	}
}

func TestUnknownPathAgreesWithSchema(t *testing.T) {
	for _, c := range spectest.CasesFor(t, "#/$defs/unknown_path") {
		var p string
		if err := json.Unmarshal(c.Doc, &p); err != nil {
			t.Fatalf("case %q: %v", c.Name, err)
		}
		if got := model.ValidUnknownPath(p); got != c.Valid {
			t.Errorf("ValidUnknownPath(%q) = %v, schema fixture says %v", p, got, c.Valid)
		}
	}
}

func TestFactRequestValidate(t *testing.T) {
	ok := []model.FactRequest{
		{Fact: model.FactUnit, Name: "cups-browsed.service"},
		{Fact: model.FactListeners},
		{Fact: model.FactSSHD},
		{Fact: model.FactNginx},
		{Fact: model.FactKV, Path: "/etc/cups/cups-browsed.conf", Format: model.KVSpace},
		{Fact: model.FactKV, Path: "/etc/default/ssh", Format: model.KVEquals},
		{Fact: model.FactFile, Path: "/etc/ssh/sshd_config"},
		{Fact: model.FactFile, Path: "/proc/sys/kernel/randomize_va_space"},
		{Fact: model.FactSysctl, Key: "kernel.unprivileged_userns_clone"},
		{Fact: model.FactProc, Name: "cups-browsed"},
		{Fact: model.FactProduct, Name: model.ProductNginx},
		{Fact: model.FactKernel},
		{Fact: model.FactKmod, Name: "algif_aead"},
		{Fact: model.FactIni, Path: "/etc/samba/smb.conf", Format: model.IniSamba, Keys: model.Keys("*/vfs objects", "global/nt pipe support")},
		{Fact: model.FactDirectives, Path: "/etc/redis/redis.conf", Format: model.DirectivesRedis, Keys: model.Keys("rename-command")},
		{Fact: model.FactHTTPD, Keys: model.Keys("rewriterule", "directory")},
		{Fact: model.FactXMLConf, Path: "/etc/tomcat9/web.xml", Format: model.XMLTomcatWeb, Keys: model.Keys("servlet-class", "init-param:readonly")},
		{Fact: model.FactPHP, Keys: model.Keys("session.upload_progress.enabled")},
		{Fact: model.FactJSONConf, Path: "/etc/docker/daemon.json", Format: model.JSONDocker, Keys: model.Keys("authorization-plugins")},
		{Fact: model.FactYAMLConf, Path: "/etc/mongod.conf", Format: model.YAMLMongod, Keys: model.Keys("net.compression.compressors")},
		{Fact: model.FactInstances, Name: "named"},
		{Fact: model.FactInstances, Name: "smbd", Keys: model.Keys("global/server role")},
	}
	for _, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: unexpected error: %v", r, err)
		}
	}
	bad := []struct {
		r    model.FactRequest
		want string // substring of the error
	}{
		{model.FactRequest{}, "no fact name"},
		{model.FactRequest{Fact: "os"}, "always collected"},
		{model.FactRequest{Fact: "pkg"}, "always collected"},
		{model.FactRequest{Fact: "exec", Name: "id"}, "not in the catalogue"},
		{model.FactRequest{Fact: model.FactUnit}, "name is empty"},
		{model.FactRequest{Fact: model.FactUnit, Name: "a b"}, "characters outside"},
		{model.FactRequest{Fact: model.FactUnit, Name: "$(id)"}, "characters outside"},
		{model.FactRequest{Fact: model.FactUnit, Name: "a/b.service"}, "no slash"},
		{model.FactRequest{Fact: model.FactUnit, Name: "-h"}, "must start with"},
		{model.FactRequest{Fact: model.FactUnit, Name: "a..b"}, `".."`},
		{model.FactRequest{Fact: model.FactUnit, Name: strings.Repeat("a", 201)}, "longer than 200"},
		{model.FactRequest{Fact: model.FactUnit, Name: "x.service", Path: "/etc/x"}, `does not take "path"`},
		{model.FactRequest{Fact: model.FactListeners, Name: "x"}, `does not take "name"`},
		{model.FactRequest{Fact: model.FactKV, Path: "/etc/x.conf"}, "format must be"},
		{model.FactRequest{Fact: model.FactKV, Path: "/etc/x.conf", Format: "ini"}, "format must be"},
		{model.FactRequest{Fact: model.FactFile, Path: "etc/x"}, "not absolute"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/../root/x"}, `".."`},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc//x"}, "not clean"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/./x"}, "not clean"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/x/"}, "not clean"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/x/."}, "not clean"},
		{model.FactRequest{Fact: model.FactFile, Path: "/root/.ssh/id_rsa"}, "outside the allowlist"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/"}, "not clean"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc"}, "outside the allowlist"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etcetera/x"}, "outside the allowlist"},
		{model.FactRequest{Fact: model.FactFile, Path: "/proc/1/environ"}, "outside the allowlist"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/shadow"}, "deny list"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/gshadow-"}, "deny list"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/ssh/ssh_host_ed25519_key"}, "deny list"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/ssl/private/server.key"}, "deny list"},
		{model.FactRequest{Fact: model.FactFile, Path: "/opt/app/tls/cert.PEM"}, "deny list"},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/x", Format: model.KVSpace}, `does not take "format"`},
		{model.FactRequest{Fact: model.FactSysctl, Key: "kernel/x"}, "no slash"},
		{model.FactRequest{Fact: model.FactSysctl, Key: "kernel..x"}, "empty segment"},
		{model.FactRequest{Fact: model.FactSysctl, Name: "kernel.x"}, `does not take "name"`},
		{model.FactRequest{Fact: model.FactProduct, Name: "bash"}, "is not one of"},
		{model.FactRequest{Fact: model.FactKernel, Name: "x"}, `does not take "name"`},
		{model.FactRequest{Fact: model.FactKernel, Keys: model.Keys("quiet")}, `does not take "keys"`},
		{model.FactRequest{Fact: model.FactKmod, Name: "algif-aead"}, "underscores"},
		{model.FactRequest{Fact: model.FactKmod}, "underscores"},
		{model.FactRequest{Fact: model.FactIni, Path: "/etc/x.ini", Format: "ini", Keys: model.Keys("a/b")}, "format must be one of"},
		{model.FactRequest{Fact: model.FactIni, Path: "/etc/x.ini", Format: model.IniSamba}, "at least one setting"},
		{model.FactRequest{Fact: model.FactIni, Path: "/etc/x.ini", Format: model.IniSamba, Keys: model.Keys("b")}, "section/key"},
		{model.FactRequest{Fact: model.FactIni, Path: "/etc/x.ini", Format: model.IniSamba, Keys: model.Keys("a/b ")}, "section/key"},
		{model.FactRequest{Fact: model.FactIni, Path: "/etc/x.ini", Format: model.IniSamba, Keys: model.Keys("a/b", "a/b")}, "listed twice"},
		{model.FactRequest{Fact: model.FactIni, Path: "/root/x.ini", Format: model.IniSamba, Keys: model.Keys("a/b")}, "outside the allowlist"},
		{model.FactRequest{Fact: model.FactDirectives, Path: "/etc/x.conf", Format: model.IniSamba, Keys: model.Keys("a")}, "format must be one of"},
		{model.FactRequest{Fact: model.FactHTTPD, Keys: model.Keys("RewriteRule")}, "lower case"},
		{model.FactRequest{Fact: model.FactHTTPD, Path: "/etc/x", Keys: model.Keys("rewriterule")}, `does not take "path"`},
		{model.FactRequest{Fact: model.FactXMLConf, Path: "/etc/s.xml", Format: model.XMLTomcatServer, Keys: model.Keys("Connector@keystorePass")}, "the engine knows"},
		{model.FactRequest{Fact: model.FactXMLConf, Path: "/etc/s.xml", Format: model.XMLTomcatServer, Keys: model.Keys("init-param:readonly")}, "the engine knows"},
		{model.FactRequest{Fact: model.FactKV, Path: "/etc/x", Format: model.KVSpace, Keys: model.Keys("a")}, `does not take "keys"`},
		{model.FactRequest{Fact: model.FactPHP, Keys: model.Keys(strings.Repeat("a", 101))}, "longer than 100"},
		{model.FactRequest{Fact: model.FactInstances, Name: "bash"}, "is not one of"},
		{model.FactRequest{Fact: model.FactInstances, Name: "named", Keys: model.Keys("listen-on")}, "takes no keys"},
		{model.FactRequest{Fact: model.FactInstances, Name: "smbd", Keys: model.Keys("server role")}, "section/key"},
		{model.FactRequest{Fact: model.FactInstances, Name: "sshd", Format: "samba"}, `does not take "format"`},
	}
	for _, c := range bad {
		err := c.r.Validate()
		if err == nil {
			t.Errorf("%+v: accepted, want error containing %q", c.r, c.want)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: error %q does not contain %q", c.r, err, c.want)
		}
	}
}

func TestDeniedPath(t *testing.T) {
	denied := []string{
		"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-",
		"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/keys/ssh_host_ecdsa_key",
		"/etc/ssl/private/server.key", "/etc/letsencrypt/live/x/privkey.pem", "/opt/app/TLS.KEY", "/run/secrets/app.Pem",
		"/etc/shadow-old", "/etc/gshadow.bak", "/etc/security/opasswd", "/etc/wireguard/wg0.conf", "/etc/ipsec.d/private/host", "/etc/NetworkManager/system-connections/home",
	}
	for _, p := range denied {
		if !model.DeniedPath(p) {
			t.Errorf("DeniedPath(%q) = false", p)
		}
	}
	allowed := []string{
		"/etc/ssh/sshd_config", "/etc/ssh/ssh_host_rsa_key.pub", "/etc/shadow.conf", "/etc/passwd",
		"/etc/keys", "/etc/pem", "/etc/nginx/nginx.conf", "/etc/ssh/ssh_config", "/var/lib/jenkins/plugins/credentials/META-INF/MANIFEST.MF", "/opt/app/lib/plain-credentials-1.8.jar",
	}
	for _, p := range allowed {
		if model.DeniedPath(p) {
			t.Errorf("DeniedPath(%q) = true", p)
		}
	}
}

// No detection can ask for a file that is there to hold a secret.
func TestFilesWithSecretsCannotBeRequested(t *testing.T) {
	for _, p := range []string{"/etc/ipsec.secrets", "/etc/ppp/chap-secrets", "/etc/samba/credentials", "/etc/cifs-Credentials.txt", "/etc/postfix/sasl_passwd", "/etc/nginx/.htpasswd", "/etc/passwd-", "/etc/krb5.keytab", "/opt/app/.pgpass", "/etc/wireguard/wg0.conf", "/opt/app/secret.ini"} {
		if model.ValidatePath(p) == nil {
			t.Errorf("%s can be requested", p)
		}
	}
	for _, p := range []string{"/etc/passwd", "/etc/pam.d/passwd", "/etc/pam.d/common-password", "/etc/pam.d/password-auth", "/etc/ppp/options", "/etc/samba/smb.conf", "/etc/ipsec.conf", "/etc/cups/cups-browsed.conf", "/etc/openvpn/server.conf"} {
		if err := model.ValidatePath(p); err != nil {
			t.Error(err)
		}
	}
}

func TestParamLimits(t *testing.T) {
	if !model.ValidParam(strings.Repeat("a", model.MaxParamLen)) {
		t.Error("a parameter of exactly MaxParamLen characters must be valid")
	}
	if model.ValidParam(strings.Repeat("a", model.MaxParamLen+1)) || model.ValidParam("") {
		t.Error("length limits not enforced")
	}
	for _, s := range []string{"a b", "a\nb", "a;b", "a|b", "a&b", "a$b", "a`b", "a'b", `a"b`, "a\\b", "a*b", "a?b", "a(b", "a<b", "a>b", "a{b", "a=b", "a,b", "a#b", "a%b", "a~b", "a!b", "é"} {
		if model.ValidParam(s) {
			t.Errorf("ValidParam(%q) = true", s)
		}
	}
	long := "/etc/" + strings.Repeat("a", model.MaxParamLen-5)
	if err := model.ValidatePath(long); err != nil {
		t.Errorf("path of %d characters rejected: %v", len(long), err)
	}
	if err := model.ValidatePath(long + "a"); err == nil {
		t.Errorf("path of %d characters accepted", len(long)+1)
	}
}

func TestFactRequestIdentityAndUnknownPaths(t *testing.T) {
	cases := []struct {
		r       model.FactRequest
		id      string
		param   string
		unknown []string
	}{
		{model.FactRequest{Fact: model.FactUnit, Name: "cups-browsed.service"}, "unit:cups-browsed.service", "cups-browsed.service",
			[]string{"unit.cups-browsed.service.enabled", "unit.cups-browsed.service.active"}},
		{model.FactRequest{Fact: model.FactListeners}, "listeners", "", []string{"listeners"}},
		{model.FactRequest{Fact: model.FactSSHD}, "sshd", "", []string{"sshd"}},
		{model.FactRequest{Fact: model.FactNginx}, "nginx", "", []string{"nginx"}},
		{model.FactRequest{Fact: model.FactKV, Path: "/etc/cups/cups-browsed.conf", Format: model.KVSpace}, "kv:/etc/cups/cups-browsed.conf",
			"/etc/cups/cups-browsed.conf", []string{"kv./etc/cups/cups-browsed.conf"}},
		{model.FactRequest{Fact: model.FactFile, Path: "/etc/ssh/sshd_config"}, "file:/etc/ssh/sshd_config", "/etc/ssh/sshd_config",
			[]string{"file./etc/ssh/sshd_config"}},
		{model.FactRequest{Fact: model.FactSysctl, Key: "kernel.unprivileged_userns_clone"}, "sysctl:kernel.unprivileged_userns_clone",
			"kernel.unprivileged_userns_clone", []string{"sysctl.kernel.unprivileged_userns_clone"}},
		{model.FactRequest{Fact: model.FactProc, Name: "cups-browsed"}, "proc:cups-browsed", "cups-browsed", []string{"proc.cups-browsed"}},
		{model.FactRequest{Fact: model.FactProduct, Name: "nginx"}, "product:nginx", "nginx", []string{"product.nginx"}},
		{model.FactRequest{Fact: model.FactKernel}, "kernel", "", []string{"kernel"}},
		{model.FactRequest{Fact: model.FactHTTPD, Keys: model.Keys("a")}, "httpd", "", []string{"httpd"}},
		{model.FactRequest{Fact: model.FactPHP, Keys: model.Keys("a")}, "php", "", []string{"php"}},
		{model.FactRequest{Fact: model.FactKmod, Name: "overlay"}, "kmod:overlay", "overlay", []string{
			"kmod.overlay.loaded", "kmod.overlay.builtin", "kmod.overlay.available", "kmod.overlay.blocked", "kmod.overlay.blacklisted"}},
		{model.FactRequest{Fact: model.FactIni, Path: "/etc/x", Format: "samba", Keys: model.Keys("a/b")}, "ini:/etc/x", "/etc/x", []string{"ini./etc/x"}},
		{model.FactRequest{Fact: model.FactDirectives, Path: "/etc/x", Format: "redis", Keys: model.Keys("a")}, "directives:/etc/x", "/etc/x", []string{"directives./etc/x"}},
		{model.FactRequest{Fact: model.FactXMLConf, Path: "/etc/x"}, "xmlconf:/etc/x", "/etc/x", []string{"xmlconf./etc/x"}},
		{model.FactRequest{Fact: model.FactJSONConf, Path: "/etc/x"}, "jsonconf:/etc/x", "/etc/x", []string{"jsonconf./etc/x"}},
		{model.FactRequest{Fact: model.FactYAMLConf, Path: "/etc/x"}, "yamlconf:/etc/x", "/etc/x", []string{"yamlconf./etc/x"}},
		{model.FactRequest{Fact: model.FactInstances, Name: "sshd", Keys: model.Keys("macs")}, "instances:sshd", "sshd", []string{"instances.sshd"}},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if got := c.r.ID(); got != c.id {
			t.Errorf("%+v ID() = %q, want %q", c.r, got, c.id)
		}
		if got := c.r.Param(); got != c.param {
			t.Errorf("%+v Param() = %q, want %q", c.r, got, c.param)
		}
		got := c.r.UnknownPaths()
		if !reflect.DeepEqual(got, c.unknown) {
			t.Errorf("%+v UnknownPaths() = %v, want %v", c.r, got, c.unknown)
		}
		for _, p := range got {
			if !model.ValidUnknownPath(p) {
				t.Errorf("%+v produces a non-canonical unknown path %q", c.r, p)
			}
		}
		seen[c.r.Fact] = true
	}
	for _, f := range model.RequestableFacts() {
		if !seen[f] {
			t.Errorf("no identity case for requestable fact %q", f)
		}
	}
	if got := (model.FactRequest{Fact: "bogus"}).UnknownPaths(); got != nil {
		t.Errorf("unknown fact produced unknown paths %v", got)
	}
}

func TestParseUnknownPath(t *testing.T) {
	cases := map[string]model.UnknownRef{
		"os":                               {Fact: "os"},
		"pkg":                              {Fact: "pkg"},
		"listeners":                        {Fact: "listeners"},
		"sshd":                             {Fact: "sshd"},
		"nginx":                            {Fact: "nginx"},
		"nginx.version":                    {Fact: "nginx", Field: "version"},
		"nginx.modules":                    {Fact: "nginx", Field: "modules"},
		"unit.cups-browsed.service.active": {Fact: "unit", Param: "cups-browsed.service", Field: "active"},
		"unit.getty@tty1.service.enabled":  {Fact: "unit", Param: "getty@tty1.service", Field: "enabled"},
		"unit.a.enabled.enabled":           {Fact: "unit", Param: "a.enabled", Field: "enabled"},
		"kv./etc/cups/cups-browsed.conf":   {Fact: "kv", Param: "/etc/cups/cups-browsed.conf"},
		"file./etc/ssh/sshd_config":        {Fact: "file", Param: "/etc/ssh/sshd_config"},
		"sysctl.kernel.unprivileged_userns_clone": {Fact: "sysctl", Param: "kernel.unprivileged_userns_clone"},
		"proc.cups-browsed":                       {Fact: "proc", Param: "cups-browsed"},
		"product.nginx":                           {Fact: "product", Param: "nginx"},
		"kernel":                                  {Fact: "kernel"},
		"kernel.newer_installed":                  {Fact: "kernel", Field: "newer_installed"},
		"kmod.algif_aead.blocked":                 {Fact: "kmod", Param: "algif_aead", Field: "blocked"},
		"ini./etc/samba/smb.conf":                 {Fact: "ini", Param: "/etc/samba/smb.conf"},
		"ini./etc/samba/smb.conf#*/vfs objects":   {Fact: "ini", Param: "/etc/samba/smb.conf", Key: "*/vfs objects"},
		"yamlconf./etc/mongod.conf#net.tls.mode":  {Fact: "yamlconf", Param: "/etc/mongod.conf", Key: "net.tls.mode"},
		"instances.php-fpm":                       {Fact: "instances", Param: "php-fpm"},
		"instances.php-fpm.complete":              {Fact: "instances", Param: "php-fpm", Field: "complete"},
		"httpd":                                   {Fact: "httpd"},
		"httpd.modules":                           {Fact: "httpd", Field: "modules"},
		"httpd.directives.rewriterule":            {Fact: "httpd", Field: "directives", Key: "rewriterule"},
		"php":                                     {Fact: "php"},
	}
	for path, want := range cases {
		got, ok := model.ParseUnknownPath(path)
		if !ok || got != want {
			t.Errorf("ParseUnknownPath(%q) = %+v, %v; want %+v", path, got, ok, want)
		}
	}
	for _, path := range []string{"", "unit", "unit.x", "unit.x.masked", "kv.etc/x", "nginx.directives", "os.id", "bogus", "kernel.version", "kmod.x", "kmod.x.on", "ini./etc/x#", "ini", "httpd.directives", strings.Repeat("a", 300)} {
		if _, ok := model.ParseUnknownPath(path); ok {
			t.Errorf("ParseUnknownPath(%q) accepted a non-canonical path", path)
		}
	}
	// Builders and parser agree.
	for _, p := range []string{
		model.UnknownUnitEnabled("x.service"), model.UnknownUnitActive("x.service"), model.UnknownKV("/etc/x"),
		model.UnknownFile("/etc/x"), model.UnknownSysctl("a.b"), model.UnknownProc("x"), model.UnknownProduct("nginx"),
		model.UnknownOS, model.UnknownPkg, model.UnknownListeners, model.UnknownSSHD, model.UnknownNginx,
		model.UnknownNginxVersion, model.UnknownNginxModules, model.UnknownKernel, model.UnknownKernelRelease,
		model.UnknownKernelPackage, model.UnknownKernelNewer, model.UnknownKernelArgs, model.UnknownHTTPD,
		model.UnknownHTTPDVersion, model.UnknownHTTPDModules, model.UnknownPHP, model.UnknownKmod("x_y", "loaded"),
		model.UnknownConf("ini", "/etc/x"), model.UnknownConfKey("ini", "/etc/"+strings.Repeat("a", 195), "*/"+strings.Repeat("b", 98)),
		model.UnknownHTTPDDirective("rewriterule"),
	} {
		if _, ok := model.ParseUnknownPath(p); !ok {
			t.Errorf("helper produced %q, which does not parse", p)
		}
	}
}

func TestFactsUnknownHelpers(t *testing.T) {
	var f model.Facts
	if f.IsUnknown("listeners") || len(f.UnknownPaths()) != 0 {
		t.Fatal("empty facts report unknowns")
	}
	f.AddUnknown("sshd", "first reason")
	f.AddUnknown("listeners", "offline rootfs: no runtime state")
	f.AddUnknown("sshd", "second reason")
	if len(f.Unknown) != 2 {
		t.Fatalf("duplicate path added: %+v", f.Unknown)
	}
	if f.Unknown[0].Reason != "first reason" {
		t.Errorf("first reason not kept: %+v", f.Unknown[0])
	}
	if !f.IsUnknown("sshd") || !f.IsUnknown("listeners") || f.IsUnknown("nginx") {
		t.Errorf("IsUnknown wrong: %+v", f.Unknown)
	}
	if got := f.UnknownPaths(); !sort.StringsAreSorted(got) || !reflect.DeepEqual(got, []string{"listeners", "sshd"}) {
		t.Errorf("UnknownPaths() = %v", got)
	}

	if !model.UnknownCovers("nginx", "nginx.version") || !model.UnknownCovers("nginx", "nginx.modules") ||
		!model.UnknownCovers("sshd", "sshd") || !model.UnknownCovers("ini./etc/a", "ini./etc/a#b/c") ||
		!model.UnknownCovers("httpd", "httpd.directives.alias") || !model.UnknownCovers("kernel", "kernel.args") {
		t.Error("UnknownCovers misses a covered path")
	}
	if model.UnknownCovers("nginx.version", "nginx") || model.UnknownCovers("unit.a.enabled", "unit.a.active") ||
		model.UnknownCovers("kv./etc/a", "kv./etc/ab") || model.UnknownCovers("ini./etc/a", "ini./etc/ab#b/c") ||
		model.UnknownCovers("ini./etc/a#b/c", "ini./etc/a") {
		t.Error("UnknownCovers covers too much")
	}
}

func TestFactsGroupsDistinguishNilFromEmpty(t *testing.T) {
	var f model.Facts
	if got := f.Groups(); got != nil {
		t.Errorf("zero Facts has groups %v", got)
	}
	f.Listeners = []model.Listener{}
	f.KV = map[string]map[string][]string{}
	if got, want := f.Groups(), []string{model.FactListeners, model.FactKV}; !reflect.DeepEqual(got, want) {
		t.Errorf("Groups() = %v, want %v", got, want)
	}
	// "Collected and empty" must survive encoding. "Not collected" must not appear.
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"listeners":[],"kv":{}}` {
		t.Errorf("encoding = %s", out)
	}
	var back model.Facts
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if back.Listeners == nil || back.KV == nil || back.Unit != nil || back.Pkg != nil || back.Nginx != nil {
		t.Errorf("nil and empty groups not preserved: %+v", back)
	}
}

func TestFactsNormalize(t *testing.T) {
	f := model.Facts{
		KV:    map[string]map[string][]string{"/etc/x.conf": {"flag": nil, "list": {"a"}}},
		Nginx: &model.NginxFact{Directives: []model.NginxDirective{{Name: "ssl_prefer_server_ciphers", Context: "http"}}},
	}
	raw, _ := json.Marshal(f)
	if err := schema.Validate(schema.FactsID, raw); err == nil {
		t.Fatal("facts with null token lists should not validate before Normalize")
	}
	f.Normalize()
	raw, _ = json.Marshal(f)
	if err := schema.Validate(schema.FactsID, raw); err != nil {
		t.Errorf("after Normalize: %v", err)
	}
	if f.Listeners != nil || f.Nginx.Modules != nil {
		t.Error("Normalize must leave uncollected groups nil")
	}
}

func TestUnitFactPartialKnowledge(t *testing.T) {
	// Offline rootfs: enabled is known from symlinks, active is unknown.
	f := model.Facts{Unit: map[string]model.UnitFact{"nginx.service": {Enabled: model.Bool(false)}}}
	f.AddUnknown(model.UnknownUnitActive("nginx.service"), "offline rootfs: no runtime state")
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"unit":{"nginx.service":{"enabled":false}},"unknown":[{"path":"unit.nginx.service.active","reason":"offline rootfs: no runtime state"}]}`
	if string(raw) != want {
		t.Errorf("got  %s\nwant %s", raw, want)
	}
	if err := schema.Validate(schema.FactsID, raw); err != nil {
		t.Error(err)
	}
}

func TestPkgFactSourceHelpers(t *testing.T) {
	p := model.PkgFact{Version: "1:2.3-1+b1"}
	if p.EffectiveSource("libfoo1") != "libfoo1" || p.EffectiveSourceVersion() != "1:2.3-1+b1" {
		t.Errorf("fallbacks wrong: %q %q", p.EffectiveSource("libfoo1"), p.EffectiveSourceVersion())
	}
	p.Source, p.SourceVersion = "foo", "2.3-1"
	if p.EffectiveSource("libfoo1") != "foo" || p.EffectiveSourceVersion() != "2.3-1" {
		t.Errorf("explicit values not used: %q %q", p.EffectiveSource("libfoo1"), p.EffectiveSourceVersion())
	}
}

func TestReleaseMatches(t *testing.T) {
	cases := []struct {
		row, versionID string
		want           bool
	}{
		{"12", "12", true},       // Debian
		{"9", "9.4", true},       // RHEL, Rocky, Alma: major version
		{"9", "9", true},         // CentOS Stream
		{"22.04", "22.04", true}, // Ubuntu: exact
		{"3.19", "3.19.1", true}, // Alpine: major.minor
		{"3.19", "3.19", true},
		{"1", "12", false}, // prefix without a dot boundary
		{"12", "1", false},
		{"3.1", "3.19.1", false},
		{"22.04", "22.10", false},
		{"9", "10.0", false},
		{"12", "", false}, // rolling release without VERSION_ID
		{"", "12", false}, // product rows have no release
		{"", "", false},
	}
	for _, c := range cases {
		if got := model.ReleaseMatches(c.row, c.versionID); got != c.want {
			t.Errorf("ReleaseMatches(%q, %q) = %v, want %v", c.row, c.versionID, got, c.want)
		}
	}
}

func TestKeyList(t *testing.T) {
	var r model.FactRequest
	doc := `{"fact":"ini","path":"/etc/samba/smb.conf","format":"samba","keys":["*/vfs objects","global/server role"]}`
	if err := model.DecodeStrict([]byte(doc), &r); err != nil {
		t.Fatal(err)
	}
	if got := r.Keys.List(); !reflect.DeepEqual(got, []string{"*/vfs objects", "global/server role"}) {
		t.Errorf("keys = %q", got)
	}
	if out, _ := json.Marshal(r); string(out) != doc {
		t.Errorf("round trip: %s", out)
	}
	for _, bad := range []string{`[]`, `null`, `[""]`, `["a\nb"]`, `"a"`, `[1]`} {
		var k model.KeyList
		if err := k.UnmarshalJSON([]byte(bad)); err == nil {
			t.Errorf("%s was accepted as a key list", bad)
		}
	}
	if got := model.Keys("a", "b").Merge(model.Keys("b", "c")).List(); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("Merge = %q", got)
	}
	if model.Keys("ab").Has("a") || !model.Keys("a", "b").Has("b") || model.KeyList("").Has("") {
		t.Error("Has is wrong")
	}
}
