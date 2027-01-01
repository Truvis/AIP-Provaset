package collect

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// The places where programs take a secret outside of a setting that is named
// after it. The marker stands for the secret and has to be gone from the
// facts, wherever it stood.
func TestSecretsInsideValues(t *testing.T) {
	const mark = "LEAK-MARK"
	files := map[string]string{
		"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n",
		"etc/postfix/main.cf": "smtp_sasl_password_maps = static:u:" + mark + "\n" +
			"lmtp_sasl_password_maps = inline:{ {[mail.example]:587 = u:" + mark + "}, {b = c:" + mark + "} }\n",
		"etc/postfix/master.cf": "smtp inet n - y - - smtpd\n  -o smtp_sasl_password_maps=static:u:" + mark + "\n",
		"etc/squid/squid.conf": "cache_peer parent.example parent 3128 0 no-query login=user:" + mark + "\n" +
			"cachemgr_passwd " + mark + " all\n" +
			"auth_param basic program /usr/lib/squid/basic_ldap_auth -D cn=x -w " + mark + " -h ldap\n" +
			"external_acl_type t %LOGIN /usr/lib/squid/ext_ldap_group_acl -w" + mark + "\n",
		"etc/grafana/grafana.ini": "[database]\nurl = mysql://grafana:" + mark + "@db:3306/grafana\n" +
			"[remote_cache]\nconnstr = addr=127.0.0.1:6379,password=" + mark + ",db=0\n",
		"etc/systemd/system/grafana-server.service": "[Service]\nExecStart=/usr/sbin/grafana server --config=/etc/grafana/grafana.ini\n",
		"etc/samba/smb.conf":                        "[global]\nusername map script = /bin/sh -c \"auth --password=" + mark + "\"\nadd user script = /bin/add --token " + mark + " %u\n",
		"etc/redis/redis.conf":                      "user alice on >" + mark + " ~* +@all\nmasterauth " + mark + "\nrename-command CONFIG " + mark + "\n",
		"etc/apache2/apache2.conf": "SetEnv DB_PASSWORD " + mark + "\nRequestHeader set Authorization \"Basic " + mark + "\"\n" +
			"ProxyPass \"/a\" \"http://b.example/a\" secret=" + mark + "\nRewriteRule \"^/x\" \"http://b.example/?token=" + mark + "\" [P]\n",
		"usr/sbin/php-fpm8.2":             "a program",
		"etc/php/8.2/fpm/php-fpm.conf":    "[global]\ninclude=/etc/php/8.2/fpm/pool.d/*.conf\n",
		"etc/php/8.2/fpm/php.ini":         "mysqli.default_pw = \"" + mark + "\"\n",
		"etc/php/8.2/fpm/pool.d/www.conf": "[www]\nlisten = /run/x\npm = static\nphp_admin_value[session.save_path] = \"tcp://10.0.0.1:6379?auth[user]=u&auth[pass]=" + mark + "\"\n",
		"etc/docker/daemon.json":          `{"proxies":{"http-proxy":"http://u:` + mark + `@p:1"},"log-opts":{"splunk-token":"` + mark + `"}}`,
		"etc/mongod.conf":                 "security:\n  ldap:\n    bind:\n      queryPassword: " + mark + "\n",
	}
	planted := 0
	for _, text := range files {
		planted += strings.Count(text, mark)
	}
	reqs := []model.FactRequest{
		{Fact: model.FactDirectives, Path: "/etc/postfix/main.cf", Format: "postfix", Keys: model.Keys("smtp_sasl_password_maps", "lmtp_sasl_password_maps")},
		{Fact: model.FactDirectives, Path: "/etc/squid/squid.conf", Format: "squid", Keys: model.Keys("cache_peer", "cachemgr_passwd", "auth_param", "external_acl_type")},
		{Fact: model.FactIni, Path: "/etc/grafana/grafana.ini", Format: "grafana", Keys: model.Keys("database/url", "remote_cache/connstr")},
		{Fact: model.FactIni, Path: "/etc/samba/smb.conf", Format: "samba", Keys: model.Keys("global/username map script", "global/add user script")},
		{Fact: model.FactDirectives, Path: "/etc/redis/redis.conf", Format: "redis", Keys: model.Keys("user", "masterauth", "rename-command")},
		{Fact: model.FactHTTPD, Keys: model.Keys("setenv", "requestheader", "proxypass", "rewriterule")},
		{Fact: model.FactPHP, Keys: model.Keys("session.save_path", "mysqli.default_pw")},
		{Fact: model.FactJSONConf, Path: "/etc/docker/daemon.json", Format: "docker", Keys: model.Keys("proxies.http-proxy", "log-opts.splunk-token")},
		{Fact: model.FactYAMLConf, Path: "/etc/mongod.conf", Format: "mongod", Keys: model.Keys("security.ldap.bind.queryPassword")},
	}
	facts := collectOK(t, openTree(t, writeTree(t, files)), reqs...)
	out, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(out), mark); i >= 0 {
		t.Errorf("a secret is in the facts: %s", out[max(0, i-120):min(len(out), i+40)])
	}
	// Nothing is proven by a fact that could not be read.
	for _, u := range facts.Unknown {
		if !regexp.MustCompile(`^(pkg|httpd\.version|httpd\.modules)$`).MatchString(u.Path) {
			t.Errorf("%s is unknown: %s", u.Path, u.Reason)
		}
	}
	if got := strings.Count(string(out), "redacted"); got < planted-3 {
		t.Errorf("%d secrets were planted and %d settings say that something was removed: %s", planted, got, out)
	}
}

// Settings with an ordinary name that carry a credential. Each line leaked the
// marker once.
func TestSecretsOfOrdinarySettings(t *testing.T) {
	const mark = "LEAK-MARK"
	const magick = "/etc/ImageMagick-6/policy.xml"
	for _, c := range []struct {
		name  string
		files map[string]string
		req   model.FactRequest
		want  string // settingText of the first key
	}{
		{"the shared secret of ImageMagick", map[string]string{magick: `<policymap><policy domain="resource" name="memory" value="256MiB"/><policy domain="cache" name="Shared-Secret" value="` + mark + `"/></policymap>`},
			confReq(model.FactXMLConf, magick, model.XMLImageMagick, "policy@value"), "256MiB@policymap/policy | <secret>@policymap/policy"},
		{"Redis sentinel", map[string]string{redisConf: "sentinel monitor m 127.0.0.1 6379 2\nsentinel auth-pass m " + mark + "\nsentinel sentinel-pass " + mark + "\n"},
			confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "sentinel"), "monitor m 127.0.0.1 6379 2 | auth-pass m <redacted> | sentinel-pass <redacted>"},
		{"a module of Redis", map[string]string{redisConf: "loadmodule /x.so AUTH " + mark + "\n"}, confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "loadmodule"), "/x.so <redacted> <redacted>"},
		{"a header of Squid", map[string]string{"/etc/squid/squid.conf": "request_header_add Authorization \"Basic " + mark + "\" all\nrequest_header_add X-Custom \"Bearer " + mark + "\" all\nrequest_header_add X-Site main all\n"},
			confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, "request_header_add"), `Authorization <redacted> <redacted> <redacted> | X-Custom "Bearer <redacted>" all | X-Site main all`},
		{"a header that Squid replaces", map[string]string{"/etc/squid/squid.conf": "header_replace X-Api-Key " + mark + "\n"}, confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, "request_header_replace"), "X-Api-Key <redacted>"},
		{"SNMP and Squid", map[string]string{"/etc/squid/squid.conf": "acl a snmp_community " + mark + "\nacl b src 10.0.0.0/8\n"}, confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, "acl"), "a snmp_community <redacted> | b src 10.0.0.0/8"},
		{"a helper of Squid", map[string]string{"/etc/squid/squid.conf": "url_rewrite_program /usr/bin/rw -c /etc/rw.conf -w " + mark + "\n"}, confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, "url_rewrite_program"), "/usr/bin/rw -c /etc/rw.conf -w <redacted>"},
		{"the address of a database without ://", map[string]string{"/etc/grafana/grafana.ini": "[session]\nprovider_config = graf:" + mark + "@tcp(127.0.0.1:3306)/grafana\n"},
			confReq(model.FactIni, "/etc/grafana/grafana.ini", model.IniGrafana, "session/provider_config"), "<redacted>@tcp(127.0.0.1:3306)/grafana@session"},
		{"JSON in Airflow", map[string]string{"/etc/airflow/airflow.cfg": "[secrets]\nbackend_kwargs = {\"url\": \"http://v:8200\", \"token\": \"" + mark + "\", 'password': '" + mark + "'}\n"},
			confReq(model.FactIni, "/etc/airflow/airflow.cfg", model.IniAirflow, "secrets/backend_kwargs"), `{"url": "http://v:8200", "token": "<redacted>", 'password': "<redacted>"}@secrets`},
		{"a header that Apache compares", debianHTTPD(`RewriteCond %{HTTP:X-Api-Key} "!=`+mark+`"`+"\nRewriteCond %{REQUEST_URI} ^/a\n", nil), httpdReq("rewritecond"), "%{HTTP:X-Api-Key} <redacted> | %{REQUEST_URI} ^/a"},
		{"an expression of Apache", debianHTTPD(`<If "%{HTTP:X-Token} == '`+mark+`'">`+"\n</If>\n<If \"req('X-Api-Key') =~ /"+mark+"/\">\n</If>\n<If \"%{HTTP_HOST} == 'a'\">\n</If>\n", nil), httpdReq("if"),
			"%{HTTP:X-Token} == <redacted> | req(<redacted>) =~ <redacted> | %{HTTP_HOST} == 'a'"},
		{"a header of Apache with a plain name", debianHTTPD("RequestHeader set X-Custom \"Bearer "+mark+"\"\n", nil), httpdReq("requestheader"), "set X-Custom Bearer <redacted>"},
		{"a user that Apache makes up", debianHTTPD("AuthBasicFake admin "+mark+"\n", nil), httpdReq("authbasicfake"), "admin <redacted>"},
		{"a program of Apache", debianHTTPD("SSLPassPhraseDialog \"exec:/bin/p "+mark+"\"\n", nil), httpdReq("sslpassphrasedialog"), "exec:/bin/p <redacted>"},
		{"a log program of Apache", debianHTTPD("CustomLog \"|/bin/log -k "+mark+"\" combined\n", nil), httpdReq("customlog"), "|/bin/log <redacted> combined"},
		{"a variable of Apache", debianHTTPD("Define DB_PASSWORD "+mark+"\nDefine PLAIN x\nDefine AGAIN ${DB_PASSWORD}\nSetEnv PGOPTIONS ${DB_PASSWORD}\nSetEnv B ${PLAIN}\nSetEnv C ${AGAIN}\n", nil), httpdReq("setenv"), "PGOPTIONS <redacted> | B x | C <redacted>"},
		{"a table in Postfix", map[string]string{"/etc/postfix/master.cf": "smtp inet n - y - - smtpd\n", "/etc/postfix/main.cf": "virtual_mailbox_maps = inline:{ a=" + mark + " }\n"},
			confReq(model.FactDirectives, "/etc/postfix/main.cf", model.DirectivesPostfix, "virtual_mailbox_maps"), "inline:<redacted>"},
		{"a parameter of Postfix", map[string]string{"/etc/postfix/master.cf": "smtp inet n - y - - smtpd\n", "/etc/postfix/main.cf": "bind_password = " + mark + "\nplain = b\nmydestination = a, $bind_password, $plain\n"},
			confReq(model.FactDirectives, "/etc/postfix/main.cf", model.DirectivesPostfix, "mydestination"), "a, <redacted>, b"},
		{"a label of Docker", map[string]string{daemonJSON: `{"labels": ["api.key=` + mark + `", "site=a"]}`}, confReq(model.FactJSONConf, daemonJSON, model.JSONDocker, "labels"), "api.key=<redacted>,site=a"},
		{"user information of ActiveMQ", map[string]string{"/opt/activemq/conf/activemq.xml": `<beans><bean id="a"><property name="userInfo" value="` + mark + `"/></bean></beans>`},
			confReq(model.FactXMLConf, "/opt/activemq/conf/activemq.xml", model.XMLActiveMQ, "property:userInfo"), "<secret>@beans/bean"},
		{"commands of Samba", map[string]string{"/etc/samba/smb.conf": "[global]\nadd user script = /usr/sbin/add -p " + mark + " -u joe:" + mark + " --user joe:" + mark + " -m %u\n"},
			confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, "global/add user script"), "/usr/sbin/add -p <redacted> -u <redacted> --user <redacted> -m %u@global"},
		{"the mail program of PHP", map[string]string{"/usr/bin/php8.2": "", "/etc/php/8.2/cli/php.ini": "sendmail_path = \"/usr/sbin/ssmtp -t -au -ap" + mark + "\"\n"}, phpReq("sendmail_path"), "/usr/sbin/ssmtp -t -au -ap<redacted>"},
	} {
		files := c.files
		if _, ok := files["/var/lib/dpkg/status"]; !ok {
			files = baseSystem(files)
		}
		facts := collectOK(t, openTree(t, writeTree(t, files)), c.req)
		out, err := json.Marshal(facts)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), mark) {
			t.Errorf("%s: a secret is in the facts: %s", c.name, out)
		}
		key, got := c.req.Keys.List()[0], ""
		switch {
		case facts.HTTPD != nil:
			got = settingText(facts.HTTPD.Directives[key])
		case facts.PHP != nil:
			got = settingText(facts.PHP.SAPIs[0].Settings[key])
		default:
			got = settingText(facts.ConfByFact(c.req.Fact)[c.req.Path][key])
		}
		if got != c.want {
			t.Errorf("%s:\ngot  %s\nwant %s\n%v", c.name, got, c.want, facts.Unknown)
		}
	}
}

func TestScrubKeepsTheRest(t *testing.T) {
	for _, c := range []struct{ key, value, want string }{
		{"remote_cache/connstr", "addr=127.0.0.1:6379,password=x,db=0", "addr=127.0.0.1:6379,password=<redacted>,db=0"},
		{"dbdparams", `host=db user=u password="a b" dbname=x`, "host=db user=u password=<redacted> dbname=x"},
		{"session.save_path", "tcp://10.0.0.1:6379?weight=1&auth=x&database=2", "tcp://10.0.0.1:6379?weight=1&auth=<redacted>&database=2"},
		{"global/username map script", `/bin/x --password y %u`, "/bin/x --password <redacted> %u"},
		{"global/username map script", `/bin/x --no-password --user y`, "/bin/x --no-password --user y"},
		{"auth_param", "basic program /x -b dc=a -w y -h ldap", "basic program /x -b dc=a -w <redacted> -h ldap"},
		{"acl", "x time -w 5", "x time -w 5"}, // only the helper programs have that option
		{"cache_peer", "p parent 3128 0 login=PASSTHRU no-query", "p parent 3128 0 login=PASSTHRU no-query"},
		{"smtp_sasl_password_maps", "hash:/etc/postfix/sasl_passwd", "hash:/etc/postfix/sasl_passwd"},
		{"smtp_sasl_password_maps", "static:u:p, hash:/etc/postfix/sasl", "static:<redacted> hash:/etc/postfix/sasl"},
		{"smtpd_relay_restrictions", "check_client_access static:reject", "check_client_access static:reject"},
		{"password_encryption", "scram-sha-256", "scram-sha-256"},
		{"rewriterule", "^/reset-password=(.*) /new/$1 [L]", "^/reset-password=(.*) /new/$1 [L]"},
		{"rewriterule", "^/(.*) /new?token=$1&t2=%{QUERY_STRING} [L]", "^/(.*) /new?token=$1&t2=%{QUERY_STRING} [L]"},
		{"rewritecond", "%{HTTP_HOST} ^a@b", "%{HTTP_HOST} ^a@b"},
		{"proxypass", "/b balancer://c stickysession=JSESSIONID", "/b balancer://c stickysession=JSESSIONID"},
		{"mynetworks", "127.0.0.0/8 [::1]/128", "127.0.0.0/8 [::1]/128"},
		{"relayhost", "[mail.example.com]:587", "[mail.example.com]:587"},
		{"auth_param", "basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd", "basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd"},
		{"sendmail_path", "/usr/sbin/sendmail -t -i", "/usr/sbin/sendmail -t -i"},
		{"global/panic action", "/usr/share/samba/panic-action %d", "/usr/share/samba/panic-action %d"},
		{"global/passwd program", "/usr/bin/passwd %u", "/usr/bin/passwd %u"},
		{"labels", "site=a,key=b", "site=a,key=b"},
		{"session/provider_config", "graf:a/b@c@tcp(db:3306)/grafana", "<redacted>@tcp(db:3306)/grafana"},
		{"rewriterule", "^/(.*) /new?token=$1$ab$cd [L]", "^/(.*) /new?token=<redacted> [L]"}, // the hash of a password
	} {
		got := scrub(c.key, model.Setting{Value: c.value, Args: strings.Fields(c.value)})
		if got.Value != c.want {
			t.Errorf("%s: %q became %q, want %q", c.key, c.value, got.Value, c.want)
		}
	}
	// Parts stay as they are when nothing is removed, also empty ones and those
	// with a space: rename-command EVAL "" switches the command off.
	for key, args := range map[string][]string{"rename-command": {"EVAL", ""}, "global/preexec": {"/bin/x", "a b"}, "logformat": {"x", "", "y z"}} {
		if got := scrub(key, model.Setting{Value: strings.Join(args, " "), Args: args}); !slices.Equal(got.Args, args) {
			t.Errorf("%s: parts %q became %q", key, args, got.Args)
		}
	}
	got := scrub("auth_param", model.Setting{Args: []string{"program", "/x", "-w", "secret", "-h", "ldap"}})
	if strings.Join(got.Args, " ") != "program /x -w <redacted> -h ldap" {
		t.Errorf("args %q", got.Args)
	}
}

// The quick look in front of the slow expression never keeps a secret from it.
func TestMayHoldPair(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	parts := []string{"pass", "PASSWD", "Password", "passphrase", "pwd", "se", "cret", "token", "Credentials", "api", "key", "_", "-", ".", "=", "=", "=", "x", "1", " ", "\n", ",", "\"", "'", "\u017f", "\u212a", "ey", "pa", "\xff", "aaaaaaaaaaaaaaaaaaaa"}
	matched, refused := 0, 0
	for range 200000 {
		var b strings.Builder
		for range 1 + r.IntN(9) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		s := b.String()
		switch match, may := secretPairRE.MatchString(s), mayHoldPair(s); {
		case match && !may:
			t.Fatalf("%q", s)
		case match:
			matched++
		case !may:
			refused++
		}
	}
	if matched < 10000 || refused < 10000 {
		t.Errorf("the test does not ask enough: %d matched, %d refused", matched, refused)
	}
	for _, end := range secretEndings {
		if !mayHoldPair("a b_"+end+"=x") || !mayHoldPair(strings.ToUpper(end)+"=x") || mayHoldPair(end+"x=y") || mayHoldPair(end) {
			t.Errorf("%s", end)
		}
	}
}

// What sshd and the files of keys and values hold, and who built a package.
func TestSecretsInFilesOfKeysAndInSSH(t *testing.T) {
	const mark = "LEAK-MARK"
	tr := openTree(t, writeTree(t, map[string]string{
		"etc/os-release":      "ID=debian\nVERSION_ID=\"13\"\n",
		"var/lib/dpkg/status": "Package: tool\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1-1\nOrigin: https://u:" + mark + "@repo.example/debian\nDescription: x\n\n",
		"etc/ssh/sshd_config": "SetEnv API_KEY=" + mark + " PLAIN=\"" + mark + " x\"\nAuthorizedKeysCommand /usr/bin/ak --token " + mark + " -p " + mark + " %u\nCiphers aes256-gcm@openssh.com\n" +
			"Match User deploy\nForceCommand /usr/bin/deploy --password " + mark + " https://u:" + mark + "@h/\n",
		"etc/app.conf":      "dsn = user:" + mark + "@tcp(db:3306)/x\nauthz = Bearer " + mark + "\nargs = --token " + mark + "\npass_phrase = " + mark + "\nurl = https://" + mark + "@h.example/a\nplain = a:b, c\n",
		"etc/apt/auth.conf": "machine repo.example login u password " + mark + "\n",
	}))
	facts := collectOK(t, tr, model.FactRequest{Fact: model.FactSSHD}, model.FactRequest{Fact: model.FactInstances, Name: "sshd", Keys: model.Keys("setenv", "forcecommand")},
		model.FactRequest{Fact: model.FactKV, Path: "/etc/app.conf", Format: model.KVEquals}, model.FactRequest{Fact: model.FactKV, Path: "/etc/apt/auth.conf", Format: model.KVSpace},
		model.FactRequest{Fact: model.FactKV, Path: "/etc/ssh/sshd_config", Format: model.KVSpace},
		model.FactRequest{Fact: model.FactHTTPD, Keys: model.Keys("dbdparams")})
	out, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(out), mark); i >= 0 {
		t.Errorf("a secret is in the facts: %s", out[max(0, i-160):min(len(out), i+40)])
	}
	if facts.SSHD["setenv"] != "API_KEY="+Redacted+" PLAIN="+Redacted || facts.SSHD["authorizedkeyscommand"] != "/usr/bin/ak --token "+Redacted+" -p "+Redacted+" %u" || facts.SSHD["ciphers"] != "aes256-gcm@openssh.com" {
		t.Errorf("sshd %q", facts.SSHD)
	}
	app := facts.KV["/etc/app.conf"]
	if !slices.Equal(app["plain"], []string{"a:b", "c"}) || !slices.Equal(app["url"], []string{"https://h.example/a"}) || !slices.Equal(app["dsn"], []string{Redacted + "@tcp(db:3306)/x"}) {
		t.Errorf("kv %q", app)
	}
	if facts.Pkg["tool"].Vendor != "https://repo.example/debian" {
		t.Errorf("vendor %q", facts.Pkg["tool"].Vendor)
	}
	if got := redactHTTPD("dbdparams", []string{"db,app," + mark + ",x"}); !slices.Equal(got, []string{Redacted}) {
		t.Errorf("dbdparams %q", got)
	}
}
