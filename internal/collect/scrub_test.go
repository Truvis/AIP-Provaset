package collect

import (
	"encoding/json"
	"regexp"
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
		{"rewriterule", "^/(.*) /new?token=$1$ab$cd [L]", "^/(.*) /new?token=<redacted> [L]"}, // the hash of a password
	} {
		got := scrub(c.key, model.Setting{Value: c.value, Args: strings.Fields(c.value)})
		if got.Value != c.want {
			t.Errorf("%s: %q became %q, want %q", c.key, c.value, got.Value, c.want)
		}
	}
	got := scrub("auth_param", model.Setting{Args: []string{"program", "/x", "-w", "secret", "-h", "ldap"}})
	if strings.Join(got.Args, " ") != "program /x -w <redacted> -h ldap" {
		t.Errorf("args %q", got.Args)
	}
}
