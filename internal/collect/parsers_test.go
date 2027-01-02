package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestParseKV(t *testing.T) {
	cases := []struct {
		name   string
		format string
		in     string
		want   map[string][]string
	}{
		{"space basics", model.KVSpace,
			"# comment\n\nKey value\n  Indented  a   b\t c \nUPPER X\n",
			map[string][]string{"key": {"value"}, "indented": {"a", "b", "c"}, "upper": {"X"}}},
		{"space last assignment wins", model.KVSpace,
			"Port 22\nPort 2222\n",
			map[string][]string{"port": {"2222"}}},
		{"space key without value", model.KVSpace,
			"Flag\n",
			map[string][]string{"flag": {}}},
		{"space with equals sign", model.KVSpace,
			"MaxAuthTries=4\nBanner = /etc/issue\n",
			map[string][]string{"maxauthtries": {"4"}, "banner": {"/etc/issue"}}},
		{"commas and quotes split tokens", model.KVSpace,
			"Protocols \"dnssd, cups\"\nCiphers a,b ,c\nOne 'x'\n",
			map[string][]string{"protocols": {"dnssd", "cups"}, "ciphers": {"a", "b", "c"}, "one": {"x"}}},
		{"trailing comment", model.KVSpace,
			"Key value # why\nUrl http://example.com/#anchor\n",
			map[string][]string{"key": {"value"}, "url": {"http://example.com/#anchor"}}},
		{"semicolon comment and CRLF", model.KVEquals,
			"; ini comment\r\nkey = value\r\n",
			map[string][]string{"key": {"value"}}},
		{"equals basics", model.KVEquals,
			"a=1\nb = 2 3\n  c\t=\t\"x y\"\nexport D='z'\n[section]\nE=\n",
			map[string][]string{"a": {"1"}, "b": {"2", "3"}, "c": {"x", "y"}, "d": {"z"}, "e": {}, "section.e": {}}},
		{"equals sections: a key of one section", model.KVEquals,
			"top = 1\n[ Auth ]\nMode = a\nMode = b\n[remote \"origin\"]\nurl = x\n",
			map[string][]string{"top": {"1"}, "mode": {"b"}, "auth.mode": {"b"}, "url": {"x"}, "remote origin.url": {"x"}}},
		{"equals sections: a key of two sections has no single value", model.KVEquals,
			"[auth.anonymous]\nenabled = true\n[metrics]\nenabled = false\nenabled = true\n[auth.anonymous]\norg = x\n",
			map[string][]string{"enabled": {model.KVAmbiguous}, "auth.anonymous.enabled": {"true"}, "metrics.enabled": {"true"},
				"org": {"x"}, "auth.anonymous.org": {"x"}}},
		{"equals sections: before the first section and in one", model.KVEquals,
			"port = 1\n[server]\nport = 2\n",
			map[string][]string{"port": {model.KVAmbiguous}, "server.port": {"2"}}},
		{"space has no sections", model.KVSpace, "[a] b\n", map[string][]string{"[a]": {"b"}}},
		{"equals value with equals", model.KVEquals,
			"opts = a=b c=d\n",
			map[string][]string{"opts": {"a=b", "c=d"}}},
		{"equals bare flag and foreign lines", model.KVEquals,
			"skip-networking\n!includedir /etc/mysql/conf.d/\nif [ -f /x ]; then\n",
			map[string][]string{"skip-networking": {}}},
		{"equals key case", model.KVEquals,
			"GRUB_CMDLINE_LINUX=\"quiet splash\"\n",
			map[string][]string{"grub_cmdline_linux": {"quiet", "splash"}}},
		{"empty file", model.KVSpace, "", map[string][]string{}},
		{"only comments", model.KVEquals, "# a\n; b\n\n", map[string][]string{}},
		{"secrets are redacted by key", model.KVEquals,
			"password = hunter2\nDB_PASSWORD=\"hunter2\"\napi_key = abc\nPermitEmptyPasswords = no\nPasswordAuthentication = yes\nserver_tokens = off\nrequirepass=\n",
			map[string][]string{"password": {Redacted}, "db_password": {Redacted}, "api_key": {Redacted},
				"permitemptypasswords": {"no"}, "passwordauthentication": {"yes"}, "server_tokens": {"off"}, "requirepass": {}}},
		{"a switch is not a secret whatever its key", model.KVEquals,
			"auth = off\nsmtp_auth = user:hunter2\ndb_auth = MD5\nDB_PASS=hunter2\nAWS_SECRET_ACCESS_KEY=hunter2\n",
			map[string][]string{"auth": {"off"}, "smtp_auth": {Redacted}, "db_auth": {"MD5"}, "db_pass": {Redacted}, "aws_secret_access_key": {Redacted}}},
		{"url passwords are redacted", model.KVSpace,
			"Upstream postgres://app:hunter2@db.example.com/app\n",
			map[string][]string{"upstream": {"postgres://db.example.com/app"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseKV([]byte(c.in), c.format)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v\nwant %v", got, c.want)
			}
			if strings.Contains(strings.Join(flatten(got), " "), "hunter2") {
				t.Error("a secret survived")
			}
		})
	}

	bad := map[string]string{
		"NUL byte":       "Key \x00\n",
		"not UTF-8":      "Key \xff\xfe\n",
		"long key":       strings.Repeat("k", maxKVKeyLen+1) + " v\n",
		"long token":     "Key " + strings.Repeat("v", maxKVTokenLen+1) + "\n",
		"too many token": "Key " + strings.Repeat("v ", maxKVTokens+1) + "\n",
	}
	for name, in := range bad {
		if got, err := parseKV([]byte(in), model.KVSpace); err == nil {
			t.Errorf("%s: parsed to %v", name, got)
		}
	}
	var many strings.Builder
	for i := 0; i <= maxKVKeys; i++ {
		fmt.Fprintf(&many, "key%d v\n", i)
	}
	if got, err := parseKV([]byte(many.String()), model.KVSpace); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%d keys parsed, err %v", len(got), err)
	}
	if _, err := parseKV([]byte("Key v\n"), "yaml"); err == nil {
		t.Error("unknown format accepted")
	}
}

func flatten(m map[string][]string) []string {
	var out []string
	for k, v := range m {
		out = append(out, k)
		out = append(out, v...)
	}
	return out
}

func TestSecretKey(t *testing.T) {
	secret := []string{"password", "db_password", "rootpw", "bindpw", "requirepass", "masterauth", "client_secret",
		"auth_token", "db_pass", "secret_key", "aws_secret_access_key", "secret_key_base", "smtp_auth", "mail.pwd", "apikey", "api_key", "api-key", "privatekey", "private_key", "presharedkey", "passphrase", "aws_credentials"}
	plain := []string{"permitemptypasswords", "passwordauthentication", "password_min_length", "server_tokens", "servertokens",
		"proxy_pass", "bypass", "tokenizer", "secrets_dir", "pass_max_days", "hostkey", "port",
		"password_encryption", "fastcgi_pass", "key", "keyfile", "authorizedkeysfile", "auth_type", "monkey", "ssl_key_file"}
	for _, k := range secret {
		if !model.SecretKey(k) {
			t.Errorf("%s is not treated as a secret", k)
		}
	}
	for _, k := range plain {
		if model.SecretKey(k) {
			t.Errorf("%s is treated as a secret", k)
		}
	}
}

func TestRedactNginxArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"proxy_set_header", []string{"Host", "$host"}, []string{"Host", "$host"}},
		{"proxy_set_header", []string{"Authorization", "Basic abc"}, []string{"Authorization", Redacted}},
		{"proxy_set_header", []string{"X-Api-Key", "abc"}, []string{"X-Api-Key", Redacted}},
		{"add_header", []string{"Set-Cookie", "session=abc", "always"}, []string{"Set-Cookie", Redacted, Redacted}},
		{"fastcgi_param", []string{"DB_PASSWORD", "abc"}, []string{"DB_PASSWORD", Redacted}},
		{"fastcgi_param", []string{"SCRIPT_FILENAME", "$document_root$fastcgi_script_name"}, []string{"SCRIPT_FILENAME", "$document_root$fastcgi_script_name"}},
		{"proxy_set_header", []string{"X-Api-Auth", "Basic dXNl"}, []string{"X-Api-Auth", Redacted}},
		{"fastcgi_param", []string{"DB_PASS", "abc"}, []string{"DB_PASS", Redacted}},
		{"env", []string{"DB_PASS=abc"}, []string{"DB_PASS=" + Redacted}},
		{"env", []string{"TZ=UTC"}, []string{"TZ=UTC"}},
		{"env", []string{"DB_PASS"}, []string{"DB_PASS"}},
		{"set", []string{"$secret_token", "abc"}, []string{"$secret_token", Redacted}},
		{"set", []string{"$upstream", "backend"}, []string{"$upstream", "backend"}},
		{"secure_link_secret", []string{"abc"}, []string{Redacted}},
		{"secure_link_md5", []string{"$uri abc"}, []string{Redacted}},
		{"proxy_pass", []string{"http://user:abc@backend.example.com/"}, []string{"http://backend.example.com/"}},
		{"proxy_pass", []string{"http://abc@backend.example.com/"}, []string{"http://backend.example.com/"}},
		{"auth_http_header", []string{"X-Origin", "abc"}, []string{"X-Origin", Redacted}},
		{"auth_http", []string{"http://127.0.0.1:9000/auth?key=abc"}, []string{"http://127.0.0.1:9000/auth?key=" + Redacted}},
		{"rewrite", []string{"^", "https://h.example/x?sig=abc", "redirect"}, []string{"^", "https://h.example/x?sig=" + Redacted, "redirect"}},
		{"proxy_set_body", []string{`{"user":"u","password":"abc"}`}, []string{`{"user":"u","password":"` + Redacted + `"}`}},
		{"redis2_query", []string{"auth", "abc"}, []string{"auth", Redacted}},
		{"binddn_passwd", []string{"abc"}, []string{Redacted}},
		{"encrypted_session_key", []string{"abc"}, []string{Redacted}},
		{"aws_secret_key", []string{"abc"}, []string{Redacted}},
		{"auth_basic", []string{"Members only"}, []string{"Members only"}},
		{"auth_basic_user_file", []string{"/etc/nginx/users"}, []string{"/etc/nginx/users"}},
		{"proxy_ssl_password_file", []string{"conf/pass"}, []string{"conf/pass"}},
		{"proxy_cache_key", []string{"$scheme$host$request_uri"}, []string{"$scheme$host$request_uri"}},
		{"ssl_session_cache", []string{"shared:SSL:10m"}, []string{"shared:SSL:10m"}},
		{"resolver", []string{"127.0.0.53", "valid=30s"}, []string{"127.0.0.53", "valid=30s"}},
		{"proxy_pass", []string{"http://backend"}, []string{"http://backend"}},
		{"server_tokens", []string{"off"}, []string{"off"}},
		{"ssl_certificate_key", []string{"/etc/ssl/private/server.key"}, []string{"/etc/ssl/private/server.key"}},
		{"return", []string{}, []string{}},
		{"return", []string{"301", "https://x.example/?api_key=abc&a=b"}, []string{"301", "https://x.example/?api_key=" + Redacted + "&a=b"}},
		{"rewrite", []string{"^", "/x?token=abc", "last"}, []string{"^", "/x?token=" + Redacted, "last"}},
		{"fastcgi_param", []string{"DB_DSN", "mysql:host=x;password=abc"}, []string{"DB_DSN", "mysql:host=x;password=" + Redacted}},
		{"if", []string{"($http_x_api_key", "!=", "abc)"}, []string{"($http_x_api_key", "!=", Redacted}},
		{"if", []string{"($arg_token", "=", "abc)"}, []string{"($arg_token", "=", Redacted}},
		{"if", []string{"($request_method", "=", "POST)"}, []string{"($request_method", "=", "POST)"}},
		{"perl_set", []string{"$x", `sub { return "abc"; }`}, []string{"$x", Redacted}},
		{"proxy_cache_path", []string{"/var/cache", "keys_zone=one:10m", "max_size=1g"}, []string{"/var/cache", "keys_zone=one:10m", "max_size=1g"}},
	}
	for _, c := range cases {
		if got := redactNginxArgs(c.name, c.args); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %v -> %v, want %v", c.name, c.args, got, c.want)
		}
	}
}

func parseNginxString(t *testing.T, conf string, extra map[string]string) ([]model.NginxDirective, error) {
	t.Helper()
	files := map[string]string{"etc/nginx/nginx.conf": conf}
	for k, v := range extra {
		files[k] = v
	}
	c := &collector{t: openTree(t, writeTree(t, files)), facts: &model.Facts{}}
	p := &nginxParser{c: c, confDir: "/etc/nginx"}
	err := p.parseFile(bg, "/etc/nginx/nginx.conf", nil, 0)
	return p.out, err
}

func TestNginxParser(t *testing.T) {
	d := func(name, context string, args ...string) model.NginxDirective {
		if args == nil {
			args = []string{}
		}
		return model.NginxDirective{Name: name, Args: args, Context: context}
	}
	cases := []struct {
		name string
		conf string
		want []model.NginxDirective
	}{
		{"empty", "\n", nil},
		{"comments only", "# nothing\n   # here\n", nil},
		{"one line", "worker_processes 4;", []model.NginxDirective{d("worker_processes", "main", "4")}},
		{"no space before brace or semicolon", "events{worker_connections 10;}", []model.NginxDirective{
			d("events", "main"), d("worker_connections", "events", "10")}},
		{"quotes", `add_header X-Frame-Options "SAME ORIGIN" always; return 200 'it''s';`, []model.NginxDirective{
			d("add_header", "main", "X-Frame-Options", "SAME ORIGIN", "always"), d("return", "main", "200", "it", "s")}},
		{"escapes", `set $a "say \"hi\"\n"; rewrite ^/a\.b$ /c\ d;`, []model.NginxDirective{
			d("set", "main", "$a", "say \"hi\"\n"), d("rewrite", "main", `^/a\.b$`, `/c\ d`)}},
		{"comment after directive and hash inside a word", "listen 80; # the port\nrewrite ^/a#b /c;\n", []model.NginxDirective{
			d("listen", "main", "80"), d("rewrite", "main", "^/a#b", "/c")}},
		{"variable braces", "set $x ${host}_suffix;\nlocation /${var}/ { }\n", []model.NginxDirective{
			d("set", "main", "$x", "${host}_suffix"), d("location", "main", "/${var}/")}},
		{"nesting", "http { server { location / { if ($a) { return 403; } } } }", []model.NginxDirective{
			d("http", "main"), d("server", "http"), d("location", "http/server", "/"),
			d("if", "http/server/location", "($a)"), d("return", "http/server/location/if", "403")}},
		{"stream and mail", "stream { upstream u { server 10.0.0.1:53; } }", []model.NginxDirective{
			d("stream", "main"), d("upstream", "stream", "u"), d("server", "stream/upstream", "10.0.0.1:53")}},
		{"map entries are data", "http { map $a $b { default 0; resolver 1; ~^/x 2; include maps.conf; } geo $g { default no; } gzip on; }", []model.NginxDirective{
			d("http", "main"), d("map", "http", "$a", "$b"), d("geo", "http", "$g"), d("gzip", "http", "on")}},
		{"lua block is skipped", "location /l { content_by_lua_block { local t = { a = 1 }\n ngx.say(\"}\") } }\ngzip on;", []model.NginxDirective{
			d("location", "main", "/l"), d("content_by_lua_block", "location"), d("gzip", "main", "on")}},
		{"regex location", `location ~* \.(gif|jpg)$ { expires 30d; }`, []model.NginxDirective{
			d("location", "main", "~*", `\.(gif|jpg)$`), d("expires", "location", "30d")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseNginxString(t, c.conf, nil)
			if err != nil {
				t.Fatal(err)
			}
			wantDirectives(t, got, c.want)
		})
	}
}

// Each directive has its file and line, for a person who has to find it.
func TestNginxPlaces(t *testing.T) {
	root := writeTree(t, map[string]string{
		"/etc/nginx/nginx.conf":   "# a comment\nuser www;\nhttp {\n\tinclude sites/*.conf;\n\n\t# a line\n\tgzip\n\t\ton;\n}\n",
		"/etc/nginx/sites/a.conf": "server {\n  location / {\n    content_by_lua_block {\n\n    }\n    rewrite ^/a /b?c; set $x\n 1;\n  }\n}\n",
	})
	p := &nginxParser{c: &collector{t: openTree(t, root)}, confDir: "/etc/nginx"}
	if err := p.parseFile(t.Context(), "/etc/nginx/nginx.conf", nil, 0); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range p.out {
		got = append(got, d.Name+" "+strings.TrimPrefix(d.At, "/etc/nginx/"))
	}
	want := "user nginx.conf line 2, http nginx.conf line 3, include nginx.conf line 4, server sites/a.conf line 1, location sites/a.conf line 2, content_by_lua_block sites/a.conf line 3, rewrite sites/a.conf line 6, set sites/a.conf line 6, gzip nginx.conf line 7"
	if strings.Join(got, ", ") != want {
		t.Errorf("%s\nwant %s", strings.Join(got, ", "), want)
	}
}

func TestNginxBlockNumbers(t *testing.T) {
	got, err := parseNginxString(t, `user x;
http {
  server { location /a { alias /srv; dav_methods MOVE; } location /b { dav_methods MOVE; } }
  map $a $b { default 0; }
  server { include conf.d/l.conf; include conf.d/l.conf; }
}
stream { }
`, map[string]string{"etc/nginx/conf.d/l.conf": "location /l { alias /l; }\n"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, d := range got {
		if d.Name != "include" {
			lines = append(lines, fmt.Sprintf("%s %v", d.Name, d.Blocks))
		}
	}
	want := "user []|http [1]|server [1 2]|location [1 2 3]|alias [1 2 3]|dav_methods [1 2 3]|location [1 2 4]|dav_methods [1 2 4]|" +
		"map [1 5]|server [1 6]|location [1 6 7]|alias [1 6 7]|location [1 6 8]|alias [1 6 8]|stream [9]"
	if text := strings.Join(lines, "|"); text != want {
		t.Errorf("got  %s\nwant %s", text, want)
	}
}

func TestNginxIncludes(t *testing.T) {
	extra := map[string]string{
		"etc/nginx/conf.d/b.conf":       "gzip on;",
		"etc/nginx/conf.d/a.conf":       "sendfile on;",
		"etc/nginx/conf.d/.hidden.conf": "hidden on;",
		"etc/nginx/conf.d/c.txt":        "notconf on;",
		"etc/nginx/conf.d/sub/":         "",
		"etc/nginx/vhosts/x/site.conf":  "server_name x;",
		"etc/nginx/vhosts/y/site.conf":  "server_name y;",
		"etc/nginx/rel.conf":            "tcp_nodelay on;",
		"opt/app/nginx.conf":            "client_max_body_size 1m;",
	}
	got, err := parseNginxString(t, `
include conf.d/*.conf;
include /etc/nginx/vhosts/*/site.conf;
include rel.conf;
include /opt/app/nginx.conf;
include /etc/nginx/none/*.conf;
include conf.d/*;
`, extra)
	if err != nil {
		t.Fatal(err)
	}
	var seq []string
	for _, d := range got {
		seq = append(seq, d.Name+"="+strings.Join(d.Args, ","))
	}
	want := "include=conf.d/*.conf sendfile=on gzip=on " + // sorted, no dot file, no .txt
		"include=/etc/nginx/vhosts/*/site.conf server_name=x server_name=y " +
		"include=rel.conf tcp_nodelay=on " +
		"include=/opt/app/nginx.conf client_max_body_size=1m " +
		"include=/etc/nginx/none/*.conf " + // a pattern may match nothing
		"include=conf.d/* sendfile=on gzip=on notconf=on" // directories are skipped
	if strings.Join(seq, " ") != want {
		t.Errorf("include order:\n got %s\nwant %s", strings.Join(seq, " "), want)
	}

	// An include inside a block puts the file's directives in that block.
	got, err = parseNginxString(t, "http { server { include rel.conf; } }", extra)
	if err != nil || got[len(got)-1].Context != "http/server" {
		t.Errorf("context of an included directive: %+v, %v", got, err)
	}
	// A block cannot span files.
	if _, err = parseNginxString(t, "http { include open.conf; }", map[string]string{"etc/nginx/open.conf": "server {"}); err == nil {
		t.Error("an included file with an open block was accepted")
	}
	if _, err = parseNginxString(t, "http { include close.conf; ", map[string]string{"etc/nginx/close.conf": "}"}); err == nil {
		t.Error("an included file that closes its parent's block was accepted")
	}
	// Mutual includes end with an error.
	if _, err = parseNginxString(t, "include a.conf;", map[string]string{"etc/nginx/a.conf": "include b.conf;", "etc/nginx/b.conf": "include a.conf;"}); err == nil {
		t.Error("an include loop was accepted")
	}
}

func TestParseNginxBuild(t *testing.T) {
	b := parseNginxBuild("nginx version: nginx/1.25.3\nconfigure arguments: --prefix=/opt/nginx --with-http_ssl_module --with-http_ssl_module --without-http_gzip_module --with-mail=dynamic --add-module=../ngx_devel_kit-0.3.2 --with-cc-opt='-O2 --with-fake_module'\n")
	if b.version != "1.25.3" || b.confPath != "/opt/nginx/conf/nginx.conf" {
		t.Errorf("version %q conf %q", b.version, b.confPath)
	}
	if want := []string{"http_ssl_module", "mail", "ngx_devel_kit-0.3.2"}; !reflect.DeepEqual(b.modules, want) {
		t.Errorf("modules = %v, want %v", b.modules, want)
	}
	b = parseNginxBuild("nginx version: openresty/1.21.4.1\nconfigure arguments: --conf-path=/usr/local/openresty/nginx/conf/nginx.conf\n")
	if b.version != "" || !strings.Contains(b.versionReason, "openresty") {
		t.Errorf("openresty: version %q reason %q", b.version, b.versionReason)
	}
	b = parseNginxBuild("something else\n")
	if b.version != "" || b.versionReason == "" || b.confPath != "" {
		t.Errorf("garbage: %+v", b)
	}
	for _, conf := range []string{"--conf-path=relative/nginx.conf", "--conf-path=/etc/../root/x.conf", "--conf-path=/etc//nginx.conf", "--conf-path="} {
		if b := parseNginxBuild("nginx version: nginx/1.2.3\nconfigure arguments: " + conf + "\n"); b.confPath != "" {
			t.Errorf("%s accepted as %q", conf, b.confPath)
		}
	}
	// Distributions add a note after the version.
	if b := parseNginxBuild("nginx version: nginx/1.18.0 (Ubuntu)\nbuilt with OpenSSL 3.0.2\n"); b.version != "1.18.0" {
		t.Errorf("version with a distribution note = %q (%s)", b.version, b.versionReason)
	}
	// A version with characters that are not a version is refused.
	if b := parseNginxBuild("nginx version: nginx/1.2.3;id\n"); b.version != "" {
		t.Errorf("version = %q", b.version)
	}
}

func TestNginxPackageVersion(t *testing.T) {
	cases := map[string]string{
		"1.22.1-9+deb12u1":    "1.22.1",
		"1:1.20.1-14.el9_2.1": "1.20.1",
		"1.24.0-r15":          "1.24.0",
		"1.18.0-6ubuntu14.4":  "1.18.0",
		"1.26.0":              "1.26.0",
		"1.22.1+dfsg-1":       "1.22.1",
		"not-a-version":       "",
	}
	for in, want := range cases {
		c := &collector{facts: &model.Facts{Pkg: map[string]model.PkgFact{"nginx-core": {Version: in}}}}
		if got := c.nginxPackageVersion(); got != want {
			t.Errorf("%s -> %q, want %q", in, got, want)
		}
	}
	c := &collector{facts: &model.Facts{Pkg: map[string]model.PkgFact{"libnginx-mod-http-echo": {Version: "1.0"}}}}
	if got := c.nginxPackageVersion(); got != "" {
		t.Errorf("a module package gave the version %q", got)
	}
}

func TestSplitSSHDLine(t *testing.T) {
	cases := []struct {
		in   string
		key  string
		args []string
	}{
		{"", "", nil},
		{"   # comment", "", nil},
		{"Port 22", "port", []string{"22"}},
		{"\tPermitRootLogin\tno  ", "permitrootlogin", []string{"no"}},
		{"MaxAuthTries=4", "maxauthtries", []string{"4"}},
		{"MaxAuthTries = 4", "maxauthtries", []string{"4"}},
		{"AcceptEnv LANG LC_*", "acceptenv", []string{"LANG", "LC_*"}},
		{`Banner "/etc/issue net" # trailing`, "banner", []string{"/etc/issue net"}},
		{"Port 22 # the default", "port", []string{"22"}},
		{"UsePAM", "usepam", nil},
		{"Match User a,b Address 10.0.0.0/8", "match", []string{"User", "a,b", "Address", "10.0.0.0/8"}},
		{"Port 22\r", "port", []string{"22"}},
	}
	for _, c := range cases {
		key, args, err := splitSSHDLine(c.in)
		if err != nil || key != c.key || !reflect.DeepEqual(args, c.args) {
			t.Errorf("splitSSHDLine(%q) = %q %q %v, want %q %q", c.in, key, args, err, c.key, c.args)
		}
	}
	if _, _, err := splitSSHDLine(`Banner "open`); err == nil {
		t.Error("an unterminated quote was accepted")
	}
}

func TestSSHDValueNormalisation(t *testing.T) {
	cases := []struct {
		key  string
		args []string
		want string
	}{
		{"passwordauthentication", []string{"YES"}, "yes"},
		{"passwordauthentication", []string{"true"}, "yes"},
		{"passwordauthentication", []string{"False"}, "no"},
		{"passwordauthentication", []string{"maybe"}, "maybe"},
		{"logingracetime", []string{"2m"}, "120"},
		{"logingracetime", []string{"1h30m"}, "5400"},
		{"logingracetime", []string{"90"}, "90"},
		{"logingracetime", []string{"1m30"}, "90"},
		{"logingracetime", []string{"0"}, "0"},
		{"logingracetime", []string{"soon"}, "soon"},
		{"clientaliveinterval", []string{"1W"}, "604800"},
		{"permitrootlogin", []string{"prohibit-password"}, "without-password"},
		{"permitrootlogin", []string{"Without-Password"}, "without-password"},
		{"permitrootlogin", []string{"YES"}, "yes"},
		{"permitrootlogin", []string{"forced-commands-only"}, "forced-commands-only"},
		{"ciphers", []string{"aes256-ctr,aes128-ctr"}, "aes256-ctr,aes128-ctr"},
		{"loglevel", []string{"VERBOSE"}, "VERBOSE"},
		{"allowusers", []string{"alice", "bob"}, "alice bob"},
	}
	for _, c := range cases {
		if got := normalizeSSHDValue(c.key, c.args); got != c.want {
			t.Errorf("%s %v -> %q, want %q", c.key, c.args, got, c.want)
		}
	}
	for _, bad := range []string{"", "m", "5x", "-5", "99999999999999999999"} {
		if n, ok := sshdSeconds(bad); ok {
			t.Errorf("sshdSeconds(%q) = %d", bad, n)
		}
	}
}

func TestParseSSHDDump(t *testing.T) {
	conf, err := parseSSHDDump([]byte("port 22\nPort 2222\nbanner none\nhostkey /a\nhostkey /b\n\nemptyvalue\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"port": "22 2222", "banner": "none", "hostkey": "/a /b", "emptyvalue": ""}
	if !reflect.DeepEqual(conf, want) {
		t.Errorf("got %v", conf)
	}
	for _, bad := range []string{"sshd: no hostkeys available -- exiting.\n", "/etc/ssh/sshd_config line 3: bad option\n", strings.Repeat("k", 65) + " v\n"} {
		if conf, err := parseSSHDDump([]byte(bad)); err == nil {
			t.Errorf("%q parsed to %v", bad, conf)
		}
	}
}

// Match blocks end at the end of the file they are in, as in sshd, and an
// Include inside a conditional block is not followed. "Match all" applies to
// every connection.
func TestSSHDMatchScope(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release": "ID=debian\n",
		"etc/ssh/sshd_config": "Include conf.d/a.conf\n" +
			"X11Forwarding yes\n" + // still global: the Match in a.conf ended with a.conf
			"Match User y\n" +
			"PermitTunnel yes\n" +
			"Include conf.d/b.conf\n",
		"etc/ssh/conf.d/a.conf": "Match User x\nX11Forwarding no\n",
		"etc/ssh/conf.d/b.conf": "GatewayPorts yes\n",
	})
	facts := collectOK(t, openTree(t, root), sshdReq)
	if facts.SSHD["x11forwarding"] != "yes" || facts.SSHD["permittunnel"] != "no" || facts.SSHD["gatewayports"] != "no" || facts.SSHD[MatchBlocksKey] != "2" {
		t.Errorf("sshd = %v", facts.SSHD)
	}
}

// Each expected value below is what "sshd -T -f" of OpenSSH 9.2 printed for
// the same files.
func TestSSHDMatchAll(t *testing.T) {
	const c = "Match all\nMaxSessions 3\n"
	for _, tc := range []struct {
		name, config string
		want         map[string]string
	}{
		{"ends a conditional block",
			"Match User sftp\nX11Forwarding no\nMatch all\nLoginGraceTime 0\nPermitRootLogin yes\nPasswordAuthentication no\n",
			map[string]string{"logingracetime": "0", "permitrootlogin": "yes", "passwordauthentication": "no", "x11forwarding": "no"}},
		{"replaces a global value that a Match block may set",
			"PermitRootLogin no\nAllowUsers a\nMatch ALL\nPermitRootLogin yes\nAllowUsers b\n",
			map[string]string{"permitrootlogin": "yes", "allowusers": "b"}},
		{"does not replace another global value", "LoginGraceTime 30\nMatch all\nLoginGraceTime 0\nStrictModes no\n",
			map[string]string{"logingracetime": "30", "strictmodes": "no"}},
		{"the first value after it wins",
			"PermitRootLogin no\nMatch all\nPermitRootLogin yes\nPermitRootLogin without-password\nMatch User x\nPermitRootLogin no\nMatch all\nMaxAuthTries 2\nPermitRootLogin forced-commands-only\n",
			map[string]string{"permitrootlogin": "yes", "maxauthtries": "2"}},
		{"in an included file, for that file only", "MaxSessions 7\nInclude conf.d/c.conf\nPort 23\n",
			map[string]string{"maxsessions": "3", "port": "23"}},
		{"an include in a conditional block", "MaxSessions 7\nMatch User q\nInclude conf.d/c.conf\n",
			map[string]string{"maxsessions": "7"}},
		{"an include after it", "MaxAuthTries 9\nMatch all\nInclude conf.d/b.conf\n",
			map[string]string{"maxauthtries": "3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeTree(t, map[string]string{
				"etc/os-release": "ID=debian\n", "etc/ssh/sshd_config": tc.config,
				"etc/ssh/conf.d/b.conf": "MaxAuthTries 3\n", "etc/ssh/conf.d/c.conf": c,
			})
			facts := collectOK(t, openTree(t, root), sshdReq)
			for key, want := range tc.want {
				if got := facts.SSHD[key]; got != want {
					t.Errorf("%s = %q, want %q", key, got, want)
				}
			}
		})
	}
}

func TestParseSS(t *testing.T) {
	bad := []string{
		"tcp LISTEN 0 128\n",
		"raw UNCONN 0 0 0.0.0.0:1 0.0.0.0:*\n",
		"tcp LISTEN 0 128 0.0.0.0:http 0.0.0.0:*\n",
		"tcp LISTEN 0 128 0.0.0.0:99999 0.0.0.0:*\n",
		"tcp LISTEN 0 128 nocolon 0.0.0.0:*\n",
		"tcp LISTEN 0 128 :22 0.0.0.0:*\n",
		"tcp LISTEN 0 128 host.example.com:22 0.0.0.0:*\n",
		"Error: something went wrong\n",
	}
	for _, in := range bad {
		if got, err := parseSS([]byte(in)); err == nil {
			t.Errorf("parseSS(%q) = %v", in, got)
		}
	}
	got, err := parseSS([]byte("\n\ntcp LISTEN 0 5 [::ffff:127.0.0.1]:8005 *:* users:((\"java\",pid=1,fd=5))\n"))
	want := []model.Listener{{Proto: "tcp", Address: "::ffff:127.0.0.1", Port: 8005, Process: "java"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := parseSS(nil); err != nil || got == nil || len(got) != 0 {
		t.Errorf("empty output: %v, %v", got, err)
	}
}

func TestParseProcNet(t *testing.T) {
	for _, bad := range []string{
		"sl local rem st\n 0: zz:0016 0:0 0A\n",
		"sl local rem st\n 0: 00000000 0:0 0A\n",
		"sl local rem st\n 0: 0000:0016 0:0 0A\n",
		"sl local rem st\n 0: 00000000:GGGG 0:0 0A\n",
		"sl local rem st\n 0: 00000000:0016\n",
	} {
		if got, err := parseProcNet([]byte(bad), "tcp", "0A"); err == nil {
			t.Errorf("parseProcNet(%q) = %v", bad, got)
		}
	}
}

func TestParseOSRelease(t *testing.T) {
	cases := []struct {
		in   string
		want model.OSFact
	}{
		{"ID=ubuntu\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nID_LIKE=debian\n",
			model.OSFact{ID: "ubuntu", VersionID: "22.04", Family: "debian", PrettyName: "Ubuntu 22.04.4 LTS"}},
		{"ID='opensuse-leap'\nVERSION_ID='15.5'\n", model.OSFact{ID: "opensuse-leap", VersionID: "15.5", Family: "suse"}},
		{"ID=\"sles\"\nVERSION_ID=\"15.5\"\n", model.OSFact{ID: "sles", VersionID: "15.5", Family: "suse"}},
		{"ID=\"amzn\"\nVERSION_ID=\"2023\"\nID_LIKE=\"fedora\"\n", model.OSFact{ID: "amzn", VersionID: "2023", Family: "rhel"}},
		{"ID=wolfi\nVERSION_ID=20230201\n", model.OSFact{ID: "wolfi", VersionID: "20230201"}},
		{"ID=custom\nID_LIKE=\"rhel fedora\"\n", model.OSFact{ID: "custom", Family: "rhel"}},
		{"ID=custom\nID_LIKE=\"suse opensuse\"\n", model.OSFact{ID: "custom", Family: "suse"}},
		{"ID=arch\nBUILD_ID=rolling\n", model.OSFact{ID: "arch"}},
		{"# comment\n\nID=Debian\nVERSION_ID=12\nPRETTY_NAME=\"A \\\"quoted\\\" name\"\nlower=ignored\nNOEQUALS\n",
			model.OSFact{ID: "debian", VersionID: "12", Family: "debian", PrettyName: "A \"quoted\" name"}},
		{"ID=debian\nVERSION_ID=\"12; id\"\n", model.OSFact{ID: "debian", Family: "debian"}},
	}
	for _, c := range cases {
		got, reason := parseOSRelease([]byte(c.in))
		if got == nil || *got != c.want {
			t.Errorf("parseOSRelease(%q) = %+v (%s), want %+v", c.in, got, reason, c.want)
		}
	}
	for _, bad := range []string{"", "NAME=x\n", "ID=\n", "ID=\"a b\"\n", "ID=$(id)\n", "ID=" + strings.Repeat("a", 65) + "\n"} {
		if got, reason := parseOSRelease([]byte(bad)); got != nil || reason == "" {
			t.Errorf("parseOSRelease(%q) = %+v", bad, got)
		}
	}
}

func TestSplitSourceRPM(t *testing.T) {
	cases := []struct{ in, name, verRel string }{
		{"openssh-8.7p1-38.el9.src.rpm", "openssh", "8.7p1-38.el9"},
		{"python-urllib3-1.26.5-5.el9.src.rpm", "python-urllib3", "1.26.5-5.el9"},
		{"kmod-nvidia-1.0-1.nosrc.rpm", "kmod-nvidia", "1.0-1"},
	}
	for _, c := range cases {
		name, verRel, ok := splitSourceRPM(c.in)
		if !ok || name != c.name || verRel != c.verRel {
			t.Errorf("splitSourceRPM(%q) = %q %q %v", c.in, name, verRel, ok)
		}
	}
	for _, bad := range []string{"", "(none)", "openssh.src.rpm", "openssh-8.7p1.src.rpm", "openssh-8.7p1-38.el9.x86_64.rpm", "-1-2.src.rpm"} {
		if name, verRel, ok := splitSourceRPM(bad); ok {
			t.Errorf("splitSourceRPM(%q) = %q %q", bad, name, verRel)
		}
	}
}

func TestLowerVersionPerManager(t *testing.T) {
	cases := []struct {
		manager, a, b string
		lower         bool
	}{
		{model.ManagerDpkg, "1.0-1", "1.0-2", true},
		{model.ManagerDpkg, "1:1.0-1", "2.0-1", false},
		{model.ManagerDpkg, "1.0~rc1-1", "1.0-1", true},
		{model.ManagerRPM, "5.14.0-427.13.1.el9_4", "5.14.0-427.20.1.el9_4", true},
		{model.ManagerRPM, "1:1.0-1", "2.0-1", false},
		{model.ManagerAPK, "1.2.4-r1", "1.2.4-r10", true},
		{model.ManagerAPK, "1.2.4_rc1-r0", "1.2.4-r0", true},
	}
	for _, c := range cases {
		if lower, ok := lowerVersion(c.manager, c.a, c.b); !ok || lower != c.lower {
			t.Errorf("%s: %s < %s = %v (ok %v), want %v", c.manager, c.a, c.b, lower, ok, c.lower)
		}
	}
	if _, ok := lowerVersion("pip", "1", "2"); ok {
		t.Error("unknown manager compared")
	}
	if _, ok := lowerVersion(model.ManagerDpkg, "not a version", "1"); ok {
		t.Error("unparseable dpkg version compared")
	}
}

// Distroless images have no dpkg status file. Each package has a file in
// status.d instead.
func TestDpkgStatusDirectory(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release":                        "ID=debian\nVERSION_ID=12\n",
		"var/lib/dpkg/status.d/base-files":      "Package: base-files\nVersion: 12.4+deb12u5\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/libssl3":         "Package: libssl3\nSource: openssl\nVersion: 3.0.11-1~deb12u2\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/libssl3.md5sums": "d41d8cd98f00b204e9800998ecf8427e  usr/lib/x86_64-linux-gnu/libssl.so.3\n",
	})
	facts := collectOK(t, openTree(t, root))
	want := map[string]model.PkgFact{
		"base-files": {Version: "12.4+deb12u5", Source: "base-files", Manager: "dpkg", Arch: "amd64"},
		"libssl3":    {Version: "3.0.11-1~deb12u2", Source: "openssl", Manager: "dpkg", Arch: "amd64"},
	}
	if !reflect.DeepEqual(facts.Pkg, want) {
		t.Errorf("pkg = %+v", facts.Pkg)
	}
}

// The package manager is chosen by the distribution family first.
func TestPackageManagerOrder(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release":           "ID=debian\nVERSION_ID=12\n",
		"var/lib/dpkg/status":      "Package: rpm\nStatus: install ok installed\nVersion: 4.18.0+dfsg-1\nArchitecture: amd64\n",
		"var/lib/rpm/rpmdb.sqlite": "an empty database that rpm created on a Debian system, never read",
	})
	facts := collectOK(t, openTree(t, root))
	if len(facts.Pkg) != 1 || facts.Pkg["rpm"].Manager != model.ManagerDpkg {
		t.Errorf("pkg = %+v, unknown %v", facts.Pkg, facts.Unknown)
	}
}

func TestUnitHasInstallSection(t *testing.T) {
	yes := []string{
		"[Unit]\nDescription=x\n[Install]\nWantedBy=multi-user.target\n",
		"[Install]\n# comment\nAlias=x.service\n",
		"[Service]\nExecStart=/bin/x\n\n[Install]\n  Also=y.socket\n",
	}
	no := []string{
		"",
		"[Unit]\nDescription=x\n[Service]\nExecStart=/bin/x\n",
		"[Install]\n",
		"[Install]\n# WantedBy=multi-user.target\n; WantedBy=x\n",
		"[Unit]\nDescription=[Install]\nWantedBy=nothing\n[Service]\n",
		"[Install]\n[Service]\nExecStart=/bin/x\n",
	}
	for _, s := range yes {
		if !unitHasInstallSection([]byte(s)) {
			t.Errorf("no install section found in %q", s)
		}
	}
	for _, s := range no {
		if unitHasInstallSection([]byte(s)) {
			t.Errorf("install section found in %q", s)
		}
	}
}

func TestOctalMode(t *testing.T) {
	cases := map[fs.FileMode]string{
		0o644:                  "0644",
		0o600:                  "0600",
		0:                      "0000",
		0o755 | fs.ModeSetuid:  "4755",
		0o755 | fs.ModeSetgid:  "2755",
		0o777 | fs.ModeSticky:  "1777",
		0o755 | fs.ModeDir:     "0755",
		0o644 | fs.ModeSymlink: "0644",
	}
	for mode, want := range cases {
		if got := octalMode(mode); got != want {
			t.Errorf("octalMode(%v) = %q, want %q", mode, got, want)
		}
	}
	if fileModeOf(0o104755) != 0o755|fs.ModeSetuid || fileModeOf(0o041777) != 0o777|fs.ModeSticky {
		t.Error("fileModeOf")
	}
}

func TestGlob(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/d/a.conf": "", "etc/d/b.conf": "", "etc/d/.c.conf": "", "etc/d/d.txt": "",
		"etc/e/x/f.conf": "", "etc/e/y/f.conf": "", "etc/e/z/g.conf": "",
	})
	c := &collector{t: openTree(t, root), facts: &model.Facts{}}
	cases := map[string]string{
		"/etc/d/*.conf":    "/etc/d/a.conf /etc/d/b.conf",
		"/etc/d/.*.conf":   "/etc/d/.c.conf",
		"/etc/d/[ab].conf": "/etc/d/a.conf /etc/d/b.conf",
		"/etc/d/?.txt":     "/etc/d/d.txt",
		"/etc/e/*/f.conf":  "/etc/e/x/f.conf /etc/e/y/f.conf",
		"/etc/none/*.conf": "",
		"/etc/d/a.conf":    "/etc/d/a.conf",
		"/etc/d/zz.conf":   "",
		"/etc/d/a.conf/*":  "",
	}
	for pattern, want := range cases {
		got, err := c.glob(bg, pattern)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("glob(%q) = %v, %v, want %q", pattern, got, err, want)
		}
	}
	for _, bad := range []string{"relative/*.conf", "/etc/d/[.conf", "/etc/../etc/d/*"} {
		if got, err := c.glob(bg, bad); err == nil {
			t.Errorf("glob(%q) = %v", bad, got)
		}
	}
}

// resolveVia is the fallback for transports without their own resolver.
func TestResolveViaTransportInterface(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/a.conf":  "x",
		"etc/link":    "-> a.conf",
		"etc/abs":     "-> /etc/link",
		"etc/up":      "-> ../etc/a.conf",
		"etc/dir":     "-> /usr/share",
		"usr/share/f": "y",
		"etc/loop":    "-> loop",
	})
	plain := plainTransport{openTree(t, root)}
	cases := map[string]string{
		"/etc/a.conf":         "/etc/a.conf",
		"/etc/link":           "/etc/a.conf",
		"/etc/abs":            "/etc/a.conf",
		"/etc/up":             "/etc/a.conf",
		"/etc/dir/f":          "/usr/share/f",
		"/etc/../../etc/link": "/etc/a.conf",
		"/etc/missing":        "/etc/missing",
	}
	for in, want := range cases {
		got, err := resolveVia(bg, plain, in)
		if err != nil || got != want {
			t.Errorf("resolveVia(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	if _, err := resolveVia(bg, plain, "/etc/loop"); err == nil {
		t.Error("a link loop was resolved")
	}
	if _, err := resolveVia(bg, plain, "relative"); err == nil {
		t.Error("a relative path was resolved")
	}
}

// plainTransport hides the optional interfaces of the transport it wraps.
type plainTransport struct{ Transport }

// A unit that the administrator did not enable can still be started through
// a dependency link a package ships. Offline that is unknown, not false.
func TestUnitWantedByVendorDirectory(t *testing.T) {
	unit := "[Service]\nExecStart=/usr/sbin/x\n[Install]\nWantedBy=multi-user.target\n"
	root := writeTree(t, map[string]string{
		"etc/os-release":                       "ID=debian\n",
		"lib":                                  "-> usr/lib",
		"usr/lib/systemd/system/dep.service":   unit,
		"usr/lib/systemd/system/plain.service": unit,
		"usr/lib/systemd/system/sysinit.target.wants/dep.service":      "-> ../dep.service",
		"usr/lib/systemd/system/sockets.target.wants/other.socket":     "-> ../other.socket",
		"etc/systemd/system/multi-user.target.wants/unrelated.service": "-> /lib/systemd/system/unrelated.service",
	})
	facts := collectOK(t, openTree(t, root), unitReq("dep.service"), unitReq("plain.service"))
	wantUnknown(t, facts, "unit.dep.service.enabled", "starts as a dependency")
	if got := boolText(facts.Unit["plain.service"].Enabled); got != "false" {
		t.Errorf("plain.service enabled = %s", got)
	}
}

// countingTransport counts directory listings. The first listing of a path in
// failOnce fails.
type countingTransport struct {
	Transport
	lists    map[string]int
	failOnce map[string]error
}

func (c *countingTransport) ReadDir(ctx context.Context, p string) ([]DirEntry, error) {
	c.lists[p]++
	if err := c.failOnce[p]; err != nil && c.lists[p] == 1 {
		return nil, err
	}
	return c.Transport.ReadDir(ctx, p)
}

// Every unit is looked up in the same directories. One collection lists each
// of them once, and gives what a collection per unit gives.
func TestUnitDirectoriesAreListedOnce(t *testing.T) {
	unit := "[Service]\nExecStart=/usr/sbin/x\n[Install]\nWantedBy=multi-user.target\n"
	root := writeTree(t, map[string]string{
		"etc/os-release":                                          "ID=debian\n",
		"lib":                                                     "-> usr/lib",
		"usr/lib/systemd/system/on.service":                       unit,
		"usr/lib/systemd/system/off.service":                      unit,
		"usr/lib/systemd/system/dep.service":                      unit,
		"usr/lib/systemd/system/aliased.service":                  unit,
		"usr/lib/systemd/system/sysinit.target.wants/dep.service": "-> ../dep.service",
		"etc/systemd/system/multi-user.target.wants/on.service":   "-> /lib/systemd/system/on.service",
		"etc/systemd/system/other.service":                        "-> /lib/systemd/system/aliased.service",
	})
	names := []string{"on.service", "off.service", "dep.service", "aliased.service", "none.service"}
	var reqs []model.FactRequest
	for _, n := range names {
		reqs = append(reqs, unitReq(n))
	}
	counting := &countingTransport{Transport: openTree(t, root), lists: map[string]int{}}
	together, err := Collect(context.Background(), counting, reqs)
	if err != nil {
		t.Fatal(err)
	}
	for dir, n := range counting.lists {
		if strings.Contains(dir, "systemd") && n > 1 {
			t.Errorf("%s was listed %d times", dir, n)
		}
	}
	if counting.lists[systemdEtcDir] != 1 {
		t.Errorf("%s was listed %d times, want 1", systemdEtcDir, counting.lists[systemdEtcDir])
	}
	want := map[string]string{"on.service": "true", "off.service": "false", "dep.service": "unknown", "aliased.service": "true", "none.service": "false"}
	for i, n := range names {
		alone := collectOK(t, openTree(t, root), reqs[i])
		a, b := boolText(together.Unit[n].Enabled), boolText(alone.Unit[n].Enabled)
		if a != b || a != want[n] {
			t.Errorf("%s enabled: %s together, %s alone, want %s", n, a, b, want[n])
		}
	}
}

// A listing that failed is not remembered: the unit that asked is unknown and
// the next one gets a new try.
func TestFailedUnitListingIsTriedAgain(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release": "ID=debian\n",
		"etc/systemd/system/multi-user.target.wants/on.service": "-> /usr/lib/systemd/system/on.service",
	})
	broken := &countingTransport{
		Transport: openTree(t, root), lists: map[string]int{},
		failOnce: map[string]error{systemdEtcDir: fs.ErrPermission},
	}
	facts, err := Collect(context.Background(), broken, []model.FactRequest{unitReq("first.service"), unitReq("on.service")})
	if err != nil {
		t.Fatal(err)
	}
	if got := boolText(facts.Unit["first.service"].Enabled); got != "unknown" {
		t.Errorf("first.service enabled = %s, want unknown", got)
	}
	if got := boolText(facts.Unit["on.service"].Enabled); got != "true" {
		t.Errorf("on.service enabled = %s, want true", got)
	}
}
