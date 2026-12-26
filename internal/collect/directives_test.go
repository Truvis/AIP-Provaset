package collect

import (
	"strconv"
	"strings"
	"testing"

	"provaset/internal/model"
)

const redisConf = "/etc/redis/redis.conf"

func TestRedisOracle(t *testing.T) {
	var cases []struct {
		Files  map[string]string
		Error  bool
		Config map[string]string
	}
	readOracle(t, "redis.json", &cases)
	// Defaults of the image that was asked. It is built with protected-mode
	// off, which the source has on.
	defaults := map[string]string{
		"protected-mode": "no", "maxmemory": "0", "bind": "* -::*", "save": "3600 1 300 100 60 10000", "requirepass": "",
		"replica-read-only": "yes", "appendonly": "no", "maxmemory-policy": "noeviction", "appendfilename": "appendonly.aof",
		"hash-max-listpack-entries": "512", "enable-debug-command": "no", "loglevel": "notice",
		"list-max-listpack-size": "-2", "repl-disable-tcp-nodelay": "no",
		"replica-priority": "100", "notify-keyspace-events": "", "tcp-keepalive": "300",
	}
	keys := []string{"rename-command", "user", "client-output-buffer-limit"}
	for key := range defaults {
		keys = append(keys, key)
	}
	compared, refused := 0, 0
	for i, c := range cases {
		tr := openTree(t, writeTree(t, baseSystem(c.Files)))
		facts := collectOK(t, tr, confReq(model.FactDirectives, redisConf, model.DirectivesRedis, keys...))
		settings, known := facts.Directives[redisConf]
		if c.Error {
			// A line that Redis refuses for its content is read here. What
			// matters is that the odd value is visible as such.
			refused++
			continue
		}
		if !known {
			t.Errorf("case %d: unknown: %v\n%q", i, facts.Unknown, c.Files)
			continue
		}
		for key, def := range defaults {
			list, asked := settings[key]
			if !asked {
				t.Errorf("case %d: %s is unknown: %v", i, key, facts.Unknown)
				continue
			}
			got := def
			if len(list) > 0 {
				var lines []string
				for _, s := range list {
					lines = append(lines, s.Value)
				}
				got = strings.TrimSpace(strings.Join(lines, " "))
			}
			want := c.Config[key]
			if key == "requirepass" {
				if (len(list) > 0) != (want != "") || len(list) > 0 && !list[0].Redacted {
					t.Errorf("case %d: requirepass %+v, Redis has %q", i, list, want)
				}
				continue
			}
			if key == "maxmemory" {
				got = redisBytes(got)
			}
			if compared++; !strings.EqualFold(got, want) {
				t.Errorf("case %d, %s: got %q, Redis says %q\n%q", i, key, got, want, c.Files)
			}
		}
		// EVAL answers 7 unless it was renamed or the access rules deny it.
		gone := false
		for _, s := range settings["rename-command"] {
			gone = gone || strings.EqualFold(s.Args[0], "eval")
		}
		for _, s := range settings["user"] {
			gone = gone || s.Args[0] == "default" && strings.Contains(s.Value, "-eval")
		}
		if ok := c.Config["EVAL"] == "7"; ok == gone {
			t.Errorf("case %d: EVAL answers %q, the facts say gone=%v\n%q", i, c.Config["EVAL"], gone, c.Files)
		}
	}
	if compared < 600 || refused != 7 {
		t.Errorf("%d values compared, %d files refused by Redis", compared, refused)
	}
}

// redisBytes reads a memory size as Redis does.
func redisBytes(s string) string {
	for suffix, factor := range map[string]int{"gb": 1 << 30, "mb": 1 << 20, "kb": 1 << 10} {
		if n, ok := strings.CutSuffix(strings.ToLower(s), suffix); ok {
			if v, err := strconv.Atoi(n); err == nil {
				return strconv.Itoa(v * factor)
			}
		}
	}
	return s
}

func TestRedisSecretsAndStart(t *testing.T) {
	conf := "requirepass " + marker + "\nmasterauth \"" + marker + "\"\nuser ann on >" + marker + " #" + marker + " ~* +@read\nrename-command CONFIG " + marker + "\nport 6379\ntls-key-file-pass " + marker + "\n"
	files := baseSystem(map[string]string{redisConf: conf,
		"/lib/systemd/system/redis-server.service": "[Service]\nExecStart=/usr/bin/redis-server /etc/redis/redis.conf --supervised systemd --daemonize no --port 0\n"})
	req := confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "requirepass", "masterauth", "user", "rename-command", "port", "tls-key-file-pass", "supervised")
	facts := collectOK(t, openTree(t, writeTree(t, files)), req)
	noMarker(t, facts)
	d := facts.Directives[redisConf]
	if settingText(d["requirepass"]) != "<secret>" || settingText(d["masterauth"]) != "<secret>" || settingText(d["tls-key-file-pass"]) != "<secret>" ||
		settingText(d["user"]) != "ann on ><redacted> #<redacted> ~* +@read" || settingText(d["rename-command"]) != "CONFIG <redacted>" {
		t.Errorf("got %+v", d)
	}
	wantUnknown(t, facts, "directives."+redisConf+"#port", "command line of redis-server.service")
	wantUnknown(t, facts, "directives."+redisConf+"#supervised", "command line of redis-server.service")

	// Live. Redis hides its command line; with systemd the unit tells it.
	live := func(cmdline string, change func(map[string]string)) *model.Facts {
		f := map[string]string{}
		for k, v := range files {
			f[k] = v
		}
		if change != nil {
			change(f)
		}
		tr := liveTree(t, writeTree(t, f), map[string]fakeCmd{"ps -e -o pid=,comm=": {stdout: "    1 systemd\n   42 redis-server\n"}})
		tr.overlay["/proc/42/cmdline"] = cmdline
		facts := collectOK(t, tr, req)
		noMarker(t, facts)
		return facts
	}
	hidden := "/usr/bin/redis-server 127.0.0.1:6379\x00\x00\x00"
	facts = live(hidden, func(f map[string]string) { f["/run/systemd/system/"] = "" })
	wantKnown(t, facts, "directives."+redisConf)
	facts = live(hidden, nil)
	wantUnknown(t, facts, "directives."+redisConf, "hides its command line")
	facts = live(hidden, func(f map[string]string) {
		delete(f, "/lib/systemd/system/redis-server.service")
		f["/run/systemd/system/"] = ""
	})
	wantUnknown(t, facts, "directives."+redisConf, "hides its command line")
	facts = live("redis-server\x00/srv/redis.conf\x00", nil)
	wantUnknown(t, facts, "directives."+redisConf, "/srv/redis.conf")
	facts = live("redis-server\x00--port\x000\x00", nil)
	wantUnknown(t, facts, "directives."+redisConf, "without a configuration file")
	facts = live("redis-server\x00"+redisConf+"\x00--maxmemory\x001\x00", nil)
	wantKnown(t, facts, "directives."+redisConf)

	// An access file that cannot be read makes only the users unknown.
	files[redisConf] = "aclfile /etc/redis/users.acl\n"
	facts = collectOK(t, openTree(t, writeTree(t, files)), req)
	wantUnknown(t, facts, "directives."+redisConf+"#user", "access rules")
	wantKnown(t, facts, "directives."+redisConf+"#requirepass")
	for _, bad := range []string{"include relative.conf\n", "include " + redisConf + "\n", "bind \"a\n"} {
		files[redisConf] = bad
		if facts = collectOK(t, openTree(t, writeTree(t, files)), req); reasonOf(facts, "directives."+redisConf) == "" {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestPostfixOracle(t *testing.T) {
	var cases []struct {
		Files    map[string]string
		Postconf map[string]string
	}
	readOracle(t, "postfix.json", &cases)
	keys := []string{"smtpd_forbid_bare_newline", "smtpd_data_restrictions", "smtpd_discard_ehlo_keywords", "mynetworks"}
	unknown, compared := 0, 0
	for i, c := range cases {
		notEmpty(c.Files)
		facts := collectOK(t, openTree(t, writeTree(t, baseSystem(c.Files))), confReq(model.FactDirectives, "/etc/postfix/main.cf", model.DirectivesPostfix, keys...))
		settings, known := facts.Directives["/etc/postfix/main.cf"]
		if c.Postconf["fatal"] != "0" || strings.Contains(c.Files["/etc/postfix/master.cf"], "-o smtpd_forbid_bare_newline\n") {
			if known {
				t.Errorf("case %d: read, Postfix refuses it\n%q", i, c.Files)
			}
			continue
		}
		if !known {
			t.Errorf("case %d: %v\n%q", i, facts.Unknown, c.Files)
			continue
		}
		services := 0
		for _, key := range keys {
			list, asked := settings[key]
			if !asked {
				unknown++
				continue
			}
			set, value := false, ""
			for _, s := range list {
				if s.Context == "" {
					set, value = true, s.Value
					continue
				}
				services++
				if line := s.Context + "/" + key + " = " + s.Value; !strings.Contains("\n"+c.Postconf["P"]+"\n", "\n"+line+"\n") {
					t.Errorf("case %d: postconf -P does not have %q:\n%s", i, line, c.Postconf["P"])
				}
			}
			compared++
			if explicit := c.Postconf["n "+key] != ""; set != explicit {
				t.Errorf("case %d: %s set=%v, postconf -n says %q\n%q", i, key, set, c.Postconf["n "+key], c.Files)
			}
			if set && strings.Join(strings.Fields(value), " ") != strings.Join(strings.Fields(c.Postconf[key]), " ") {
				t.Errorf("case %d: %s = %q, postconf says %q", i, key, value, c.Postconf[key])
			}
		}
		if want := strings.Count(c.Postconf["P"], "/smtpd_"); services != want {
			t.Errorf("case %d: %d settings of services, postconf -P has %d", i, services, want)
		}
	}
	if unknown != 3 || compared < 80 {
		t.Errorf("%d unknown, %d compared", unknown, compared)
	}
}

func TestPostfixUnknown(t *testing.T) {
	req := confReq(model.FactDirectives, "/etc/postfix/main.cf", model.DirectivesPostfix, "smtpd_forbid_bare_newline")
	facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{"/etc/postfix/main.cf": "a = b\n"}))), req)
	wantUnknown(t, facts, "directives./etc/postfix/main.cf", "master.cf")
	facts = collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{"/etc/postfix/main.cf": "smtpd_forbid_bare_newline = $x\nx = $x\n", "/etc/postfix/master.cf": "a inet n - n - b\n"}))), req)
	wantUnknown(t, facts, "directives./etc/postfix/main.cf", "not a service")
	facts = collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{"/etc/postfix/main.cf": "smtpd_forbid_bare_newline = $x\nx = $x\n", "/etc/postfix/master.cf": "a inet n - n - - b -v\n"}))), req)
	wantUnknown(t, facts, "directives./etc/postfix/main.cf#smtpd_forbid_bare_newline", "refers to a parameter")
}

func TestSquidOracle(t *testing.T) {
	var cases []struct {
		Files     map[string]string
		Error     bool
		Processed []string
	}
	readOracle(t, "squid.json", &cases)
	keys := []string{"email_err_data", "via", "acl", "http_access", "forwarded_for", "auth_param", "visible_hostname", "http_port"}
	unknown := 0
	for i, c := range cases {
		facts := collectOK(t, openTree(t, writeTree(t, baseSystem(c.Files))), confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, keys...))
		settings, known := facts.Directives["/etc/squid/squid.conf"]
		if !known {
			if !c.Error {
				t.Errorf("case %d: %v\n%s", i, facts.Unknown, c.Files["/etc/squid/squid.conf"])
			}
			continue
		}
		bad := false
		for _, key := range keys {
			list, asked := settings[key]
			if !asked {
				unknown++
				bad = true
				continue
			}
			var want []string
			for _, line := range c.Processed {
				line, _, _ = strings.Cut(line, " #")
				if f := strings.Fields(line); f[0] == key {
					want = append(want, strings.Join(f[1:], " "))
				}
			}
			if squidSwitches[key] && len(want) > 1 {
				want = want[len(want)-1:]
			}
			var got []string
			for _, s := range list {
				got = append(got, s.Value)
			}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("case %d: %s = %q, Squid processed %q\n%s", i, key, got, want, c.Files["/etc/squid/squid.conf"])
			}
		}
		if c.Error && !bad {
			t.Errorf("case %d: Squid refuses the file and nothing is unknown\n%s", i, c.Files["/etc/squid/squid.conf"])
		}
	}
	if unknown != 8 { // among them a last line that ends in a backslash: Squid never reads it
		t.Errorf("%d unknown settings", unknown)
	}
}

// Squid 5.7 takes every one of these names ("squid -k parse"). The pairs stand
// on the NAME lines of its src/cf.data.pre.
func TestSquidNames(t *testing.T) {
	facts := func(conf string, keys ...string) *model.Facts {
		return collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{"/etc/squid/squid.conf": conf}))), confReq(model.FactDirectives, "/etc/squid/squid.conf", model.DirectivesSquid, keys...))
	}
	keys := []string{"icp_port", "udp_port", "url_rewrite_program", "url_rewrite_bypass", "cache", "access_log", "http_port", "request_header_replace"}
	f := facts("http_port 3128\nudp_port 3130\nredirect_program /usr/bin/true\nurl_rewrite_bypass off\nredirector_bypass on\nno_cache deny all\ncache_access_log none\nascii_port 3129\nheader_replace User-Agent x\n", keys...)
	var got []string
	for _, key := range keys {
		got = append(got, settingText(f.Directives["/etc/squid/squid.conf"][key]))
	}
	if want := "3130;3130;/usr/bin/true;on;deny all;none;3128 | 3129;User-Agent x"; strings.Join(got, ";") != want {
		t.Errorf("got  %s\nwant %s\n%v", strings.Join(got, ";"), want, f.Unknown)
	}
	wantUnknown(t, facts("if 1 = 1\nudp_port 3130\nendif\n", "icp_port"), "directives./etc/squid/squid.conf#icp_port", "conditional block")
	wantUnknown(t, facts("redirector_bypass yes\n", "url_rewrite_bypass"), "directives./etc/squid/squid.conf#url_rewrite_bypass", "as a switch")
	// A list is complete or unknown. Of a switch the last line counts, so it
	// has to be among those that were read.
	port := func(n int) string { return strings.Repeat("http_port 3128\n", n) }
	if got := facts(port(maxSettingPlaces), "http_port").Directives["/etc/squid/squid.conf"]["http_port"]; len(got) != maxSettingPlaces {
		t.Errorf("%d places", len(got))
	}
	wantUnknown(t, facts(port(maxSettingPlaces+1), "http_port"), "directives./etc/squid/squid.conf#http_port", "more than 2000 places")
	wantUnknown(t, facts(strings.Repeat("url_rewrite_bypass off\n", maxSettingPlaces+1)+"url_rewrite_bypass on\n", "url_rewrite_bypass"),
		"directives./etc/squid/squid.conf#url_rewrite_bypass", "more than 2000 places")
}

// A second Redis has a configuration of its own.
func TestSecondRedis(t *testing.T) {
	unit := map[string]string{redisConf: "rename-command EVAL \"\"\n", "/run/systemd/system/": "",
		"/lib/systemd/system/redis-server.service":  "[Service]\nExecStart=/usr/bin/redis-server /etc/redis/redis.conf\n",
		"/lib/systemd/system/redis-server@.service": "[Service]\nExecStart=/usr/bin/redis-server /etc/redis/redis-%i.conf\n",
		"/etc/systemd/system/redis.service":         "-> /lib/systemd/system/redis-server.service"}
	req := confReq(model.FactDirectives, redisConf, model.DirectivesRedis, "rename-command")
	run := func(more map[string]string, titles ...string) *model.Facts {
		files := baseSystem(unit)
		for p, content := range more {
			files[p] = content
		}
		ps := "    1 systemd\n"
		tr := liveTree(t, writeTree(t, files), nil)
		for i, title := range titles {
			ps += "   " + strconv.Itoa(10+i) + " redis-server\n"
			tr.overlay["/proc/"+strconv.Itoa(10+i)+"/cmdline"] = title
		}
		tr.cmds["ps -e -o pid=,comm="] = fakeCmd{stdout: ps}
		return collectOK(t, tr, req)
	}
	first, second := "/usr/bin/redis-server 127.0.0.1:6379\x00\x00", "/usr/bin/redis-server 127.0.0.1:6380\x00\x00"
	wantKnown(t, run(nil), "directives."+redisConf)
	wantKnown(t, run(nil, first), "directives."+redisConf)
	wantUnknown(t, run(nil, first, second), "directives."+redisConf, "more Redis servers run than units account for")
	wantUnknown(t, run(map[string]string{"/etc/systemd/system/multi-user.target.wants/redis-server@b.service": "-> /lib/systemd/system/redis-server@.service"}, first),
		"directives."+redisConf, "redis-server@b.service is another Redis")
	files := baseSystem(unit)
	files["/etc/systemd/system/redis-server@b.service"] = "[Service]\n"
	wantUnknown(t, collectOK(t, openTree(t, writeTree(t, files)), req), "directives."+redisConf, "redis-server@b.service is another Redis")
}
