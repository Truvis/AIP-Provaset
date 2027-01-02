package collect

import (
	"reflect"
	"strings"
	"testing"

	"provaset/internal/model"
)

// marker stands for a secret in every fixture. No facts document may hold it.
const marker = "MARKER-s3cr3t"

// noMarker fails the test when a secret of a fixture is in the facts, the
// reasons included.
func noMarker(t *testing.T, facts *model.Facts) {
	t.Helper()
	if doc := string(checkFactsSchema(t, facts)); strings.Contains(doc, "MARKER") {
		t.Errorf("a secret leaked into the facts: %s", doc)
	}
}

// settingText renders the places of a key for comparison.
func settingText(list []model.Setting) string {
	var out []string
	for _, s := range list {
		text := s.Value
		if s.Redacted {
			text = "<secret>"
		}
		if s.Context != "" {
			text += "@" + s.Context
		}
		out = append(out, text)
	}
	return strings.Join(out, " | ")
}

func TestSambaOracle(t *testing.T) {
	var cases []struct {
		Files    map[string]string
		Error    bool
		Testparm map[string]*string
	}
	readOracle(t, "samba.json", &cases)
	// The value testparm prints for a parameter that nothing sets.
	defaults := map[string]string{
		"read only": "Yes", "vfs objects": "", "guest ok": "No", "fruit:metadata": "", "nt pipe support": "Yes",
		"server role": "auto", "wins hook": "", "wins support": "No",
	}
	compared, unknown := 0, 0
	for i, c := range cases {
		var keys []string
		for _, section := range []string{"global", "a", "b", "c d"} {
			for param := range defaults {
				keys = append(keys, section+"/"+param)
			}
		}
		tr := openTree(t, writeTree(t, baseSystem(c.Files)))
		facts := collectOK(t, tr, confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, keys...))
		settings, known := facts.Ini["/etc/samba/smb.conf"]
		if c.Error {
			if known && c.Files["/etc/samba/smb.conf"] != "" {
				// A bad switch is only noticed on the key that has it.
				for _, key := range keys {
					if reasonOf(facts, model.UnknownConfKey("ini", "/etc/samba/smb.conf", key)) != "" {
						known = false
					}
					if list := settings[key]; strings.HasSuffix(key, "read only") && len(list) > 0 && !isSambaSwitch(list[0].Value) {
						known = false // setting_on is unknown for it
					}
				}
				if known {
					t.Errorf("case %d: testparm refuses the file and the collector reads it\n%q", i, c.Files)
				}
			}
			continue
		}
		if !known {
			unknown++
			continue
		}
		for _, key := range keys {
			section, param, _ := strings.Cut(key, "/")
			want := ""
			if v := c.Testparm[key]; v != nil {
				want = *v
			}
			list, asked := settings[key]
			if !asked {
				unknown++
				continue
			}
			compared++
			if want == "?" { // testparm knows no such section
				if len(list) != 0 {
					t.Errorf("case %d, %s: %s, testparm knows no such section\n%q", i, key, settingText(list), c.Files)
				}
				continue
			}
			got := defaults[param]
			if param == "vfs objects" && len(list) == 0 && len(settings["global/server role"]) > 0 &&
				strings.HasPrefix(settings["global/server role"][0].Value, "active directory") {
				continue // a domain controller has another default, which AUTHORING.md names
			}
			if len(list) > 0 {
				got = list[0].Value
				if param == "vfs objects" {
					got = strings.Join(list[0].Args, " ")
				}
			}
			if section != "global" && (param == "server role" || strings.HasPrefix(param, "wins") || param == "nt pipe support") {
				continue // testparm prints the default of a global parameter for a share
			}
			if len(list) > 1 || !sameSambaValue(got, want) {
				t.Errorf("case %d, %s: got %q, testparm says %q\n%s", i, key, settingText(list), want, c.Files["/etc/samba/smb.conf"])
			}
		}
	}
	if compared < 3000 || unknown > 400 {
		t.Errorf("%d values compared, %d unknown", compared, unknown)
	}
}

func sameSambaValue(got, want string) bool {
	word := func(s string) string {
		switch strings.ToLower(s) {
		case "yes", "true", "1", "on":
			return "yes"
		case "no", "false", "0", "off":
			return "no"
		case "standalone server", "standalone":
			return "standalone"
		}
		return strings.ToLower(strings.TrimSpace(s))
	}
	return word(got) == word(want)
}

func TestSamba(t *testing.T) {
	const conf = `
[global]
   workgroup = LAB
   server role = Active Directory Domain Controller
   ldap admin password = ` + marker + `
   vfs objects = acl_xattr
   passdb backend = ldapsam:ldap://admin:` + marker + `@ldap.example.test
[mac]
   path = /srv/mac
   vfs objects = "fruit", streams_xattr
   writeable = yes
[win]
   path = /srv/win
   fruit:metadata = stream
[homes]
   read only = no
`
	smb := "/etc/samba/smb.conf"
	req := confReq(model.FactIni, smb, model.IniSamba, "*/vfs objects", "*/read only", "*/writable", "global/server role",
		"global/wins hook", "MAC/path", "homes/vfs object", "nosuch/path", "global/ldap admin password", "global/passdb backend", "*/fruit:metadata")
	facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{smb: conf}))), req)
	noMarker(t, facts)
	want := map[string]string{
		"*/vfs objects":              `acl_xattr@global | "fruit", streams_xattr@mac | acl_xattr@win | acl_xattr@homes`,
		"*/read only":                "no@mac | no@homes",
		"*/writable":                 "yes@mac | yes@homes",
		"global/server role":         "active directory domain controller@global",
		"global/wins hook":           "",
		"MAC/path":                   "/srv/mac@mac",
		"homes/vfs object":           "acl_xattr@homes",
		"nosuch/path":                "",
		"global/ldap admin password": "<secret>@global",
		"global/passdb backend":      "ldapsam:ldap://ldap.example.test@global",
		"*/fruit:metadata":           "stream@win",
	}
	for key, text := range want {
		if got := settingText(facts.Ini[smb][key]); got != text {
			t.Errorf("%s = %s, want %s", key, got, text)
		}
	}
	mac := facts.Ini[smb]["*/vfs objects"][1]
	if !reflect.DeepEqual(mac.Args, []string{"fruit", "streams_xattr"}) || mac.Block != facts.Ini[smb]["*/read only"][0].Block {
		t.Errorf("the share mac: %+v", mac)
	}
}

// Samba compares the name of the global section without white space and case.
// testparm of 4.11.6 reads all of these as [global], and the name of
// a share as it is written.
func TestSambaGlobalSection(t *testing.T) {
	smb := "/etc/samba/smb.conf"
	for header, want := range map[string]string{"[global]": "yes@global", "[ GLOBAL ]": "yes@global", "[ glo bal ]": "yes@global", "[glo\tbals]": "yes@global", "[\"global\"]": "", "[global2]": ""} {
		facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{smb: "[a b]\npath=/a\n" + header + "\nwins support = yes\n"}))), confReq(model.FactIni, smb, model.IniSamba, "global/wins support", "ab/path"))
		if got := settingText(facts.Ini[smb]["global/wins support"]); got != want {
			t.Errorf("%s: %q, want %q", header, got, want)
		}
		if got := settingText(facts.Ini[smb]["ab/path"]); got != "" {
			t.Errorf("[a b] was read as [ab]: %s", got)
		}
	}
}

func TestSambaUnknown(t *testing.T) {
	smb := "/etc/samba/smb.conf"
	unit := func(exec string) map[string]string {
		return map[string]string{smb: "[global]\nserver role = standalone\n[a]\npath=/a\n", "/usr/lib/systemd/system/smbd.service": "[Service]\n" + exec}
	}
	cases := []struct {
		name   string
		files  map[string]string
		path   string // unknown path below "ini./etc/samba/smb.conf", "-" for none
		reason string
	}{
		{"no file", nil, "", "does not exist"},
		{"registry", map[string]string{smb: "[global]\nconfig backend = registry\n"}, "", "registry"},
		{"include of the registry", map[string]string{smb: "[global]\ninclude = registry\n"}, "", "registry"},
		{"include by client", map[string]string{smb: "[global]\ninclude = /etc/samba/%m.conf\n"}, "", "depends on the client"},
		{"shares in the registry", map[string]string{smb: "[global]\nregistry shares = yes\n"}, "#*/vfs objects", "registry"},
		{"include that cannot be read", map[string]string{smb: "[global]\ninclude = /etc/samba/dir\n", "/etc/samba/dir/": ""}, "", "not a regular file"},
		{"include loop", map[string]string{smb: "[global]\ninclude = /etc/samba/smb.conf\n"}, "", "too many"},
		{"binary", map[string]string{smb: "[global]\x00\n"}, "", "not a text file"},
		{"copy", map[string]string{smb: "[t]\nvfs objects=fruit\n[a]\ncopy = t\n"}, "#*/vfs objects", "copies another"},
		{"another file on the command line", unit("ExecStart=/usr/sbin/smbd --foreground --configfile=/etc/samba/other.conf\n"), "", "/etc/samba/other.conf"},
		{"the same file on the command line", unit("ExecStart=/usr/sbin/smbd -s /etc/samba/smb.conf\n"), "-", ""},
		{"an option on the command line", unit("ExecStart=/usr/sbin/smbd --foreground --option=server\\ role=standalone\n"), "#global/server role", "command line of smbd.service"},
		{"an option from the environment", unit("EnvironmentFile=-/etc/default/samba\nExecStart=/usr/sbin/smbd $SMBDOPTIONS\n"), "-", ""},
		{"a shell in between", unit("ExecStart=/bin/sh -c \"exec smbd --option=x=y\"\n"), "", "options of its own"},
	}
	for _, c := range cases {
		files := baseSystem(c.files)
		if c.name == "an option from the environment" {
			files["/etc/default/samba"] = "# options\nSMBDOPTIONS=\"--option='server role=standalone'\"\n"
			c.path, c.reason = "#global/server role", "command line of smbd.service"
		}
		facts := collectOK(t, openTree(t, writeTree(t, files)), confReq(model.FactIni, smb, model.IniSamba, "*/vfs objects", "global/server role"))
		if c.path == "-" {
			if len(facts.Unknown) != 0 {
				t.Errorf("%s: unknown %v", c.name, facts.Unknown)
			}
			continue
		}
		if reason := reasonOf(facts, "ini."+smb+c.path); !strings.Contains(reason, c.reason) || reason == "" {
			t.Errorf("%s: %s has reason %q, want %q; %v", c.name, c.path, reason, c.reason, facts.Unknown)
		}
	}
	// A running process with a file of its own.
	tr := liveTree(t, writeTree(t, baseSystem(map[string]string{smb: "[global]\n"})), map[string]fakeCmd{
		"ps -e -o pid=,comm=": {stdout: "    1 init\n   77 smbd\n"},
	})
	tr.overlay["/proc/77/environ"] = "HOME=/\x00"
	tr.overlay["/proc/77/cmdline"] = "/usr/sbin/smbd\x00-D\x00-s\x00/srv/smb.conf\x00"
	facts := collectOK(t, tr, confReq(model.FactIni, smb, model.IniSamba, "global/server role"))
	wantUnknown(t, facts, "ini."+smb, "a running smbd reads the configuration file /srv/smb.conf")
}

func TestGrafanaOracle(t *testing.T) {
	var cases []struct {
		Ini      string
		Env      map[string]string
		Args     []string
		Error    bool
		Settings map[string]*string
	}
	readOracle(t, "grafana.json", &cases)
	defaults := map[string]string{"auth.anonymous/enabled": "false", "auth.anonymous/org_name": "Main Org.", "auth.anonymous/org_role": "Viewer",
		"snapshots/public_mode": "false", "server/domain": "localhost"}
	compared := 0
	for i, c := range cases {
		env := ""
		for k, v := range c.Env {
			env += k + "=" + v + "\x00"
		}
		argv := append([]string{"grafana", "server", "--homepath=/usr/share/grafana", "--config=/etc/grafana/grafana.ini", "--packaging=docker",
			"cfg:default.log.mode=console", "cfg:default.paths.data=/var/lib/grafana"}, c.Args...)
		tr := liveTree(t, writeTree(t, baseSystem(map[string]string{"/etc/grafana/grafana.ini": c.Ini})), map[string]fakeCmd{
			"ps -e -o pid=,comm=": {stdout: "    1 grafana\n"},
		})
		tr.overlay["/proc/1/cmdline"] = strings.Join(argv, "\x00") + "\x00"
		tr.overlay["/proc/1/environ"] = "HOME=/\x00PASSWORD=" + marker + "\x00" + env
		var keys []string
		for key := range defaults {
			keys = append(keys, key)
		}
		facts := collectOK(t, tr, confReq(model.FactIni, "/etc/grafana/grafana.ini", model.IniGrafana, keys...))
		noMarker(t, facts)
		settings, known := facts.Ini["/etc/grafana/grafana.ini"]
		if known == c.Error {
			t.Errorf("case %d: Grafana refuses the file: %v, the collector reads it: %v (%v)", i, c.Error, known, facts.Unknown)
			continue
		}
		for key, list := range settings {
			got := defaults[key]
			if len(list) > 0 {
				got = list[0].Value
			}
			if key == "auth.anonymous/org_name" {
				// The API that was asked splits this text to look for URLs.
				if strings.Contains(got, "#") {
					continue
				}
				got = strings.Join(strings.Fields(strings.ReplaceAll(got, `"`, "")), " ")
			}
			compared++
			if want := *c.Settings[key]; got != want {
				t.Errorf("case %d, %s: got %q, Grafana says %q\n%s", i, key, got, want, c.Ini)
			}
		}
	}
	if compared < 90 {
		t.Errorf("only %d values compared", compared)
	}
}

func TestGrafanaStart(t *testing.T) {
	ini := "/etc/grafana/grafana.ini"
	files := baseSystem(map[string]string{
		ini: "[database]\npassword = " + marker + "\nurl = mysql://grafana:" + marker + "/x@db.example.test/grafana\n[auth.anonymous]\nenabled = false\n[a]\nenabled = true\n",
		"/usr/lib/systemd/system/grafana-server.service": "[Service]\nEnvironmentFile=/etc/default/grafana-server\nExecStart=/usr/share/grafana/bin/grafana server \\\n  --config=${CONF_FILE} \\\n  --packaging=deb\n",
		"/etc/default/grafana-server":                    "CONF_FILE=" + ini + "\n",
	})
	req := confReq(model.FactIni, ini, model.IniGrafana, "auth.anonymous/enabled", "database/password", "database/url", "*/enabled", "new/key")
	facts := collectOK(t, openTree(t, writeTree(t, files)), req)
	noMarker(t, facts)
	if got := settingText(facts.Ini[ini]["auth.anonymous/enabled"]) + ";" + settingText(facts.Ini[ini]["database/password"]) + ";" +
		settingText(facts.Ini[ini]["database/url"]) + ";" + settingText(facts.Ini[ini]["*/enabled"]); got !=
		"false@auth.anonymous;<secret>@database;mysql://db.example.test/grafana@database;false@auth.anonymous | true@a" {
		t.Errorf("got %s", got)
	}
	// A drop-in sets the variable. It goes before the file.
	files["/etc/systemd/system/grafana-server.service.d/override.conf"] = "[Service]\nEnvironment=\"GF_AUTH_ANONYMOUS_ENABLED=true\" GF_NEW_KEY=v GF_DATABASE_PASSWORD=" + marker + "\n"
	facts = collectOK(t, openTree(t, writeTree(t, files)), req)
	noMarker(t, facts)
	if got := settingText(facts.Ini[ini]["auth.anonymous/enabled"]) + settingText(facts.Ini[ini]["new/key"]); got != "true@auth.anonymousv@new" {
		t.Errorf("with a drop-in: %s", got)
	}
	wantKnown(t, facts, "ini."+ini+"#new/key")
	wantUnknown(t, facts, "ini."+ini+"#*/enabled", "environment variable GF_AUTH_ANONYMOUS_ENABLED")
	// Another file, and an environment that cannot be read.
	files["/etc/default/grafana-server"] = "CONF_FILE=/etc/grafana/other.ini\n"
	facts = collectOK(t, openTree(t, writeTree(t, files)), req)
	wantUnknown(t, facts, "ini."+ini, "/etc/grafana/other.ini")
	tr := liveTree(t, writeTree(t, baseSystem(map[string]string{ini: "[auth.anonymous]\n"})), map[string]fakeCmd{
		"ps -e -o pid=,comm=": {stdout: "    1 grafana\n"},
	})
	tr.overlay["/proc/1/cmdline"] = "grafana\x00server\x00"
	tr.fail["/proc/1/environ"] = permissionDenied
	facts = collectOK(t, tr, req)
	wantUnknown(t, facts, "ini."+ini, "environment of the running grafana cannot be read")
}

func TestPythonIni(t *testing.T) {
	text := "# c\n[DEFAULT]\nbase = 1\n[core]\nLoad_Examples = False\n  # inside\nlist = a,\n  b\n\n  c\nempty =\ncolon: x = y\n[Api]\nauth_backend = m.deny # not a comment\n"
	sections, defaults, err := parsePythonIni(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []iniSection{
		{"core", map[string]string{"load_examples": "False", "list": "a,\nb\n\nc", "empty": "", "colon": "x = y"}},
		{"Api", map[string]string{"auth_backend": "m.deny # not a comment"}},
	}
	if !reflect.DeepEqual(sections, want) || defaults["base"] != "1" {
		t.Errorf("got %q %q", sections, defaults)
	}
	for _, bad := range []string{"a = 1\n", "[a]\nx = 1\nx = 2\n", "[a]\n[a]\n", "[a]\nword\n", "[a]\n= 1\n"} {
		if _, _, err := parsePythonIni(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestAirflowOracle(t *testing.T) {
	var cases []struct {
		Cfg          string
		Env          map[string]string
		Error        string
		LoadExamples any    `json:"load_examples"`
		AuthBackend  string `json:"auth_backend"`
	}
	readOracle(t, "airflow.json", &cases)
	const path = "/opt/airflow/airflow.cfg"
	unknown := 0
	for i, c := range cases {
		tr := liveTree(t, writeTree(t, baseSystem(map[string]string{path: c.Cfg})), map[string]fakeCmd{
			"ps -e -o pid=,comm=": {stdout: "    1 dumb-init\n    8 airflow\n    9 airflow\n"},
		})
		env := "SECRET=" + marker + "\x00"
		for k, v := range c.Env {
			env += k + "=" + v + "\x00"
		}
		for _, pid := range []string{"8", "9"} {
			tr.overlay["/proc/"+pid+"/cmdline"] = "/usr/bin/python\x00/usr/bin/airflow\x00webserver\x00"
			tr.overlay["/proc/"+pid+"/environ"] = env
		}
		for _, pid := range []string{"1", "8", "9"} { // everything in the image runs as one user
			tr.overlay["/proc/"+pid+"/status"] = statusOf(50000)
		}
		facts := collectOK(t, tr, confReq(model.FactIni, path, model.IniAirflow, "core/load_examples", "api/auth_backend"))
		noMarker(t, facts)
		settings, known := facts.Ini[path]
		if !known {
			if unknown++; c.Error == "" && !strings.Contains(c.Cfg, "]]") {
				t.Errorf("case %d: unknown (%v), Airflow reads it\n%s", i, facts.Unknown, c.Cfg)
			}
			continue
		}
		if c.Error != "" {
			t.Errorf("case %d: read, Airflow says %s\n%s", i, c.Error, c.Cfg)
			continue
		}
		backend := "airflow.api.auth.backend.default"
		if list := settings["api/auth_backend"]; len(list) == 1 {
			backend = list[0].Value
		}
		if backend != c.AuthBackend {
			t.Errorf("case %d: auth_backend %q, Airflow says %q\n%s", i, backend, c.AuthBackend, c.Cfg)
		}
		examples := any(true)
		if list, asked := settings["core/load_examples"]; !asked {
			examples = "error"
		} else if len(list) == 1 {
			switch strings.ToLower(strings.TrimSpace(list[0].Value)) {
			case "true", "t", "1":
			case "false", "f", "0":
				examples = false
			default:
				examples = "error" // neither on nor off for an expression
			}
		}
		if examples != c.LoadExamples && !strings.Contains(c.Cfg, "# why") {
			t.Errorf("case %d: load_examples %v, Airflow says %v\n%s", i, examples, c.LoadExamples, c.Cfg)
		}
	}
	if unknown > 7 {
		t.Errorf("%d of %d cases are unknown", unknown, len(cases))
	}
}

func TestAirflow(t *testing.T) {
	const path = "/opt/airflow/airflow.cfg"
	cfg := "[core]\nfernet_key = " + marker + "\nsql_alchemy_conn = postgresql+psycopg2://airflow:" + marker + "/a@db/airflow\nhidden_cmd = cat /run/x\n" +
		"[celery]\nbroker_url = redis://:" + marker + "@redis:6379/0\n[a]\nx = %(fernet_key)s\n"
	req := confReq(model.FactIni, path, model.IniAirflow, "core/fernet_key", "core/sql_alchemy_conn", "celery/broker_url", "core/hidden", "a/x", "*/x")
	files := baseSystem(map[string]string{path: cfg})
	facts := collectOK(t, openTree(t, writeTree(t, files)), req)
	noMarker(t, facts)
	got := settingText(facts.Ini[path]["core/fernet_key"]) + ";" + settingText(facts.Ini[path]["core/sql_alchemy_conn"]) + ";" + settingText(facts.Ini[path]["celery/broker_url"])
	if got != "<secret>@core;<secret>@core;redis://redis:6379/0@celery" {
		t.Errorf("got %s", got)
	}
	wantUnknown(t, facts, "ini."+path+"#core/hidden", "taken from somewhere else")
	wantUnknown(t, facts, "ini."+path+"#a/x", "put together")
	files["/etc/systemd/system/airflow-webserver.service"] = "[Service]\nEnvironment=AIRFLOW__CORE__HIDDEN_CMD=x AIRFLOW__A__X=1\nExecStart=/usr/bin/airflow webserver\n"
	facts = collectOK(t, openTree(t, writeTree(t, files)), req)
	if got := settingText(facts.Ini[path]["a/x"]); got != "1@a" {
		t.Errorf("from the unit: %q %v", got, facts.Unknown)
	}
	wantUnknown(t, facts, "ini."+path+"#*/x", "environment variable")
}

func TestRedactUserInfo(t *testing.T) {
	cases := map[string]string{
		"http://host/a@b":                     "http://host/a@b",
		"http://u:p@host/":                    "http://host/",
		"http://token@host/":                  "http://host/",
		"postgres://u:p/a@ss@host/db":         "postgres://host/db",
		"redis://:pw@h:6379/0":                "redis://h:6379/0",
		"a http://u:p@h1/x b https://v:q@h2/": "a http://h1/x b https://h2/",
		"mongodb://u:p%40x@h1:1,h2:2/db?a=b":  "mongodb://<redacted>@h1:1,h2:2/db?a=b",
		// A condition asks how many captures a rule uses, so the mark stays where they stood.
		"http://$1:$2@host/":                    "http://<redacted>@host/",
		"http://$1:pw@host/$2 redirect":         "http://<redacted>@host/$2 redirect",
		"http://%1:%{REMOTE_USER}@host/":        "http://<redacted>@host/",
		"http://<redacted>@host/ https://u@h":   "http://<redacted>@host/ https://h",
		"ldapsam:ldap://h":                      "ldapsam:ldap://h",
		"user@host":                             "user@host",
		`ProxyPass / "http://admin:x@back:80/"`: `ProxyPass / "http://back:80/"`,
		"db+mysql://u:a:b@h/x":                  "db+mysql://h/x",
	}
	for in, want := range cases {
		if got := redactUserInfo(in); got != want {
			t.Errorf("redactUserInfo(%q) = %q, want %q", in, got, want)
		}
	}
}

// Requests of several detections for one file are served together.
func TestConfRequestsAreJoined(t *testing.T) {
	smb := "/etc/samba/smb.conf"
	tr := openTree(t, writeTree(t, baseSystem(map[string]string{smb: "[global]\nk1 = a\nk40 = b\n"})))
	var reqs []model.FactRequest
	for i := 0; i < 4; i++ {
		var keys []string
		for n := 0; n < 20; n++ {
			keys = append(keys, "global/k"+itoa(i*20+n))
		}
		reqs = append(reqs, confReq(model.FactIni, smb, model.IniSamba, keys...))
	}
	reqs = append(reqs, confReq(model.FactIni, smb, model.IniSamba, "global/k1"))
	facts := collectOK(t, tr, reqs...)
	if len(facts.Ini[smb]) != 80 || settingText(facts.Ini[smb]["global/k1"]) != "a@global" || settingText(facts.Ini[smb]["global/k40"]) != "b@global" {
		t.Errorf("%d keys: %v", len(facts.Ini[smb]), facts.Unknown)
	}
	facts = collectOK(t, tr, confReq(model.FactIni, smb, model.IniSamba, "global/a"), confReq(model.FactIni, smb, model.IniGrafana, "global/b"))
	wantUnknown(t, facts, "ini."+smb, "two different formats")
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

// Every format of the catalogue has a reader, and no reader is without one.
func TestEveryFormatHasAReader(t *testing.T) {
	for _, fact := range model.RequestableFacts() {
		if !model.UsesKeys(fact) || model.FormatsOf(fact) == nil {
			continue
		}
		formats := model.FormatsOf(fact)
		if len(confReaders[fact]) != len(formats) {
			t.Errorf("%s: %d readers for %v", fact, len(confReaders[fact]), formats)
		}
		for _, f := range formats {
			if confReaders[fact][f] == nil {
				t.Errorf("%s has no reader for %s", fact, f)
			}
		}
	}
}

// smbd serves the shares that accounts made with "net usershare" next to those
// of smb.conf. One of them took a file without a password in a test with Samba
// 4.17, and the facts said that no share allows guests.
func TestSambaUserShares(t *testing.T) {
	const smb = "/etc/samba/smb.conf"
	conf := "[global]\nusershare allow guests = yes\n[a]\npath = /a\nguest ok = no\n"
	keys := []string{"*/guest ok", "a/guest ok", "pub/guest ok", "global/server role"}
	run := func(more map[string]string, fail string) *model.Facts {
		files := baseSystem(map[string]string{smb: conf})
		for p, content := range more {
			files[p] = content
		}
		tr := liveTree(t, writeTree(t, files), nil)
		if fail != "" {
			tr.fail[fail] = permissionDenied
		}
		return collectOK(t, tr, confReq(model.FactIni, smb, model.IniSamba, keys...))
	}
	unknown := func(f *model.Facts) (out string) {
		for _, key := range keys {
			if reasonOf(f, "ini."+smb+"#"+key) != "" {
				out += key + ";"
			}
		}
		return out
	}
	share := map[string]string{"/var/lib/samba/usershares/pub": "#VERSION 2\npath=/srv/u\ncomment=c\nusershare_acl=S-1-1-0:F,\nguest_ok=y\nsharename=pub\n"}
	for _, c := range []struct {
		name string
		more map[string]string
		fail string
		want string
	}{
		{"no such directory", nil, "", ""},
		{"an empty one", map[string]string{"/var/lib/samba/usershares/": ""}, "", ""},
		{"a share", share, "", "*/guest ok;pub/guest ok;"},
		{"a directory that cannot be listed", share, "/var/lib/samba/usershares", "*/guest ok;pub/guest ok;"},
		{"switched off", map[string]string{"/var/lib/samba/usershares/pub": "x", smb: conf + "[global]\nusershare max shares = 0\n"}, "", ""},
		{"another directory", map[string]string{"/srv/shares/PUB": "x", smb: conf + "[global]\nusershare path = /srv/shares\n"}, "", "*/guest ok;pub/guest ok;"},
	} {
		if got := unknown(run(c.more, c.fail)); got != c.want {
			t.Errorf("%s: unknown %q, want %q", c.name, got, c.want)
		}
	}
	if got := settingText(run(nil, "").Ini[smb]["*/guest ok"]); got != "no@a" {
		t.Errorf("without such shares: %q", got)
	}
}

// The environment can name another file. Samba reads SMB_CONF_PATH, Airflow
// AIRFLOW_CONFIG and AIRFLOW_HOME.
func TestConfigurationNamedByTheEnvironment(t *testing.T) {
	const smb, cfg, ini = "/etc/samba/smb.conf", "/etc/airflow/airflow.cfg", "/etc/grafana/grafana.ini"
	base := map[string]string{smb: "[global]\n", cfg: "[api]\nauth_backend = x\n", ini: "[auth.anonymous]\nenabled = false\n",
		"/lib/systemd/system/smbd.service":              "[Service]\nExecStart=/usr/sbin/smbd --foreground\n",
		"/lib/systemd/system/airflow-webserver.service": "[Service]\nExecStart=/bin/airflow webserver\n",
		"/lib/systemd/system/grafana-server.service":    "[Service]\nExecStart=/usr/sbin/grafana server --config=/etc/grafana/grafana.ini\n"}
	reqs := []model.FactRequest{confReq(model.FactIni, smb, model.IniSamba, "global/server role"), confReq(model.FactIni, cfg, model.IniAirflow, "api/auth_backend"),
		confReq(model.FactIni, ini, model.IniGrafana, "auth.anonymous/enabled")}
	run := func(path, content string) *model.Facts {
		files := baseSystem(base)
		if path != "" {
			files["/etc/systemd/system/"+path] = "[Service]\nEnvironment=" + content + "\n"
		}
		return collectOK(t, openTree(t, writeTree(t, files)), reqs...)
	}
	for _, path := range []string{smb, cfg, ini} {
		wantKnown(t, run("", ""), "ini."+path)
	}
	wantUnknown(t, run("smbd.service.d/x.conf", "SMB_CONF_PATH=/srv/alt.conf"), "ini."+smb, "/srv/alt.conf")
	wantKnown(t, run("smbd.service.d/x.conf", "SMB_CONF_PATH="+smb), "ini."+smb)
	wantUnknown(t, run("airflow-webserver.service.d/x.conf", "AIRFLOW_CONFIG=/srv/airflow/airflow.cfg"), "ini."+cfg, "/srv/airflow/airflow.cfg")
	wantUnknown(t, run("airflow-webserver.service.d/x.conf", "AIRFLOW_HOME=/srv/airflow"), "ini."+cfg, "/srv/airflow/airflow.cfg")
	wantKnown(t, run("airflow-webserver.service.d/x.conf", "AIRFLOW_HOME=/etc/airflow"), "ini."+cfg)
	// systemd.unit(5): the changes for grafana-server.service are also looked
	// for in grafana-.service.d.
	facts := run("grafana-.service.d/env.conf", "GF_AUTH_ANONYMOUS_ENABLED=true")
	if got := settingText(facts.Ini[ini]["auth.anonymous/enabled"]); got != "true@auth.anonymous" {
		t.Errorf("a drop-in directory with a shortened name: %q %v", got, facts.Unknown)
	}
	if got := strings.Join(dropinDirs("a-b-c.service"), " "); got != "a-b-c.service.d a-b-.service.d a-.service.d" {
		t.Errorf("drop-in directories: %s", got)
	}
}
