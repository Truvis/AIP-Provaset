package collect

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"provaset/internal/model"
)

const (
	daemonJSON = "/etc/docker/daemon.json"
	mongodConf = "/etc/mongod.conf"
	dockerUnit = "/lib/systemd/system/docker.service"
)

func dockerFacts(t *testing.T, files map[string]string, keys ...string) *model.Facts {
	t.Helper()
	facts := collectOK(t, openTree(t, writeTree(t, baseSystem(files))), confReq(model.FactJSONConf, daemonJSON, model.JSONDocker, keys...))
	noMarker(t, facts)
	return facts
}

// Files that "dockerd --validate" refuses for their form are unknown here.
func TestDockerOracle(t *testing.T) {
	var cases []struct {
		JSON    string
		Args    []string
		OK      bool
		Message string
	}
	readOracle(t, "docker.json", &cases)
	for i, c := range cases {
		facts := dockerFacts(t, map[string]string{daemonJSON: c.JSON, dockerUnit: "[Service]\nExecStart=/usr/bin/dockerd " + strings.Join(c.Args, " ") + "\n"},
			"icc", "authorization-plugins", "debug")
		_, known := facts.JSONConf[daemonJSON]
		if c.OK && !known {
			t.Errorf("case %d: %v\n%s", i, facts.Unknown, c.JSON)
		}
		if strings.Contains(c.Message, "invalid character") && known || strings.Contains(c.Message, "unmarshal array into Go value") && known {
			t.Errorf("case %d: read, Docker says %s\n%s", i, c.Message, c.JSON)
		}
	}
}

func TestDocker(t *testing.T) {
	keys := []string{"authorization-plugins", "icc", "features.buildkit", "max-concurrent-downloads", "log-opts", "proxies.http-proxy", "nosuch", "hosts"}
	conf := `{"authorization-plugins": ["opa", "b"], "icc": false, "features": {"buildkit": true}, "max-concurrent-downloads": 3,
 "log-opts": {"max-size": "10m"}, "proxies": {"http-proxy": "http://u:` + marker + `@proxy.example.test:80"}, "Icc": true}`
	facts := dockerFacts(t, map[string]string{daemonJSON: conf}, keys...)
	s := facts.JSONConf[daemonJSON]
	got := settingText(s["authorization-plugins"]) + ";" + settingText(s["icc"]) + ";" + settingText(s["features.buildkit"]) + ";" +
		settingText(s["max-concurrent-downloads"]) + ";" + settingText(s["proxies.http-proxy"]) + ";" + settingText(s["nosuch"])
	if got != "opa,b;false;true;3;http://proxy.example.test:80;" || len(s["authorization-plugins"][0].Args) != 2 {
		t.Errorf("got %s", got)
	}
	wantUnknown(t, facts, "jsonconf."+daemonJSON+"#log-opts", "group of settings")

	// No file is the normal case. The options of the unit count.
	facts = dockerFacts(t, nil, keys...)
	if s, ok := facts.JSONConf[daemonJSON]; !ok || len(s["authorization-plugins"]) != 0 {
		t.Errorf("no file: %v %v", s, facts.Unknown)
	}
	unit := func(exec string) map[string]string {
		return map[string]string{dockerUnit: "[Service]\nExecStart=" + exec + "\n"}
	}
	facts = dockerFacts(t, unit("/usr/bin/dockerd -H fd:// --authorization-plugin=opa --icc --authorization-plugin b --containerd=/run/c.sock"), keys...)
	s = facts.JSONConf[daemonJSON]
	if got := settingText(s["authorization-plugins"]) + ";" + settingText(s["icc"]) + ";" + settingText(s["hosts"]); got != "opa,b@command line;true@command line;fd://@command line" {
		t.Errorf("options: %s %v", got, facts.Unknown)
	}
	wantUnknown(t, dockerFacts(t, unit("/usr/bin/dockerd --config-file /srv/d.json"), keys...), "jsonconf."+daemonJSON, "/srv/d.json")
	wantUnknown(t, dockerFacts(t, unit("/usr/local/bin/start-docker"), keys...), "jsonconf."+daemonJSON, "script")
	wantKnown(t, dockerFacts(t, unit("/usr/bin/dockerd --config-file=/etc/docker/daemon.json"), keys...), "jsonconf."+daemonJSON)
}

func mongodFacts(t *testing.T, files map[string]string, keys ...string) *model.Facts {
	t.Helper()
	facts := collectOK(t, openTree(t, writeTree(t, baseSystem(files))), confReq(model.FactYAMLConf, mongodConf, model.YAMLMongod, keys...))
	noMarker(t, facts)
	return facts
}

// "mongod --outputConfig" prints the settings it would start with.
func TestMongodOracle(t *testing.T) {
	var cases []struct {
		YAML   string
		Args   []string
		OK     bool
		Output string
	}
	readOracle(t, "mongod.json", &cases)
	keys := []string{"net.compression.compressors", "net.port", "net.bindIp", "security.authorization", "security.javascriptEnabled",
		"net.tls.allowInvalidCertificates", "net.tls.mode"}
	compared, unknown := 0, 0
	for i, c := range cases {
		files := map[string]string{mongodConf: c.YAML}
		notEmpty(files)
		c.YAML = files[mongodConf]
		facts := mongodFacts(t, map[string]string{mongodConf: c.YAML,
			"/lib/systemd/system/mongod.service": "[Service]\nExecStart=/usr/bin/mongod --config /etc/mongod.conf " + strings.Join(c.Args, " ") + "\n"}, keys...)
		s, known := facts.YAMLConf[mongodConf]
		if known && strings.Contains(c.Output, "duplicate key") {
			t.Errorf("case %d: read, mongod says %s", i, c.Output)
		}
		if !c.OK || !known {
			if c.OK {
				unknown++ // the older format "port = 27017"
			}
			continue
		}
		var tree map[string]any
		if err := yaml.Unmarshal([]byte(c.Output), &tree); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		for _, key := range keys {
			list, asked := s[key]
			if !asked {
				unknown++
				continue
			}
			var node any = tree
			for _, name := range strings.Split(key, ".") {
				m, _ := node.(map[string]any)
				node = m[name]
			}
			want := ""
			if node != nil {
				want = strings.TrimSpace(yamlText(t, node))
			}
			if compared++; settingText(list) != want {
				t.Errorf("case %d: %s = %q, mongod has %q\n%s", i, key, settingText(list), want, c.YAML)
			}
		}
	}
	if compared < 180 || unknown != 9 {
		t.Errorf("%d compared, %d unknown", compared, unknown)
	}
}

func yamlText(t *testing.T, v any) string {
	t.Helper()
	if s, ok := v.(string); ok {
		return s
	}
	out, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestMongodUnknown(t *testing.T) {
	key := "net.compression.compressors"
	unit := func(exec, conf string) map[string]string {
		return map[string]string{mongodConf: conf, "/lib/systemd/system/mongod.service": "[Service]\nEnvironment=\"OPTIONS=-f /etc/mongod.conf\"\nExecStart=" + exec + "\n"}
	}
	path := "yamlconf." + mongodConf
	wantKnown(t, mongodFacts(t, unit("/usr/bin/mongod $OPTIONS --fork --port=1", "net:\n"), key), path+"#"+key)
	wantUnknown(t, mongodFacts(t, unit("/usr/bin/mongod $OPTIONS --networkMessageCompressors=zlib", "net:\n"), key), path+"#"+key, "command line")
	wantUnknown(t, mongodFacts(t, unit("/usr/bin/mongod $OPTIONS --setParameter x=1", "net:\n"), key), path, "--setParameter")
	wantUnknown(t, mongodFacts(t, unit("/usr/bin/mongod -f /srv/m.conf", "net:\n"), key), path, "/srv/m.conf")
	wantUnknown(t, mongodFacts(t, unit("/usr/bin/mongod --dbpath /db", "net:\n"), key), path, "without a configuration file")
	for conf, reason := range map[string]string{
		"net:\n  compression:\n    compressors:\n      __exec: \"cat /x\"\n": "fetched when mongod starts",
		"a: &a {}\nnet:\n  compression:\n    compressors: *a\n":              "reference",
		"net:\n  compression:\n    compressors: {x: 1}\n":                    "group of settings",
	} {
		wantUnknown(t, mongodFacts(t, map[string]string{mongodConf: conf}, key), path+"#"+key, reason)
	}
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nnet: {port: 1}\n"
	if got := settingText(mongodFacts(t, map[string]string{mongodConf: bomb}, "net.port").YAMLConf[mongodConf]["net.port"]); got != "1" {
		t.Errorf("aliases are not expanded: %q", got)
	}
	facts := mongodFacts(t, map[string]string{mongodConf: "net:\n  tls:\n    certificateKeyFilePassword: " + marker + "\n"}, "net.tls.certificateKeyFilePassword")
	if got := settingText(facts.YAMLConf[mongodConf]["net.tls.certificateKeyFilePassword"]); got != "<secret>" {
		t.Errorf("a password: %q", got)
	}
}

// The option library of Docker takes a value in the same word as its letter,
// and letters of switches in front of it. testdata/oracle/docker.json has what
// dockerd says to these forms.
func TestDockerShortOptions(t *testing.T) {
	hosts := func(args string) *model.Facts {
		return dockerFacts(t, map[string]string{dockerUnit: "[Service]\nExecStart=/usr/bin/dockerd " + args + "\n"}, "hosts", "log-level")
	}
	for args, want := range map[string]string{
		"-Htcp://0.0.0.0:2375 -Hunix:///var/run/docker.sock": "tcp://0.0.0.0:2375,unix:///var/run/docker.sock@command line",
		"-H tcp://0.0.0.0:2375":                              "tcp://0.0.0.0:2375@command line",
		"-DHtcp://0.0.0.0:2375":                              "tcp://0.0.0.0:2375@command line",
		"-DH tcp://0.0.0.0:2375":                             "tcp://0.0.0.0:2375@command line",
		"-H=tcp://0.0.0.0:2375":                              "tcp://0.0.0.0:2375@command line",
		"-D=false --host=fd://":                              "fd://@command line",
		"-D -l debug":                                        "",
	} {
		facts := hosts(args)
		if got := settingText(facts.JSONConf[daemonJSON]["hosts"]); got != want {
			t.Errorf("%s: hosts %q, want %q; %v", args, got, want, facts.Unknown)
		}
	}
	if got := settingText(hosts("-D -ldebug").JSONConf[daemonJSON]["log-level"]); got != "debug@command line" {
		t.Errorf("-ldebug: %q", got)
	}
	for _, args := range []string{"-Dq", "-host tcp://127.0.0.1:1", "-xH tcp://127.0.0.1:1"} {
		wantUnknown(t, hosts(args), "jsonconf."+daemonJSON, "does not know")
	}
}

func TestMongodOlderNames(t *testing.T) {
	path := "yamlconf." + mongodConf
	run := func(conf, options string, keys ...string) *model.Facts {
		return mongodFacts(t, map[string]string{mongodConf: conf, "/lib/systemd/system/mongod.service": "[Service]\nExecStart=/usr/bin/mongod --config /etc/mongod.conf " + options + "\n"}, keys...)
	}
	facts := run("net:\n  ssl:\n    mode: preferSSL\n    CAFile: /y\n    PEMKeyPassword: "+marker+"\n", "", "net.tls.mode", "net.tls.CAFile", "net.ssl.mode", "net.tls.certificateKeyFilePassword")
	s := facts.YAMLConf[mongodConf]
	if got := settingText(s["net.tls.mode"]) + ";" + settingText(s["net.tls.CAFile"]) + ";" + settingText(s["net.ssl.mode"]) + ";" + settingText(s["net.tls.certificateKeyFilePassword"]); got != "preferTLS;/y;preferSSL;<secret>" {
		t.Errorf("got %s %v", got, facts.Unknown)
	}
	wantUnknown(t, run("net:\n  ssl:\n    mode: disabled\n  tls:\n    mode: allowTLS\n", "", "net.tls.mode"), path+"#net.tls.mode", "older name")
	wantUnknown(t, run("net:\n  ssl:\n    mode: maybe\n", "", "net.tls.mode"), path+"#net.tls.mode", "does not know its value")
	key := "net.compression.compressors"
	wantUnknown(t, run("net:\n", "-networkMessageCompressors zlib", key), path+"#"+key, "command line")
	wantUnknown(t, run("net:\n", "-sslMode allowSSL", key), path, "does not know")
	wantUnknown(t, run("net:\n", "-x", key), path, "does not know")
	wantKnown(t, run("net:\n", "-vv -auth", key), path+"#"+key)
	wantUnknown(t, mongodFacts(t, map[string]string{mongodConf: "net:\n", "/lib/systemd/system/mongod.service": "[Service]\nExecStart=/usr/bin/mongod -f/srv/m.conf\n"}, key), path, "/srv/m.conf")
}
