package collect

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// untouchable is a transport that fails the test when anything uses it. It
// proves that a rejected request never reaches a target.
type untouchable struct{ t *testing.T }

func (u untouchable) touched(what string) {
	u.t.Helper()
	u.t.Errorf("the transport was used: %s", what)
}
func (u untouchable) Kind() string { return model.TransportSSH }
func (u untouchable) ID() string   { return "untouchable" }
func (u untouchable) Live() bool   { return true }
func (u untouchable) Close() error { return nil }
func (u untouchable) Run(_ context.Context, argv []string, _ time.Duration) (*CommandResult, error) {
	u.touched("Run " + strings.Join(argv, " "))
	return nil, errors.New("untouchable")
}
func (u untouchable) ReadFile(_ context.Context, p string, _ int64) ([]byte, error) {
	u.touched("ReadFile " + p)
	return nil, errors.New("untouchable")
}
func (u untouchable) Stat(_ context.Context, p string) (FileInfo, error) {
	u.touched("Stat " + p)
	return FileInfo{}, errors.New("untouchable")
}
func (u untouchable) ReadDir(_ context.Context, p string) ([]DirEntry, error) {
	u.touched("ReadDir " + p)
	return nil, errors.New("untouchable")
}
func (u untouchable) ReadLink(_ context.Context, p string) (string, error) {
	u.touched("ReadLink " + p)
	return "", errors.New("untouchable")
}

// hostileRequests are requests that content must never get through: path
// traversal, denied files, paths outside the allowlist, and parameters that
// try to smuggle shell syntax or options.
var hostileRequests = []model.FactRequest{
	// path traversal
	fileReq("/etc/../etc/shadow"),
	fileReq("/etc/ssh/../shadow"),
	fileReq("/etc/.."),
	fileReq("/etc/./passwd"),
	fileReq("/etc//passwd"),
	fileReq("/etc/passwd/"),
	fileReq("etc/passwd"),
	fileReq("../etc/passwd"),
	fileReq("/opt/../../root/.ssh/id_rsa"),
	kvReq("/etc/..%2f..%2fshadow", model.KVSpace),
	kvReq("/etc/cups/../../root/.bash_history", model.KVSpace),
	sysctlReq("../../etc/passwd"),
	sysctlReq("kernel..hostname"),
	sysctlReq("kernel/hostname"),
	sysctlReq(".kernel.hostname"),
	// outside the allowlist
	fileReq("/root/.ssh/id_ed25519"),
	fileReq("/home/user/.aws/credentials"),
	fileReq("/var/lib/secret"),
	fileReq("/proc/1/environ"),
	fileReq("/proc/self/mem"),
	fileReq("/dev/sda"),
	fileReq("/"),
	fileReq("/etc"),
	fileReq("/etc/"),
	kvReq("/var/log/auth.log", model.KVSpace),
	kvReq("/tmp/x", model.KVEquals),
	// the deny list
	fileReq("/etc/shadow"),
	fileReq("/etc/shadow-"),
	fileReq("/etc/gshadow"),
	kvReq("/etc/shadow", model.KVSpace),
	fileReq("/etc/ssh/ssh_host_ed25519_key"),
	fileReq("/etc/ssh/ssh_host_rsa_key"),
	fileReq("/etc/ssh/keys/ssh_host_ecdsa_key"),
	kvReq("/etc/ssl/private/server.key", model.KVSpace),
	kvReq("/etc/ssl/private/server.KEY", model.KVSpace),
	fileReq("/etc/letsencrypt/live/example.com/privkey.pem"),
	fileReq("/opt/app/tls.Pem"),
	// shell syntax and option injection in paths
	fileReq("/etc/passwd; id"),
	fileReq("/etc/passwd;id"),
	fileReq("/etc/$(id)"),
	fileReq("/etc/`id`"),
	fileReq("/etc/a'b"),
	fileReq("/etc/a\"b"),
	fileReq("/etc/a b"),
	fileReq("/etc/a\nb"),
	fileReq("/etc/a\x00b"),
	fileReq("/etc/a|b"),
	fileReq("/etc/a&b"),
	fileReq("/etc/a>b"),
	fileReq("/etc/*"),
	fileReq("/etc/a?b"),
	fileReq("/etc/~root"),
	fileReq("/etc/a\\b"),
	fileReq("/etc/" + strings.Repeat("a", 200)),
	kvReq("/etc/app.conf\n/etc/shadow", model.KVSpace),
	// shell syntax and option injection in names
	unitReq("ssh.service; id"),
	unitReq("ssh.service;id"),
	unitReq("$(id).service"),
	unitReq("`id`.service"),
	unitReq("a'b.service"),
	unitReq("a\"b.service"),
	unitReq("a b.service"),
	unitReq("a\nb.service"),
	unitReq("a\tb"),
	unitReq("--help"),
	unitReq("-H"),
	unitReq("--root=/"),
	unitReq("../../etc/passwd"),
	unitReq("a/b.service"),
	unitReq(".."),
	unitReq("a..b"),
	unitReq(""),
	unitReq(strings.Repeat("a", 201)),
	procReq("nginx; id"),
	procReq("-e"),
	procReq("a|b"),
	procReq("a\nb"),
	procReq("$(reboot)"),
	procReq("a/b"),
	productReq("bash"),
	productReq("nginx; id"),
	productReq("nginx -V"),
	productReq("../nginx"),
	productReq("-v"),
	sysctlReq("kernel.hostname; id"),
	sysctlReq("kernel.hostname\n"),
	sysctlReq("$(id)"),
	sysctlReq("-w"),
	// wrong shapes
	{Fact: model.FactKV, Path: "/etc/x.conf"},
	{Fact: model.FactKV, Path: "/etc/x.conf", Format: "json"},
	{Fact: model.FactKV, Path: "/etc/x.conf", Format: "space; id"},
	{Fact: model.FactListeners, Name: "x"},
	{Fact: model.FactSSHD, Path: "/etc/ssh/sshd_config"},
	{Fact: model.FactNginx, Path: "/etc/shadow"},
	{Fact: model.FactUnit, Name: "ssh.service", Path: "/etc/shadow"},
	{Fact: model.FactFile, Path: "/etc/passwd", Name: "x"},
	// the facts with keys
	{Fact: model.FactKernel, Name: "x"},
	{Fact: model.FactKmod, Name: "a/../b"},
	{Fact: model.FactKmod, Name: "$(id)"},
	{Fact: model.FactKmod},
	{Fact: model.FactIni, Path: "/etc/shadow", Format: model.IniSamba, Keys: model.Keys("a/b")},
	{Fact: model.FactIni, Path: "/etc/x/../shadow", Format: model.IniSamba, Keys: model.Keys("a/b")},
	{Fact: model.FactIni, Path: "/etc/x.ini", Format: "any", Keys: model.Keys("a/b")},
	{Fact: model.FactIni, Path: "/etc/x.ini", Format: model.IniSamba},
	{Fact: model.FactDirectives, Path: "/etc/x.conf", Format: model.DirectivesRedis, Keys: model.Keys("a b")},
	{Fact: model.FactXMLConf, Path: "/etc/tomcat9/server.xml", Format: model.XMLTomcatServer, Keys: model.Keys("Connector@keystorePass")},
	{Fact: model.FactXMLConf, Path: "/etc/tomcat9/server.xml", Format: model.XMLTomcatServer, Keys: model.Keys("User@password")},
	{Fact: model.FactJSONConf, Path: "/etc/ssl/private/x.key", Format: model.JSONDocker, Keys: model.Keys("a")},
	{Fact: model.FactYAMLConf, Path: "/root/x.yaml", Format: model.YAMLMongod, Keys: model.Keys("a")},
	{Fact: model.FactHTTPD, Keys: model.Keys("$(id)")},
	{Fact: model.FactHTTPD},
	{Fact: model.FactPHP, Keys: model.Keys("a/b")},
	{Fact: model.FactPHP, Path: "/etc/shadow", Keys: model.Keys("a")},
	{Fact: "os"},
	{Fact: "pkg"},
	{Fact: "exec", Name: "id"},
	{Fact: "command", Name: "id"},
	{Fact: "FILE", Path: "/etc/passwd"},
	{},
}

func TestCollectRejectsHostileRequestsBeforeTouchingTheTarget(t *testing.T) {
	tr := untouchable{t}
	good := []model.FactRequest{listenersReq, unitReq("ssh.service")}
	for _, bad := range hostileRequests {
		// Alone, first and last: position must not matter.
		for _, reqs := range [][]model.FactRequest{{bad}, append([]model.FactRequest{bad}, good...), append(append([]model.FactRequest{}, good...), bad)} {
			facts, err := Collect(bg, tr, reqs)
			if err == nil || facts != nil {
				t.Errorf("request %+v was accepted", bad)
				continue
			}
			if !strings.HasPrefix(err.Error(), "invalid fact request: ") {
				t.Errorf("request %+v: error %q does not name the request as invalid", bad, err)
			}
		}
	}
}

// Every collector checks its own request again. Even if a caller skipped
// Collect's validation, a hostile parameter stops at the collector and the
// target is not touched.
func TestEveryCollectorRevalidatesItsRequest(t *testing.T) {
	collectors := map[string]func(*collector, model.FactRequest) error{
		model.FactUnit:       func(c *collector, r model.FactRequest) error { return c.collectUnit(bg, r) },
		model.FactListeners:  func(c *collector, r model.FactRequest) error { return c.collectListeners(bg, r) },
		model.FactSSHD:       func(c *collector, r model.FactRequest) error { return c.collectSSHD(bg, r) },
		model.FactNginx:      func(c *collector, r model.FactRequest) error { return c.collectNginx(bg, r) },
		model.FactKV:         func(c *collector, r model.FactRequest) error { return c.collectKV(bg, r) },
		model.FactFile:       func(c *collector, r model.FactRequest) error { return c.collectFile(bg, r) },
		model.FactSysctl:     func(c *collector, r model.FactRequest) error { return c.collectSysctl(bg, r) },
		model.FactProc:       func(c *collector, r model.FactRequest) error { return c.collectProc(bg, r) },
		model.FactProduct:    func(c *collector, r model.FactRequest) error { return c.collectProduct(bg, r) },
		model.FactKernel:     func(c *collector, r model.FactRequest) error { return c.collectKernel(bg, r) },
		model.FactKmod:       func(c *collector, r model.FactRequest) error { return c.collectKmod(bg, r) },
		model.FactHTTPD:      func(c *collector, r model.FactRequest) error { return c.collectHTTPD(bg, r) },
		model.FactPHP:        func(c *collector, r model.FactRequest) error { return c.collectPHP(bg, r) },
		model.FactIni:        func(c *collector, r model.FactRequest) error { return c.collectConf(bg, r) },
		model.FactDirectives: func(c *collector, r model.FactRequest) error { return c.collectConf(bg, r) },
		model.FactXMLConf:    func(c *collector, r model.FactRequest) error { return c.collectConf(bg, r) },
		model.FactJSONConf:   func(c *collector, r model.FactRequest) error { return c.collectConf(bg, r) },
		model.FactYAMLConf:   func(c *collector, r model.FactRequest) error { return c.collectConf(bg, r) },
		model.FactInstances:  func(c *collector, r model.FactRequest) error { return c.collectInstances(bg, r) },
	}
	if len(collectors) != len(model.RequestableFacts()) {
		t.Fatalf("%d collectors for %d requestable facts", len(collectors), len(model.RequestableFacts()))
	}
	for _, bad := range hostileRequests {
		for fact, run := range collectors {
			c := &collector{t: untouchable{t}, live: true, facts: &model.Facts{}}
			// Give the request to every collector, also to the wrong one.
			if err := run(c, bad); err == nil {
				t.Errorf("collector %s accepted %+v", fact, bad)
			}
			if len(c.facts.Unknown) != 0 || len(c.facts.Groups()) != 0 {
				t.Errorf("collector %s recorded something for %+v", fact, bad)
			}
		}
		c := &collector{t: untouchable{t}, live: true, facts: &model.Facts{}}
		if err := c.collectOne(bg, bad); err == nil {
			t.Errorf("collectOne accepted %+v", bad)
		}
	}
	// A valid request for another fact is refused as well.
	c := &collector{t: untouchable{t}, live: true, facts: &model.Facts{}}
	if err := c.collectKV(bg, fileReq("/etc/passwd")); err == nil {
		t.Error("the kv collector served a file request")
	}

	// The helpers that build paths and command lines check again, too.
	if _, err := sysctlPath("../../etc/passwd"); err == nil {
		t.Error("sysctlPath accepted a traversal")
	}
	if p, err := sysctlPath("net.ipv4.ip_forward"); err != nil || p != "/proc/sys/net/ipv4/ip_forward" {
		t.Errorf("sysctlPath = %q, %v", p, err)
	}
	if _, err := c.resolveRequested(bg, "/etc/../etc/shadow"); err == nil {
		t.Error("resolveRequested accepted a traversal")
	}
	if _, err := c.run(bg, "sh", "-c", "id"); !errors.Is(err, errInvalidArgv) {
		t.Errorf("a command outside the list was accepted: %v", err)
	}
	if _, err := c.run(bg, "systemctl", "is-enabled", "--", "a\nb"); !errors.Is(err, errInvalidArgv) {
		t.Errorf("a newline in an argument was accepted: %v", err)
	}
	if _, err := c.run(bg); !errors.Is(err, errInvalidArgv) {
		t.Errorf("an empty argv was accepted: %v", err)
	}
	if v := c.systemdEnabled(bg, "a; id"); v != nil {
		t.Error("systemdEnabled answered for an invalid name")
	}
	if v := c.systemdActive(bg, "--help"); v != nil {
		t.Error("systemdActive answered for an invalid name")
	}
	if _, reason := c.enabledFromFiles(bg, "../../etc/shadow"); reason == "" {
		t.Error("enabledFromFiles answered for an invalid name")
	}
}

// A request path can be inside the allowlist and still lead somewhere else
// through a symbolic link on the target. The resolved path is checked
// against the deny list and the allowed directories again.
func TestSymlinkTargetsAreCheckedAgain(t *testing.T) {
	const secret = "SECRET-HASH-DO-NOT-LEAK"
	root := writeTree(t, map[string]string{
		"etc/os-release":               "ID=debian\nVERSION_ID=12\n",
		"etc/shadow":                   "root:" + secret + ":19000:0:99999:7:::\n",
		"etc/gshadow":                  "root:" + secret + "::\n",
		"etc/ssl/private/server.key":   "key " + secret + "\n",
		"etc/ssh/ssh_host_ed25519_key": "hostkey " + secret + "\n",
		"root/notes.txt":               "note " + secret + "\n",
		"run/secrets/db_password":      "password " + secret + "\n",
		"usr/share/app/defaults.conf":  "Mode safe\n",
		"run/app/generated.conf":       "Listen 8080\n",
		"etc/app/to-shadow.conf":       "-> /etc/shadow",
		"etc/app/to-shadow-rel.conf":   "-> ../shadow",
		"etc/app/to-key.conf":          "-> /etc/ssl/private/server.key",
		"etc/app/to-hostkey.conf":      "-> ../ssh/ssh_host_ed25519_key",
		"etc/app/to-root.conf":         "-> /root/notes.txt",
		"etc/app/to-hidden.conf":       "-> /run/secrets/db_password",
		"etc/app/chain.conf":           "-> chain2.conf",
		"etc/app/chain2.conf":          "-> /etc/gshadow",
		"etc/app/to-vendor.conf":       "-> /usr/share/app/defaults.conf",
		"etc/app/to-run.conf":          "-> /run/app/generated.conf",
		"etc/app/inside.conf":          "-> plain.conf",
		"etc/app/plain.conf":           "Mode plain\n",
		"etc/linkdir":                  "-> /root",
	})
	tr := openTree(t, root)
	denied := map[string]string{
		"/etc/app/to-shadow.conf":     "deny list",
		"/etc/app/to-shadow-rel.conf": "deny list",
		"/etc/app/to-key.conf":        "deny list",
		"/etc/app/to-hostkey.conf":    "deny list",
		"/etc/app/chain.conf":         "deny list",
		"/etc/app/to-root.conf":       "outside the allowed paths",
		"/etc/app/to-hidden.conf":     "outside the allowed paths",
		"/etc/linkdir/notes.txt":      "outside the allowed paths",
	}
	var reqs []model.FactRequest
	for p := range denied {
		reqs = append(reqs, kvReq(p, model.KVSpace), fileReq(p))
	}
	allowed := []string{"/etc/app/to-vendor.conf", "/etc/app/to-run.conf", "/etc/app/inside.conf", "/etc/app/plain.conf"}
	for _, p := range allowed {
		reqs = append(reqs, kvReq(p, model.KVSpace), fileReq(p))
	}
	facts := collectOK(t, tr, reqs...)

	for p, why := range denied {
		wantUnknown(t, facts, "kv."+p, why)
		wantUnknown(t, facts, "file."+p, why)
		if _, ok := facts.KV[p]; ok {
			t.Errorf("kv[%s] has a value", p)
		}
		if _, ok := facts.File[p]; ok {
			t.Errorf("file[%s] has a value", p)
		}
	}
	for _, p := range allowed {
		wantKnown(t, facts, "kv."+p)
		wantKnown(t, facts, "file."+p)
		if len(facts.KV[p]) != 1 || !facts.File[p].Exists {
			t.Errorf("%s: kv %v file %+v", p, facts.KV[p], facts.File[p])
		}
	}
	if strings.Contains(string(checkFactsSchema(t, facts)), secret) {
		t.Error("content of a denied file reached the facts")
	}
}

// The target's own configuration can name a denied file in an Include. The
// collector refuses to read it, and the fact is unknown.
func TestIncludesCannotPullInDeniedFiles(t *testing.T) {
	const secret = "PRIVATE-KEY-MATERIAL"
	root := writeTree(t, map[string]string{
		"etc/os-release":               "ID=debian\n",
		"etc/ssh/sshd_config":          "Port 22\nInclude /etc/ssh/ssh_host_*\n",
		"etc/ssh/ssh_host_ed25519_key": "PermitRootLogin " + secret + "\n",
		"etc/nginx/nginx.conf":         "http {\n include /etc/ssl/private/*.key;\n}\n",
		"etc/ssl/private/server.key":   "server_tokens " + secret + ";\n",
	})
	facts := collectOK(t, openTree(t, root), sshdReq, nginxReq)
	wantUnknown(t, facts, "sshd", "deny list")
	wantUnknown(t, facts, "nginx", "deny list")
	if facts.SSHD != nil || facts.Nginx != nil {
		t.Errorf("sshd %v nginx %v", facts.SSHD, facts.Nginx)
	}
	if strings.Contains(string(checkFactsSchema(t, facts)), secret) {
		t.Error("content of a denied file reached the facts")
	}

	// The same through a link with an innocent name.
	root = writeTree(t, map[string]string{
		"etc/os-release":             "ID=debian\n",
		"etc/nginx/nginx.conf":       "include /etc/nginx/conf.d/*.conf;\n",
		"etc/nginx/conf.d/tls.conf":  "-> /etc/ssl/private/server.key",
		"etc/ssl/private/server.key": "server_tokens " + secret + ";\n",
	})
	facts = collectOK(t, openTree(t, root), nginxReq)
	wantUnknown(t, facts, "nginx", "deny list")
	if strings.Contains(string(checkFactsSchema(t, facts)), secret) {
		t.Error("content of a denied file reached the facts through a link")
	}
}

// A source that is larger than its cap makes the fact unknown. It must
// never come out as an empty value, which would read as "nothing there".
func TestOversizedSourcesAreUnknownNotEmpty(t *testing.T) {
	const padding = "# padding line that is ignored by every parser\n"
	big := strings.Repeat(padding, DefaultMaxFileBytes/len(padding)+10)
	if len(big) <= DefaultMaxFileBytes {
		t.Fatal("test data is not over the cap")
	}
	root := writeTree(t, map[string]string{
		"etc/os-release":                   big + "ID=debian\n",
		"etc/app/big.conf":                 big + "Key value\n",
		"etc/ssh/sshd_config":              big + "PermitRootLogin no\n",
		"etc/nginx/nginx.conf":             "include /etc/nginx/conf.d/*.conf;\n",
		"etc/nginx/conf.d/big.conf":        big,
		"usr/lib/systemd/system/a.service": big,
		"var/lib/dpkg/status":              "Package: a\nStatus: install ok installed\nVersion: 1\n\n",
	})
	facts := collectOK(t, openTree(t, root), kvReq("/etc/app/big.conf", model.KVSpace), sshdReq, nginxReq, unitReq("a.service"),
		fileReq("/etc/app/big.conf"))
	for _, p := range []string{"os", "kv./etc/app/big.conf", "sshd", "nginx", "unit.a.service.enabled"} {
		wantUnknown(t, facts, p, "size cap")
	}
	if facts.OS != nil || facts.SSHD != nil || facts.Nginx != nil || facts.KV != nil {
		t.Errorf("an oversized source produced a value: os %v sshd %v nginx %v kv %v", facts.OS, facts.SSHD, facts.Nginx, facts.KV)
	}
	// Metadata of a large file is still fine: nothing is read.
	if f := facts.File["/etc/app/big.conf"]; !f.Exists || f.Size != int64(len(big)+len("Key value\n")) {
		t.Errorf("file fact of a large file: %+v", f)
	}
	if len(facts.Pkg) != 1 {
		t.Errorf("pkg = %v", facts.Pkg)
	}

	// Package databases have their own cap.
	old := maxPkgDBBytes
	maxPkgDBBytes = 40
	defer func() { maxPkgDBBytes = old }()
	facts = collectOK(t, openTree(t, root))
	wantUnknown(t, facts, "pkg", "size cap")
	if facts.Pkg != nil {
		t.Errorf("pkg = %v for a database over the cap", facts.Pkg)
	}
}

func TestRPMDatabaseCapAndCorruption(t *testing.T) {
	// A file that is not an rpm database.
	root := writeTree(t, map[string]string{
		"etc/os-release":           "ID=rocky\nVERSION_ID=9.4\n",
		"var/lib/rpm/rpmdb.sqlite": "this is not a database " + strings.Repeat("x", 5000),
	})
	facts := collectOK(t, openTree(t, root))
	wantUnknown(t, facts, "pkg", "malformed")
	if facts.Pkg != nil {
		t.Errorf("pkg = %v", facts.Pkg)
	}

	// A truncated copy of a real one.
	data, err := os.ReadFile(rpmFixtureFile)
	if err != nil {
		t.Fatal(err)
	}
	root = writeTree(t, map[string]string{
		"etc/os-release":           "ID=rocky\nVERSION_ID=9.4\n",
		"var/lib/rpm/rpmdb.sqlite": string(data[:len(data)/3]),
	})
	facts = collectOK(t, openTree(t, root))
	if facts.Pkg != nil || reasonOf(facts, "pkg") == "" {
		t.Errorf("truncated database: pkg %v unknown %v", facts.Pkg, facts.Unknown)
	}

	// A database over the cap is not copied.
	old := maxRPMDBBytes
	maxRPMDBBytes = 1000
	defer func() { maxRPMDBBytes = old }()
	facts = collectOK(t, openFixture(t, "rocky9"))
	wantUnknown(t, facts, "pkg", "size cap")

	// A FIFO where the database should be does not hang the collector.
	dst := filepath.Join(t.TempDir(), "copy")
	c := &collector{t: openFixture(t, "rocky9"), facts: &model.Facts{}}
	if err := c.copyToLocal(bg, "/var/lib/rpm", dst, 1<<20); !errors.Is(err, errNotRegular) {
		t.Errorf("copying a directory: %v", err)
	}
}

// A source the account may not read is unknown, with the reason.
func TestUnreadableSourcesAreUnknown(t *testing.T) {
	tr := debianLive(t)
	for _, p := range []string{
		"/usr/lib/os-release", "/var/lib/dpkg/status", "/etc/cups/cups-browsed.conf",
		"/etc/ssh/sshd_config.d/50-hardening.conf", "/etc/nginx/sites-available/default",
	} {
		tr.fail[p] = permissionDenied
	}
	tr.fail["/proc/sys/kernel/unprivileged_userns_clone"] = permissionDenied
	delete(tr.cmds, "sshd -T") // not root: sshd -T is not possible either
	facts := collectOK(t, tr, kvReq("/etc/cups/cups-browsed.conf", model.KVSpace), sshdReq, nginxReq,
		sysctlReq("kernel.unprivileged_userns_clone"), fileReq("/etc/cups/cups-browsed.conf"))
	for _, p := range []string{"os", "pkg", "kv./etc/cups/cups-browsed.conf", "sshd", "nginx", "sysctl.kernel.unprivileged_userns_clone",
		"file./etc/cups/cups-browsed.conf"} {
		wantUnknown(t, facts, p, "permission denied")
	}
	if facts.OS != nil || facts.Pkg != nil || facts.KV != nil || facts.SSHD != nil || facts.Nginx != nil || len(facts.Sysctl) != 0 {
		t.Errorf("an unreadable source produced a value: %+v", facts)
	}
}

func TestMalformedPackageDatabases(t *testing.T) {
	cases := map[string]map[string]string{
		"dpkg line that is not a field": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Package: a\nStatus: install ok installed\nVersion: 1\n\nthis is not a field\n",
		},
		"dpkg stanza without a version": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Package: a\nStatus: install ok installed\n\n",
		},
		"dpkg stanza without a name": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Status: install ok installed\nVersion: 1\n\n",
		},
		"dpkg malformed status": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Package: a\nStatus: installed\nVersion: 1\n\n",
		},
		"dpkg binary garbage": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Package: a\x00\nVersion: 1\n",
		},
		"dpkg version with a space": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Package: a\nStatus: install ok installed\nVersion: 1 2\n\n",
		},
		"dpkg entries without an empty line between them": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Package: a\nStatus: install ok installed\nVersion: 1\nPackage: b\nStatus: install ok installed\nVersion: 2\n\n",
		},
		"dpkg entry with two versions": {
			"etc/os-release":      "ID=debian\n",
			"var/lib/dpkg/status": "Package: a\nStatus: install ok installed\nVersion: 1\nVersion: 2\n\n",
		},
		"apk entries without an empty line between them": {
			"etc/os-release":       "ID=alpine\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.4-r0\nP:busybox\nV:1.36.1-r0\n\n",
		},
		"apk line that is not a field": {
			"etc/os-release":       "ID=alpine\n",
			"lib/apk/db/installed": "P:musl\nV:1.2.4-r0\n\ngarbage\n",
		},
		"apk stanza without a version": {
			"etc/os-release":       "ID=alpine\n",
			"lib/apk/db/installed": "P:musl\nA:x86_64\n\n",
		},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			facts := collectOK(t, openTree(t, writeTree(t, files)))
			wantUnknown(t, facts, "pkg", "malformed")
			if facts.Pkg != nil {
				t.Errorf("a partly parsed package list was returned: %v", facts.Pkg)
			}
		})
	}

	t.Run("rpm output with a short line", func(t *testing.T) {
		tr := liveFixture(t, "rocky9", map[string]fakeCmd{
			strings.Join(rpmQueryArgv, " "): {stdout: "glibc\t(none)\t2.34\t100.el9\tx86_64\tglibc-2.34-100.el9.src.rpm\nbroken line\n"},
		})
		facts := collectOK(t, tr)
		wantUnknown(t, facts, "pkg", "malformed")
		if facts.Pkg != nil {
			t.Errorf("pkg = %v", facts.Pkg)
		}
	})
	t.Run("rpm fails", func(t *testing.T) {
		tr := liveFixture(t, "rocky9", map[string]fakeCmd{
			strings.Join(rpmQueryArgv, " "): {stderr: "error: rpmdb: damaged header\n", exit: 1},
		})
		facts := collectOK(t, tr)
		if facts.Pkg != nil || !strings.Contains(reasonOf(facts, "pkg"), "exited with code 1") {
			t.Errorf("pkg %v unknown %v", facts.Pkg, facts.Unknown)
		}
	})
	t.Run("rpm times out", func(t *testing.T) {
		tr := liveFixture(t, "rocky9", map[string]fakeCmd{
			strings.Join(rpmQueryArgv, " "): {err: context.DeadlineExceeded},
		})
		facts := collectOK(t, tr)
		wantUnknown(t, facts, "pkg", "timed out")
	})
}

// A target with no package database and no os-release: both are unknown,
// not empty.
func TestEmptyTarget(t *testing.T) {
	root := writeTree(t, map[string]string{"tmp/": ""})
	facts := collectOK(t, openTree(t, root), unitReq("ssh.service"), sshdReq, nginxReq,
		kvReq("/etc/app.conf", model.KVSpace), fileReq("/etc/app.conf"))
	wantUnknown(t, facts, "os", "does not exist")
	wantUnknown(t, facts, "pkg", "no dpkg, rpm or apk package database")
	if facts.OS != nil || facts.Pkg != nil {
		t.Errorf("os %v pkg %v", facts.OS, facts.Pkg)
	}
	// No service manager at all: enablement cannot be decided.
	wantUnknown(t, facts, "unit.ssh.service.enabled", "no systemd or OpenRC")
	wantUnknown(t, facts, "sshd", "no sshd_config")
	wantUnknown(t, facts, "nginx", "no nginx configuration")
	// Missing files are known to be missing.
	if m, ok := facts.KV["/etc/app.conf"]; !ok || len(m) != 0 {
		t.Errorf("kv of a missing file = %v (present %v)", m, ok)
	}
	if f, ok := facts.File["/etc/app.conf"]; !ok || f.Exists {
		t.Errorf("file fact of a missing file = %+v (present %v)", f, ok)
	}
}

func TestLiveCommandFailuresAreUnknown(t *testing.T) {
	tr := debianLive(t)
	tr.cmds["ss -H -lntup"] = fakeCmd{err: context.DeadlineExceeded}
	tr.cmds["ps -e -o pid=,comm="] = fakeCmd{err: context.DeadlineExceeded}
	tr.cmds["ps -o pid=,comm="] = fakeCmd{err: context.DeadlineExceeded}
	tr.cmds["systemctl is-active -- ssh.service"] = fakeCmd{err: context.DeadlineExceeded}
	tr.cmds["systemctl is-enabled -- ssh.service"] = fakeCmd{stderr: "Failed to connect to bus\n", exit: 1}
	tr.cmds["systemctl is-active -- nginx.service"] = fakeCmd{stderr: "Failed to connect to bus: Host is down\n", exit: 1}
	tr.cmds["nginx -v"] = fakeCmd{stderr: "nginx: [emerg] something is wrong\n", exit: 1}
	tr.cmds["nginx -V"] = fakeCmd{stderr: "nginx: [emerg] something is wrong\n", exit: 1}
	tr.cmds["sshd -V"] = fakeCmd{err: context.DeadlineExceeded}
	tr.cmds["apache2 -v"] = fakeCmd{stdout: "Server version: unknown build\n"}
	facts := collectOK(t, tr, listenersReq, procReq("sshd"), unitReq("ssh.service"), unitReq("nginx.service"),
		productReq(model.ProductNginx), productReq(model.ProductOpenSSH), productReq(model.ProductHTTPD), nginxReq)

	wantUnknown(t, facts, "listeners", "timed out")
	wantUnknown(t, facts, "proc.sshd", "timed out")
	wantUnknown(t, facts, "unit.ssh.service.active", "timed out")
	wantUnknown(t, facts, "unit.nginx.service.active", "no usable answer")
	wantUnknown(t, facts, "product.nginx", "no version")
	wantUnknown(t, facts, "product.openssh", "timed out")
	wantUnknown(t, facts, "product.httpd", "no version")
	if facts.Listeners != nil || facts.Proc != nil || facts.Product != nil {
		t.Errorf("a failed command produced a value: %+v %+v %+v", facts.Listeners, facts.Proc, facts.Product)
	}
	// systemctl is-enabled failed: the unit files decide.
	if boolText(facts.Unit["ssh.service"].Enabled) != "true" {
		t.Errorf("ssh.service enabled = %s", boolText(facts.Unit["ssh.service"].Enabled))
	}
	// nginx -V failed: the directives are still parsed, the version comes
	// from the package, the modules are unknown.
	if facts.Nginx == nil || len(facts.Nginx.Directives) == 0 || facts.Nginx.Version != "1.22.1" {
		t.Errorf("nginx = %+v", facts.Nginx)
	}
	wantUnknown(t, facts, "nginx.modules", "nginx -V")
}

// Without systemd as the running service manager, "active" says nothing
// about whether the daemon runs, so it is unknown and never false.
func TestUnitActiveWithoutRunningSystemd(t *testing.T) {
	tr := debianLive(t)
	delete(tr.overlay, "/run/systemd/system/.present")
	facts := collectOK(t, tr, unitReq("cups-browsed.service"))
	u := facts.Unit["cups-browsed.service"]
	if boolText(u.Enabled) != "true" || u.Active != nil {
		t.Errorf("unit = enabled %s active %s", boolText(u.Enabled), boolText(u.Active))
	}
	wantUnknown(t, facts, "unit.cups-browsed.service.active", "systemd is not running")
	if tr.ran("systemctl is-active") {
		t.Error("systemctl is-active was asked although systemd is not running")
	}
}

// When the account cannot see process 1, the list is incomplete. A name that
// is found is running. A name that is not found is unknown.
func TestProcessListThatHidesOtherUsers(t *testing.T) {
	tr := debianLive(t)
	tr.cmds["ps -e -o pid=,comm="] = fakeCmd{stdout: "   2210 sshd\n   2211 bash\n   2290 ps\n"}
	facts := collectOK(t, tr, procReq("sshd"), procReq("nginx"))
	if !facts.Proc["sshd"].Running {
		t.Errorf("proc = %+v", facts.Proc)
	}
	if _, ok := facts.Proc["nginx"]; ok {
		t.Error("a process missing from an incomplete list was reported as not running")
	}
	wantUnknown(t, facts, "proc.nginx", "incomplete")
}

// No ps on the target: /proc is read.
func TestProcessListFromProc(t *testing.T) {
	root := writeTree(t, withProcs(map[string]string{
		"/etc/os-release":   "ID=debian\n",
		"/proc/1/comm":      "nginx\n",
		"/proc/27/comm":     "systemd-resolve\n",
		"/proc/self/comm":   "ignored\n",
		"/proc/meminfo":     "MemTotal: 1 kB\n",
		"/proc/31/status":   "no comm file: the process ended\n",
		"/proc/sys/kernel/": "",
	}, fakeProc{pid: 1, comm: "nginx", exe: "/usr/sbin/nginx", argv: []string{"nginx"}},
		fakeProc{pid: 27, ppid: 1, comm: "systemd-resolve", exe: "/usr/lib/systemd/systemd-resolved", argv: []string{"/usr/lib/systemd/systemd-resolved"}}))
	tr := liveTree(t, root, nil)
	facts := collectOK(t, tr, procReq("nginx"), procReq("systemd-resolved"), procReq("sshd"), procReq("ignored"))
	want := map[string]model.ProcFact{
		"nginx": {Running: true}, "systemd-resolved": {Running: true}, "sshd": {Running: false}, "ignored": {Running: false},
	}
	for name, w := range want {
		if got, ok := facts.Proc[name]; !ok || got != w {
			t.Errorf("proc[%s] = %+v (present %v), want %+v", name, got, ok, w)
		}
	}
	// Garbage from ps is not trusted: /proc is used.
	tr = liveTree(t, root, map[string]fakeCmd{
		"ps -e -o pid=,comm=": {stdout: "USER PID COMMAND\nroot 1 nginx\n"},
		"ps -o pid=,comm=":    {stdout: ""},
	})
	facts = collectOK(t, tr, procReq("nginx"))
	if !facts.Proc["nginx"].Running {
		t.Errorf("proc = %+v, unknown %v", facts.Proc, facts.Unknown)
	}
	// Neither ps nor /proc: unknown.
	tr = liveTree(t, writeTree(t, map[string]string{"etc/os-release": "ID=debian\n"}), nil)
	facts = collectOK(t, tr, procReq("nginx"))
	if facts.Proc != nil || reasonOf(facts, "proc.nginx") == "" {
		t.Errorf("proc %v unknown %v", facts.Proc, facts.Unknown)
	}
}

func TestListenerSourcesThatCannotBeTrusted(t *testing.T) {
	// ss prints something unexpected and /proc/net is not there: unknown.
	tr := debianLive(t)
	tr.cmds["ss -H -lntup"] = fakeCmd{stdout: "tcp LISTEN 0 128 garbage\n"}
	facts := collectOK(t, tr, listenersReq)
	if facts.Listeners != nil || reasonOf(facts, "listeners") == "" {
		t.Errorf("listeners %v unknown %v", facts.Listeners, facts.Unknown)
	}
	// ss works and nothing listens: a known, empty list.
	tr = debianLive(t)
	tr.cmds["ss -H -lntup"] = fakeCmd{stdout: ""}
	facts = collectOK(t, tr, listenersReq)
	if facts.Listeners == nil || len(facts.Listeners) != 0 || facts.IsUnknown("listeners") {
		t.Errorf("empty listener list: %v, unknown %v", facts.Listeners, facts.Unknown)
	}
	// A truncated kernel table is refused.
	tr = debianLive(t)
	delete(tr.cmds, "ss -H -lntup")
	tr.overlay["/proc/net/tcp"] = "  sl  local_address rem_address   st\n   0: 0000"
	facts = collectOK(t, tr, listenersReq)
	if facts.Listeners != nil || reasonOf(facts, "listeners") == "" {
		t.Errorf("listeners %v unknown %v", facts.Listeners, facts.Unknown)
	}
}

func TestBrokenConfigurationsAreUnknown(t *testing.T) {
	nginxCases := map[string]string{
		"unbalanced open":       "http {\n server {\n listen 80;\n}\n",
		"unbalanced close":      "http {\n}\n}\n",
		"unterminated quote":    "http {\n log_format main \"never closed;\n}\n",
		"missing semicolon":     "http {\n sendfile on\n}\n",
		"stray semicolon":       ";\n",
		"stray brace":           "{\n}\n",
		"missing include":       "include /etc/nginx/does-not-exist.conf;\n",
		"include loop":          "include /etc/nginx/nginx.conf;\n",
		"include two arguments": "include a.conf b.conf;\n",
		"binary":                "worker_processes \x00;\n",
		"unterminated lua":      "content_by_lua_block {\n ngx.say('x')\n",
	}
	for name, conf := range nginxCases {
		t.Run("nginx "+name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"etc/os-release": "ID=debian\n", "etc/nginx/nginx.conf": conf})
			facts := collectOK(t, openTree(t, root), nginxReq)
			if facts.Nginx != nil || reasonOf(facts, "nginx") == "" {
				t.Errorf("nginx = %+v, unknown = %v", facts.Nginx, facts.Unknown)
			}
		})
	}
	sshdCases := map[string]string{
		"unterminated quote": "Banner \"never closed\n",
		"binary":             "Port 22\x00\n",
		"include loop":       "Include /etc/ssh/sshd_config\n",
		"bad keyword":        "Port-Number 22\n",
	}
	for name, conf := range sshdCases {
		t.Run("sshd "+name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"etc/os-release": "ID=debian\n", "etc/ssh/sshd_config": conf})
			facts := collectOK(t, openTree(t, root), sshdReq)
			if facts.SSHD != nil || reasonOf(facts, "sshd") == "" {
				t.Errorf("sshd = %v, unknown = %v", facts.SSHD, facts.Unknown)
			}
		})
	}
	t.Run("kv binary", func(t *testing.T) {
		root := writeTree(t, map[string]string{"etc/os-release": "ID=debian\n", "etc/app.conf": "Key \x00\x01\x02\n", "etc/latin1.conf": "Key caf\xe9\n"})
		facts := collectOK(t, openTree(t, root), kvReq("/etc/app.conf", model.KVSpace), kvReq("/etc/latin1.conf", model.KVSpace))
		wantUnknown(t, facts, "kv./etc/app.conf", "not a text file")
		wantUnknown(t, facts, "kv./etc/latin1.conf", "not a text file")
	})
	t.Run("os-release without ID", func(t *testing.T) {
		root := writeTree(t, map[string]string{"etc/os-release": "NAME=Something\nVERSION_ID=1\n"})
		facts := collectOK(t, openTree(t, root))
		wantUnknown(t, facts, "os", "no ID field")
	})
	t.Run("os-release with a hostile ID", func(t *testing.T) {
		root := writeTree(t, map[string]string{"etc/os-release": "ID=\"debian; rm -rf /\"\n"})
		facts := collectOK(t, openTree(t, root))
		wantUnknown(t, facts, "os", "not a plain identifier")
	})
}

// Transport errors carry no file content, and reasons are short and
// printable.
func TestReasonsArePrintableAndBounded(t *testing.T) {
	c := &collector{facts: &model.Facts{}}
	c.unknown("listeners", strings.Repeat("x", 2000)+"\x1b[31m\n")
	c.unknown("sshd", "")
	c.unknown("nginx", "line one\nline two\x00")
	for _, u := range c.facts.Unknown {
		if u.Reason == "" || len(u.Reason) > maxReasonLen || strings.ContainsAny(u.Reason, "\n\x00\x1b") {
			t.Errorf("reason for %s: %q", u.Path, u.Reason)
		}
	}
	for _, err := range []error{
		ErrOffline, ErrCommandNotFound, ErrTooLarge, errDenied, errLinkLeaves, errSymlinkLoop, errNotRegular,
		fs.ErrPermission, fs.ErrNotExist, context.DeadlineExceeded, context.Canceled, errInvalidArgv,
		errors.New("something else\nwith a second line"),
	} {
		if r := why(err); r == "" || strings.Contains(r, "\n") {
			t.Errorf("why(%v) = %q", err, r)
		}
	}
	if why(nil) != "" {
		t.Error("why(nil) is not empty")
	}
}
