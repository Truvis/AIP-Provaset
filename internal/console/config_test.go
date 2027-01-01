package console

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/spectest"
)

func TestExampleIsTheReference(t *testing.T) {
	copied, err := os.ReadFile(filepath.Join(spectest.RepoRoot(t), "examples", "console.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(copied, Example) {
		t.Error("examples/console.yaml differs from internal/console/console.yaml. Copy the changed one over the other")
	}
	c, err := ParseConfig(Example)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.PublicURL.String() != "https://localhost:8443" || c.Server.PlainHTTP() || len(c.Network.Allowed) != 4 || c.Scan.MachinesAtOnce != 4 ||
		c.Auth.IdleLimit != 30*time.Minute || c.Auth.AbsoluteLimit != 8*time.Hour || c.Retention.ScanReports != 400*24*time.Hour || c.ReviewDir != "" ||
		c.DatabaseFile() != "/data/console/console.db" || c.Content.MaxContentAge != 720*time.Hour {
		t.Errorf("%+v", c)
	}
	// Every key of the file format is in the example.
	for _, key := range []string{"listen", "public_url", "aliases", "cert_file", "key_file", "behind_proxy", "trusted_proxies", "data_dir", "master_key_file", "source", "trust_dir",
		"state_dir", "pull_interval", "pull_jitter", "max_content_age", "strict", "machines_at_once", "machine_timeout", "allowed_networks", "denied_networks", "notification_networks", "discovery_networks",
		"mounts", "idle_limit", "absolute_limit", "require_totp", "scan_report_days", "report_days", "audit_days", "dir"} {
		if !strings.Contains(string(Example), "\n"+key+":") && !strings.Contains(string(Example), " "+key+":") {
			t.Errorf("the example does not show %s", key)
		}
	}
}

// minimal has only what is required.
const minimal = `version: 1
server:
  listen: 127.0.0.1:8443
  public_url: https://localhost:8443
data_dir: /data/console
master_key_file: /secrets/master.key
content:
  source: /content
  trust_dir: /trust
  state_dir: /data/state
  pull_interval: 1h
network:
  allowed_networks: [10.0.0.0/8]
`

func TestDefaults(t *testing.T) {
	c, err := ParseConfig([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Scan != (ScanConfig{MachinesAtOnce: 4, MachineTimeout: 15 * time.Minute}) || c.Auth != (AuthConfig{IdleLimit: 30 * time.Minute, AbsoluteLimit: 8 * time.Hour}) ||
		c.Retention != (RetentionConfig{ScanReports: 400 * 24 * time.Hour, Reports: 400 * 24 * time.Hour, Audit: 400 * 24 * time.Hour}) {
		t.Errorf("%+v %+v %+v", c.Scan, c.Auth, c.Retention)
	}
}

// TestNotificationNetworksOpenNothingElse: the list for mail servers and
// webhooks is no part of the networks for scans.
func TestNotificationNetworksOpenNothingElse(t *testing.T) {
	c, err := ParseConfig([]byte(strings.Replace(minimal, "[10.0.0.0/8]", "[10.0.0.0/8]\n  notification_networks: [203.0.113.0/24]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Network.Notification) != 1 || slices.Contains(c.Network.Allowed, c.Network.Notification[0]) || len(c.Network.Allowed) != 1 || len(c.Network.Discovery) != 0 {
		t.Errorf("%+v", c.Network)
	}
	if c, _ := ParseConfig([]byte(minimal)); len(c.Network.Notification) != 0 {
		t.Error("notifications are on without a list")
	}
}

func TestConfigRules(t *testing.T) {
	// Each case changes the minimal file. want "" means it is still valid.
	for _, tc := range []struct{ name, old, new, want string }{
		{"empty", minimal, "", "the file is empty"},
		{"wrong version", "version: 1", "version: 2", "version must be 1"},
		{"unknown key", "version: 1", "version: 1\ntls_verify: false", "line 2: there is no setting tls_verify here"},
		{"unknown nested key", "  listen:", "  insecure: true\n  listen:", "there is no setting insecure here"},
		{"repeated key", "version: 1", "version: 1\nversion: 1", "already defined"},
		{"second document", "version: 1", "version: 1\n---\nversion: 1", "more than one YAML document"},
		{"broken YAML", "version: 1", "version: [", "line"},
		{"bad duration", "pull_interval: 1h", "pull_interval: 60", `"60" is not a duration`},
		{"negative duration", "pull_interval: 1h", "pull_interval: -1h", "is not a duration"},

		{"no listen", "  listen: 127.0.0.1:8443\n", "", "server.listen is required"},
		{"listen without a port", "listen: 127.0.0.1:8443", "listen: 127.0.0.1", "must be an address and a port"},
		{"listen on a name", "listen: 127.0.0.1:8443", "listen: localhost:8443", `"localhost" is not an IP address`},
		{"listen on port 0", "listen: 127.0.0.1:8443", "listen: 127.0.0.1:0", "from 1 to 65535"},
		{"listen everywhere", "listen: 127.0.0.1:8443", "listen: :8443", ""},
		{"listen on IPv6", "listen: 127.0.0.1:8443", "listen: '[::1]:8443'", ""},

		{"no public URL", "  public_url: https://localhost:8443\n", "", "server.public_url is required"},
		{"public URL with a path", "https://localhost:8443", "https://localhost:8443/console", "must be a scheme and a host"},
		{"public URL with a slash", "https://localhost:8443", "https://localhost:8443/", ""},
		{"public URL with a password", "https://localhost:8443", "https://a:b@localhost:8443", "must be a scheme and a host"},
		{"public URL without a scheme", "https://localhost:8443", "localhost:8443", "must be a scheme and a host"},
		{"public URL without a host", "https://localhost:8443", "https://:8443", "must be a scheme and a host"},
		{"public URL with IPv6", "https://localhost:8443", "https://[2001:db8::1]:8443", ""},
		{"ftp", "https://localhost:8443", "ftp://localhost", "must be a scheme and a host"},

		{"alias", "  listen:", "  aliases: [scan.example.com, '10.0.0.5:9000', '[::1]']\n  listen:", ""},
		{"alias that is a URL", "  listen:", "  aliases: ['https://scan.example.com']\n  listen:", "server.aliases[0]"},
		{"alias with a wildcard", "  listen:", "  aliases: ['*.example.com']\n  listen:", "server.aliases[0]"},
		{"certificate without its key", "  listen:", "  tls: {cert_file: /c.pem}\n  listen:", "needs both cert_file and key_file"},
		{"relative certificate", "  listen:", "  tls: {cert_file: c.pem, key_file: /k.pem}\n  listen:", "server.tls.cert_file must be an absolute path"},

		// Plain HTTP: only on this machine, or behind a proxy that is named.
		{"HTTP on this machine", "https://localhost:8443", "http://localhost:8443", ""},
		{"HTTP on another name", "https://localhost:8443", "http://scan.example.com", "plain HTTP is for this machine only"},
		{"HTTP on every address", "127.0.0.1:8443\n  public_url: https://localhost:8443", "0.0.0.0:8443\n  public_url: http://localhost:8443", "plain HTTP is for this machine only"},
		{"HTTP with a certificate", "public_url: https://localhost:8443", "public_url: http://localhost:8443\n  tls: {cert_file: /c.pem, key_file: /k.pem}", "names a certificate"},
		{"proxy", "  listen:", "  behind_proxy: true\n  trusted_proxies: [172.18.0.2, 10.1.0.0/16]\n  listen:", ""},
		{"proxy without addresses", "  listen:", "  behind_proxy: true\n  listen:", "server.behind_proxy needs server.trusted_proxies"},
		{"addresses without a proxy", "  listen:", "  trusted_proxies: [10.0.0.1]\n  listen:", "has no effect without"},
		{"proxy that is everybody", "  listen:", "  behind_proxy: true\n  trusted_proxies: [0.0.0.0/0]\n  listen:", "trusts everybody"},
		{"proxy with an http URL", "public_url: https://localhost:8443", "public_url: http://localhost:8443\n  behind_proxy: true\n  trusted_proxies: [10.0.0.1]", "must start with https:// behind a proxy"},

		{"no data directory", "data_dir: /data/console\n", "", "data_dir is required"},
		{"relative data directory", "data_dir: /data/console", "data_dir: data", "data_dir must be an absolute path"},
		{"no master key", "master_key_file: /secrets/master.key\n", "", "master_key_file is required"},
		{"master key in the data directory", "/secrets/master.key", "/data/console/keys/master.key", "master_key_file must lie outside data_dir"},
		{"master key reached with dots", "/secrets/master.key", "/data/x/../console/master.key", "master_key_file must lie outside data_dir"},
		{"master key next to the data directory", "/secrets/master.key", "/data/console-keys/master.key", ""},
		{"trust in the data directory", "trust_dir: /trust", "trust_dir: /data/console/trust", "content.trust_dir must lie outside data_dir"},

		{"no source", "  source: /content\n", "", "content.source is required"},
		{"insecure source", "source: /content", "source: http://example.com/content", "content.source"},
		{"no interval", "  pull_interval: 1h\n", "", "content.pull_interval is required"},

		{"machines at once", "version: 1", "version: 1\nscan: {machines_at_once: 65}", "scan.machines_at_once must be from 1 to 64"},
		{"machine timeout", "version: 1", "version: 1\nscan: {machine_timeout: 30s}", "scan.machine_timeout must be from 1m to 2h"},
		{"idle limit", "version: 1", "version: 1\nauth: {idle_limit: 0s}", "auth.idle_limit must be from 1m to 24h"},
		{"absolute limit below idle", "version: 1", "version: 1\nauth: {idle_limit: 2h, absolute_limit: 1h}", "auth.absolute_limit must be at least"},
		{"retention", "version: 1", "version: 1\nretention: {scan_report_days: 0}", "retention.scan_report_days must be from 1 to 3650 days"},
		{"relative review directory", "version: 1", "version: 1\nreview: {dir: content}", "review.dir must be an absolute path"},

		{"no networks", "  allowed_networks: [10.0.0.0/8]", "  denied_networks: []", "network.allowed_networks needs at least one network"},
		{"no network", "[10.0.0.0/8]", "[ten]", `"ten" is not a network`},
		{"bits behind the mask", "[10.0.0.0/8]", "[10.0.0.5/8]", "Did you mean 10.0.0.0/8?"},
		{"mapped network", "[10.0.0.0/8]", "['::ffff:10.0.0.0/104']", "as an IPv4 network"},
		{"one address", "[10.0.0.0/8]", "[10.0.0.5]", ""},
		{"loopback, named", "[10.0.0.0/8]", "[127.0.0.1/32]", ""},
		{"bad denied network", "[10.0.0.0/8]", "[10.0.0.0/8]\n  denied_networks: [x]", "network.denied_networks[0]"},
		{"webhooks outside of the scanned networks", "[10.0.0.0/8]", "[10.0.0.0/8]\n  notification_networks: [203.0.113.0/24, 192.0.2.25]", ""},
		{"bad notification network", "[10.0.0.0/8]", "[10.0.0.0/8]\n  notification_networks: [mail.example.com]", "network.notification_networks[0]"},
		{"discovery in a notification network", "[10.0.0.0/8]", "[10.0.0.0/8]\n  notification_networks: [203.0.113.0/24]\n  discovery_networks: [203.0.113.0/24]", "203.0.113.0/24 is not inside one of network.allowed_networks"},
		{"discovery inside", "[10.0.0.0/8]", "[10.0.0.0/8]\n  discovery_networks: [10.1.0.0/20]", ""},
		{"discovery outside", "[10.0.0.0/8]", "[10.0.0.0/8]\n  discovery_networks: [192.168.0.0/24]", "192.168.0.0/24 is not inside one of network.allowed_networks"},
		{"discovery larger than allowed", "[10.0.0.0/8]", "[10.1.0.0/16]\n  discovery_networks: [10.0.0.0/8]", "10.0.0.0/8 is not inside"},

		{"mount", "version: 1", "version: 1\nmounts: [{name: image, path: /mnt/image}]", ""},
		{"mount of this system", "version: 1", "version: 1\nmounts: [{name: image, path: /}]", "must not be /"},
		{"relative mount", "version: 1", "version: 1\nmounts: [{name: image, path: mnt}]", "mounts[0].path"},
		{"mount with dots", "version: 1", "version: 1\nmounts: [{name: image, path: /mnt/../etc}]", "without . or .. parts"},
		{"mount without a name", "version: 1", "version: 1\nmounts: [{path: /mnt}]", "mounts[0].name"},
		{"two mounts of one name", "version: 1", "version: 1\nmounts: [{name: a, path: /mnt/a}, {name: A, path: /mnt/b}]", "is used twice"},
	} {
		if strings.Count(minimal, tc.old) != 1 {
			t.Fatalf("%s: %q is not once in the minimal file", tc.name, tc.old)
		}
		_, err := ParseConfig([]byte(strings.Replace(minimal, tc.old, tc.new, 1)))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "console.file") {
			t.Errorf("%s: the message names a Go type: %v", tc.name, err)
		}
	}
	// All problems come at once.
	_, err := ParseConfig([]byte("version: 3\nscan: {machines_at_once: 0}\n"))
	if p, ok := err.(Problems); !ok || len(p) < 8 {
		t.Errorf("found %v", err)
	}
}

// TestNoSettingWeakensTheConsole looks at the names of all keys. None may
// hold a secret or switch a check off.
func TestNoSettingWeakensTheConsole(t *testing.T) {
	for _, line := range strings.Split(string(Example), "\n") {
		key, _, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		for _, bad := range []string{"insecure", "skip", "verify", "unsigned", "password", "secret", "passphrase", "token", "disable"} {
			if strings.Contains(strings.TrimPrefix(key, "- "), bad) {
				t.Errorf("the key %q", key)
			}
		}
	}
}

// environment makes a directory in which a console can start.
func environment(t testing.TB) (dir string, cfg *Config) {
	t.Helper()
	dir = t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := model.NewKeyFiles("test-1", private)
	data, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = ReadConfig(filepath.Join(dir, "console.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Content.Source = dir
	return dir, cfg
}

func TestInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "with space", "pv")
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"master.key": 0o600, "console.yaml": 0o644} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	key, _ := os.ReadFile(filepath.Join(dir, "master.key"))
	if len(key) != 45 || key[44] != '\n' {
		t.Errorf("the key file has %d bytes", len(key))
	}
	cfg, err := ReadConfig(filepath.Join(dir, "console.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{cfg.DataDir, cfg.MasterKeyFile, cfg.Content.TrustDir, cfg.Content.StateDir} {
		if !strings.HasPrefix(p, dir+"/") {
			t.Errorf("%s is outside of the directory", p)
		}
	}
	text, _ := os.ReadFile(filepath.Join(dir, "console.yaml"))
	if strings.Count(string(text), "\n") != strings.Count(string(Example), "\n") {
		t.Error("the comments did not stay")
	}
	// What is there stays, and a second init says so.
	if err := Init(dir); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("second init: %v", err)
	}
	if again, _ := os.ReadFile(filepath.Join(dir, "master.key")); !bytes.Equal(again, key) {
		t.Error("the master key was replaced")
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "console.yaml"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Init(other); err == nil {
		t.Error("a configuration was replaced")
	}
	if entries, _ := os.ReadDir(other); len(entries) != 1 {
		t.Errorf("a refused init left %v", entries)
	}
	if err := Init(filepath.Join(t.TempDir(), "a\"b")); err == nil {
		t.Error("a quote in the path would break the file")
	}
	if bytes.Equal(NewMasterKey(), NewMasterKey()) {
		t.Error("two master keys are equal")
	}
}

func TestEnvironment(t *testing.T) {
	dir, good := environment(t)
	if warnings, err := good.CheckEnvironment(); err != nil || len(warnings) != 0 {
		t.Fatalf("%v %v", warnings, err)
	}
	if _, err := os.Stat(good.DataDir); err == nil {
		t.Error("the check made the data directory")
	}
	at := func(parts ...string) string { return filepath.Join(append([]string{dir}, parts...)...) }
	mkdir := func(mode os.FileMode, parts ...string) string {
		t.Helper()
		if err := os.MkdirAll(at(parts...), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(at(parts...), mode); err != nil {
			t.Fatal(err)
		}
		return at(parts...)
	}
	file := func(mode os.FileMode, parts ...string) string {
		t.Helper()
		if err := os.WriteFile(at(parts...), NewMasterKey(), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(at(parts...), mode); err != nil {
			t.Fatal(err)
		}
		return at(parts...)
	}
	mkdir(0o700, "store")
	link := at("link.key")
	if err := os.Symlink(file(0o600, "store", "hidden.key"), link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(at("store"), at("store-link")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(c *Config)
		want   string
	}{
		{"no master key", func(c *Config) { c.MasterKeyFile = at("none.key") }, "does not exist"},
		{"master key for the group", func(c *Config) { c.MasterKeyFile = file(0o640, "group.key") }, "can be read or changed by others (mode 0640)"},
		{"master key for others", func(c *Config) { c.MasterKeyFile = file(0o604, "others.key") }, "mode 0604"},
		{"a file that is no master key", func(c *Config) {
			c.MasterKeyFile = at("words.key")
			if err := os.WriteFile(c.MasterKeyFile, []byte("correct horse\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "does not hold the base64 text of 32 bytes"},
		{"master key is a directory", func(c *Config) { c.MasterKeyFile = at("trust") }, "is not a file"},
		{"a link that leads into the data directory", func(c *Config) { c.MasterKeyFile, c.DataDir = link, at("store") }, "lies inside data_dir"},
		{"a data directory behind a link", func(c *Config) { c.MasterKeyFile, c.DataDir = at("store", "hidden.key"), at("store-link") }, "lies inside data_dir"},
		{"open data directory", func(c *Config) { c.DataDir = mkdir(0o755, "open") }, "every user of the machine can open"},
		{"data directory is a file", func(c *Config) { c.DataDir = at("console.yaml") }, "is not a directory"},
		{"no trusted key", func(c *Config) { c.Content.TrustDir = mkdir(0o755, "empty") }, "content.trust_dir"},
		{"no trust directory", func(c *Config) { c.Content.TrustDir = at("none") }, "content.trust_dir"},
		{"placeholder", func(c *Config) {
			c.Content.Source = "https://raw.githubusercontent.com/OWNER/REPO/content-live/content"
		}, "still has the placeholder"},
		{"no certificate", func(c *Config) { c.Server.CertFile, c.Server.KeyFile = at("c.pem"), at("k.pem") }, "server.tls"},
		{"no review directory", func(c *Config) { c.ReviewDir = at("none") }, "review.dir"},
	} {
		c := *good
		tc.change(&c)
		if _, err := c.CheckEnvironment(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	c := *good
	c.Mounts = []Mount{{Name: "gone", Path: at("none")}, {Name: "there", Path: at("trust")}}
	c.Network.Allowed = append(slices.Clone(c.Network.Allowed), netip.MustParsePrefix("0.0.0.0/0"))
	c.Network.Notification = []netip.Prefix{netip.MustParsePrefix("::/0")}
	if warnings, err := c.CheckEnvironment(); err != nil || len(warnings) != 3 || !strings.Contains(warnings[0], "gone") || !strings.Contains(warnings[1], "every address") || !strings.Contains(warnings[2], "notices to every address") {
		t.Errorf("%q %v", warnings, err)
	}
}
