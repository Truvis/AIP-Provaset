package console

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/vault"
)

func env(pairs ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return func(name string) string { return m[name] }
}

func TestConfigFromEnv(t *testing.T) {
	docker := func() []string { return []string{"172.20.0.0/16"} }
	c, err := configFromEnv(env(EnvNetworks, "192.168.1.0/24, 10.0.0.5", EnvAddress, "192.168.1.20 scanner.lan"), docker)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.PublicURL.String() != "https://192.168.1.20:8443" || !slices.Equal(c.Server.Aliases, []string{"scanner.lan:8443", "localhost:8443"}) || c.Server.Listen != "0.0.0.0:8443" || c.Server.BehindProxy || c.Server.PlainHTTP() {
		t.Errorf("%+v", c.Server)
	}
	if !slices.Equal(c.Network.Allowed, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.0.0.5/32")}) || len(c.Network.Denied)+len(c.Network.Notification)+len(c.Network.Discovery) != 0 {
		t.Errorf("%+v", c.Network)
	}
	// What has no variable is as in the example: content that is too old is refused, for example.
	example, err := ParseConfig(Example)
	if err != nil {
		t.Fatal(err)
	}
	if c.Content.MaxContentAge != example.Content.MaxContentAge || c.Scan != example.Scan || c.Retention != example.Retention || c.Auth != example.Auth {
		t.Errorf("%+v", c)
	}
	if !c.Deployed() || example.Deployed() || c.MasterKeyFile != "/key/master.key" || c.DataDir != "/console/data" || c.Content.TrustDir != "/published/trust" || inside(c.Content.TrustDir, c.DataDir) {
		t.Errorf("%+v", c)
	}

	// The whole address counts, and another port is in both.
	for _, x := range []struct{ address, port, want string }{
		{"https://192.168.1.20:8443/", "", "https://192.168.1.20:8443"}, {"scanner.lan", "9443", "https://scanner.lan:9443"}, {"https://scanner.lan", "9443", "https://scanner.lan"},
		{"scanner.lan", "443", "https://scanner.lan"}, {"fd00::20", "", "https://[fd00::20]:8443"}, {"scanner.lan:1234", "", "https://scanner.lan:1234"},
	} {
		c, err := configFromEnv(env(EnvNetworks, "10.0.0.0/8", EnvAddress, x.address, EnvPort, x.port), docker)
		if err != nil || c.Server.PublicURL.String() != x.want {
			t.Errorf("%+v: %v %v", x, c, err)
		}
	}

	// Behind a proxy: plain HTTP on the last stretch, and only from the networks of this container.
	c, err = configFromEnv(env(EnvNetworks, "10.0.0.0/8", EnvAddress, "scanner.example.com", EnvReverseProxy, "docker, 192.168.1.9"), docker)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.PublicURL.String() != "https://scanner.example.com" || !c.Server.PlainHTTP() || !slices.Equal(c.Server.TrustedProxies, []netip.Prefix{netip.MustParsePrefix("192.168.1.9/32"), netip.MustParsePrefix("172.20.0.0/16")}) || len(c.Server.Aliases) != 0 {
		t.Errorf("%+v", c.Server)
	}

	c, err = configFromEnv(env(EnvNetworks, "10.0.0.0/8", EnvAddress, "a.lan", EnvNetworksExcept, "10.9.0.0/16", EnvMailNetworks, "10.1.1.1", EnvFindIn, "10.2.0.0/24", EnvRequireCodes, "yes"), docker)
	if err != nil || len(c.Network.Denied) != 1 || len(c.Network.Notification) != 1 || len(c.Network.Discovery) != 1 || !c.Auth.RequireTOTP {
		t.Errorf("%+v %v", c, err)
	}
}

func TestConfigFromEnvSaysWhatIsWrong(t *testing.T) {
	none := func() []string { return nil }
	good := []string{EnvNetworks, "10.0.0.0/8", EnvAddress, "a.lan"}
	for _, x := range []struct {
		pairs []string
		want  []string
	}{
		{nil, []string{EnvNetworks + " is missing", EnvAddress + " is missing"}},
		{[]string{EnvNetworks, "10.0.0.1/8", EnvAddress, "a.lan"}, []string{EnvNetworks + ": 10.0.0.1/8 has bits behind the mask. Did you mean 10.0.0.0/8?"}},
		{append(good, EnvAddress, "http://a.lan"), []string{"begins with http://"}},
		{append(good, EnvAddress, "https://a.lan/console"), []string{EnvAddress + " must be a scheme and a host"}},
		{append(good, EnvPort, "web"), []string{EnvPort + " must be a number"}},
		{append(good, EnvReverseProxy, "0.0.0.0/0"), []string{EnvReverseProxy + ": 0.0.0.0/0 trusts everybody"}},
		{append(good, EnvReverseProxy, "docker"), []string{"in no network"}},
		{append(good, EnvFindIn, "192.168.0.0/24"), []string{EnvFindIn + ": 192.168.0.0/24 is not inside one of " + EnvNetworks}},
		{append(good, EnvRequireCodes, "maybe"), []string{EnvRequireCodes + " must be yes or no"}},
		{append(good, EnvMasterKey, "x", EnvMasterKeyFile, "/run/secrets/x"), []string{"are both set"}},
	} {
		_, err := configFromEnv(env(x.pairs...), none)
		problems, ok := err.(Problems)
		if !ok || len(problems) != len(x.want) {
			t.Errorf("%v: %v", x.pairs, err)
			continue
		}
		for i, want := range x.want {
			if !strings.Contains(problems[i], want) || strings.Contains(problems[i], "network.") || strings.Contains(problems[i], "server.") {
				t.Errorf("%v: %q does not say %q", x.pairs, problems[i], want)
			}
		}
	}
}

// deployedConfig is a deployed console below a directory of the test.
func deployedConfig(t *testing.T, dir, key string) *Config {
	t.Helper()
	cfg, err := ConfigFromEnv(env(EnvNetworks, "10.0.0.0/8", EnvAddress, "localhost", EnvMasterKey, key))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir, cfg.MasterKeyFile, cfg.Content.StateDir = filepath.Join(dir, "data"), filepath.Join(dir, "master.key"), filepath.Join(dir, "state")
	cfg.Content.Source, cfg.Content.TrustDir, cfg.Content.StatusFile = filepath.Join(dir, "content"), filepath.Join(dir, "trust"), filepath.Join(dir, "status.json")
	if _, err := os.Stat(cfg.Content.TrustDir); err != nil {
		_, good := environment(t)
		if err := os.CopyFS(cfg.Content.TrustDir, os.DirFS(good.Content.TrustDir)); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

func TestDeployedMasterKey(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	start := func(key string) (string, error) {
		t.Helper()
		var said buffer
		c, err := open(ctx, deployedConfig(t, dir, key), Options{Notice: &said, Now: func() time.Time { return time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC) }}, true)
		if err != nil {
			return said.String(), err
		}
		return said.String(), c.Close()
	}
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}

	// The first start makes a key, says so once and never shows it.
	said, err := start("")
	if err != nil || !strings.Contains(said, "made its master key") || strings.Contains(said, read("master.key")) {
		t.Fatalf("%q %v", said, err)
	}
	if err := vault.CheckKeyFile(filepath.Join(dir, "master.key")); err != nil {
		t.Error(err)
	}
	first, digest := read("master.key"), read("data/master-key.sha256")
	if said, err := start(""); err != nil || strings.Contains(said, "master key") || read("master.key") != first {
		t.Errorf("the second start: %q %v", said, err)
	}
	if _, err := start(first); err != nil {
		t.Errorf("the same key in the variable: %v", err)
	}

	// Another key does not open this database: the console stops and the key in the volume stays.
	other := strings.TrimSpace(string(NewMasterKey()))
	if _, err := start(other); err == nil || !strings.Contains(err.Error(), "is not the one of this console") || strings.Contains(err.Error(), other) || read("master.key") != first {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key.given")); err == nil {
		t.Error("the refused key stays on the disk")
	}

	// A new machine with a key of its own, and then the database of a backup: the key that somebody types wins.
	if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(""); err == nil || !strings.Contains(err.Error(), "is not the master key of this database") {
		t.Errorf("%v", err)
	}
	if _, err := start(first); err != nil || read("master.key") != first || read("master.key.until-20270102T030405Z") != other || read("data/master-key.sha256") != digest {
		t.Errorf("%v", err)
	}

	// Never a new key for a database that is there.
	if err := os.Remove(filepath.Join(dir, "master.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := start(""); err == nil || !strings.Contains(err.Error(), "the master key is gone") {
		t.Errorf("%v", err)
	}
	if _, err := start("not a key"); err == nil {
		t.Error("a mistyped key was taken")
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); err == nil {
		t.Error("the mistyped key stays on the disk")
	}
	if _, err := start(first); err != nil {
		t.Error(err)
	}
}

func TestMountedMasterKey(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	cfg := deployedConfig(t, dir, "")
	cfg.deployed.keyMounted = true
	if _, err := open(ctx, cfg, Options{}, true); err == nil || !strings.Contains(err.Error(), EnvMasterKeyFile) {
		t.Errorf("a secret that is not there: %v", err)
	}
	if err := os.WriteFile(cfg.MasterKeyFile, NewMasterKey(), 0o444); err != nil { // the mode of a secret of Docker
		t.Fatal(err)
	}
	c, err := open(ctx, cfg, Options{}, true)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// TestDeployedMessages: whoever has no file and no script is told the variable.
func TestDeployedMessages(t *testing.T) {
	dir := t.TempDir()
	cfg := deployedConfig(t, dir, "")
	r := run(t, cfg, nil)
	if err := r.parts.dialer.Allowed(netip.MustParseAddr("192.0.2.1")); err == nil || !strings.Contains(err.Error(), EnvNetworks) || strings.Contains(err.Error(), "scripts/") {
		t.Errorf("%v", err)
	}
}
