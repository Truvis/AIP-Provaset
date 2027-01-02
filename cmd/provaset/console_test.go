package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/console"
	"provaset/internal/console/auth"
	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/console/vault"
)

// consoleDir runs "console init" and fills in what a user has to: a trusted
// key, a content source and a free port.
func consoleDir(t *testing.T) (dir, config string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "pv")
	provaset(t, "console", "init", "--dir", dir).want(t, 0, "console check-config --config", "")
	config = filepath.Join(dir, "console.yaml")
	data, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := ln.Addr().String()
	ln.Close()
	_, port, _ := net.SplitHostPort(address)
	c := freshContent(t)
	text := strings.NewReplacer("https://raw.githubusercontent.com/OWNER/REPO/content-live/content", c.dir, "127.0.0.1:8443", address, "localhost:8443", "localhost:"+port).Replace(string(data))
	write(t, config, []byte(text))
	key, err := os.ReadFile(filepath.Join(c.trust, "test-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "trust", "test-1.json"), key)
	return dir, config
}

func TestConsoleUsage(t *testing.T) {
	provaset(t, "help", "console").want(t, 0, "Provaset", "")
	provaset(t, "help").want(t, 0, "  console ", "")
	for _, sub := range []string{"", "check-config", "init", "reset-password", "rotate-master-key", "backup", "health"} {
		args := []string{"console"}
		if sub != "" {
			args = append(args, sub)
		}
		provaset(t, append(args, "--help")...).want(t, 0, "usage: provaset console", "")
		provaset(t, args...).want(t, 2, "", "is required")
		provaset(t, append(args, "surprise")...).want(t, 2, "", `unexpected argument "surprise"`)
		provaset(t, append(args, "--no-such-flag")...).want(t, 2, "", "provaset help console")
	}
	provaset(t, "console", "reset-password", "--config", "x").want(t, 2, "", "--user is required")
}

func TestConsoleInitAndCheck(t *testing.T) {
	dir, config := consoleDir(t)
	provaset(t, "console", "check-config", "--config", config).want(t, 0, "is valid", "")
	provaset(t, "console", "init", "--dir", dir).want(t, 2, "", "exists already and is not replaced")

	r := provaset(t, "console", "check-config", "--config", filepath.Join(dir, "none.yaml")).want(t, 2, "", "no such file")
	if strings.Contains(r.stderr, "problem(s)") {
		t.Errorf("a missing file is no problem of a setting: %s", r.stderr)
	}
	if err := os.Chmod(filepath.Join(dir, "master.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	provaset(t, "console", "check-config", "--config", config).want(t, 2, "", "1 problem(s):\n  master_key_file: ")
	provaset(t, "console", "--config", config).want(t, 2, "", "chmod 600")

	bad := write(t, filepath.Join(dir, "bad.yaml"), []byte("version: 1\nverify: false\n"))
	provaset(t, "console", "check-config", "--config", bad).want(t, 2, "", "there is no setting verify here")
	provaset(t, "console", "--config", bad).want(t, 2, "", "configuration "+bad)
}

func TestConsoleSubcommands(t *testing.T) {
	dir, config := consoleDir(t)
	out := filepath.Join(dir, "backup.db")
	key := newKey(t, dir)
	provaset(t, "console", "backup", "--config", config, "--output", out).want(t, 2, "", "no database to back up")
	provaset(t, "console", "reset-password", "--config", config, "--user", "anna").want(t, 2, "", "no database of a console")
	provaset(t, "console", "rotate-master-key", "--config", config, "--new-key-file", key).want(t, 2, "", "no database of a console")

	// A console with one admin.
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	people := func(masterKey string) (*auth.Services, func()) {
		t.Helper()
		s, err := store.Open(ctx, filepath.Join(dir, "data", "console.db"), store.Options{})
		if err != nil {
			t.Fatal(err)
		}
		v, err := vault.Open(ctx, masterKey, s, vault.Options{})
		if err != nil {
			t.Fatal(err)
		}
		p, err := auth.New(ctx, auth.Options{Store: s, Vault: v, IdleLimit: time.Hour, AbsoluteLimit: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return p, func() { s.Close() }
	}
	p, done := people(filepath.Join(dir, "master.key"))
	token, err := p.Setup.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Setup.CreateAdmin(ctx, core.SetupRequest{Token: token, Name: "anna", Password: "a tram to the harbour"}, core.Client{}); err != nil {
		t.Fatal(err)
	}
	done()

	provaset(t, "console", "reset-password", "--config", config, "--user", "ben").want(t, 2, "", "There is no user named ben")
	provaset(t, "console", "reset-password", "--config", config, "--user", "anna", "--reset-codes").want(t, 2, "", "reset-codes")
	for _, args := range [][]string{nil, {"--reset-one-time-codes"}} {
		r := provaset(t, append([]string{"console", "reset-password", "--config", config, "--user", "anna"}, args...)...)
		r.want(t, 0, "", "one-time password for anna. It works for 48 hours")
		if (len(args) > 0) != strings.Contains(r.stderr, "One-time codes are off") {
			t.Errorf("%v: %s", args, r.stderr)
		}
		// Standard output has the password and nothing else.
		p, done := people(filepath.Join(dir, "master.key"))
		if in, err := p.Auth.Login(ctx, "anna", strings.TrimSuffix(r.stdout, "\n"), core.Client{}); err != nil || in.Principal.Pending != core.PendingPassword {
			t.Errorf("%q does not sign in: %v", r.stdout, err)
		}
		done()
	}
	provaset(t, "console", "backup", "--config", config, "--output", out).want(t, 0, "does not contain the master key", "")
	provaset(t, "console", "backup", "--config", config, "--output", out).want(t, 2, "", "exists already")

	// The container that makes the backups has the data and nothing else: no configuration and no master key.
	data, away := filepath.Join(dir, "data"), filepath.Join(dir, "master.key")
	if err := os.Rename(away, away+".away"); err != nil {
		t.Fatal(err)
	}
	provaset(t, "console", "backup", "--data-dir", data, "--output", out+"2").want(t, 0, "does not contain the master key", "")
	r := provaset(t, "console", "reset-password", "--data-dir", data, "--user", "anna", "--reset-one-time-codes").want(t, 0, "", "one-time password for anna")
	provaset(t, "console", "reset-password", "--data-dir", data, "--user", "ben").want(t, 2, "", "There is no user named ben")
	provaset(t, "console", "backup", "--data-dir", "data", "--output", out+"3").want(t, 2, "", "is not an absolute path")
	if err := os.Rename(away+".away", away); err != nil {
		t.Fatal(err)
	}
	p, done = people(away)
	if in, err := p.Auth.Login(ctx, "anna", strings.TrimSuffix(r.stdout, "\n"), core.Client{}); err != nil || in.Principal.Pending != core.PendingPassword {
		t.Errorf("%q does not sign in: %v", r.stdout, err)
	}
	done()

	provaset(t, "console", "rotate-master-key", "--config", config, "--new-key-file", key).want(t, 0, "Older backups still need the old key", "")
	provaset(t, "console", "rotate-master-key", "--config", config, "--new-key-file", key).want(t, 2, "", "is not the master key of this database")
	_, done = people(key)
	done()
}

// TestConsoleFromEnv: the configuration of compose.yaml.
func TestConsoleFromEnv(t *testing.T) {
	for _, name := range []string{console.EnvNetworks, console.EnvAddress, console.EnvPort, console.EnvMasterKey, console.EnvMasterKeyFile, console.EnvReverseProxy, console.EnvFindIn, console.EnvMailNetworks, console.EnvNetworksExcept, console.EnvRequireCodes} {
		t.Setenv(name, "")
	}
	r := provaset(t, "console", "check-config", "--from-env").want(t, 2, "", "the configuration from the variables has 2 problem(s):\n  PROVASET_NETWORKS is missing")
	if !strings.Contains(r.stderr, "PROVASET_ADDRESS is missing") {
		t.Error(r.stderr)
	}
	provaset(t, "console", "--from-env").want(t, 2, "", "PROVASET_NETWORKS is missing")
	provaset(t, "console", "health", "--from-env").want(t, 1, "", "unhealthy: PROVASET_NETWORKS is missing")
	provaset(t, "console", "--config", "x", "--from-env").want(t, 2, "", "do not go together")
	provaset(t, "console", "backup", "--from-env", "--data-dir", "/x", "--output", "y").want(t, 2, "", "do not go together")
	provaset(t, "console", "health", "--data-dir", "/x").want(t, 2, "", "data-dir")
}

func newKey(t *testing.T, dir string) string {
	t.Helper()
	other := filepath.Join(dir, "other")
	provaset(t, "console", "init", "--dir", other).want(t, 0, "", "")
	return filepath.Join(other, "master.key")
}

// TestConsoleProcess starts the server as a process, asks it over TLS and
// stops it with a signal.
func TestConsoleProcess(t *testing.T) {
	_, config := consoleDir(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "console", "--config", config)
	cmd.Env = append(os.Environ(), "PROVASET_TEST_AS_BINARY=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	lines := make(chan string, 100)
	go func() {
		defer close(lines)
		for s := bufio.NewScanner(stderr); s.Scan(); {
			lines <- s.Text()
		}
	}()
	ready := regexp.MustCompile(`^Provaset \S+ is ready at (https://localhost:\d+) `)
	url, seen := "", []string{}
	for url == "" {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("the process ended:\n%s", strings.Join(seen, "\n"))
			}
			seen = append(seen, line)
			if m := ready.FindStringSubmatch(line); m != nil {
				url = m[1]
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("not ready:\n%s", strings.Join(seen, "\n"))
		}
	}
	// The fingerprint is checked in internal/console. Here the certificate is
	// new and unknown.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get(url + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok\n" {
		t.Errorf("health: %d %q", resp.StatusCode, body)
	}
	provaset(t, "console", "health", "--config", config).want(t, 0, "ok\n", "")
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for line := range lines {
		seen = append(seen, line)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the end by SIGTERM: %v\n%s", err, strings.Join(seen, "\n"))
	}
	// Exit code 1 and not 2, which Docker reserves.
	provaset(t, "console", "health", "--config", config).want(t, 1, "", "unhealthy: the console does not answer")
	provaset(t, "console", "health", "--config", config+".none").want(t, 1, "", "unhealthy: configuration")
	if log := strings.Join(seen, "\n"); !strings.Contains(log, "msg=stopped") {
		t.Errorf("the log does not show an orderly end:\n%s", log)
	}
}
