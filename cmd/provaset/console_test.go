package main

import (
	"bufio"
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
	text := strings.NewReplacer("https://raw.githubusercontent.com/OWNER/REPO/main/content", c.dir, "127.0.0.1:8443", address, "localhost:8443", "localhost:"+port).Replace(string(data))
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

func TestConsoleBackupAndUnfinishedParts(t *testing.T) {
	dir, config := consoleDir(t)
	out := filepath.Join(dir, "backup.db")
	provaset(t, "console", "backup", "--config", config, "--output", out).want(t, 2, "", "no database to back up")
	for _, args := range [][]string{
		{"reset-password", "--user", "anna"},
		{"rotate-master-key", "--new-key-file", newKey(t, dir)},
	} {
		r := provaset(t, append([]string{"console", args[0], "--config", config}, args[1:]...)...)
		if r.code == 0 {
			continue // the part is built, and its own tests cover it
		}
		r.want(t, 2, "", "provaset console: ")
	}
	// The commands above have opened the database, so now there is one.
	provaset(t, "console", "backup", "--config", config, "--output", out).want(t, 0, "does not contain the master key", "")
	provaset(t, "console", "backup", "--config", config, "--output", out).want(t, 2, "", "exists already")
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
