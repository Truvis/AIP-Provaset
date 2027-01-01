package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/collect/windowstest"
	"provaset/internal/model"
)

// The command line reads a Windows machine with the files that a Linux machine needs too.
func TestFactsOfAWindowsMachine(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	key, known := filepath.Join(dir, "key"), filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(key, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &windowstest.Machine{}
	if m.Key, err = ssh.NewPublicKey(public); err != nil {
		t.Fatal(err)
	}
	host := m.Start(t)
	m.Answer = func(asked string) (string, string, int) {
		text, err := windowstest.Document("../../internal/document/testdata/windows-11-26h2-standard.json", time.Now(), []string{m.PublicKey()}, nil)
		if err != nil {
			t.Error(err)
		}
		return windowstest.Send(asked, text, time.Now()), "", 0
	}
	address, port, _ := strings.Cut(host, ":")
	if err := os.WriteFile(known, []byte("["+address+"]:"+port+" "+m.PublicKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"facts", "--target", "ssh+windows://provaset@" + host, "--ssh-key", key, "--known-hosts", known}
	r := provaset(t, args...)
	if r.code != model.ExitOK || !strings.Contains(r.stdout, `"version_id": "11-26h2"`) || !strings.Contains(r.stdout, `"transport": "ssh"`) {
		t.Errorf("exit %d\n%.600s\n%s", r.code, r.stdout, r.stderr)
	}
	m.Answer = func(string) (string, string, int) { return "PS C:\\Users\\provaset> ", "", 0 }
	if r = provaset(t, args...); r.code == model.ExitOK || r.stdout != "" || !strings.Contains(r.stderr, "not limited to its one program") {
		t.Errorf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}
