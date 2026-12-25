package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/spectest"
)

// TestMain lets the test binary stand in for the provaset binary, so that tests
// of signals and of the process exit code use a real process.
func TestMain(m *testing.M) {
	if os.Getenv("PROVASET_TEST_AS_BINARY") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// result is what one command line did.
type result struct {
	code           int
	stdout, stderr string
}

func provaset(t *testing.T, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	a := &app{stdout: &out, stderr: &errOut, now: time.Now}
	code := a.main(context.Background(), args)
	return result{code, out.String(), errOut.String()}
}

func (r result) want(t *testing.T, code int, stdout, stderr string) result {
	t.Helper()
	if r.code != code {
		t.Errorf("exit code %d, want %d\nstdout: %s\nstderr: %s", r.code, code, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, stdout) {
		t.Errorf("stdout lacks %q:\n%s", stdout, r.stdout)
	}
	if !strings.Contains(r.stderr, stderr) {
		t.Errorf("stderr lacks %q:\n%s", stderr, r.stderr)
	}
	return r
}

func write(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func repoFile(t *testing.T, elem ...string) string {
	t.Helper()
	return filepath.Join(append([]string{spectest.RepoRoot(t)}, elem...)...)
}

// testKey derives a key pair from a label. It exists in memory only.
func testKey(id string) (model.PublicKey, model.PrivateKey) {
	seed := sha256.Sum256([]byte("provaset cli test key: " + id))
	return model.NewKeyFiles(id, ed25519.NewKeyFromSeed(seed[:]))
}

// contentDir is a signed content directory with its own keys/ and a trust
// directory next to it.
type contentDir struct {
	dir, trust string
	priv       model.PrivateKey
}

// newContent signs a set of the repository's sample detections.
func newContent(t *testing.T, version int64, generated, expires time.Time, ids ...string) *contentDir {
	t.Helper()
	base := t.TempDir()
	c := &contentDir{dir: filepath.Join(base, "content"), trust: filepath.Join(base, "trust")}
	pub, priv := testKey("test-1")
	c.priv = priv
	write(t, filepath.Join(c.dir, "keys", "test-1.json"), marshal(t, pub))
	write(t, filepath.Join(c.trust, "test-1.json"), marshal(t, pub))
	c.sign(t, version, generated, expires, ids...)
	return c
}

func (c *contentDir) sign(t *testing.T, version int64, generated, expires time.Time, ids ...string) {
	t.Helper()
	idx := &model.Index{SchemaVersion: model.SchemaVersion, ContentVersion: version, GeneratedAt: generated.UTC().Truncate(time.Second),
		ExpiresAt: expires.UTC().Truncate(time.Second), MinEngine: "0.1.0"}
	for _, id := range ids {
		raw, err := os.ReadFile(repoFile(t, "content", "detections", id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		det, err := model.ParseDetection(raw)
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(c.dir, "detections", id+".json"), raw)
		sum := sha256.Sum256(raw)
		idx.Entries = append(idx.Entries, model.IndexEntry{ID: id, Path: model.EntryPath(id), SHA256: hex.EncodeToString(sum[:]),
			Size: int64(len(raw)), Tier: det.Validation.Tier})
	}
	idx.Normalize()
	data := marshal(t, idx)
	sig, err := content.SignIndex(data, c.priv)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(c.dir, "index.json"), data)
	write(t, filepath.Join(c.dir, "index.json.sig"), marshal(t, sig))
}

// freshContent is a signed set of three samples: sshd, sudo and glibc.
func freshContent(t *testing.T) *contentDir {
	t.Helper()
	now := time.Now()
	return newContent(t, 3, now.Add(-time.Hour), now.Add(14*24*time.Hour), "CVE-2024-6387", "CVE-2021-3156", "CVE-2023-4911")
}

// rootfs makes a Debian 12 tree with the given version of openssh-server and
// an enabled ssh.service.
func rootfs(t *testing.T, openssh string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "root")
	write(t, filepath.Join(root, "etc", "os-release"), []byte("ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"))
	write(t, filepath.Join(root, "etc", "ssh", "sshd_config"), []byte("PermitRootLogin no\n"))
	write(t, filepath.Join(root, "lib", "systemd", "system", "ssh.service"), []byte("[Service]\nExecStart=/usr/sbin/sshd -D\n[Install]\nWantedBy=multi-user.target\n"))
	wants := filepath.Join(root, "etc", "systemd", "system", "multi-user.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/lib/systemd/system/ssh.service", filepath.Join(wants, "ssh.service")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "var", "lib", "dpkg", "status"), []byte(
		"Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh\nVersion: "+openssh+"\nDescription: test\n\n"))
	return root
}

const (
	sshVulnerable = "1:9.2p1-2+deb12u2"
	sshFixed      = "1:9.2p1-2+deb12u3"
)
