package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/outside/recognise"
)

const ruleFile = `{"schema_version":"1.0","id":"thing","name":"Thing","maker":"Example","review":{"state":"unreviewed"},"rules":[{"id":"thing","service":"ssh",
"match":{"line":"^SSH-2\\.0-Thing_(?P<version>[0-9.]+)$"},"program":{"version":"${version}"},"recordings":["thing-1"]}]}`

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func do(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	err := run(context.Background(), args, &out)
	return out.String(), err
}

// From a server to a signed file: record, check, pack.
func TestTheWholeWay(t *testing.T) {
	dir := t.TempDir()
	rules, recordings, release := filepath.Join(dir, "content"), filepath.Join(dir, "recordings"), filepath.Join(dir, "release")
	write(t, filepath.Join(rules, "fingerprints", "thing.json"), []byte(ruleFile))
	write(t, filepath.Join(release, "index.json"), []byte(`{"an":"index"}`))
	write(t, filepath.Join(recordings, "x"), nil)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-Thing_4.2\r\n"))
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	recordThing := func(version string) {
		if _, err := do(t, "record", "-address", "127.0.0.1", "-ask", "listen:"+port, "-name", "thing-1", "-image", "none", "-out", recordings, "-truth", `{"programs":[{"port":`+port+`,"product":"Thing","version":"`+version+`"}]}`); err != nil {
			t.Fatal(err)
		}
	}
	recordThing("5.0")
	if out, err := do(t, "check", "-content", rules, "-recordings", recordings); err == nil || !strings.Contains(out, `is "5.0" and not "4.2"`) {
		t.Errorf("a wrong version went through: %v\n%s", err, out)
	}
	recordThing("4.2")
	if out, err := do(t, "check", "-content", rules, "-recordings", recordings); err != nil {
		t.Errorf("%v\n%s", err, out)
	}

	public, private, err := content.GenerateKeyPair("dev-1")
	if err != nil {
		t.Fatal(err)
	}
	keyFile, _ := json.Marshal(private)
	write(t, filepath.Join(dir, "key.json"), keyFile)
	pack := []string{"pack", "-content", rules, "-index", release, "-out", release, "-key-file", filepath.Join(dir, "key.json")}
	if _, err := do(t, pack...); err == nil || !strings.Contains(err.Error(), "no person has read") {
		t.Errorf("rules that nobody has read were signed: %v", err)
	}
	if _, err := do(t, append(pack, "-allow-unreviewed")...); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(release, content.FingerprintsFile))
	sig, _ := os.ReadFile(filepath.Join(release, content.FingerprintsSignatureFile))
	if _, err := content.VerifyIndex(raw, sig, []model.PublicKey{public}); err != nil {
		t.Error(err)
	}
	if set, err := recognise.ParseSet(raw); err != nil || len(set.Products) != 1 || len(set.IndexSHA256) != 64 {
		t.Errorf("%+v %v", set, err)
	}
}

func TestOnlyOwnDevicesAreRecorded(t *testing.T) {
	if _, err := do(t, "record", "-address", "192.0.2.1", "-ask", "listen:22", "-name", "x", "-truth", "{}"); err == nil || !strings.Contains(err.Error(), "not in a private network") {
		t.Errorf("got %v", err)
	}
}
