package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
)

// The rules for recognising devices belong to one version of the content. They
// come and go with it, and a problem with them stops nothing.
func TestDeviceRules(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"source", "trust", "state"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := content.GenerateKeyPair("dev-1")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data any) {
		t.Helper()
		b, ok := data.([]byte)
		if !ok {
			b, _ = json.Marshal(data)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("trust/dev-1.json", public)
	index := strings.Repeat("a", 64)
	raw := []byte(`{"schema_version":"1.0","holds":"fingerprints","index_sha256":"` + index + `","products":[{"schema_version":"1.0","id":"thing","name":"Thing","maker":"","review":{"state":"unreviewed"},"rules":[{"id":"thing","service":"ssh","match":{"line":"^SSH-2\\.0-Thing$"},"program":{},"recordings":["thing-1"]}]}]}`)
	sig, err := content.SignIndex(raw, private)
	if err != nil {
		t.Fatal(err)
	}
	write("source/fingerprints.json", raw)
	write("source/fingerprints.json.sig", sig)

	fresh := func() *Content {
		return NewContent(ContentOptions{Source: filepath.Join(dir, "source"), TrustDir: filepath.Join(dir, "trust"), StateDir: filepath.Join(dir, "state")})
	}
	set := func(digest string) *activeSet {
		return newActiveSet(&content.Set{IndexSHA256: digest, Index: &model.Index{ContentVersion: 1}}, time.Now(), nil)
	}
	c := fresh()
	c.useDeviceRules(context.Background(), set(index), false)
	if c.DeviceRules().Len() != 0 {
		t.Error("there are rules before anything was pulled")
	}
	c.useDeviceRules(context.Background(), set(index), true)
	if c.DeviceRules().Len() != 1 {
		t.Fatal("the rules of the source are not in use")
	}
	// The next start of the console finds them on the disk.
	again := fresh()
	again.useDeviceRules(context.Background(), set(index), false)
	if again.DeviceRules().Len() != 1 {
		t.Error("the stored rules are not in use")
	}
	// New content without rules: the old ones may have been taken back.
	c.useDeviceRules(context.Background(), set(strings.Repeat("b", 64)), true)
	if c.DeviceRules() != nil {
		t.Error("rules of an older version stay in use")
	}
}
