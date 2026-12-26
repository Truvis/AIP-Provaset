package content

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
)

func fingerprintsText(index string) []byte {
	return []byte(`{"schema_version":"1.0","holds":"fingerprints","index_sha256":"` + index + `","products":[{"schema_version":"1.0","id":"thing","name":"Thing","maker":"","review":{"state":"unreviewed"},
"rules":[{"id":"thing","service":"ssh","match":{"line":"^SSH-2\\.0-Thing$"},"program":{},"recordings":["thing-1"]}]}]}`)
}

func (f *fixture) publishFingerprints(raw []byte, key model.PrivateKey) {
	f.t.Helper()
	sig, err := SignIndex(raw, key)
	if err != nil {
		f.t.Fatal(err)
	}
	mustWrite(f.t, filepath.Join(f.source, FingerprintsFile), raw)
	writeJSON(f.t, filepath.Join(f.source, FingerprintsSignatureFile), sig)
}

func TestFingerprints(t *testing.T) {
	f := newFixture(t)
	f.publish(3, map[string][]byte{"CVE-2099-0001": detectionBytes(t, "CVE-2099-0001", nil)})
	set := f.mustPull()
	if _, err := PullFingerprints(context.Background(), f.options(), set); !errors.Is(err, ErrNoFingerprints) {
		t.Errorf("a release without rules: %v", err)
	}
	if _, err := LoadFingerprints(f.state, f.trust, set); !errors.Is(err, ErrNoFingerprints) {
		t.Errorf("a state directory without rules: %v", err)
	}
	good := fingerprintsText(set.IndexSHA256)
	_, foreign := testKey("test-1", "somebody else")
	for _, c := range []struct {
		name string
		raw  []byte
		key  model.PrivateKey
		want error
	}{
		{"signed by somebody else", good, foreign, ErrVerification},
		{"of another release", fingerprintsText(strings.Repeat("b", 64)), f.priv, ErrNoFingerprints},
		{"a catalogue", catalogueText(set.IndexSHA256, 3), f.priv, nil},
		{"a wrong rule", []byte(strings.Replace(string(good), `"^SSH`, `"SSH`, 1)), f.priv, nil},
	} {
		f.publishFingerprints(c.raw, c.key)
		if r, err := PullFingerprints(context.Background(), f.options(), set); err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v %v", c.name, r, err)
		}
		if _, err := os.Stat(filepath.Join(f.state, FingerprintsFile)); err == nil {
			t.Errorf("%s was stored", c.name)
		}
	}
	f.publishFingerprints(good, f.priv)
	if r, err := PullFingerprints(context.Background(), f.options(), set); err != nil || len(r.Products) != 1 {
		t.Fatal(r, err)
	}
	if r, err := LoadFingerprints(f.state, f.trust, set); err != nil || len(r.Products) != 1 {
		t.Fatal(r, err)
	}
	// Somebody edits the file on the disk.
	mustWrite(t, filepath.Join(f.state, FingerprintsFile), []byte(strings.Replace(string(good), "Thing", "Thong", 1)))
	if _, err := LoadFingerprints(f.state, f.trust, set); !errors.Is(err, ErrVerification) {
		t.Errorf("an edited file: %v", err)
	}
	// The rules are no index and no catalogue.
	if _, err := checkCatalogue(good, nil, nil, set); err == nil {
		t.Error("rules went through as a catalogue")
	}
}
