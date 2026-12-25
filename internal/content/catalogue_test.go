package content

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
)

// catalogueText is a small catalogue for an index.
func catalogueText(index string, version int64) []byte {
	return []byte(`{"format":"provaset-catalogue/1","content_version":` + jsonNumber(version) + `,"generated_at":"2026-12-24T00:00:00Z","index_sha256":"` + index + `",
"words":{"types":{"version":{"label":"Version","meaning":"The version decides."}},"tags":{"code-execution":{"label":"Runs code"}},"families":{"linux":"Linux"},
"platforms":{"debian":{"label":"Debian","family":"linux"}},"groups":{"web":"Web servers","libraries":"Libraries"},
"products":{"apache":{"label":"Apache","group":"web","packages":["apache2*","httpd"],"except":["apache2-doc"]},"apr":{"label":"APR","group":"libraries","packages":["apache2-libapr","apr"]}},
"reasons":{"wrong":"It was wrong"}},
"entries":[{"id":"CVE-2099-0001","state":"released","cves":["CVE-2099-0001"],"names":[],"title":"T","summary":"S","type":"version","products":["apache"],"subsystems":[],"tags":["code-execution"],"platforms":["debian-12"],"without_login":false,"severity":"high","tier":"T3","lab_tested":false,"reviewed":false,"sha256":"` + strings.Repeat("a", 64) + `"}],
"taken_back":[{"id":"CVE-2099-0009","takes_back":"id","date":"2026-12-01","reason":"wrong","note":"The number was rejected."}],"feeds":null}`)
}

func jsonNumber(n int64) string { data, _ := json.Marshal(n); return string(data) }

func (f *fixture) publishCatalogue(raw []byte, key model.PrivateKey) {
	f.t.Helper()
	sig, err := SignIndex(raw, key)
	if err != nil {
		f.t.Fatal(err)
	}
	mustWrite(f.t, filepath.Join(f.source, CatalogueFile), raw)
	writeJSON(f.t, filepath.Join(f.source, CatalogueSignatureFile), sig)
}

func TestCatalogue(t *testing.T) {
	f := newFixture(t)
	f.publish(3, map[string][]byte{"CVE-2099-0001": detectionBytes(t, "CVE-2099-0001", nil)})
	set := f.mustPull()
	if set.IndexSHA256 == "" {
		t.Fatal("the set does not know its index")
	}
	if _, err := PullCatalogue(context.Background(), f.options(), set); !errors.Is(err, ErrNoCatalogue) {
		t.Errorf("a release without a catalogue: %v", err)
	}
	if _, err := LoadCatalogue(f.state, f.trust, set); !errors.Is(err, ErrNoCatalogue) {
		t.Errorf("a state directory without a catalogue: %v", err)
	}
	good := catalogueText(set.IndexSHA256, 3)
	_, foreign := testKey("test-1", "somebody else")
	for _, c := range []struct {
		name string
		raw  []byte
		key  model.PrivateKey
		edit func()
		want error
	}{
		{"signed by somebody else", good, foreign, nil, ErrVerification},
		{"of another index", catalogueText(strings.Repeat("b", 64), 3), f.priv, nil, ErrNoCatalogue},
		{"an index in its place", mustRead(t, filepath.Join(f.source, IndexFile)), f.priv, nil, ErrInvalidIndex},
		{"changed after it was signed", good, f.priv, func() {
			mustWrite(t, filepath.Join(f.source, CatalogueFile), []byte(strings.Replace(string(good), "Web servers", "Wab servers", 1)))
		}, ErrVerification},
		{"without its signature", good, f.priv, func() { os.Remove(filepath.Join(f.source, CatalogueSignatureFile)) }, ErrNoCatalogue},
	} {
		f.publishCatalogue(c.raw, c.key)
		if c.edit != nil {
			c.edit()
		}
		if got, err := PullCatalogue(context.Background(), f.options(), set); !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if _, err := os.Stat(filepath.Join(f.state, CatalogueFile)); err == nil {
			t.Errorf("%s: it was kept", c.name)
		}
	}

	f.publishCatalogue(good, f.priv)
	if _, err := PullCatalogue(context.Background(), f.options(), set); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCatalogue(f.state, f.trust, set)
	if err != nil {
		t.Fatal(err)
	}
	if c.Entries[0].Type != "version" || c.Words.Groups["web"] != "Web servers" || c.TakenBack[0].Note == "" || c.ContentVersion != 3 {
		t.Errorf("%+v", c)
	}
	for name, want := range map[string]string{"apache2": "apache", "apache2-bin": "apache", "httpd": "apache", "apache2-doc": "", "apache2-libapr": "apr", "apr": "apr", "httpd-tools": "", "nginx": ""} {
		if got := c.Words.ProductOf(name); got != want {
			t.Errorf("%s belongs to %q, want %q", name, got, want)
		}
	}
	// It is kept for one release, and the next one needs its own.
	f.publish(4, map[string][]byte{"CVE-2099-0001": detectionBytes(t, "CVE-2099-0001", nil)})
	if _, err := LoadCatalogue(f.state, f.trust, f.mustPull()); !errors.Is(err, ErrNoCatalogue) {
		t.Errorf("the catalogue of the release before: %v", err)
	}
}
