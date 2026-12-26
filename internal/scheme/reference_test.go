package scheme

import (
	"encoding/json"
	"os"
	"testing"
)

// The answers of the reference (pipeline/provaforge/cvelist/schemes.py) for the versions
// of real files and versions near them. PROVASET_SCHEME_KEYS names the file. The
// vectors of internal/makers/testdata are a part of them and are always tried.
func TestAgainstTheReference(t *testing.T) {
	path := os.Getenv("PROVASET_SCHEME_KEYS")
	if path == "" {
		t.Skip("PROVASET_SCHEME_KEYS is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		Scheme  string
		Ordered bool
		Read    map[string]bool
		Pairs   [][4]any
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	if len(all) != len(Names()) {
		t.Errorf("the reference has %d schemes and the engine %d", len(all), len(Names()))
	}
	for _, x := range all {
		s, ok := Get(x.Scheme)
		if !ok || s.Ordered != x.Ordered {
			t.Errorf("%s: known %v, or another word about the order", x.Scheme, ok)
			continue
		}
		wrong := 0
		for text, want := range x.Read {
			if _, ok := s.Parse(text); ok != want {
				t.Errorf("%s: %q is read %v", x.Scheme, text, ok)
			}
		}
		for _, p := range x.Pairs {
			a, _ := s.Parse(p[0].(string))
			b, _ := s.Parse(p[1].(string))
			order, ok := Compare(a, b)
			if want, comparable := p[2].(float64); ok != comparable || ok && order != int(want) {
				t.Errorf("%s: %s and %s: %d, %v, want %v", x.Scheme, p[0], p[1], order, ok, p[2])
				wrong++
			}
			if want, has := p[3].(float64); has && CompareBranches(s.Branch(a), s.Branch(b)) != int(want) {
				t.Errorf("%s: the branches of %s and %s, want %v", x.Scheme, p[0], p[1], p[3])
				wrong++
			}
			if wrong > 5 {
				break
			}
		}
		t.Logf("%s: %d versions, %d pairs", x.Scheme, len(x.Read), len(x.Pairs))
	}
}
