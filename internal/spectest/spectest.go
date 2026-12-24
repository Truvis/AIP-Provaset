// Package spectest gives tests access to the example documents in
// docs/SPEC.md and to the shared schema fixtures, so that every package tests
// against the same contract text instead of a private copy.
//
// It is imported by tests only.
package spectest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Example kinds returned by Examples.
const (
	Detection = "detection" // SPEC section 3
	Facts     = "facts"     // SPEC section 4
	Probe     = "probe"     // SPEC section 6
	Index     = "index"     // SPEC section 7
)

// PlaceholderHex replaces "<hex>" in the SPEC index example, which stands for
// a sha256 digest.
const PlaceholderHex = "0000000000000000000000000000000000000000000000000000000000000000"

// RepoRoot returns the repository root: the nearest parent directory of the
// working directory that holds go.mod.
func RepoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the working directory")
		}
		dir = parent
	}
}

var jsonBlock = regexp.MustCompile("(?s)```json\n(.*?)```")

// Examples returns the fenced json blocks of docs/SPEC.md keyed by kind.
//
// Two placeholders in the SPEC cannot satisfy a schema pattern and are
// replaced: "<hex>" in the index example becomes PlaceholderHex, and the
// mitigation evidence URL "..." in the detection example becomes
// "https://...". Nothing else is changed.
func Examples(t testing.TB) map[string][]byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(RepoRoot(t), "docs", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, m := range jsonBlock.FindAllSubmatch(text, -1) {
		block := string(m[1])
		var kind string
		switch {
		case strings.Contains(block, `"applicability"`):
			kind = Detection
			block = strings.ReplaceAll(block, `"url": "..."`, `"url": "https://..."`)
		case strings.Contains(block, `"collected_at"`):
			kind = Facts
		case strings.Contains(block, `"protocol"`):
			kind = Probe
		case strings.Contains(block, `"content_version"`):
			kind = Index
			block = strings.ReplaceAll(block, "<hex>", PlaceholderHex)
		default:
			t.Fatalf("unrecognised json block in SPEC.md: %.60q", block)
		}
		if !json.Valid([]byte(block)) {
			t.Fatalf("SPEC.md %s example is not valid JSON", kind)
		}
		out[kind] = []byte(block)
	}
	for _, kind := range []string{Detection, Facts, Probe, Index} {
		if out[kind] == nil {
			t.Fatalf("SPEC.md has no %s example", kind)
		}
	}
	return out
}

// Example returns one SPEC example by kind.
func Example(t testing.TB, kind string) []byte {
	t.Helper()
	return Examples(t)[kind]
}

// Case is one entry of schema/testdata/cases.json: a small document, the
// schema definition it is checked against and the expected outcome.
type Case struct {
	Name  string          `json:"name"`
	Ref   string          `json:"ref"` // "<file>.schema.json" or "<file>.schema.json#/$defs/<name>"
	Valid bool            `json:"valid"`
	Doc   json.RawMessage `json:"doc"`
}

// Cases loads schema/testdata/cases.json.
func Cases(t testing.TB) []Case {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(RepoRoot(t), "schema", "testdata", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []Case
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("cases.json: %v", err)
	}
	if len(cases) == 0 {
		t.Fatal("cases.json is empty")
	}
	return cases
}

// CasesFor returns the cases whose ref ends with suffix, for example
// "#/$defs/fact_request".
func CasesFor(t testing.TB, suffix string) []Case {
	t.Helper()
	var out []Case
	for _, c := range Cases(t) {
		if strings.HasSuffix(c.Ref, suffix) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no cases for %q", suffix)
	}
	return out
}

// Fixture is one full document under schema/testdata/valid or
// schema/testdata/invalid.
type Fixture struct {
	Name  string // file name, for example "detection.full.json"
	Kind  string // file name prefix: "detection", "facts", "index" or "report"
	Valid bool
	Data  []byte
}

// Fixtures loads every full-document fixture, sorted by name within each of
// the valid and invalid groups.
func Fixtures(t testing.TB) []Fixture {
	t.Helper()
	var out []Fixture
	for _, sub := range []string{"valid", "invalid"} {
		dir := filepath.Join(RepoRoot(t), "schema", "testdata", sub)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			kind, _, _ := strings.Cut(name, ".")
			out = append(out, Fixture{Name: name, Kind: kind, Valid: sub == "valid", Data: data})
		}
	}
	if len(out) == 0 {
		t.Fatal("no fixtures found")
	}
	return out
}

// ValidFixtures returns the valid full-document fixtures of one kind.
func ValidFixtures(t testing.TB, kind string) []Fixture {
	t.Helper()
	var out []Fixture
	for _, f := range Fixtures(t) {
		if f.Valid && f.Kind == kind {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no valid %s fixtures", kind)
	}
	return out
}

// JSONEqual reports whether a and b hold the same JSON value, ignoring key
// order and white space. When they differ, diff describes the first
// difference found.
func JSONEqual(a, b []byte) (equal bool, diff string) {
	var va, vb any
	da := json.NewDecoder(bytes.NewReader(a))
	da.UseNumber()
	if err := da.Decode(&va); err != nil {
		return false, "first document: " + err.Error()
	}
	db := json.NewDecoder(bytes.NewReader(b))
	db.UseNumber()
	if err := db.Decode(&vb); err != nil {
		return false, "second document: " + err.Error()
	}
	d := firstDiff("", va, vb)
	return d == "", d
}

func firstDiff(path string, a, b any) string {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return fmt.Sprintf("%s: object versus %T", orRoot(path), b)
		}
		keys := map[string]bool{}
		for k := range x {
			keys[k] = true
		}
		for k := range y {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			xv, xok := x[k]
			yv, yok := y[k]
			if !xok {
				return fmt.Sprintf("%s/%s: only in the second document", path, k)
			}
			if !yok {
				return fmt.Sprintf("%s/%s: only in the first document", path, k)
			}
			if d := firstDiff(path+"/"+k, xv, yv); d != "" {
				return d
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok {
			return fmt.Sprintf("%s: array versus %T", orRoot(path), b)
		}
		if len(x) != len(y) {
			return fmt.Sprintf("%s: %d items versus %d", orRoot(path), len(x), len(y))
		}
		for i := range x {
			if d := firstDiff(fmt.Sprintf("%s/%d", path, i), x[i], y[i]); d != "" {
				return d
			}
		}
		return ""
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return fmt.Sprintf("%s: number versus %T", orRoot(path), b)
		}
		xf, _ := x.Float64()
		yf, _ := y.Float64()
		if xf != yf {
			return fmt.Sprintf("%s: %s versus %s", orRoot(path), x, y)
		}
		return ""
	}
	if a != b {
		return fmt.Sprintf("%s: %v versus %v", orRoot(path), a, b)
	}
	return ""
}

func orRoot(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

// StripNulls removes object members whose value is null, at every depth. The
// model encodes a nullable string as an absent member, so a round trip is
// compared against the input with its nulls removed.
func StripNulls(data []byte) ([]byte, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(strip(v))
}

func strip(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if val == nil {
				delete(x, k)
				continue
			}
			x[k] = strip(val)
		}
		return x
	case []any:
		for i := range x {
			x[i] = strip(x[i])
		}
		return x
	}
	return v
}
