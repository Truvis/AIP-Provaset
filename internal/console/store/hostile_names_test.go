package store

import (
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// A machine chooses the names of its packages. No byte in one may keep the
// findings of the machine out of the database.
func TestNamesThatAreNoText(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	for i, name := range []string{"a\x00b", "\xff\xfe", "\x00", "ok"} {
		f := newFinding(m, "CVE-2026-0000"+string(rune('1'+i)), model.VerdictExposed, model.LevelHigh)
		f.Package, f.Title, f.Fix.Package = name, name, name
		save(t, s, f)
		got := get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, f.ID) })
		if got.DetectionID != f.DetectionID || got.Package == "" || got.Fix.Package == "" {
			t.Errorf("%q was stored as %+v", name, got)
		}
	}
}
