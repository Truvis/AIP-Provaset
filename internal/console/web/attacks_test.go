package web

import (
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// A record in every answer: the words are those of the service, a proposal says that
// nobody has read it, and no page calls a flaw safe.
func TestFlawAttacks(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	for _, id := range []string{"CVE-2023-4911", "CVE-2024-6387", "CVE-2025-48384", "CVE-2024-47176", "CVE-2026-990012"} {
		record, err := v.s.opts.Services.Attacks.Record(t.Context(), v.who, id)
		if err != nil {
			t.Fatal(err)
		}
		x := newFlawAttacks(record)
		if x.Lead+" "+x.Text != strings.TrimSpace(record.Sentence+" "+record.Need) && x.Lead != record.Sentence {
			t.Errorf("%s: the page says %q, the service %q", id, x.Lead+" "+x.Text, record.Sentence)
		}
		if len(x.Says) != len(record.Statements)+len(record.Looked)+len(record.Code) {
			t.Errorf("%s: %d sources on the page", id, len(x.Says))
		}
		a := v.get("/cve/"+id).has(t, 200)
		a.hasNot(t, "not exploited", "is safe", "no threat")
	}
	for _, a := range []core.Attack{"", "perhaps"} {
		if attackWord(a) != "unknown" {
			t.Errorf("%q is shown as %q", a, attackWord(a))
		}
	}
}
