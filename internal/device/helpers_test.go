package device

import (
	"encoding/json"
	"testing"

	"provaset/internal/model"
	"provaset/schema"
)

func reason(f *model.Facts, path string) string {
	for _, u := range f.Unknown {
		if u.Path == path {
			return u.Reason
		}
	}
	return ""
}

// dump writes the document as "provaset facts" does, and holds it against the schema.
func dump(t *testing.T, f *model.Facts) string {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.FactsID, raw); err != nil {
		t.Errorf("the document does not fit its schema: %v", err)
	}
	return string(raw)
}
