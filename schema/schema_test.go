package schema_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"provaset/internal/spectest"
	"provaset/schema"
)

func TestEmbeddedSchemasHaveExpectedIDs(t *testing.T) {
	all := schema.All()
	if len(all) != 9 {
		t.Fatalf("got %d embedded schemas, want 9", len(all))
	}
	for id, raw := range all {
		var doc struct {
			Schema string `json:"$schema"`
			ID     string `json:"$id"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if doc.ID != id {
			t.Errorf("schema registered as %s declares $id %s", id, doc.ID)
		}
		if doc.Schema != "https://json-schema.org/draft/2020-12/schema" {
			t.Errorf("%s: $schema is %q, want draft 2020-12", id, doc.Schema)
		}
	}
}

func TestSchemasCompile(t *testing.T) {
	refs := []string{
		schema.DetectionID, schema.IndexID, schema.FactsID, schema.ReportID, schema.BundleID, schema.CatalogueID, schema.IntelID, schema.AttacksID, schema.RealTestID,
		schema.RowsHeaderRef, schema.RowsLineRef, schema.MetaHeaderRef, schema.MetaLineRef, schema.SignalsRef,
		schema.SignatureRef, schema.PublicKeyRef, schema.PrivateKeyRef,
		schema.FactRequestRef, schema.ProbeRef, schema.FindingRef,
		schema.RealTestSetRef, schema.ProofRef,
	}
	for _, ref := range refs {
		if _, err := schema.Compiled(ref); err != nil {
			t.Errorf("%s: %v", ref, err)
		}
	}
}

func TestCompiledRejectsUnknownSchema(t *testing.T) {
	if _, err := schema.Compiled(schema.BaseURL + "nope.schema.json"); err == nil {
		t.Fatal("compiling a schema that is not embedded must fail")
	}
	if _, err := schema.Compiled("https://example.com/other.json"); err == nil {
		t.Fatal("compiling a remote schema must fail, not fetch it")
	}
}

func TestSpecExamplesValidate(t *testing.T) {
	refs := map[string]string{
		spectest.Detection: schema.DetectionID,
		spectest.Facts:     schema.FactsID,
		spectest.Probe:     schema.ProbeRef,
		spectest.Index:     schema.IndexID,
	}
	for kind, doc := range spectest.Examples(t) {
		ref, ok := refs[kind]
		if !ok {
			t.Fatalf("no schema for SPEC example kind %q", kind)
		}
		if err := schema.Validate(ref, doc); err != nil {
			t.Errorf("SPEC %s example: %v", kind, err)
		}
	}
}

func TestFixtures(t *testing.T) {
	seenInvalid := map[string]bool{}
	for _, f := range spectest.Fixtures(t) {
		ref := schema.BaseURL + f.Kind + ".schema.json"
		if _, ok := schema.All()[ref]; !ok {
			t.Errorf("%s: file name prefix %q does not name a schema", f.Name, f.Kind)
			continue
		}
		err := schema.Validate(ref, f.Data)
		switch {
		case f.Valid && err != nil:
			t.Errorf("valid/%s rejected: %v", f.Name, err)
		case !f.Valid && err == nil:
			t.Errorf("invalid/%s was accepted but must be rejected", f.Name)
		case !f.Valid:
			var se *schema.Error
			if !errors.As(err, &se) || len(se.Violations) == 0 {
				t.Errorf("invalid/%s: want *schema.Error with violations, got %T: %v", f.Name, err, err)
			}
			seenInvalid[f.Kind] = true
		}
	}
	for _, kind := range []string{"detection", "facts", "index", "report"} {
		if !seenInvalid[kind] {
			t.Errorf("no invalid fixture exercised the %s schema", kind)
		}
	}
}

func TestCases(t *testing.T) {
	cases := spectest.Cases(t)
	valid, invalid := 0, 0
	for _, c := range cases {
		err := schema.Validate(schema.BaseURL+c.Ref, c.Doc)
		switch {
		case c.Valid && err != nil:
			t.Errorf("case %q rejected: %v", c.Name, err)
		case !c.Valid && err == nil:
			t.Errorf("case %q was accepted but must be rejected", c.Name)
		}
		if c.Valid {
			valid++
		} else {
			invalid++
		}
	}
	if valid < 50 || invalid < 100 {
		t.Errorf("cases.json shrank: %d valid and %d invalid cases", valid, invalid)
	}
}

func TestValidateReportsPathAndMessage(t *testing.T) {
	doc := []byte(`{"fact":"file","path":"/etc/shadow"}`)
	err := schema.Validate(schema.FactRequestRef, doc)
	var se *schema.Error
	if !errors.As(err, &se) {
		t.Fatalf("want *schema.Error, got %T: %v", err, err)
	}
	if se.SchemaRef != schema.FactRequestRef {
		t.Errorf("SchemaRef = %q", se.SchemaRef)
	}
	found := false
	for _, v := range se.Violations {
		if v.Path == "/path" && v.Message != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("no violation at /path in %v", se.Violations)
	}
	if !strings.Contains(err.Error(), "facts.schema.json") || !strings.Contains(err.Error(), "/path") {
		t.Errorf("error text lacks schema name or path: %s", err)
	}
}

func TestValidateRejectsNonJSON(t *testing.T) {
	for _, doc := range []string{"", "{", `{"a":1} trailing`, "not json"} {
		err := schema.Validate(schema.FactsID, []byte(doc))
		if err == nil {
			t.Errorf("%q: want an error", doc)
			continue
		}
		var se *schema.Error
		if errors.As(err, &se) {
			t.Errorf("%q: a parse failure must not be a *schema.Error", doc)
		}
	}
}

// The scanner must be able to tell a bad signature file from a good one
// before using it, and the same for key files.
func TestSignatureAndKeyDefinitions(t *testing.T) {
	sig := `{"key_id":"dev-1","algorithm":"ed25519","signature":"` + strings.Repeat("A", 86) + `=="}`
	if err := schema.Validate(schema.SignatureRef, []byte(sig)); err != nil {
		t.Errorf("signature: %v", err)
	}
	key := `{"key_id":"dev-1","algorithm":"ed25519","public_key":"` + strings.Repeat("A", 43) + `="}`
	if err := schema.Validate(schema.PublicKeyRef, []byte(key)); err != nil {
		t.Errorf("public key: %v", err)
	}
	if err := schema.Validate(schema.PublicKeyRef, []byte(sig)); err == nil {
		t.Error("a signature file must not validate as a public key")
	}
}
