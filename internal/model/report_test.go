package model_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

func sampleFinding() model.Finding {
	score := 8.3
	return model.Finding{
		ID: "CVE-2024-47176", Title: "cups-browsed binds UDP 631 and trusts packets from any source",
		Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelHigh, CVSSv3: &score},
		Priority: model.LevelHigh, Tier: model.TierT3,
		MatchedRow: &model.Row{
			ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12",
			Package: "cups-filters", PackageKind: model.PackageSource, Fixed: "1.28.17-3+deb12u1", Status: model.StatusFixed,
			Source: model.RowSource{Name: "debian-security-tracker", URL: "https://example.com/tracker", Licence: "unstated"},
		},
		Package: "cups-browsed", InstalledVersion: "1.28.17-3", FixedVersion: "1.28.17-3+deb12u1",
		Evidence: []model.FactValue{
			{Path: "unit.cups-browsed.service.enabled", Value: true},
			{Path: "kv./etc/cups/cups-browsed.conf.browseremoteprotocols", Value: []string{"dnssd", "cups"}},
		},
		References: []model.Reference{{URL: "https://example.com/advisory", Kind: model.RefAdvisory}},
	}
}

// A report built in Go, normalised and encoded, must match the report schema.
func TestReportBuiltInGoValidates(t *testing.T) {
	facts := &model.Facts{
		Target: &model.TargetInfo{ID: "host1", Transport: model.TransportSSH, CollectedAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)},
		OS:     &model.OSFact{ID: "debian", VersionID: "12", Family: "debian"},
		Pkg:    map[string]model.PkgFact{"cups-browsed": {Version: "1.28.17-3", Source: "cups-filters", Manager: model.ManagerDpkg}},
		Unit:   map[string]model.UnitFact{"cups-browsed.service": {Enabled: model.Bool(true)}},
	}
	facts.AddUnknown(model.UnknownUnitActive("cups-browsed.service"), "systemctl is-active timed out")

	host := model.TargetReport{
		Target: "ssh://scan@host1", ID: "host1", Transport: model.TransportSSH,
		FactsSummary: model.Summarize(facts), Unknown: facts.Unknown,
		Findings: []model.Finding{sampleFinding()}, DetectionsEvaluated: 3,
	}
	host.Counts.Add(model.VerdictExposed)
	host.Counts.Add(model.VerdictNotAffected)
	host.Counts.Add(model.VerdictNotApplicable)

	age := int64(3600)
	r := &model.Report{
		ScannerVersion: model.EngineVersion,
		GeneratedAt:    time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC),
		Content: model.ContentInfo{
			ContentVersion: 42, GeneratedAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
			ExpiresAt: time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC), AgeSeconds: &age,
			Verified: true, Source: "/var/lib/provaset/content", KeyID: "dev-1", DetectionsLoaded: 3,
		},
		Targets: []model.TargetReport{
			host,
			{Target: "http://127.0.0.1:8080", Transport: model.TransportHTTP, DetectionsEvaluated: 1},
			{Target: "ssh://scan@host2", Transport: model.TransportSSH, Error: "ssh: connection refused"},
		},
	}

	// Before Normalize the nil slices encode as null, which the schema rejects.
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.ReportID, raw); err == nil {
		t.Fatal("a report with nil slices should not validate before Normalize")
	}

	r.Normalize()
	r.Tally()
	raw, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.ReportID, raw); err != nil {
		t.Fatalf("normalised report does not validate: %v\n%s", err, raw)
	}
	if r.SchemaVersion != model.ReportSchemaVersion {
		t.Errorf("Normalize did not set schema_version: %q", r.SchemaVersion)
	}
	if r.Summary.Targets != 3 || r.Summary.TargetsFailed != 1 {
		t.Errorf("summary targets: %+v", r.Summary)
	}
	want := model.Counts{Exposed: 1, NotAffected: 1, NotApplicable: 1}
	if r.Summary.Counts != want {
		t.Errorf("summary counts: %+v, want %+v", r.Summary.Counts, want)
	}
	if strings.Contains(string(raw), "null") {
		t.Errorf("normalised report still contains null: %s", raw)
	}
	// The report carries a summary of the facts, never the facts themselves.
	if strings.Contains(string(raw), `"manager"`) {
		t.Error("report embeds package facts")
	}
	fs := r.Targets[0].FactsSummary
	if fs.Packages != 1 || fs.Unknown != 1 || len(fs.Facts) != 3 || !fs.CollectedAt.Equal(facts.Target.CollectedAt) {
		t.Errorf("facts summary: %+v", fs)
	}
}

func TestSummarizeNilAndEmpty(t *testing.T) {
	if model.Summarize(nil) != nil {
		t.Error("Summarize(nil) should be nil")
	}
	s := model.Summarize(&model.Facts{})
	if s == nil || s.Facts == nil || len(s.Facts) != 0 || s.Packages != 0 || s.Unknown != 0 {
		t.Errorf("Summarize of empty facts: %+v", s)
	}
}

func TestFindingNormalize(t *testing.T) {
	f := model.Finding{
		ID: "CVE-2024-0001", Title: "t", Verdict: model.VerdictNotApplicable, Basis: model.BasisNotInstalled,
		Confidence: model.ConfidenceLocal, Severity: model.Severity{Label: model.LevelUnknown},
		Priority: model.LevelUnknown, Tier: model.TierT2,
	}
	raw, _ := json.Marshal(f)
	if err := schema.Validate(schema.FindingRef, raw); err == nil {
		t.Fatal("finding with nil slices should not validate before Normalize")
	}
	f.Normalize()
	raw, _ = json.Marshal(f)
	if err := schema.Validate(schema.FindingRef, raw); err != nil {
		t.Errorf("after Normalize: %v", err)
	}
}

func TestCounts(t *testing.T) {
	var c model.Counts
	for i, v := range model.Verdicts() {
		for n := 0; n <= i; n++ {
			c.Add(v)
		}
	}
	c.Add("bogus")
	total := 0
	for i, v := range model.Verdicts() {
		if got := c.Get(v); got != i+1 {
			t.Errorf("Get(%q) = %d, want %d", v, got, i+1)
		}
		total += i + 1
	}
	if c.Total() != total || c.Get("bogus") != 0 {
		t.Errorf("Total() = %d, want %d", c.Total(), total)
	}
	sum := c
	sum.Merge(c)
	if sum.Total() != 2*total || sum.Exposed != 2*c.Exposed {
		t.Errorf("Merge: %+v", sum)
	}
	// The JSON keys of Counts are exactly the verdict names.
	raw, _ := json.Marshal(c)
	var keys map[string]int
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(model.Verdicts()) {
		t.Errorf("Counts has %d JSON keys, want %d", len(keys), len(model.Verdicts()))
	}
	for _, v := range model.Verdicts() {
		if keys[string(v)] != c.Get(v) {
			t.Errorf("JSON key %q = %d, want %d", v, keys[string(v)], c.Get(v))
		}
	}
}

func TestIssueAndTestResultHelpers(t *testing.T) {
	warn := model.Issue{Severity: model.SeverityWarning, Code: model.IssueRuntimeOnly, Message: "exposure reads only runtime facts"}
	fail := model.Issue{Severity: model.SeverityError, Code: model.IssueRequiresCatalogue, Path: "/requires/0/path", Message: "outside the allowlist"}
	if model.HasErrors(nil) || model.HasErrors([]model.Issue{warn}) {
		t.Error("HasErrors true without an error")
	}
	if !model.HasErrors([]model.Issue{warn, fail}) {
		t.Error("HasErrors false with an error")
	}
	if got, want := fail.String(), "error [requires_catalogue] /requires/0/path: outside the allowlist"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if got, want := warn.String(), "warning [runtime_only] exposure reads only runtime facts"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if model.AllPassed(nil) {
		t.Error("AllPassed(nil) must be false: no tests is not a pass")
	}
	if !model.AllPassed([]model.TestResult{{Name: "a", Passed: true}}) ||
		model.AllPassed([]model.TestResult{{Name: "a", Passed: true}, {Name: "b"}}) {
		t.Error("AllPassed wrong")
	}
}

func TestIndexNormalize(t *testing.T) {
	x := model.Index{
		SchemaVersion: model.SchemaVersion, ContentVersion: 1, MinEngine: model.EngineVersion,
		GeneratedAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC),
	}
	raw, _ := json.Marshal(x)
	if err := schema.Validate(schema.IndexID, raw); err == nil {
		t.Fatal("index with nil slices should not validate before Normalize")
	}
	x.Normalize()
	raw, _ = json.Marshal(x)
	if err := schema.Validate(schema.IndexID, raw); err != nil {
		t.Errorf("after Normalize: %v", err)
	}
	if model.EntryPath("CVE-2024-47176") != "detections/CVE-2024-47176.json" {
		t.Errorf("EntryPath = %q", model.EntryPath("CVE-2024-47176"))
	}
}

func TestKeyFilesSignAndVerify(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubFile, privFile := model.NewKeyFiles("dev-1", priv)

	for ref, v := range map[string]any{schema.PublicKeyRef: pubFile, schema.PrivateKeyRef: privFile} {
		raw, _ := json.Marshal(v)
		if err := schema.Validate(ref, raw); err != nil {
			t.Errorf("key file does not validate: %v", err)
		}
	}
	pubRaw, _ := json.Marshal(pubFile)
	if strings.Contains(string(pubRaw), privFile.PrivateKey) || strings.Contains(string(pubRaw), "private") {
		t.Error("public key file leaks private material")
	}

	pub, err := pubFile.Key()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := privFile.Key()
	if err != nil {
		t.Fatal(err)
	}
	if !signer.Equal(priv) {
		t.Error("private key file does not restore the key")
	}

	index := []byte(`{"schema_version":"1.0","content_version":1}`)
	sigFile := model.NewSignature("dev-1", ed25519.Sign(signer, index))
	sigRaw, _ := json.Marshal(sigFile)
	if err := schema.Validate(schema.SignatureRef, sigRaw); err != nil {
		t.Errorf("signature file does not validate: %v", err)
	}
	sig, err := sigFile.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, index, sig) {
		t.Error("signature does not verify")
	}
	if ed25519.Verify(pub, append(index, ' '), sig) {
		t.Error("signature verifies over different bytes")
	}
}

func TestKeyFileErrors(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubFile, privFile := model.NewKeyFiles("dev-1", priv)
	sigFile := model.NewSignature("dev-1", ed25519.Sign(priv, []byte("x")))

	badPub := []model.PublicKey{
		{Algorithm: model.AlgorithmEd25519, PublicKey: pubFile.PublicKey},             // no key id
		{KeyID: "k", Algorithm: "rsa", PublicKey: pubFile.PublicKey},                  // wrong algorithm
		{KeyID: "k", Algorithm: model.AlgorithmEd25519, PublicKey: "not base64!"},     // not base64
		{KeyID: "k", Algorithm: model.AlgorithmEd25519, PublicKey: sigFile.Signature}, // 64 bytes
		{KeyID: "k", Algorithm: model.AlgorithmEd25519, PublicKey: ""},                // empty
	}
	for i, k := range badPub {
		if _, err := k.Key(); err == nil {
			t.Errorf("bad public key %d accepted", i)
		}
	}
	badSig := []model.Signature{
		{KeyID: "k", Algorithm: "rsa", Signature: sigFile.Signature},
		{KeyID: "k", Algorithm: model.AlgorithmEd25519, Signature: "%%%"},
		{KeyID: "k", Algorithm: model.AlgorithmEd25519, Signature: pubFile.PublicKey},
		{KeyID: "k", Algorithm: model.AlgorithmEd25519},
	}
	for i, s := range badSig {
		if _, err := s.Bytes(); err == nil {
			t.Errorf("bad signature %d accepted", i)
		}
	}
	badPriv := []model.PrivateKey{
		{Algorithm: model.AlgorithmEd25519, PrivateKey: privFile.PrivateKey},
		{KeyID: "k", Algorithm: "rsa", PrivateKey: privFile.PrivateKey},
		{KeyID: "k", Algorithm: model.AlgorithmEd25519, PrivateKey: "not base64!"},
		{KeyID: "k", Algorithm: model.AlgorithmEd25519, PrivateKey: sigFile.Signature},
	}
	for i, k := range badPriv {
		_, err := k.Key()
		if err == nil {
			t.Errorf("bad private key %d accepted", i)
			continue
		}
		if k.PrivateKey != "" && strings.Contains(err.Error(), k.PrivateKey) {
			t.Errorf("private key error %d repeats the key material", i)
		}
	}
}

func TestCompareEngineVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.1.0", "0.1.0", 0},
		{"0.1.0", "0.1.1", -1},
		{"0.2.0", "0.1.9", 1},
		{"1.0.0", "0.99.99", 1},
		{"0.10.0", "0.9.0", 1}, // numeric, not lexical
		{"0.0.1", "0.0.2", -1},
	}
	for _, c := range cases {
		got, err := model.CompareEngineVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("CompareEngineVersions(%q, %q) = %d, %v; want %d", c.a, c.b, got, err, c.want)
		}
		back, err := model.CompareEngineVersions(c.b, c.a)
		if err != nil || back != -c.want {
			t.Errorf("CompareEngineVersions(%q, %q) = %d, %v; want %d", c.b, c.a, back, err, -c.want)
		}
	}
	for _, bad := range []string{"", "1", "1.0", "1.0.0.0", "v1.0.0", "1.0.x", "1..0", "01.0.0", "-1.0.0", "1.0.0-rc1", " 1.0.0", "1.0.0000001"} {
		if _, err := model.CompareEngineVersions(bad, "0.1.0"); err == nil {
			t.Errorf("CompareEngineVersions(%q, ...) accepted a malformed version", bad)
		}
		if _, err := model.CompareEngineVersions("0.1.0", bad); err == nil {
			t.Errorf("CompareEngineVersions(..., %q) accepted a malformed version", bad)
		}
	}
	// The engine's own version must be well formed and match the index schema.
	if _, err := model.CompareEngineVersions(model.EngineVersion, model.EngineVersion); err != nil {
		t.Errorf("EngineVersion %q is malformed: %v", model.EngineVersion, err)
	}
	raw, _ := json.Marshal(model.EngineVersion)
	if err := schema.Validate(schema.IndexID+"#/$defs/engine_version", raw); err != nil {
		t.Errorf("EngineVersion does not match the index schema: %v", err)
	}
}

func TestBundleCapsMatchSchema(t *testing.T) {
	var doc struct {
		Defs struct {
			Bundle struct {
				Properties map[string]struct {
					Maximum int64 `json:"maximum"`
				} `json:"properties"`
			} `json:"bundle"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schema.Index, &doc); err != nil {
		t.Fatal(err)
	}
	p := doc.Defs.Bundle.Properties
	if p["size"].Maximum != model.MaxBundleBytes || p["raw_size"].Maximum != model.MaxBundleRawBytes {
		t.Errorf("index schema caps a bundle at %d and %d bytes, the model at %d and %d",
			p["size"].Maximum, p["raw_size"].Maximum, model.MaxBundleBytes, model.MaxBundleRawBytes)
	}
}

func TestSizeCapsMatchSchemaAndSpec(t *testing.T) {
	if model.MaxIndexBytes != 5*1024*1024 || model.MaxDetectionBytes != 256*1024 {
		t.Errorf("caps: index %d, detection %d", model.MaxIndexBytes, model.MaxDetectionBytes)
	}
	var doc struct {
		Defs struct {
			Entry struct {
				Properties struct {
					Size struct {
						Maximum int64 `json:"maximum"`
					} `json:"size"`
				} `json:"properties"`
			} `json:"entry"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schema.Index, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Defs.Entry.Properties.Size.Maximum != model.MaxDetectionBytes {
		t.Errorf("index schema caps an entry at %d bytes, the model at %d", doc.Defs.Entry.Properties.Size.Maximum, model.MaxDetectionBytes)
	}
	if model.ExitOK != 0 || model.ExitFindings != 1 || model.ExitError != 2 || model.ExitContent != 3 {
		t.Error("exit codes differ from SPEC section 8")
	}
}
