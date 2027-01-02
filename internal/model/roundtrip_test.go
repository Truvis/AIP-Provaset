package model_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/spectest"
	"provaset/schema"
)

// roundTrip decodes data strictly into v, encodes it again and checks that
// the result (1) is the same JSON value as the input with null members
// removed, (2) still validates against the schema named by ref, and (3)
// decodes to an equal Go value.
func roundTrip[T any](t *testing.T, name, ref string, data []byte) T {
	t.Helper()
	var first T
	if err := model.DecodeStrict(data, &first); err != nil {
		t.Fatalf("%s: decode: %v", name, err)
	}
	out, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("%s: encode: %v", name, err)
	}
	want, err := spectest.StripNulls(data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if equal, diff := spectest.JSONEqual(want, out); !equal {
		t.Errorf("%s: round trip changed the document at %s\n got: %s", name, diff, out)
	}
	if err := schema.Validate(ref, out); err != nil {
		t.Errorf("%s: re-encoded document no longer validates: %v", name, err)
	}
	var second T
	if err := model.DecodeStrict(out, &second); err != nil {
		t.Fatalf("%s: decode of re-encoded document: %v", name, err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("%s: second decode differs from the first", name)
	}
	return first
}

func TestSpecDetectionRoundTrip(t *testing.T) {
	d := roundTrip[model.Detection](t, "SPEC detection", schema.DetectionID, spectest.Example(t, spectest.Detection))

	if d.SchemaVersion != model.SchemaVersion || d.ID != "CVE-2024-47176" {
		t.Errorf("header: %q %q", d.SchemaVersion, d.ID)
	}
	if d.Severity.Label != model.LevelHigh || d.Severity.CVSSv3 == nil || *d.Severity.CVSSv3 != 8.3 {
		t.Errorf("severity: %+v", d.Severity)
	}
	if d.KEV {
		t.Error("kev should be false")
	}
	if len(d.References) != 1 || d.References[0].Kind != model.RefAdvisory {
		t.Errorf("references: %+v", d.References)
	}
	if len(d.Applicability.Rows) != 1 {
		t.Fatalf("rows: %+v", d.Applicability.Rows)
	}
	row := d.Applicability.Rows[0]
	wantRow := model.Row{
		ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12",
		Package: "cups-filters", PackageKind: model.PackageSource,
		Introduced: "", Fixed: "1.28.17-3+deb12u1", Status: model.StatusFixed,
		Source: model.RowSource{Name: "debian-security-tracker", URL: "https://...", Licence: "unstated"},
	}
	if !reflect.DeepEqual(row, wantRow) {
		t.Errorf("row:\n got %+v\nwant %+v", row, wantRow)
	}
	wantRequires := []model.FactRequest{
		{Fact: model.FactUnit, Name: "cups-browsed.service"},
		{Fact: model.FactKV, Path: "/etc/cups/cups-browsed.conf", Format: model.KVSpace},
		{Fact: model.FactListeners},
	}
	if !reflect.DeepEqual(d.Requires, wantRequires) {
		t.Errorf("requires: %+v", d.Requires)
	}
	for _, r := range d.Requires {
		if err := r.Validate(); err != nil {
			t.Errorf("SPEC request %s: %v", r.ID(), err)
		}
	}
	if d.Exposure == nil || d.Exposure.Origin != model.OriginQuoted || len(d.Exposure.Evidence) != 1 {
		t.Fatalf("exposure: %+v", d.Exposure)
	}
	if want := `(unit["cups-browsed.service"].enabled || unit["cups-browsed.service"].active || listening("udp", 631)) && kv["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"].exists(t, t.matches("(?i)^cups$"))`; d.Exposure.Expr != want {
		t.Errorf("exposure expr:\n got %s\nwant %s", d.Exposure.Expr, want)
	}
	if len(d.Mitigations) != 1 || d.Mitigations[0].ID != "m1" || d.Mitigations[0].Origin != model.OriginQuoted {
		t.Errorf("mitigations: %+v", d.Mitigations)
	}
	if d.Probes == nil || len(d.Probes) != 0 {
		t.Errorf("probes should be an empty, non-nil list: %#v", d.Probes)
	}
	if d.Validation.Tier != model.TierT3 || d.Validation.MayLower {
		t.Errorf("validation: %+v", d.Validation)
	}
	if d.Provenance.AuthoredBy != model.AuthorHuman || d.Provenance.Model != "" || len(d.Provenance.Sources) != 1 {
		t.Errorf("provenance: %+v", d.Provenance)
	}
	if !d.Provenance.Sources[0].FetchedAt.IsZero() {
		t.Error("a null fetched_at must decode to the zero time")
	}
	if len(d.Tests) != 1 || d.Tests[0].Expect.Verdict != model.VerdictExposed {
		t.Errorf("tests: %+v", d.Tests)
	}
	if !d.HasExposureLogic() {
		t.Error("HasExposureLogic should be true")
	}
	if d.FileName() != "CVE-2024-47176.json" {
		t.Errorf("FileName = %q", d.FileName())
	}
}

func TestSpecFactsRoundTrip(t *testing.T) {
	raw := spectest.Example(t, spectest.Facts)
	f := roundTrip[model.Facts](t, "SPEC facts", schema.FactsID, raw)

	// Nothing in the facts example is null, so the round trip is exact.
	out, _ := json.Marshal(f)
	if equal, diff := spectest.JSONEqual(raw, out); !equal {
		t.Errorf("facts round trip is not exact: %s", diff)
	}
	if f.Target == nil || f.Target.Transport != model.TransportSSH ||
		!f.Target.CollectedAt.Equal(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("target: %+v", f.Target)
	}
	if f.OS == nil || f.OS.ID != "debian" || f.OS.VersionID != "12" {
		t.Errorf("os: %+v", f.OS)
	}
	pkg := f.Pkg["cups-browsed"]
	if pkg.Version != "1.28.17-3" || pkg.Source != "cups-filters" || pkg.Manager != model.ManagerDpkg {
		t.Errorf("pkg: %+v", pkg)
	}
	u := f.Unit["cups-browsed.service"]
	if u.Enabled == nil || !*u.Enabled || u.Active == nil || !*u.Active {
		t.Errorf("unit: %+v", u)
	}
	if len(f.Listeners) != 1 || f.Listeners[0] != (model.Listener{Proto: "udp", Address: "0.0.0.0", Port: 631, Process: "cups-browsed"}) {
		t.Errorf("listeners: %+v", f.Listeners)
	}
	if f.SSHD["logingracetime"] != "120" {
		t.Errorf("sshd: %+v", f.SSHD)
	}
	if f.Nginx == nil || f.Nginx.Version != "1.20.0" || f.Nginx.Modules == nil || len(f.Nginx.Directives) != 1 ||
		f.Nginx.Directives[0].Context != "http/server" {
		t.Errorf("nginx: %+v", f.Nginx)
	}
	if got := f.KV["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"]; !reflect.DeepEqual(got, []string{"dnssd", "cups"}) {
		t.Errorf("kv: %+v", f.KV)
	}
	if got := f.File["/etc/ssh/sshd_config"]; got != (model.FileFact{Exists: true, Mode: "0644", Size: 3200}) {
		t.Errorf("file: %+v", got)
	}
	if f.Sysctl["kernel.unprivileged_userns_clone"] != "1" || !f.Proc["cups-browsed"].Running ||
		f.Product[model.ProductNginx].Version != "1.20.0" {
		t.Errorf("sysctl/proc/product: %+v %+v %+v", f.Sysctl, f.Proc, f.Product)
	}
	if !f.IsUnknown(model.UnknownListeners) || len(f.Unknown) != 1 {
		t.Errorf("unknown: %+v", f.Unknown)
	}
	if got, want := f.Groups(), model.FactNames(); !reflect.DeepEqual(got, want) {
		t.Errorf("Groups() = %v, want every group %v", got, want)
	}
}

func TestSpecProbeRoundTrip(t *testing.T) {
	p := roundTrip[model.Probe](t, "SPEC probe", schema.ProbeRef, spectest.Example(t, spectest.Probe))
	want := model.Probe{
		ID: "p1", Protocol: "http",
		Request:  model.ProbeRequest{Method: "GET", Path: "/"},
		Match:    model.ProbeMatch{Header: "Server", Regex: "^nginx/([0-9.]+)", VersionGroup: 1},
		Affected: &model.ProbeAffected{Scheme: model.SchemeGeneric, Introduced: "0.6.18", Fixed: "1.20.1"},
		Result:   model.VerdictPotential,
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("probe:\n got %+v\nwant %+v", p, want)
	}
}

func TestSpecIndexRoundTrip(t *testing.T) {
	raw := spectest.Example(t, spectest.Index)
	x := roundTrip[model.Index](t, "SPEC index", schema.IndexID, raw)
	out, _ := json.Marshal(x)
	if equal, diff := spectest.JSONEqual(raw, out); !equal {
		t.Errorf("index round trip is not exact: %s", diff)
	}
	if x.ContentVersion != 42 || x.MinEngine != model.IndexMinEngine12 || x.SchemaVersion != model.IndexSchema12 {
		t.Errorf("index header: %+v", x)
	}
	if !x.ExpiresAt.Equal(time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC)) || !x.GeneratedAt.Before(x.ExpiresAt) {
		t.Errorf("index times: %v %v", x.GeneratedAt, x.ExpiresAt)
	}
	wantEntry := model.IndexEntry{
		ID: "CVE-2024-47176", Path: model.EntryPath("CVE-2024-47176"),
		SHA256: spectest.PlaceholderHex, Size: 1234, Tier: model.TierT3,
	}
	if len(x.Entries) != 1 || x.Entries[0] != wantEntry {
		t.Errorf("entries: %+v", x.Entries)
	}
	if !reflect.DeepEqual(x.Revoked, []string{"CVE-2020-0000", "CVE-2020-0002"}) || !reflect.DeepEqual(x.Withdrawn, []model.Withdrawn{{ID: "CVE-2020-0002", Reason: "rejected"}}) {
		t.Errorf("revoked: %+v, withdrawn: %+v", x.Revoked, x.Withdrawn)
	}
	if len(x.Bundles) != 3 || len(x.RevokedRows) != 1 || len(x.Platforms) != 1 {
		t.Fatalf("%d bundles, %d revoked rows, %d platforms", len(x.Bundles), len(x.RevokedRows), len(x.Platforms))
	}
	for _, b := range x.Bundles {
		if b.Path != model.BundlePath(b) {
			t.Errorf("path %q, BundlePath gives %q", b.Path, model.BundlePath(b))
		}
	}
	if b := x.Bundles[0]; b.Complete == nil || !*b.Complete || b.Batch == nil || b.Batch.ApprovedBy != "Jane Example" {
		t.Errorf("rows bundle: %+v", b)
	}
	if got := model.BundleURL(x.Bundles[0].URL, "CVE-2024-1"); got != "https://security-tracker.debian.org/tracker/CVE-2024-1" {
		t.Errorf("url of one CVE: %s", got)
	}
}

// Every valid fixture must survive a decode and encode through the model.
// This is what keeps the Go structs and the schemas in step.
func TestValidFixturesRoundTrip(t *testing.T) {
	for _, f := range spectest.Fixtures(t) {
		if !f.Valid {
			continue
		}
		switch f.Kind {
		case "detection":
			roundTrip[model.Detection](t, f.Name, schema.DetectionID, withDefaultKEV(t, f.Data))
		case "facts":
			roundTrip[model.Facts](t, f.Name, schema.FactsID, f.Data)
		case "index":
			roundTrip[model.Index](t, f.Name, schema.IndexID, f.Data)
		case "report":
			roundTrip[model.Report](t, f.Name, schema.ReportID, f.Data)
		case "intel":
			// Read by a parser of its own, see internal/rows.
		case "realtest": // its type is in package realtest, which has tests of its own
		default:
			t.Errorf("%s: no model type for kind %q", f.Name, f.Kind)
		}
	}
}

// withDefaultKEV adds "kev": false to a detection that leaves kev out. The
// schema lets a detection omit it and the model always writes it, so this is
// the one member a round trip may add.
func withDefaultKEV(t *testing.T, data []byte) []byte {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["kev"]; ok {
		return data
	}
	doc["kev"] = json.RawMessage("false")
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Valid cases for single definitions round trip through their model type too.
func TestValidCasesRoundTrip(t *testing.T) {
	type check func(name string, doc []byte)
	byDef := map[string]check{
		"#/$defs/fact_request": func(n string, d []byte) { roundTrip[model.FactRequest](t, n, schema.FactRequestRef, d) },
		"#/$defs/row": func(n string, d []byte) {
			roundTrip[model.Row](t, n, schema.DetectionID+"#/$defs/row", d)
		},
		"#/$defs/validation": func(n string, d []byte) {
			roundTrip[model.Validation](t, n, schema.DetectionID+"#/$defs/validation", d)
		},
		"#/$defs/probe":    func(n string, d []byte) { roundTrip[model.Probe](t, n, schema.ProbeRef, d) },
		"#/$defs/severity": func(n string, d []byte) { roundTrip[model.Severity](t, n, schema.DetectionID+"#/$defs/severity", d) },
		"#/$defs/condition": func(n string, d []byte) {
			roundTrip[model.Condition](t, n, schema.DetectionID+"#/$defs/condition", d)
		},
		"#/$defs/test":       func(n string, d []byte) { roundTrip[model.Test](t, n, schema.DetectionID+"#/$defs/test", d) },
		"#/$defs/entry":      func(n string, d []byte) { roundTrip[model.IndexEntry](t, n, schema.IndexID+"#/$defs/entry", d) },
		"#/$defs/signature":  func(n string, d []byte) { roundTrip[model.Signature](t, n, schema.SignatureRef, d) },
		"#/$defs/public_key": func(n string, d []byte) { roundTrip[model.PublicKey](t, n, schema.PublicKeyRef, d) },
		"#/$defs/finding":    func(n string, d []byte) { roundTrip[model.Finding](t, n, schema.FindingRef, d) },
	}
	ran := 0
	for suffix, fn := range byDef {
		for _, c := range spectest.CasesFor(t, suffix) {
			if c.Valid {
				fn(c.Name, c.Doc)
				ran++
			}
		}
	}
	if ran < 50 {
		t.Errorf("only %d valid cases went through a model type", ran)
	}
}

// A model type must not accept a field the schema does not know.
func TestDecodeStrict(t *testing.T) {
	var r model.FactRequest
	if err := model.DecodeStrict([]byte(`{"fact":"file","path":"/etc/x","command":"cat"}`), &r); err == nil {
		t.Error("unknown field accepted")
	}
	if err := model.DecodeStrict([]byte(`{"fact":"sshd"} {"fact":"nginx"}`), &r); err == nil {
		t.Error("trailing value accepted")
	}
	if err := model.DecodeStrict([]byte(`{"fact":"sshd"}`+"\n \t"), &r); err != nil {
		t.Errorf("trailing white space rejected: %v", err)
	}
	if err := model.DecodeStrict([]byte(``), &r); err == nil {
		t.Error("empty input accepted")
	}
	if _, err := model.ParseDetection([]byte(`{"id":"CVE-2024-0001","script":"id"}`)); err == nil {
		t.Error("ParseDetection accepted an unknown field")
	}
	d, err := model.ParseDetection(spectest.Example(t, spectest.Detection))
	if err != nil || d.ID != "CVE-2024-47176" {
		t.Errorf("ParseDetection on the SPEC example: %v", err)
	}
}
