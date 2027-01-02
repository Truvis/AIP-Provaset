package model_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/schema"
)

// schemaEnum reads the "enum" list at a JSON Pointer inside a schema file.
func schemaEnum(t *testing.T, raw []byte, pointer string) []string {
	t.Helper()
	var node any
	if err := json.Unmarshal(raw, &node); err != nil {
		t.Fatal(err)
	}
	for _, tok := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		obj, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("%s: %q is not inside an object", pointer, tok)
		}
		if node, ok = obj[tok]; !ok {
			t.Fatalf("%s: no member %q", pointer, tok)
		}
	}
	list, ok := node.([]any)
	if !ok {
		t.Fatalf("%s is not a list", pointer)
	}
	var out []string
	for _, v := range list {
		if s, ok := v.(string); ok { // a null in an enum is skipped
			out = append(out, s)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	return reflect.DeepEqual(a, b)
}

func strs[T ~string](in ...T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	return out
}

// The Go constants and the schema enums are written by hand in two places.
// This test fails when one side gains or loses a value.
func TestEnumsMatchSchemas(t *testing.T) {
	cases := []struct {
		name    string
		raw     []byte
		pointer string
		goVals  []string
	}{
		{"verdict", schema.Detection, "/$defs/verdict/enum", strs(model.Verdicts()...)},
		{"test verdict", schema.Detection, "/$defs/test_verdict/enum", strs(
			model.VerdictExposed, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed,
			model.VerdictVersionUnknown, model.VerdictNotAffected, model.VerdictNotApplicable)},
		{"basis", schema.Detection, "/$defs/basis/enum", strs(
			model.BasisVersion, model.BasisNoRow, model.BasisUnconditional, model.BasisConditionMet,
			model.BasisPreconditionFalse, model.BasisMitigationApplied, model.BasisExposureUnknown,
			model.BasisNotInstalled, model.BasisRemoteBanner, model.BasisPlatformEOL, model.BasisUndetermined, model.BasisRetired, model.BasisTriedOpen)},
		{"level", schema.Detection, "/$defs/level/enum", strs(model.Levels()...)},
		{"tier", schema.Detection, "/$defs/tier/enum", strs(model.TierT1, model.TierT2, model.TierT3, model.TierDraft)},
		{"released tier", schema.Detection, "/$defs/released_tier/enum", strs(model.TierT1, model.TierT2, model.TierT3)},
		{"ecosystem", schema.Detection, "/$defs/ecosystem/enum", strs(
			model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK, model.EcosystemProduct)},
		{"scheme", schema.Detection, "/$defs/scheme/enum", []string{
			model.SchemeDeb, model.SchemeRPM, model.SchemeAPK, model.SchemeGeneric}},
		{"row status", schema.Detection, "/$defs/row/properties/status/enum", strs(
			model.StatusFixed, model.StatusUnfixed, model.StatusNotAffected)},
		{"package kind", schema.Detection, "/$defs/row/properties/package_kind/enum", strs(model.PackageBinary, model.PackageSource)},
		{"origin", schema.Detection, "/$defs/condition/properties/origin/enum", strs(model.OriginQuoted, model.OriginModel)},
		{"mitigation origin", schema.Detection, "/$defs/mitigation/properties/origin/enum", strs(model.OriginQuoted, model.OriginModel)},
		{"reference kind", schema.Detection, "/$defs/reference/properties/kind/enum", []string{
			model.RefAdvisory, model.RefCVE, model.RefTracker, model.RefVendor, model.RefPatch, model.RefArticle, model.RefOther}},
		{"author", schema.Detection, "/$defs/provenance/properties/authored_by/enum", []string{model.AuthorHuman, model.AuthorPipeline, model.AuthorAIAssisted}},
		{"requestable fact", schema.Facts, "/$defs/fact_request/properties/fact/enum", model.RequestableFacts()},
		{"kv format", schema.Facts, "/$defs/fact_request/properties/format/enum", allFormats()},
		{"product", schema.Facts, "/$defs/product_name/enum", model.KnownProducts()},
		{"facts transport", schema.Facts, "/$defs/target/properties/transport/enum", []string{
			model.TransportLocal, model.TransportRootfs, model.TransportSSH, model.TransportDocker, model.TransportFacts, model.TransportSNMP, model.TransportAPI}},
		{"package manager", schema.Facts, "/$defs/pkg/properties/manager/enum", []string{
			model.ManagerDpkg, model.ManagerRPM, model.ManagerAPK}},
		{"report transport", schema.Report, "/$defs/target/properties/transport/enum", []string{
			model.TransportLocal, model.TransportRootfs, model.TransportSSH, model.TransportDocker, model.TransportFacts, model.TransportSNMP, model.TransportAPI, model.TransportHTTP}},
		{"confidence", schema.Report, "/$defs/finding/properties/confidence/enum", strs(
			model.ConfidenceLocal, model.ConfidenceRemoteBanner, model.ConfidenceVendorAPI, model.ConfidenceRemoteBuild, model.ConfidenceLibraryOnDisk)},
		{"fact group", schema.Report, "/$defs/facts_summary/properties/facts/items/enum", slices.Concat(model.FactNames(), model.WindowsFactNames(), model.MoreFactNames())},
		{"kind of a device", schema.Facts, "/$defs/device/properties/kind/enum", model.DeviceKinds()},
		{"way of asking a device", schema.Facts, "/$defs/device/properties/read/enum", model.DeviceReads()},
		{"kind of a part", schema.Facts, "/$defs/part/properties/kind/enum", strs(model.PartKinds()...)},
		{"how a part was found", schema.Facts, "/$defs/part/properties/found/enum", model.PartFounds()},
		{"kind of a retired thing", schema.Index, "/$defs/retired/properties/kind/enum", strs(model.RetiredModel, model.RetiredProgram)},
		{"ecosystem of an affected package", schema.Report, "/$defs/affected_package/properties/ecosystem/enum", strs(
			model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK, model.EcosystemWindows, model.EcosystemDevice, model.EcosystemProgram, model.EcosystemLib)},
		{"ecosystem of a maker", schema.Bundle, "/$defs/maker_header/properties/ecosystem/enum", strs(
			model.EcosystemDevice, model.EcosystemProgram, model.EcosystemLib)},
		{"index version", schema.Index, "/properties/schema_version/enum", []string{
			model.IndexSchema10, model.IndexSchema11, model.IndexSchema12, model.IndexSchema13, model.IndexSchema14, model.IndexSchema15, model.IndexSchema16}},
		{"registry setting", schema.Facts, "/properties/winreg/propertyNames/enum", model.WinRegNames()},
		{"windows service", schema.Facts, "/properties/winsvc/propertyNames/enum", model.WinSvcNames()},
		{"windows role", schema.Facts, "/properties/winrole/propertyNames/enum", model.WinRoleNames()},
		{"service start", schema.Facts, "/$defs/winsvc/properties/start/enum", model.WinStarts()},
		{"counts", schema.Report, "/$defs/counts/required", strs(model.Verdicts()...)},
		{"finding kind", schema.Report, "/$defs/finding/properties/kind/enum", strs(
			model.FindingDetection, model.FindingRows, model.FindingPlatform)},
		{"bundle kind in the report", schema.Report, "/$defs/bundle/properties/kind/enum", strs(
			model.BundleRows, model.BundleMeta, model.BundleSignals, model.BundleIntel, model.BundleAttacks, model.BundleKernel, model.BundleApplies)},
		{"bundle kind", schema.Index, "/$defs/bundle/properties/kind/enum", strs(
			model.BundleRows, model.BundleMeta, model.BundleSignals, model.BundleIntel, model.BundleAttacks, model.BundleKernel, model.BundleApplies)},
		{"lists about attacks", schema.Attacks, "/$defs/header/properties/feed/enum", strs(model.PackedAttackFeeds()...)},
		{"signals of attacks", schema.Attacks, "/$defs/statement/properties/signal/enum", model.AttackSignals()},
		{"roles of techniques", schema.Attacks, "/$defs/mapping_line/properties/techniques/items/properties/role/enum", model.AttackRoles()},
		{"kinds of names", schema.Attacks, "/$defs/name/properties/kind/enum", model.AttackNameKinds()},
		{"verbs of names", schema.Attacks, "/$defs/name/properties/says/enum", model.AttackNameVerbs()},
		{"answer", schema.Report, "/$defs/answer/enum", strs(model.Answers()...)},
		{"answer in the numbers", schema.Report, "/$defs/answer_counts/required", strs(model.Answers()...)},
		{"state of a condition", schema.Report, "/$defs/condition/properties/state/enum", strs(model.ConditionStates()...)},
		{"state of use", schema.Report, "/$defs/use_state/enum", strs(model.UseStates()...)},
		{"state of use in the numbers", schema.Report, "/$defs/use_counts/required", strs(model.UseStates()...)},
		{"how something is in use", schema.Facts, "/$defs/use_how/enum", strs(model.UseHows()...)},
		{"reach", schema.Facts, "/$defs/reach/enum", strs(model.Reaches()...)},
		{"kind of a thing to fix", schema.Report, "/$defs/to_fix/properties/kind/enum", strs(model.ToFixKinds()...)},
		{"what starts again", schema.Report, "/$defs/to_fix/properties/restart/enum", strs(model.StartMachine, model.StartPrograms)},
		{"bundle status", schema.Report, "/$defs/bundle/properties/status/enum", strs(
			model.BundleCurrent, model.BundleLastGood, model.BundleMissing)},
		{"bundle ecosystem", schema.Bundle, "/$defs/rows_header/properties/ecosystem/enum", strs(
			model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK)},
	}
	for _, c := range cases {
		got := schemaEnum(t, c.raw, c.pointer)
		if !sameSet(got, c.goVals) {
			t.Errorf("%s: schema has %v, Go has %v", c.name, got, c.goVals)
		}
	}
}

// The top-level properties of the facts schema are the fact groups.
func TestFactNamesMatchFactsSchema(t *testing.T) {
	var doc struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schema.Facts, &doc); err != nil {
		t.Fatal(err)
	}
	var groups []string
	for k := range doc.Properties {
		// No detection can ask for snaps, for what runs, for the parts of the kernel, or for what the
		// conditions of flaws ask.
		if k != "target" && k != "unknown" && k != "not_applicable" && k != "snaps" && k != "running" && k != "kernel_parts" && k != "readings" && !slices.Contains(model.WindowsFactNames(), k) && !slices.Contains(model.MoreFactNames(), k) {
			groups = append(groups, k)
		}
	}
	if !sameSet(groups, model.FactNames()) {
		t.Errorf("facts schema groups %v, FactNames() %v", groups, model.FactNames())
	}
	want := append([]string{model.FactOS, model.FactPkg, model.FactAdvisories}, model.RequestableFacts()...)
	if !sameSet(want, model.FactNames()) {
		t.Errorf("FactNames() must be os, pkg, advisories and the requestable facts")
	}
}

// The allowlist prefixes in Go must be the ones in the schema pattern.
func TestAllowedPrefixesMatchSchema(t *testing.T) {
	text := string(schema.Facts)
	alternation := "^/(etc|usr/lib/systemd|lib/systemd|usr/local/etc|opt|proc/sys)/"
	if !strings.Contains(text, alternation) {
		t.Fatalf("facts schema no longer contains the allowlist pattern %s", alternation)
	}
	inner := alternation[strings.Index(alternation, "(")+1 : strings.Index(alternation, ")")]
	var fromSchema []string
	for _, p := range strings.Split(inner, "|") {
		fromSchema = append(fromSchema, "/"+p+"/")
	}
	if !sameSet(fromSchema, model.AllowedPathPrefixes()) {
		t.Errorf("schema allowlist %v, Go allowlist %v", fromSchema, model.AllowedPathPrefixes())
	}
}

func TestVerdictHelpers(t *testing.T) {
	type flags struct{ affected, listed, actionable bool }
	want := map[model.Verdict]flags{
		model.VerdictExposed:                 {true, true, true},
		model.VerdictPotential:               {false, true, true},
		model.VerdictAffectedExposureUnknown: {true, true, false},
		model.VerdictAffectedNotExposed:      {true, true, false},
		model.VerdictVersionUnknown:          {false, true, false},
		model.VerdictNotAffected:             {false, false, false},
		model.VerdictNotApplicable:           {false, false, false},
	}
	if len(model.Verdicts()) != len(want) {
		t.Fatalf("Verdicts() has %d entries, the table has %d", len(model.Verdicts()), len(want))
	}
	for _, v := range model.Verdicts() {
		w, ok := want[v]
		if !ok {
			t.Errorf("verdict %q missing from the table", v)
			continue
		}
		if !v.Valid() {
			t.Errorf("%q.Valid() = false", v)
		}
		if got := (flags{v.Affected(), v.Listed(), v.Actionable()}); got != w {
			t.Errorf("%q: got %+v, want %+v", v, got, w)
		}
	}
	for _, v := range []model.Verdict{"", "fixed", "not_exposed", "EXPOSED"} {
		if v.Valid() || v.Listed() || v.Affected() || v.Actionable() {
			t.Errorf("undefined verdict %q treated as defined", v)
		}
	}
}

func TestLevelHelpers(t *testing.T) {
	lower := map[model.Level]model.Level{
		model.LevelCritical: model.LevelHigh,
		model.LevelHigh:     model.LevelMedium,
		model.LevelMedium:   model.LevelLow,
		model.LevelLow:      model.LevelInfo,
		model.LevelInfo:     model.LevelInfo,
		model.LevelUnknown:  model.LevelUnknown,
	}
	prev := 6
	for _, l := range model.Levels() {
		if !l.Valid() {
			t.Errorf("%q.Valid() = false", l)
		}
		if l.Rank() >= prev {
			t.Errorf("Levels() is not in descending rank order at %q", l)
		}
		prev = l.Rank()
		if got := l.Lower(); got != lower[l] {
			t.Errorf("%q.Lower() = %q, want %q", l, got, lower[l])
		}
		if l.Lower().Rank() > l.Rank() {
			t.Errorf("%q.Lower() raised the level", l)
		}
	}
	if model.Level("severe").Valid() || model.Level("").Rank() != -1 {
		t.Error("undefined level treated as defined")
	}
}

func TestTierAndEcosystemHelpers(t *testing.T) {
	if !model.TierT1.Released() || !model.TierT2.Released() || !model.TierT3.Released() || model.TierDraft.Released() {
		t.Error("Released() wrong")
	}
	if !model.TierDraft.Valid() || model.Tier("T4").Valid() || model.Tier("T4").Released() {
		t.Error("Tier.Valid() wrong")
	}
	schemes := map[model.Ecosystem][2]string{
		model.EcosystemDeb:     {model.SchemeDeb, model.ManagerDpkg},
		model.EcosystemRPM:     {model.SchemeRPM, model.ManagerRPM},
		model.EcosystemAPK:     {model.SchemeAPK, model.ManagerAPK},
		model.EcosystemProduct: {model.SchemeGeneric, ""},
	}
	for e, want := range schemes {
		if !e.Valid() || e.Scheme() != want[0] || e.Manager() != want[1] {
			t.Errorf("%q: Valid=%v Scheme=%q Manager=%q", e, e.Valid(), e.Scheme(), e.Manager())
		}
	}
	if e := model.Ecosystem("npm"); e.Valid() || e.Scheme() != "" || e.Manager() != "" {
		t.Error("undefined ecosystem treated as defined")
	}
	for _, p := range model.KnownProducts() {
		if !model.IsKnownProduct(p) {
			t.Errorf("IsKnownProduct(%q) = false", p)
		}
	}
	if model.IsKnownProduct("bash") || model.IsKnownProduct("") {
		t.Error("IsKnownProduct accepts an unknown product")
	}
}

// allFormats is every format of every fact, in the order of the catalogue.
func allFormats() []string {
	var out []string
	for _, fact := range model.RequestableFacts() {
		out = append(out, model.FormatsOf(fact)...)
	}
	return out
}

// The closed key lists of xmlconf stand in the schema and in Go.
func TestXMLKeysMatchSchema(t *testing.T) {
	var doc struct {
		Defs struct {
			Request struct {
				AllOf []struct {
					If struct {
						Properties struct {
							Format struct{ Const string }
						}
					}
					Then struct {
						Properties struct {
							Keys struct {
								Items struct {
									Enum  []string
									AnyOf []struct {
										Enum    []string
										Pattern string
									}
								}
							}
						}
					}
				}
			} `json:"fact_request"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schema.Facts, &doc); err != nil {
		t.Fatal(err)
	}
	got, prefixes := map[string][]string{}, map[string]string{}
	for _, rule := range doc.Defs.Request.AllOf {
		format := rule.If.Properties.Format.Const
		if format == "" {
			continue
		}
		items := rule.Then.Properties.Keys.Items
		got[format] = items.Enum
		for _, alt := range items.AnyOf {
			if alt.Enum != nil {
				got[format] = alt.Enum
			} else {
				prefix, _, _ := strings.Cut(strings.TrimPrefix(alt.Pattern, "^"), "[")
				prefixes[format] = prefix
			}
		}
	}
	for _, format := range model.FormatsOf(model.FactXMLConf) {
		keys, prefix := model.XMLKeys(format)
		if !sameSet(got[format], keys) || len(keys) < 5 {
			t.Errorf("%s: schema has %v, Go has %v", format, got[format], keys)
		}
		if prefixes[format] != prefix {
			t.Errorf("%s: parameter prefix is %q in the schema and %q in Go", format, prefixes[format], prefix)
		}
		for _, key := range keys {
			name := strings.ToLower(key[strings.IndexByte(key, '@')+1:])
			if strings.Contains(name, "pass") || strings.Contains(name, "credential") {
				t.Errorf("%s: %s would return a password", format, key)
			}
		}
	}
}
