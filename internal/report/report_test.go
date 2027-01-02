package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
	"provaset/internal/spectest"
	"provaset/schema"
)

// input is one report document the tests render.
type input struct {
	name string
	data []byte
}

// inputs returns every valid report the tests know: the shared schema
// fixtures and the documents under testdata.
func inputs(t *testing.T) []input {
	t.Helper()
	var out []input
	for _, fx := range spectest.ValidFixtures(t, "report") {
		out = append(out, input{strings.TrimSuffix(fx.Name, ".json"), fx.Data})
	}
	local, err := filepath.Glob(filepath.Join("testdata", "*.json"))
	if err != nil || len(local) == 0 {
		t.Fatalf("no report inputs under testdata: %v", err)
	}
	for _, path := range local {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, input{strings.TrimSuffix(filepath.Base(path), ".json"), data})
	}
	return out
}

func decode(t *testing.T, data []byte) *model.Report {
	t.Helper()
	var r model.Report
	if err := model.DecodeStrict(data, &r); err != nil {
		t.Fatalf("report input does not decode: %v", err)
	}
	return &r
}

func mustValidate(t *testing.T, doc []byte) {
	t.Helper()
	if err := schema.Validate(schema.ReportID, doc); err != nil {
		t.Fatalf("output does not validate against report.schema.json: %v\n%s", err, doc)
	}
}

// sample builds a report in code the way the scan layer does: nil slices
// left as they are, counts added per result, then Tally.
func sample() *model.Report {
	cvss := 9.8
	age := int64(90)
	exposed := model.Finding{
		ID: "PROVASET-TEST-0001", Title: "Synthetic fixture: built in code",
		Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelCritical, CVSSv3: &cvss, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		Priority: model.LevelCritical, Tier: model.TierT2, KEV: true, Reviewed: true,
		MatchedRow: &model.Row{
			ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12",
			Package: "example", PackageKind: model.PackageBinary, Fixed: "1.2-3", Status: model.StatusFixed,
			Source: model.RowSource{Name: "example-tracker", URL: "https://example.com/tracker", Licence: "unstated"},
		},
		Package: "example", InstalledVersion: "1.2-1", FixedVersion: "1.2-3",
		Evidence: []model.FactValue{{Path: "pkg.example.version", Value: "1.2-1"}},
	}
	banner := model.Finding{
		ID: "PROVASET-TEST-0100", Title: "Synthetic fixture: <banner> & probe",
		Verdict: model.VerdictPotential, Basis: model.BasisRemoteBanner, Confidence: model.ConfidenceRemoteBanner,
		Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT3,
		InstalledVersion: "1.18.0", FixedVersion: "1.20.1",
		Evidence: []model.FactValue{
			{Path: "probe.p1.status", Value: 200},
			{Path: "probe.p1.header.Server", Value: "nginx/1.18.0"},
		},
		Notes:      []string{"remote banner only"},
		References: []model.Reference{{URL: "https://example.com/advisory", Kind: model.RefAdvisory}},
	}
	r := &model.Report{
		ScannerVersion: model.EngineVersion,
		GeneratedAt:    time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC),
		Content: model.ContentInfo{
			ContentVersion: 7, GeneratedAt: time.Date(2026, 12, 24, 0, 58, 30, 0, time.UTC),
			ExpiresAt:  time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC),
			AgeSeconds: &age, Verified: true, KeyID: "dev-1", DetectionsLoaded: 3,
		},
		Targets: []model.TargetReport{
			{
				Target: "local:", Transport: model.TransportLocal,
				FactsSummary:        &model.FactsSummary{OS: &model.OSFact{ID: "debian", VersionID: "12"}, Packages: 120},
				Findings:            []model.Finding{exposed},
				DetectionsEvaluated: 2,
			},
			{Target: "http://127.0.0.1:8080", Transport: model.TransportHTTP, Findings: []model.Finding{banner}, DetectionsEvaluated: 1, DetectionsWithoutProbe: 2},
			{Target: "ssh://scan@host2", Transport: model.TransportSSH, Error: "ssh: connection refused"},
		},
	}
	r.Targets[0].Counts.Add(model.VerdictExposed)
	r.Targets[0].Counts.Add(model.VerdictNotApplicable)
	r.Targets[1].Counts.Add(model.VerdictPotential)
	r.Tally()
	return r
}

func TestWriteJSONValidatesAndRoundTrips(t *testing.T) {
	for _, in := range inputs(t) {
		t.Run(in.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteJSON(&buf, decode(t, in.data)); err != nil {
				t.Fatalf("WriteJSON: %v", err)
			}
			mustValidate(t, buf.Bytes())

			want, err := spectest.StripNulls(in.data)
			if err != nil {
				t.Fatal(err)
			}
			got, err := spectest.StripNulls(buf.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if equal, diff := spectest.JSONEqual(want, got); !equal {
				t.Errorf("the written report differs from its input:\n%s", diff)
			}
		})
	}
}

func TestWriteJSONFromCode(t *testing.T) {
	r := sample()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	mustValidate(t, buf.Bytes())

	out := buf.String()
	if !strings.HasSuffix(out, "}\n") || strings.HasSuffix(out, "\n\n") {
		t.Error("output must end with exactly one newline")
	}
	if !strings.Contains(out, "\n  \"schema_version\": \"1.6\"") {
		t.Errorf("output is not indented with two spaces or lacks schema_version:\n%.200s", out)
	}
	if !strings.Contains(out, "Synthetic fixture: <banner> & probe") {
		t.Error("angle brackets and ampersands must be written as they are")
	}
	if strings.Contains(out, "null") {
		t.Errorf("a nil slice was written as null:\n%s", out)
	}
	// Normalize ran on the caller's report, as documented.
	if r.SchemaVersion != model.ReportSchemaVersion || r.Targets[2].Findings == nil || r.Content.DetectionsSkipped == nil {
		t.Error("WriteJSON did not normalize the report")
	}

	var back model.Report
	if err := model.DecodeStrict(buf.Bytes(), &back); err != nil {
		t.Fatalf("output does not decode strictly: %v", err)
	}
	if back.Summary.Counts.Exposed != 1 || back.Summary.Counts.Potential != 1 || back.Summary.TargetsFailed != 1 {
		t.Errorf("summary lost on the way: %+v", back.Summary)
	}
}

func TestWriteJSONEmptyReport(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, &model.Report{ScannerVersion: "0.1.0", GeneratedAt: time.Unix(0, 0).UTC()}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	mustValidate(t, buf.Bytes())
}

// Free text from hosts and from other packages can be longer than the schema
// allows. The writer cuts it, on a copy.
func TestWriteJSONCutsLongText(t *testing.T) {
	long := strings.Repeat("x", 5000)
	wide := strings.Repeat("\u00e9", 5000) // 2 bytes per character
	r := sample()
	r.Content.Source = "https://example.com/" + long
	r.Content.DetectionsSkipped = []model.SkippedDetection{{ID: "PROVASET-TEST-0009", Path: long, Reason: long}}
	r.Targets[2].Error = wide
	r.Targets[0].Unknown = []model.UnknownFact{{Path: "sshd", Reason: long}}
	r.Targets[0].DetectionsFailed = []model.SkippedDetection{{ID: "PROVASET-TEST-0008", Reason: wide}}
	f := &r.Targets[0].Findings[0]
	f.Title = long
	f.Lowering = long
	f.Notes = []string{long, "short"}
	f.Evidence = append(f.Evidence, model.FactValue{Path: "kv./etc/" + long, Value: long})

	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	mustValidate(t, buf.Bytes())

	var back model.Report
	if err := model.DecodeStrict(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	checks := map[string]struct {
		got string
		max int
	}{
		"source":         {back.Content.Source, maxSourceLen},
		"skip reason":    {back.Content.DetectionsSkipped[0].Reason, maxSkipReasonLen},
		"skip path":      {back.Content.DetectionsSkipped[0].Path, maxSkipPathLen},
		"target error":   {back.Targets[2].Error, maxTargetErrorLen},
		"unknown reason": {back.Targets[0].Unknown[0].Reason, maxUnknownReasonLen},
		"failed reason":  {back.Targets[0].DetectionsFailed[0].Reason, maxSkipReasonLen},
		"title":          {back.Targets[0].Findings[0].Title, maxTitleLen},
		"lowering":       {back.Targets[0].Findings[0].Lowering, maxLoweringLen},
		"note":           {back.Targets[0].Findings[0].Notes[0], maxNoteLen},
		"evidence path":  {back.Targets[0].Findings[0].Evidence[1].Path, maxEvidencePathLen},
	}
	for name, c := range checks {
		if n := utf8.RuneCountInString(c.got); n != c.max {
			t.Errorf("%s is %d characters, want exactly %d", name, n, c.max)
		}
		if !strings.HasSuffix(c.got, "...") {
			t.Errorf("%s does not show that it was cut: %.20q...%q", name, c.got, c.got[len(c.got)-5:])
		}
	}
	if got := back.Targets[0].Findings[0].Notes[1]; got != "short" {
		t.Errorf("a short note was changed: %q", got)
	}
	// An evidence value is data, not prose. It is not cut here.
	if got, _ := back.Targets[0].Findings[0].Evidence[1].Value.(string); got != long {
		t.Error("an evidence value was changed")
	}

	// The caller's report keeps its text.
	if r.Targets[0].Findings[0].Title != long || r.Targets[2].Error != wide ||
		r.Content.DetectionsSkipped[0].Reason != long || r.Targets[0].Unknown[0].Reason != long ||
		r.Targets[0].Findings[0].Notes[0] != long || r.Targets[0].Findings[0].Evidence[1].Path != "kv./etc/"+long {
		t.Error("WriteJSON changed the text of the caller's report")
	}
}

func TestWriteJSONRepairsWhatItCan(t *testing.T) {
	r := sample()
	negative := int64(-30)
	r.Content.AgeSeconds = &negative
	r.Content.DetectionsSkipped = []model.SkippedDetection{{ID: "PROVASET-TEST-0009"}}
	r.Targets[0].Unknown = []model.UnknownFact{{Path: "listeners"}}
	r.Targets[0].DetectionsFailed = []model.SkippedDetection{{ID: "PROVASET-TEST-0008"}}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	mustValidate(t, buf.Bytes())
	var back model.Report
	if err := model.DecodeStrict(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Content.AgeSeconds == nil || *back.Content.AgeSeconds != 0 {
		t.Errorf("negative age was written as %v, want 0", back.Content.AgeSeconds)
	}
	for name, got := range map[string]string{
		"skipped": back.Content.DetectionsSkipped[0].Reason,
		"unknown": back.Targets[0].Unknown[0].Reason,
		"failed":  back.Targets[0].DetectionsFailed[0].Reason,
	} {
		if got != noReason {
			t.Errorf("%s: empty reason was written as %q, want %q", name, got, noReason)
		}
	}
	if *r.Content.AgeSeconds != -30 || r.Targets[0].Unknown[0].Reason != "" {
		t.Error("WriteJSON changed the caller's report")
	}
}

// The writer does not hide a result it does not understand. A verdict that
// is not in the enum is written as it is, and the schema rejects it.
func TestWriteJSONDoesNotHideAnInvalidVerdict(t *testing.T) {
	r := sample()
	r.Targets[0].Findings[0].Verdict = "clean"
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.Contains(buf.String(), `"verdict": "clean"`) {
		t.Error("the invalid verdict was altered")
	}
	if err := schema.Validate(schema.ReportID, buf.Bytes()); err == nil {
		t.Error("the schema accepted a report with an invalid verdict")
	}
}

// Text from a scanned host is escaped, never written raw.
func TestWriteJSONEscapesControlCharacters(t *testing.T) {
	r := sample()
	r.Targets[1].Findings[0].Evidence[1].Value = "nginx\x1b[2J\x00\xff"
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	mustValidate(t, buf.Bytes())
	for _, b := range buf.Bytes() {
		if b < 0x20 && b != '\n' {
			t.Fatalf("raw control byte %#x in the JSON output", b)
		}
	}
	if !utf8.Valid(buf.Bytes()) {
		t.Error("output is not valid UTF-8")
	}
}

type failingWriter struct{ wrote int }

func (f *failingWriter) Write(p []byte) (int, error) {
	f.wrote += len(p)
	return 0, errors.New("disk full")
}

// DEL, the C1 controls and format characters are written as escapes, and the
// document stays the same for a JSON reader.
func TestEncodeJSONEscapesWhatATerminalWouldAct(t *testing.T) {
	const hostile = "a\u009b31m\u007f\u0085 \u202eevil\u2066 \ufeff\u200b\u00ad\U000e0041 \x1b[0m é 漢 😀 <&>"
	in := map[string][]string{"k\u009b": {hostile, "plain"}}
	var buf bytes.Buffer
	if err := EncodeJSON(&buf, in); err != nil {
		t.Fatal(err)
	}
	for _, r := range buf.String() {
		if r != '\n' && (r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x202e || r == 0x2066 || r == 0xfeff || r == 0x200b || r == 0xad || r == 0xe0041) {
			t.Errorf("U+%04X is written as it is", r)
		}
	}
	for _, keep := range []string{"é 漢 😀 <&>", `\u009b31m\u007f`, `\u202e`, `\udb40\udc41`} {
		if !strings.Contains(buf.String(), keep) {
			t.Errorf("%s is missing in %s", keep, buf.String())
		}
	}
	var out map[string][]string
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Errorf("read back %q, %v", out, err)
	}
}

func TestWriteJSONErrors(t *testing.T) {
	if err := WriteJSON(&bytes.Buffer{}, nil); err == nil {
		t.Error("nil report: want an error")
	}
	if err := WriteJSON(&failingWriter{}, sample()); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("writer failure: got %v", err)
	}

	// A value that JSON cannot hold fails the whole report and writes
	// nothing: no half document.
	for name, bad := range map[string]any{"NaN": math.NaN(), "channel": make(chan int)} {
		r := sample()
		r.Targets[0].Findings[0].Evidence[0].Value = bad
		var buf bytes.Buffer
		if err := WriteJSON(&buf, r); err == nil {
			t.Errorf("%s: want an error", name)
		}
		if buf.Len() != 0 {
			t.Errorf("%s: %d bytes were written before the error", name, buf.Len())
		}
	}
}

// The length limits in this package are copies of the schema's. This test
// reads them from the embedded schemas.
func TestLimitsMatchTheSchema(t *testing.T) {
	load := func(raw []byte) map[string]any {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	lookup := func(doc map[string]any, path ...string) int {
		var cur any = doc
		for _, key := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("schema has no %v", path)
			}
			cur = m[key]
		}
		n, ok := cur.(float64)
		if !ok {
			t.Fatalf("schema has no number at %v", path)
		}
		return int(n)
	}
	rep, facts := load(schema.Report), load(schema.Facts)
	cases := []struct {
		name string
		have int
		want int
	}{
		{"skipped.reason", maxSkipReasonLen, lookup(rep, "$defs", "skipped", "properties", "reason", "maxLength")},
		{"skipped.path", maxSkipPathLen, lookup(rep, "$defs", "skipped", "properties", "path", "maxLength")},
		{"content.source", maxSourceLen, lookup(rep, "$defs", "content", "properties", "source", "maxLength")},
		{"target.error", maxTargetErrorLen, lookup(rep, "$defs", "target", "properties", "error", "maxLength")},
		{"unknown_item.reason", maxUnknownReasonLen, lookup(facts, "$defs", "unknown_item", "properties", "reason", "maxLength")},
		{"finding.title", maxTitleLen, lookup(rep, "$defs", "finding", "properties", "title", "maxLength")},
		{"finding.lowering", maxLoweringLen, lookup(rep, "$defs", "finding", "properties", "lowering", "maxLength")},
		{"finding.notes", maxNoteLen, lookup(rep, "$defs", "finding", "properties", "notes", "items", "maxLength")},
		{"fact_value.path", maxEvidencePathLen, lookup(rep, "$defs", "fact_value", "properties", "path", "maxLength")},
	}
	for _, c := range cases {
		if c.have != c.want {
			t.Errorf("%s: the package cuts at %d, the schema allows %d", c.name, c.have, c.want)
		}
	}
}

func TestCut(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"", 5, ""},
		{"abc", 5, "abc"},
		{"abcde", 5, "abcde"},
		{"abcdef", 5, "ab..."},
		{"\u00e9\u00e9\u00e9\u00e9\u00e9", 5, "\u00e9\u00e9\u00e9\u00e9\u00e9"},
		{"\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9", 5, "\u00e9\u00e9..."},
		{"abcdef", 2, "..."},
	}
	for _, c := range cases {
		if got := cut(c.in, c.max); got != c.want {
			t.Errorf("cut(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestExitCode(t *testing.T) {
	finding := func(v model.Verdict) model.Finding { return model.Finding{ID: "PROVASET-TEST-0001", Verdict: v} }
	target := func(findings ...model.Finding) model.TargetReport {
		tr := model.TargetReport{Target: "local:", Transport: model.TransportLocal, Findings: findings}
		for _, f := range findings {
			tr.Counts.Add(f.Verdict)
		}
		return tr
	}
	failed := model.TargetReport{Target: "ssh://scan@host2", Transport: model.TransportSSH, Error: "connection refused"}
	report := func(targets ...model.TargetReport) *model.Report {
		r := &model.Report{Targets: targets}
		r.Tally()
		return r
	}

	cases := []struct {
		name string
		r    *model.Report
		want int
	}{
		{"nil report", nil, model.ExitError},
		{"no targets", report(), model.ExitOK},
		{"target without findings", report(target()), model.ExitOK},
		{"exposed", report(target(finding(model.VerdictExposed))), model.ExitFindings},
		{"potential", report(target(finding(model.VerdictPotential))), model.ExitFindings},
		{"affected_exposure_unknown only", report(target(finding(model.VerdictAffectedExposureUnknown))), model.ExitOK},
		{"affected_not_exposed only", report(target(finding(model.VerdictAffectedNotExposed))), model.ExitOK},
		{"version_unknown only", report(target(finding(model.VerdictVersionUnknown))), model.ExitOK},
		{"not_affected and not_applicable", report(target(finding(model.VerdictNotAffected), finding(model.VerdictNotApplicable))), model.ExitOK},
		{"exposed on the second target", report(target(), target(finding(model.VerdictVersionUnknown), finding(model.VerdictExposed))), model.ExitFindings},
		{"a failed target and nothing else", report(failed), model.ExitError},
		{"a failed target next to a clean one", report(target(), failed), model.ExitError},
		{"a failed target next to an exposed one", report(target(finding(model.VerdictExposed)), failed), model.ExitFindings},
		{"detections failed on a target", report(model.TargetReport{
			Target: "local:", Transport: model.TransportLocal,
			DetectionsFailed: []model.SkippedDetection{{ID: "PROVASET-TEST-0002", Reason: "evaluation error"}},
		}), model.ExitOK},
	}
	for _, c := range cases {
		if got := ExitCode(c.r); got != c.want {
			t.Errorf("%s: ExitCode = %d, want %d", c.name, got, c.want)
		}
	}

	// A report that was not tallied, or whose findings and counts disagree,
	// never exits 0 when either says exposed or potential.
	untallied := &model.Report{Targets: []model.TargetReport{{Findings: []model.Finding{finding(model.VerdictExposed)}}}}
	if got := ExitCode(untallied); got != model.ExitFindings {
		t.Errorf("untallied report with an exposed finding: ExitCode = %d", got)
	}
	countsOnly := &model.Report{Targets: []model.TargetReport{{Counts: model.Counts{Potential: 1}}}}
	if got := ExitCode(countsOnly); got != model.ExitFindings {
		t.Errorf("target counts say potential: ExitCode = %d", got)
	}
	summaryOnly := &model.Report{Summary: model.Summary{Counts: model.Counts{Exposed: 2}}}
	if got := ExitCode(summaryOnly); got != model.ExitFindings {
		t.Errorf("summary counts say exposed: ExitCode = %d", got)
	}
	summaryFailed := &model.Report{Summary: model.Summary{Targets: 1, TargetsFailed: 1}}
	if got := ExitCode(summaryFailed); got != model.ExitError {
		t.Errorf("summary says a target failed: ExitCode = %d", got)
	}

	for _, in := range inputs(t) {
		r := decode(t, in.data)
		want := model.ExitOK
		switch in.name {
		case "report.example", "report.example-1.1", "report.rows", "report.rows-1.1", "report.threat-reports", "report.makers", "report.added", "mixed":
			want = model.ExitFindings
		}
		if got := ExitCode(r); got != want {
			t.Errorf("%s: ExitCode = %d, want %d", in.name, got, want)
		}
	}
}
