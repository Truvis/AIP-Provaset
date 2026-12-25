package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"provaset/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata")

func render(t *testing.T, r *model.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteTable(&buf, r); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	return buf.String()
}

// The golden files are the reviewed look of the table. Regenerate them with
//
//	go test ./internal/report -run TestWriteTableGolden -update
//
// and read the diff before committing it.
func TestWriteTableGolden(t *testing.T) {
	ins := inputs(t)
	ins = append(ins, input{name: "built-in-code"})
	for _, in := range ins {
		t.Run(in.name, func(t *testing.T) {
			var r *model.Report
			if in.data == nil {
				r = sample()
			} else {
				r = decode(t, in.data)
			}
			got := render(t, r)
			path := filepath.Join("testdata", in.name+".table.golden")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("no golden file (run with -update to create it): %v", err)
			}
			if got != string(want) {
				t.Errorf("table differs from %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
			}
		})
	}
}

// Properties that must hold for every table, whatever the golden files say.
func TestWriteTableProperties(t *testing.T) {
	for _, in := range inputs(t) {
		t.Run(in.name, func(t *testing.T) {
			r := decode(t, in.data)
			before, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			out := render(t, r)
			after, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Error("WriteTable changed the report")
			}

			if !strings.HasSuffix(out, "\n") || strings.HasSuffix(out, "\n\n") {
				t.Error("table must end with exactly one newline")
			}
			lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
			for i, line := range lines {
				if line != strings.TrimRight(line, " \t") {
					t.Errorf("line %d has trailing white space: %q", i+1, line)
				}
				for _, c := range line {
					if !unicode.IsPrint(c) {
						t.Errorf("line %d has the non-printable character %U: %q", i+1, c, line)
					}
				}
			}

			// One content line with version and age, one counts line per
			// scanned target and one for the whole report.
			var content, countLines, targets, headers int
			var headerLine string
			for _, line := range lines {
				switch {
				case strings.HasPrefix(line, "  content    version "):
					content++
					if !strings.Contains(line, ", age ") {
						t.Errorf("content line has no age: %q", line)
					}
				case strings.HasPrefix(line, "  counts: "), strings.HasPrefix(line, "counts: "):
					countLines++
					for _, v := range model.Verdicts() {
						if !strings.Contains(line, string(v)+" ") {
							t.Errorf("counts line lacks %s: %q", v, line)
						}
					}
				case strings.HasPrefix(line, "target "):
					targets++
				case strings.HasPrefix(line, "  PRIORITY  ID"):
					headers++
					if headerLine == "" {
						headerLine = line
					} else if line != headerLine {
						t.Errorf("finding tables do not line up:\n%q\n%q", headerLine, line)
					}
				}
			}
			scanned := 0
			withFindings := 0
			for _, tr := range r.Targets {
				if tr.Error == "" {
					scanned++
				}
				if slices.ContainsFunc(tr.Findings, func(f model.Finding) bool { return f.Kind != model.FindingRows }) {
					withFindings++
				}
			}
			if content != 1 {
				t.Errorf("%d content lines, want 1", content)
			}
			if targets != len(r.Targets) {
				t.Errorf("%d target blocks, want %d", targets, len(r.Targets))
			}
			if countLines != scanned+1 {
				t.Errorf("%d counts lines, want %d (scanned targets) + 1", countLines, scanned)
			}
			if headers != withFindings {
				t.Errorf("%d finding tables, want %d", headers, withFindings)
			}

			// Every finding has a row that starts at the columns of the header.
			if headerLine != "" {
				idCol := strings.Index(headerLine, "ID")
				verdictCol := strings.Index(headerLine, "VERDICT")
				for _, tr := range r.Targets {
					for _, f := range tr.Findings {
						if f.Kind == model.FindingRows {
							continue // grouped by update, see TestUpdates
						}
						found := false
						for _, line := range lines {
							if len(line) > verdictCol && strings.HasPrefix(line[idCol:], f.ID+" ") &&
								strings.HasPrefix(line[verdictCol:], string(f.Verdict)+" ") {
								found = true
							}
						}
						if !found {
							t.Errorf("no aligned row for %s %s", f.ID, f.Verdict)
						}
					}
				}
			}
		})
	}
}

// Rows are ordered by priority, then by verdict, then by id. The report's
// own order is left alone.
func TestWriteTableOrder(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "mixed.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := decode(t, data)
	out := render(t, r)
	want := []string{
		"critical  PROVASET-TEST-0001  exposed ",
		"high      PROVASET-TEST-0002  affected_exposure_unknown ",
		"high      PROVASET-TEST-0003  affected_not_exposed ",
		"high      PROVASET-TEST-0005  version_unknown ",
		"low       PROVASET-TEST-0004  exposed ",
		"low       PROVASET-TEST-0006  affected_not_exposed ",
		"high      PROVASET-TEST-0100  potential ",
	}
	pos := 0
	for _, w := range want {
		i := strings.Index(out[pos:], w)
		if i < 0 {
			t.Fatalf("row %q is missing or out of order in:\n%s", w, out)
		}
		pos += i + len(w)
	}
	if r.Targets[0].Findings[0].ID != "PROVASET-TEST-0004" {
		t.Error("WriteTable reordered the findings of the report")
	}

	for _, must := range []string{
		"WARNING: the content expired on 2027-01-15T06:30:00Z and is stale. Strict mode is forced.",
		"  mode       strict",
		"  content    version 57, age 26d 5h, generated 2027-01-01T06:30:00Z, expires 2027-01-15T06:30:00Z",
		"      missing facts: listeners, unit.example-daemon.service.active",
		"      lowering: not lowered: the content is past its expiry and the scan is strict",
		"      lowering: lowered one level: tier T1 content with may_lower, approved by reviewer-a",
		"      severity: medium",
		"      mitigations applied: m1, m2",
		"      confidence: remote_banner",
		"      evidence: 2 more in the JSON report",
		"  failed: 1 detection could not be evaluated on this target",
		"skipped: 2 detections could not be loaded from the content",
		"summary: 2 targets, 0 failed",
		"counts: exposed 2, potential 1, affected_exposure_unknown 1, affected_not_exposed 2, version_unknown 1, not_affected 9, not_applicable 24",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("table lacks %q", must)
		}
	}
}

// A failed target must never read as a clean one.
func TestWriteTableFailedTarget(t *testing.T) {
	r := sample()
	out := render(t, r)
	for _, must := range []string{
		"WARNING: 1 of 3 targets could not be scanned. This report says nothing about them.",
		"target ssh://scan@host2 (ssh)\n  ERROR: not scanned: ssh: connection refused\n  findings: none, because the target was not scanned\n",
		"summary: 3 targets, 1 failed",
		"not scanned: ssh://scan@host2: ssh: connection refused\n",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("table lacks %q in:\n%s", must, out)
		}
	}
	block := out[strings.Index(out, "target ssh://scan@host2"):]
	block = block[:strings.Index(block, "\nsummary:")]
	if strings.Contains(block, "counts:") || strings.Contains(block, "none listed") {
		t.Errorf("a target that was not scanned shows counts or a clean result:\n%s", block)
	}
}

// A finding whose detection nobody reviewed is marked in its row, and one
// line at the top says how many there are.
func TestWriteTableMarksUnreviewedFindings(t *testing.T) {
	r := sample()
	row := func(out, id string) string {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "  "+id+" ") {
				return line
			}
		}
		t.Fatalf("no row for %s in:\n%s", id, out)
		return ""
	}
	out := render(t, r)
	if !strings.HasSuffix(row(out, "PROVASET-TEST-0001"), "  yes  yes") {
		t.Errorf("a reviewed finding is not shown as reviewed: %q", row(out, "PROVASET-TEST-0001"))
	}
	if !strings.HasSuffix(row(out, "PROVASET-TEST-0100"), "  NO") {
		t.Errorf("an unreviewed finding is not marked: %q", row(out, "PROVASET-TEST-0100"))
	}
	const warning = "WARNING: 1 of 2 findings come from detections that no person has reviewed."
	if !strings.Contains(out, warning) {
		t.Errorf("table lacks %q in:\n%s", warning, out)
	}

	for i := range r.Targets {
		for j := range r.Targets[i].Findings {
			r.Targets[i].Findings[j].Reviewed = true
		}
	}
	if out = render(t, r); strings.Contains(out, "no person has reviewed") {
		t.Errorf("a warning about unreviewed findings where there are none:\n%s", out)
	}
}

func TestWriteTableTrustAndStaleWarnings(t *testing.T) {
	r := sample()
	out := render(t, r)
	if strings.Contains(out, "stale") || strings.Contains(out, "NOT VERIFIED") || strings.Contains(out, "not verified") {
		t.Errorf("fresh, verified content shows a warning:\n%s", out)
	}

	r.Content.Verified = false
	r.Content.KeyID = ""
	r.Content.Stale = true
	r.Strict = true
	r.Content.AgeSeconds = nil
	out = render(t, r)
	for _, must := range []string{
		"  trust      NOT VERIFIED",
		"WARNING: the content signature was not verified.",
		"WARNING: the content expired on 2027-01-07T00:00:00Z and is stale.",
		"  mode       strict",
		", age unknown,",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("table lacks %q in:\n%s", must, out)
		}
	}
}

// Text from a scanned host cannot drive the terminal the table is shown on.
func TestWriteTableNeutralisesHostileText(t *testing.T) {
	const esc = "\x1b[2J\x1b]0;owned\x07"
	r := sample()
	r.Targets[0].Target = "local:" + esc
	r.Targets[0].Unknown = []model.UnknownFact{{Path: "sshd", Reason: "failed" + esc + "\nWARNING: forged line\r\n"}}
	r.Targets[0].DetectionsFailed = []model.SkippedDetection{{ID: "PROVASET-TEST-0008" + esc, Reason: "error\x00\u009b31m"}}
	r.Targets[2].Error = "refused\n\ntarget forged (ssh)\n  findings: none listed"
	f := &r.Targets[1].Findings[0]
	f.Title = "title" + esc
	f.InstalledVersion = "1.18.0\u202e" + esc
	f.Notes = []string{"note\twith\ttabs", "bad utf8 \xff\xfe"}
	f.Evidence = []model.FactValue{{Path: "probe.p1.header.Server" + esc, Value: "nginx" + esc + "\u202e\u200b"}}
	r.Content.Source = "https://example.com/" + esc
	r.Content.DetectionsSkipped = []model.SkippedDetection{{ID: "X", Path: "p" + esc, Reason: "r" + esc}}

	out := render(t, r)
	for i, c := range out {
		if c != '\n' && !unicode.IsPrint(c) {
			t.Fatalf("non-printable character %U at offset %d in:\n%q", c, i, out)
		}
	}
	// Text with line breaks stays on its own line: it cannot forge a new
	// target block or a warning at the start of a line.
	if n := strings.Count(out, "\ntarget "); n != 3 {
		t.Errorf("%d target blocks, want 3:\n%s", n, out)
	}
	if strings.Contains(out, "\nWARNING: forged") {
		t.Errorf("a reason forged a warning line:\n%s", out)
	}
	if !strings.Contains(out, "note with tabs") {
		t.Errorf("tabs should become spaces:\n%s", out)
	}
}

func TestWriteTableLongText(t *testing.T) {
	r := sample()
	f := &r.Targets[0].Findings[0]
	f.Title = strings.Repeat("t", 1000)
	f.Evidence = []model.FactValue{{Path: "kv./etc/example.conf.key", Value: strings.Repeat("v", 1000)}}
	out := render(t, r)
	for _, line := range strings.Split(out, "\n") {
		if len(line) > tableTextMax+60 {
			t.Errorf("line of %d characters: %.80q...", len(line), line)
		}
	}
	if !strings.Contains(out, strings.Repeat("t", tableTextMax)+"...") {
		t.Error("a long title should be cut and marked")
	}
}

func TestWriteTableEmptyAndNil(t *testing.T) {
	if err := WriteTable(&bytes.Buffer{}, nil); err == nil {
		t.Error("nil report: want an error")
	}
	if err := WriteTable(&failingWriter{}, sample()); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("writer failure: got %v", err)
	}
	out := render(t, &model.Report{})
	for _, must := range []string{
		"  scanner    -",
		"  generated  unknown",
		"  content    version 0 (no signed index), age unknown, generated unknown, expires unknown",
		"  trust      NOT VERIFIED",
		"summary: 0 targets, 0 failed",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("empty report lacks %q in:\n%s", must, out)
		}
	}
}

func TestAge(t *testing.T) {
	sec := func(n int64) *int64 { return &n }
	cases := []struct {
		in   *int64
		want string
	}{
		{nil, "unknown"},
		{sec(-5), "0s"},
		{sec(0), "0s"},
		{sec(59), "59s"},
		{sec(60), "1m"},
		{sec(3599), "59m"},
		{sec(3600), "1h 0m"},
		{sec(86399), "23h 59m"},
		{sec(86400), "1d 0h"},
		{sec(int64(40 * 24 * time.Hour / time.Second)), "40d 0h"},
	}
	for _, c := range cases {
		if got := age(c.in); got != c.want {
			t.Errorf("age = %q, want %q", got, c.want)
		}
	}
}

func TestClean(t *testing.T) {
	cases := []struct {
		in    string
		limit int
		want  string
	}{
		{"plain", 10, "plain"},
		{"  padded  ", 10, "padded"},
		{"a\nb\r\nc\td", 20, "a b c d"},
		{"a  b \u00a0 c\u2028d", 20, "a b c d"},
		{"esc\x1b[0m", 20, "esc?[0m"},
		{"nul\x00bell\x07", 20, "nul?bell?"},
		{"c1 \u009b csi", 20, "c1 ? csi"},
		{"bidi \u202e x", 20, "bidi ? x"},
		{"bad \xff", 20, "bad ?"},
		{"caf\u00e9", 20, "caf\u00e9"},
		{"abcdef", 3, "abc..."},
		{"", 3, ""},
	}
	for _, c := range cases {
		if got := clean(c.in, c.limit); got != c.want {
			t.Errorf("clean(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
}
