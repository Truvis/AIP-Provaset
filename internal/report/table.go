package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"provaset/internal/model"
)

// Limits of the text table. The JSON report is the complete record. The
// table shortens what would not fit a line.
const (
	tableTextMax     = 300 // any free text cell or line
	tableValueMax    = 100 // one evidence value
	tableEvidenceMax = 8   // evidence lines per finding
)

var findingColumns = []string{"PRIORITY", "ID", "VERDICT", "BASIS", "PACKAGE", "INSTALLED", "FIXED", "TIER", "KEV", "REVIEWED"}

// WriteTable writes the report as fixed-width text for people.
//
// Layout: a header with the scanner version, the generation time, the mode
// (normal or strict), one line with the content version and its age, the
// trust state and the number of detections loaded and skipped. Then plain
// WARNING lines when the content is stale, when its signature was not
// verified, when a target could not be scanned and when a finding comes from
// a detection that no person has reviewed. Then one block per
// target, in report order: the facts summary, the facts that could not be
// collected, the detections that failed there, a table with one row per
// finding (highest priority first) and a counts line. Under a row, indented
// lines give the title and, when present, the lowering note, the missing
// facts, the mitigations applied, the notes and the evidence. The REVIEWED
// column says NO for a finding whose detection has no reviewer. The report
// ends with a summary line, a counts line over all targets, the targets that
// could not be scanned and the detections that were skipped when the content
// was loaded.
//
// Counts include not_affected and not_applicable, which are never listed as
// rows. Totals are computed from the targets, so the table is consistent
// even when Report.Tally was not called.
//
// Text is made printable before it is written: control characters, invalid
// UTF-8 and invisible formatting characters become "?", so nothing a
// scanned host sent can drive a terminal. The table is built completely
// before anything is written. r is not changed.
func WriteTable(w io.Writer, r *model.Report) error {
	if r == nil {
		return errors.New("report.WriteTable: nil report")
	}
	var t table
	t.header(r)
	widths := columnWidths(r)
	for i := range r.Targets {
		t.target(&r.Targets[i], widths)
	}
	t.footer(r)
	if _, err := io.WriteString(w, t.b.String()); err != nil {
		return fmt.Errorf("report.WriteTable: %w", err)
	}
	return nil
}

type table struct{ b strings.Builder }

// line writes one line without trailing white space.
func (t *table) line(format string, args ...any) {
	t.b.WriteString(strings.TrimRight(fmt.Sprintf(format, args...), " "))
	t.b.WriteByte('\n')
}

func (t *table) blank() { t.b.WriteByte('\n') }

func (t *table) header(r *model.Report) {
	c := &r.Content
	t.line("provaset scan report")
	t.line("  scanner    %s", dash(clean(r.ScannerVersion, 64)))
	t.line("  generated  %s", stamp(r.GeneratedAt))
	if r.Strict {
		t.line("  mode       strict (priority is never lowered)")
	} else {
		t.line("  mode       normal")
	}

	version := fmt.Sprintf("version %d", c.ContentVersion)
	if c.ContentVersion == 0 {
		version += " (no signed index)"
	}
	t.line("  content    %s, age %s, generated %s, expires %s", version, age(c.AgeSeconds), stamp(c.GeneratedAt), stamp(c.ExpiresAt))
	switch {
	case c.Verified && c.KeyID != "":
		t.line("  trust      signature verified, key %s", clean(c.KeyID, 64))
	case c.Verified:
		t.line("  trust      signature verified")
	default:
		t.line("  trust      NOT VERIFIED")
	}
	if c.Source != "" {
		t.line("  source     %s", clean(c.Source, tableTextMax))
	}
	t.line("  loaded     %s, %d skipped", plural(c.DetectionsLoaded, "detection"), len(c.DetectionsSkipped))

	failed, findings, unreviewed := 0, 0, 0
	for i := range r.Targets {
		if r.Targets[i].Error != "" {
			failed++
		}
		for j := range r.Targets[i].Findings {
			findings++
			if !r.Targets[i].Findings[j].Reviewed {
				unreviewed++
			}
		}
	}
	if c.Stale || !c.Verified || failed > 0 || unreviewed > 0 {
		t.blank()
	}
	if c.Stale {
		t.line("WARNING: the content expired on %s and is stale. Strict mode is forced. Recent vulnerabilities may be missing: pull new content.", stamp(c.ExpiresAt))
	}
	if !c.Verified {
		t.line("WARNING: the content signature was not verified. Do not rely on this report outside a lab.")
	}
	if failed > 0 {
		t.line("WARNING: %d of %s could not be scanned. This report says nothing about them.", failed, plural(len(r.Targets), "target"))
	}
	if unreviewed > 0 {
		t.line("WARNING: %d of %s come from detections that no person has reviewed. They say NO in the REVIEWED column.", unreviewed, plural(findings, "finding"))
	}
}

func (t *table) target(tr *model.TargetReport, widths []int) {
	t.blank()
	about := dash(clean(tr.Transport, 32))
	if tr.ID != "" {
		about += ", id " + clean(tr.ID, 256)
	}
	t.line("target %s (%s)", dash(clean(tr.Target, tableTextMax)), about)

	if tr.Error != "" {
		t.line("  ERROR: not scanned: %s", clean(tr.Error, tableTextMax))
	}
	if s := tr.FactsSummary; s != nil {
		system := "unknown system"
		if s.OS != nil {
			system = clean(strings.TrimSpace(s.OS.ID+" "+s.OS.VersionID), 130)
			if s.OS.PrettyName != "" {
				system = clean(s.OS.PrettyName, 256) + " (" + system + ")"
			}
		}
		t.line("  system: %s, %s", system, plural(s.Packages, "package"))
		facts := "none"
		if len(s.Facts) > 0 {
			facts = clean(strings.Join(s.Facts, " "), tableTextMax)
		}
		if s.CollectedAt.IsZero() {
			t.line("  facts: %s", facts)
		} else {
			t.line("  facts: %s (collected %s)", facts, stamp(s.CollectedAt))
		}
	}
	if tr.Error == "" || tr.DetectionsEvaluated > 0 || len(tr.DetectionsFailed) > 0 {
		without := ""
		if tr.DetectionsWithoutProbe > 0 {
			without = fmt.Sprintf(", %d not run because they carry no probe", tr.DetectionsWithoutProbe)
		}
		t.line("  detections: %d evaluated, %d failed%s", tr.DetectionsEvaluated, len(tr.DetectionsFailed), without)
	}
	if n := len(tr.Unknown); n > 0 {
		t.line("  not collected: %s", plural(n, "fact"))
		pathWidth := 0
		for _, u := range tr.Unknown {
			pathWidth = max(pathWidth, width(clean(u.Path, 220)))
		}
		for _, u := range tr.Unknown {
			t.line("    %s  %s", pad(clean(u.Path, 220), pathWidth), clean(u.Reason, tableTextMax))
		}
	}
	if n := len(tr.DetectionsFailed); n > 0 {
		t.line("  failed: %s could not be evaluated on this target", plural(n, "detection"))
		t.skipped("    ", tr.DetectionsFailed)
	}

	listed := sortedFindings(tr.Findings)
	switch {
	case len(listed) > 0:
		t.blank()
		t.row(findingColumns, widths)
		for _, f := range listed {
			t.row(findingCells(f), widths)
			t.details(f)
		}
		t.blank()
	case tr.Error != "":
		t.line("  findings: none, because the target was not scanned")
	default:
		t.line("  findings: none listed")
	}
	if tr.Error == "" || tr.Counts.Total() > 0 {
		t.line("  counts: %s", counts(tr.Counts))
	}
}

func (t *table) footer(r *model.Report) {
	var total model.Counts
	failed := 0
	for i := range r.Targets {
		total.Merge(r.Targets[i].Counts)
		if r.Targets[i].Error != "" {
			failed++
		}
	}
	t.blank()
	t.line("summary: %s, %d failed", plural(len(r.Targets), "target"), failed)
	t.line("counts: %s", counts(total))
	for i := range r.Targets {
		if tr := &r.Targets[i]; tr.Error != "" {
			t.line("not scanned: %s: %s", dash(clean(tr.Target, tableTextMax)), clean(tr.Error, tableTextMax))
		}
	}
	if n := len(r.Content.DetectionsSkipped); n > 0 {
		t.line("skipped: %s could not be loaded from the content", plural(n, "detection"))
		t.skipped("  ", r.Content.DetectionsSkipped)
	}
}

// skipped lists detections that were not loaded or not evaluated.
func (t *table) skipped(indent string, list []model.SkippedDetection) {
	idWidth := 0
	for _, s := range list {
		idWidth = max(idWidth, width(dash(clean(s.ID, 128))))
	}
	for _, s := range list {
		reason := clean(s.Reason, tableTextMax)
		if reason == "" {
			reason = noReason
		}
		if s.Path != "" {
			reason += " (" + clean(s.Path, 256) + ")"
		}
		t.line("%s%s  %s", indent, pad(dash(clean(s.ID, 128)), idWidth), reason)
	}
}

// row writes one table row. The last column is not padded.
func (t *table) row(cells []string, widths []int) {
	var b strings.Builder
	b.WriteString("  ")
	for i, c := range cells {
		if i == len(cells)-1 {
			b.WriteString(c)
			break
		}
		b.WriteString(pad(c, widths[i]))
		b.WriteString("  ")
	}
	t.line("%s", b.String())
}

// details writes the indented lines under a finding row.
func (t *table) details(f *model.Finding) {
	const in = "      "
	t.line("%stitle: %s", in, dash(clean(f.Title, tableTextMax)))
	if f.Severity.Label != "" && f.Severity.Label != f.Priority {
		t.line("%sseverity: %s", in, clean(string(f.Severity.Label), 32))
	}
	if f.Lowering != "" {
		t.line("%slowering: %s", in, clean(f.Lowering, tableTextMax))
	}
	if f.Confidence != "" && f.Confidence != model.ConfidenceLocal {
		t.line("%sconfidence: %s", in, clean(string(f.Confidence), 32))
	}
	if len(f.MissingFacts) > 0 {
		t.line("%smissing facts: %s", in, clean(strings.Join(f.MissingFacts, ", "), tableTextMax))
	}
	if len(f.MitigationsApplied) > 0 {
		t.line("%smitigations applied: %s", in, clean(strings.Join(f.MitigationsApplied, ", "), tableTextMax))
	}
	for _, n := range f.Notes {
		t.line("%snote: %s", in, clean(n, tableTextMax))
	}
	for i, e := range f.Evidence {
		if i == tableEvidenceMax {
			t.line("%sevidence: %d more in the JSON report", in, len(f.Evidence)-i)
			break
		}
		t.line("%sevidence: %s = %s", in, clean(e.Path, 200), value(e.Value))
	}
}

func findingCells(f *model.Finding) []string {
	kev, reviewed := "no", "NO"
	if f.KEV {
		kev = "yes"
	}
	if f.Reviewed {
		reviewed = "yes"
	}
	return []string{
		dash(clean(string(f.Priority), 32)),
		dash(clean(f.ID, 64)),
		dash(clean(string(f.Verdict), 32)),
		dash(clean(string(f.Basis), 32)),
		dash(clean(f.Package, 64)),
		dash(clean(f.InstalledVersion, 64)),
		dash(clean(f.FixedVersion, 64)),
		dash(clean(string(f.Tier), 8)),
		kev,
		reviewed,
	}
}

// columnWidths returns the width of every finding column over the whole
// report, so the tables of all targets line up.
func columnWidths(r *model.Report) []int {
	widths := make([]int, len(findingColumns))
	for i, h := range findingColumns {
		widths[i] = width(h)
	}
	for i := range r.Targets {
		for j := range r.Targets[i].Findings {
			for k, c := range findingCells(&r.Targets[i].Findings[j]) {
				widths[k] = max(widths[k], width(c))
			}
		}
	}
	return widths
}

// sortedFindings orders findings for display without touching the report:
// highest priority first, then the more urgent verdict, then the id.
func sortedFindings(findings []model.Finding) []*model.Finding {
	out := make([]*model.Finding, len(findings))
	for i := range findings {
		out[i] = &findings[i]
	}
	order := map[model.Verdict]int{}
	for i, v := range model.Verdicts() {
		order[v] = i
	}
	rank := func(v model.Verdict) int {
		if i, ok := order[v]; ok {
			return i
		}
		return len(order)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := a.Priority.Rank(), b.Priority.Rank(); ra != rb {
			return ra > rb
		}
		if va, vb := rank(a.Verdict), rank(b.Verdict); va != vb {
			return va < vb
		}
		return a.ID < b.ID
	})
	return out
}

// counts renders the counts line: every verdict, most urgent first.
func counts(c model.Counts) string {
	parts := make([]string, 0, 7)
	for _, v := range model.Verdicts() {
		parts = append(parts, fmt.Sprintf("%s %d", v, c.Get(v)))
	}
	return strings.Join(parts, ", ")
}

// value renders one evidence value as compact JSON, cut to tableValueMax.
func value(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "(not shown)"
	}
	return clean(string(raw), tableValueMax)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format(time.RFC3339)
}

// age renders a content age in the two largest units.
func age(seconds *int64) string {
	if seconds == nil {
		return "unknown"
	}
	s := max(*seconds, 0)
	d, h, m := s/86400, s%86400/3600, s%3600/60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm", m)
	}
	return fmt.Sprintf("%ds", s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func width(s string) int { return utf8.RuneCountInString(s) }

func pad(s string, w int) string {
	if n := w - width(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

// clean makes text safe for a terminal and keeps it on one line: every
// character that is not printable becomes "?", line breaks, tabs and runs of
// spaces become one space, and text longer than limit characters is cut and
// ends in "...".
func clean(s string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case unicode.IsSpace(r):
			r = ' '
		case (r == utf8.RuneError && size <= 1) || !unicode.IsPrint(r):
			r = '?'
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if utf8.RuneCountInString(out) <= limit {
		return out
	}
	n := 0
	for i := range out {
		if n == limit {
			return out[:i] + "..."
		}
		n++
	}
	return out
}
