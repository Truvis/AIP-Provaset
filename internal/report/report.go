// Package report renders a model.Report (docs/SPEC.md section 8) as JSON and
// as a text table, and derives the scan exit code from it.
//
// A report can carry text that came from a scanned host: banner values in
// evidence, command errors in the reasons of unknown facts. Both writers
// treat that text as hostile. The JSON writer escapes every control and
// format character. The table writer replaces every character that is not
// printable before it reaches a terminal.
//
// report imports model and vercmp and nothing else from provaset. It compares
// versions only to name the one update that ends a group of findings.
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"provaset/internal/model"
)

// Length limits of free text in schema/report.schema.json. WriteJSON cuts
// longer text to these so that a long error message cannot make a report
// invalid. TestLimitsMatchTheSchema keeps them equal to the schema.
const (
	maxSkipReasonLen    = 2000 // $defs/skipped/reason
	maxSkipPathLen      = 256  // $defs/skipped/path
	maxSourceLen        = 2048 // $defs/content/source
	maxTargetErrorLen   = 2000 // $defs/target/error
	maxUnknownReasonLen = 500  // facts.schema.json $defs/unknown_item/reason
	maxTitleLen         = 200  // $defs/finding/title
	maxLoweringLen      = 500  // $defs/finding/lowering
	maxNoteLen          = 1000 // $defs/finding/notes/items
	maxEvidencePathLen  = 512  // $defs/fact_value/path
	maxReviewLen        = 300  // $defs/finding/review
	maxIncompleteLen    = 2000 // $defs/target/incomplete/items
	maxBundleReasonLen  = 2000 // $defs/bundle/reason
)

// noReason stands in for a reason that a caller left empty. The schema
// requires one, and a skip without a reason must still be visible.
const noReason = "no reason given"

// WriteJSON writes the report as indented JSON followed by a newline.
//
// It calls r.Normalize first, so nil slices are written as []. Free text
// that is longer than the schema allows is cut and ends in "...", an empty
// reason becomes "no reason given" and a negative content age becomes 0.
// Those adjustments are made on a copy: apart from Normalize, r is not
// changed. With them, a report built from validated detections and
// collected facts validates against schema/report.schema.json.
//
// The document is encoded completely before anything is written, so a
// report is written whole or not at all.
func WriteJSON(w io.Writer, r *model.Report) error {
	if r == nil {
		return errors.New("report.WriteJSON: nil report")
	}
	r.Normalize()
	if err := EncodeJSON(w, fitted(r)); err != nil {
		return fmt.Errorf("report.WriteJSON: %w", err)
	}
	return nil
}

// EncodeJSON writes any value as indented JSON that is safe to print. Values
// can hold text from a scanned host. The standard encoder escapes the
// control characters below U+0020 and leaves the others as they are: DEL,
// the C1 controls (U+009B starts a control sequence on some terminals) and
// the format characters that reorder or hide text. They only occur inside
// strings, so writing them as \u escapes changes nothing for a JSON reader.
func EncodeJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(escapeUnprintable(buf.Bytes()))
	return err
}

func escapeUnprintable(data []byte) []byte {
	unsafe := func(r rune) bool { return r >= 0x7f && r <= 0x9f || r > 0x9f && unicode.Is(unicode.Cf, r) }
	if bytes.IndexFunc(data, unsafe) < 0 {
		return data
	}
	out := make([]byte, 0, len(data)+64)
	for len(data) > 0 {
		r, n := utf8.DecodeRune(data)
		switch {
		case !unsafe(r):
			out = append(out, data[:n]...)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		data = data[n:]
	}
	return out
}

// ExitCode maps a report to the scan exit code of SPEC section 8:
//
//   - model.ExitFindings (1) when any finding has a verdict for which
//     Verdict.Actionable is true (exposed or potential), or when the counts
//     of a target or of the summary say there is one;
//   - otherwise model.ExitError (2) when the report is nil or a target could
//     not be scanned at all (TargetReport.Error is set). Such a target is a
//     runtime error, and exit code 0 would claim that a host nobody looked
//     at has no exposed findings;
//   - otherwise model.ExitOK (0).
//
// affected_exposure_unknown, version_unknown and detections that failed on a
// target do not change the exit code. They are always listed in the report.
// The CLI produces model.ExitContent and usage errors itself.
func ExitCode(r *model.Report) int {
	if r == nil {
		return model.ExitError
	}
	actionable := func(c model.Counts) bool { return c.Exposed > 0 || c.Potential > 0 }
	failed := r.Summary.TargetsFailed > 0
	found := actionable(r.Summary.Counts)
	for i := range r.Targets {
		t := &r.Targets[i]
		if t.Error != "" {
			failed = true
		}
		if actionable(t.Counts) {
			found = true
		}
		for j := range t.Findings {
			if t.Findings[j].Verdict.Actionable() {
				found = true
			}
		}
	}
	switch {
	case found:
		return model.ExitFindings
	case failed:
		return model.ExitError
	}
	return model.ExitOK
}

// fitted returns a copy of a normalized report whose free text fits the
// schema limits. Slices that are changed are copied, so r keeps its text.
func fitted(r *model.Report) *model.Report {
	c := *r
	c.Content.Source = cut(c.Content.Source, maxSourceLen)
	c.Content.DetectionsSkipped = fitSkipped(r.Content.DetectionsSkipped)
	if age := c.Content.AgeSeconds; age != nil && *age < 0 {
		zero := int64(0)
		c.Content.AgeSeconds = &zero
	}

	if r.Content.Bundles != nil {
		c.Content.Bundles = make([]model.BundleInfo, len(r.Content.Bundles))
		for i, b := range r.Content.Bundles {
			b.Reason = cut(b.Reason, maxBundleReasonLen)
			if b.Skipped != nil {
				lines := make([]model.SkippedLine, len(b.Skipped))
				for j, l := range b.Skipped {
					l.Reason = cut(orNoReason(l.Reason), maxSkipReasonLen)
					lines[j] = l
				}
				b.Skipped = lines
			}
			c.Content.Bundles[i] = b
		}
	}

	c.Targets = make([]model.TargetReport, len(r.Targets))
	for i, t := range r.Targets {
		t.Error = cut(t.Error, maxTargetErrorLen)
		t.DetectionsFailed = fitSkipped(t.DetectionsFailed)
		if t.Incomplete != nil {
			sentences := make([]string, len(t.Incomplete))
			for j, s := range t.Incomplete {
				sentences[j] = cut(orNoReason(s), maxIncompleteLen)
			}
			t.Incomplete = sentences
		}
		if t.RowData != nil {
			rows := *t.RowData
			rows.NotChecked = make([]model.NotChecked, len(t.RowData.NotChecked))
			for j, n := range t.RowData.NotChecked {
				n.Reason = cut(orNoReason(n.Reason), maxSkipReasonLen)
				rows.NotChecked[j] = n
			}
			t.RowData = &rows
		}

		unknown := make([]model.UnknownFact, len(t.Unknown))
		for j, u := range t.Unknown {
			u.Reason = cut(orNoReason(u.Reason), maxUnknownReasonLen)
			unknown[j] = u
		}
		t.Unknown = unknown

		findings := make([]model.Finding, len(t.Findings))
		for j, f := range t.Findings {
			f.Title = cut(f.Title, maxTitleLen)
			f.Lowering = cut(f.Lowering, maxLoweringLen)
			f.Review = cut(f.Review, maxReviewLen)
			if f.Notes != nil {
				notes := make([]string, len(f.Notes))
				for k, n := range f.Notes {
					notes[k] = cut(n, maxNoteLen)
				}
				f.Notes = notes
			}
			evidence := make([]model.FactValue, len(f.Evidence))
			for k, e := range f.Evidence {
				e.Path = cut(e.Path, maxEvidencePathLen)
				evidence[k] = e
			}
			f.Evidence = evidence
			findings[j] = f
		}
		t.Findings = findings
		c.Targets[i] = t
	}
	return &c
}

func fitSkipped(in []model.SkippedDetection) []model.SkippedDetection {
	out := make([]model.SkippedDetection, len(in))
	for i, s := range in {
		s.Reason = cut(orNoReason(s.Reason), maxSkipReasonLen)
		s.Path = cut(s.Path, maxSkipPathLen)
		out[i] = s
	}
	return out
}

func orNoReason(s string) string {
	if s == "" {
		return noReason
	}
	return s
}

// cut shortens s to at most max characters. A string that is cut ends in
// "...". JSON Schema counts characters, not bytes, and so does this.
func cut(s string, max int) string {
	if len(s) <= max || utf8.RuneCountInString(s) <= max {
		return s
	}
	const mark = "..."
	keep := max - len(mark)
	if keep < 0 {
		keep = 0
	}
	n := 0
	for i := range s {
		if n == keep {
			return s[:i] + mark
		}
		n++
	}
	return s
}
