// Package report renders a model.Report (docs/SPEC.md section 8).
//
// report imports model and nothing else from vscan.
package report

import (
	"fmt"
	"io"

	"vscan/internal/model"
)

// WriteJSON writes the report as indented JSON followed by a newline. It
// calls r.Normalize first, so the output validates against
// schema/report.schema.json.
func WriteJSON(w io.Writer, r *model.Report) error {
	return fmt.Errorf("report.WriteJSON: %w", model.ErrNotImplemented)
}

// WriteTable writes the report for people: a header with scanner version,
// content version and age, the strict flag and a plain warning when the
// content is stale or unverified. Then per target the facts summary, the
// facts that could not be collected and one line per finding ordered by
// priority, with verdict, basis, installed and fixed versions and missing
// facts. Then the counts by verdict, including not_affected and
// not_applicable, and the detections that were skipped or failed.
func WriteTable(w io.Writer, r *model.Report) error {
	return fmt.Errorf("report.WriteTable: %w", model.ErrNotImplemented)
}

// ExitCode returns model.ExitFindings when any finding in the report has a
// verdict for which Verdict.Actionable is true (exposed or potential), and
// model.ExitOK otherwise. The CLI produces model.ExitError and
// model.ExitContent itself.
//
// Until it is implemented it returns model.ExitError so that an unfinished
// build can never report a clean scan.
func ExitCode(r *model.Report) int {
	return model.ExitError
}
