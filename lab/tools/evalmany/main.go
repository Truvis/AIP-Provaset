// Command evalmany evaluates detections against many facts documents in one
// process. "provaset eval" does the same for one pair, and starting it fifty
// thousand times takes most of the time of lab/tools/published_versions.py.
//
//	go build -o bin/evalmany ./lab/tools/evalmany
//
// It reads one JSON object per line, {"detection": "<file>", "facts": {...}},
// and writes one per line in the same order: {"verdict": ..., "basis": ...,
// "row": ..., "notes": [...]}. A file is read once. Any error ends it with
// exit status 2, so a caller never takes silence for an answer.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/schema"
)

type question struct {
	Detection string          `json:"detection"`
	Facts     json.RawMessage `json:"facts"`
}

type answer struct {
	Verdict model.Verdict `json:"verdict"`
	Basis   model.Basis   `json:"basis"`
	Row     string        `json:"row,omitempty"`
	Notes   []string      `json:"notes,omitempty"`
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "evalmany:", err)
		os.Exit(2)
	}
}

func run(in io.Reader, out io.Writer) error {
	w := bufio.NewWriter(out)
	defer w.Flush()
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 0, 1<<20), 16<<20)
	loaded := map[string]*model.Detection{}
	for n := 1; lines.Scan(); n++ {
		var q question
		if err := model.DecodeStrict(lines.Bytes(), &q); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		det := loaded[q.Detection]
		if det == nil {
			raw, err := os.ReadFile(q.Detection)
			if err != nil {
				return err
			}
			var issues []model.Issue
			if det, issues = scan.Validate(raw); det == nil {
				return fmt.Errorf("%s is not a detection: %v", q.Detection, issues)
			}
			loaded[q.Detection] = det
		}
		if err := schema.Validate(schema.FactsID, q.Facts); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		var facts model.Facts
		if err := model.DecodeStrict(q.Facts, &facts); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		f, err := eval.Evaluate(det, &facts, eval.Options{})
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		a := answer{Verdict: f.Verdict, Basis: f.Basis, Notes: f.Notes}
		if f.MatchedRow != nil {
			a.Row = f.MatchedRow.ID
		}
		if err := json.NewEncoder(w).Encode(a); err != nil {
			return err
		}
	}
	return lines.Err()
}
