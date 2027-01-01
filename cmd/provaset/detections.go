package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/schema"
)

const lintUsage = `usage: provaset lint [--only-add] <detection.json>...

Checks each file the way the scanner does before it loads a detection:
schema, type-check and cost of the expressions, the lint rules, the safety
rules for probes and the embedded tests. Exits 1 when a file has an error and
2 when a file cannot be read. Warnings do not change the exit code.

  --only-add  also check what a detection must not say that a program has made and
              that no person has read (docs/SPEC.md section 7.5)
`

const testUsage = `usage: provaset test <detection.json>...

Runs the embedded tests of each file and nothing else. Exits 1 when a test
fails, when a file has no tests or is not a detection, and 2 when a file
cannot be read.
`

const evalUsage = `usage: provaset eval --detection <file> --facts <file>

Evaluates one detection against one facts document and prints the finding as
JSON, whatever the verdict. Exits 1 when the verdict is exposed.

  --detection <file>  a detection
  --facts <file>      a facts document, for example the output of "provaset facts"
`

// maxFactsBytes caps a facts file. A host with 20000 packages gives about 3 MB.
const maxFactsBytes = 64 << 20

func (a *app) lint(_ context.Context, args []string) (int, error) {
	onlyAdd := slices.Contains(args, "--only-add")
	files, err := detectionArgs("lint", slices.DeleteFunc(slices.Clone(args), func(s string) bool { return s == "--only-add" }))
	if err != nil {
		return 0, err
	}
	code, bad := model.ExitOK, 0
	for _, file := range files {
		raw, err := readDetection(file)
		if err != nil {
			fmt.Fprintf(a.stderr, "provaset lint: %s\n", oneLine(err.Error()))
			code = model.ExitError
			bad++
			continue
		}
		det, issues := scan.Validate(raw)
		if det != nil && onlyAdd {
			issues = append(issues, content.AddedRules(det)...)
		}
		if det != nil && filepath.Base(file) != det.FileName() {
			issues = append(issues, model.Issue{Severity: model.SeverityWarning, Code: model.IssueSchema, Path: "/id",
				Message: fmt.Sprintf("the file name must be %s to be released", det.FileName())})
		}
		errs := 0
		for _, i := range issues {
			if i.Severity == model.SeverityError {
				errs++
			}
		}
		switch {
		case errs > 0:
			bad++
			if code == model.ExitOK {
				code = model.ExitFindings
			}
			fmt.Fprintf(a.stdout, "%s: %d error(s), %d warning(s)\n", file, errs, len(issues)-errs)
		case len(issues) > 0:
			fmt.Fprintf(a.stdout, "%s: ok, %d warning(s)\n", file, len(issues))
		default:
			fmt.Fprintf(a.stdout, "%s: ok\n", file)
		}
		for _, i := range issues {
			fmt.Fprintf(a.stdout, "  %s\n", oneLine(i.String()))
		}
	}
	fmt.Fprintf(a.stdout, "%d of %d detections pass\n", len(files)-bad, len(files))
	return code, nil
}

func (a *app) test(_ context.Context, args []string) (int, error) {
	files, err := detectionArgs("test", args)
	if err != nil {
		return 0, err
	}
	code, total, failed := model.ExitOK, 0, 0
	fail := func(c int) {
		if c > code {
			code = c
		}
	}
	for _, file := range files {
		raw, err := readDetection(file)
		if err != nil {
			fmt.Fprintf(a.stderr, "provaset test: %s\n", oneLine(err.Error()))
			fail(model.ExitError)
			continue
		}
		if err = schema.Validate(schema.DetectionID, raw); err != nil {
			fmt.Fprintf(a.stdout, "%s: not a valid detection: %s\n", file, oneLine(err.Error()))
			fail(model.ExitFindings)
			continue
		}
		det, err := model.ParseDetection(raw)
		if err != nil {
			fmt.Fprintf(a.stdout, "%s: %s\n", file, oneLine(err.Error()))
			fail(model.ExitFindings)
			continue
		}
		results := eval.RunTests(det)
		bad := 0
		for _, r := range results {
			if !r.Passed {
				bad++
			}
		}
		total, failed = total+len(results), failed+bad
		if !model.AllPassed(results) {
			fail(model.ExitFindings)
		}
		fmt.Fprintf(a.stdout, "%s: %d of %d tests passed\n", file, len(results)-bad, len(results))
		for _, r := range results {
			if r.Passed {
				fmt.Fprintf(a.stdout, "  ok    %s\n", oneLine(r.Name))
			} else {
				fmt.Fprintf(a.stdout, "  FAIL  %s: %s\n", oneLine(r.Name), oneLine(r.Message))
			}
		}
	}
	fmt.Fprintf(a.stdout, "%d tests, %d failed\n", total, failed)
	return code, nil
}

func detectionArgs(name string, args []string) ([]string, error) {
	files, err := newFlags(name).parse(args)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, usagef("name at least one detection file")
	}
	return files, nil
}

func (a *app) eval(_ context.Context, args []string) (int, error) {
	fs := newFlags("eval")
	detFile := fs.String("detection", "", "")
	factsFile := fs.String("facts", "", "")
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	if *detFile == "" || *factsFile == "" {
		return 0, usagef("--detection and --facts are required")
	}
	det, err := a.loadDetection(*detFile)
	if err != nil {
		return 0, err
	}
	raw, err := readCapped(*factsFile, maxFactsBytes)
	if err != nil {
		return 0, err
	}
	if err := schema.Validate(schema.FactsID, raw); err != nil {
		return 0, fmt.Errorf("%s is not a facts document: %w", *factsFile, err)
	}
	var facts model.Facts
	if err := model.DecodeStrict(raw, &facts); err != nil {
		return 0, fmt.Errorf("%s is not a facts document: %w", *factsFile, err)
	}
	finding, err := eval.Evaluate(det, &facts, eval.Options{})
	if err != nil {
		return 0, err
	}
	if err := writeJSON(a.stdout, finding); err != nil {
		return 0, err
	}
	if finding.Verdict.Actionable() {
		return model.ExitFindings, nil
	}
	return model.ExitOK, nil
}

// loadDetection reads one detection for eval and facts. Those commands are
// for people who write detections, so a file with lint errors is used as far
// as it can be, with a warning. A file that cannot be parsed is an error.
func (a *app) loadDetection(file string) (*model.Detection, error) {
	raw, err := readDetection(file)
	if err != nil {
		return nil, err
	}
	det, issues := scan.Validate(raw)
	if det == nil {
		if len(issues) > 0 {
			return nil, fmt.Errorf("%s: %s", file, issues[0])
		}
		return nil, errors.New(file + " is not a detection")
	}
	if model.HasErrors(issues) {
		a.warnf("%s has lint errors and a scanner would not load it: see \"provaset lint\"", file)
	}
	return det, nil
}
