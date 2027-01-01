package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"provaset/internal/model"
	"provaset/internal/realtest"
	"provaset/internal/scan"
)

const lintTestUsage = `usage: provaset lint-test <test.json>...

Checks the files of real tests (content/tests) the way the scanner does before it
uses one: the schema, whether the test could do harm, its class, its rules and its
examples. Nothing is asked anywhere. Exits 1 when a file has an error and 2 when a
file cannot be read. docs/REAL_TESTS.md is the contract.
`

const tryUsage = `usage: provaset try --test <test.json> --target <target> [options]

Makes one real test against one target, whether or not the target has the flaw, and
prints what was asked and what came back as JSON. For people who write tests, and for
machines that they have started themselves. The guards of a scan hold here too: a
login as root asks nothing, and no question makes the kernel load a part.

  --test <file>             the test
  --target <target>         local:, ssh://user@host[:port], docker:<container>,
                            http://host[:port] or https://
  --touch                   also run a test with unusual input (class touches)
  --times <number>          ask so many times in a row, 1 to 1000, default 1

Exits 1 when the door is open, 0 when it is shut, and 2 when nothing was found out.

` + sshUsage

func (a *app) lintTest(_ context.Context, args []string) (int, error) {
	files, err := newFlags("lint-test").parse(args)
	if err != nil {
		return 0, err
	}
	if len(files) == 0 {
		return 0, usagef("name at least one file of a real test")
	}
	code, bad := model.ExitOK, 0
	for _, file := range files {
		raw, err := readCapped(file, realtest.MaxTestBytes)
		if err != nil {
			fmt.Fprintf(a.stderr, "provaset lint-test: %s\n", oneLine(err.Error()))
			code = model.ExitError
			bad++
			continue
		}
		test, issues := realtest.Lint(raw)
		if test != nil && filepath.Base(file) != test.FileName() {
			issues = append(issues, model.Issue{Severity: model.SeverityError, Code: model.IssueSchema, Path: "/id", Message: "the file name must be " + test.FileName()})
		}
		word := "ok"
		if model.HasErrors(issues) {
			bad++
			word = fmt.Sprintf("%d error(s)", len(issues))
			if code == model.ExitOK {
				code = model.ExitFindings
			}
		} else {
			word += ", class " + string(test.Class)
			if why := (realtest.Loaded{Test: test, Signed: true}).Refused(); why != "" {
				word += ". No scanner runs it yet: " + why
			}
		}
		fmt.Fprintf(a.stdout, "%s: %s\n", file, word)
		for _, i := range issues {
			fmt.Fprintf(a.stdout, "  %s\n", oneLine(i.String()))
		}
	}
	fmt.Fprintf(a.stdout, "%d of %d tests pass\n", len(files)-bad, len(files))
	return code, nil
}

func (a *app) try(ctx context.Context, args []string) (int, error) {
	fs := newFlags("try")
	var opts scan.Options
	file := fs.String("test", "", "")
	target := fs.String("target", "", "")
	touch := fs.Bool("touch", false, "")
	times := fs.Int("times", 1, "")
	sshFlags(fs, &opts.Open)
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	if *file == "" || *target == "" {
		return 0, usagef("--test and --target are required")
	}
	if _, err := a.checkTargets([]string{*target}, scan.CheckTarget, opts.Open); err != nil {
		return 0, err
	}
	raw, err := readCapped(*file, realtest.MaxTestBytes)
	if err != nil {
		return 0, err
	}
	opts.Warn, opts.Now = a.stderr, a.now
	if *times > 1 {
		opts.Open.Rest = -1 // a row is for machines of one's own
	}
	out, issues, err := scan.Try(ctx, *target, raw, opts, *touch, *times)
	if err != nil {
		for _, i := range issues {
			fmt.Fprintf(a.stderr, "  %s\n", oneLine(i.String()))
		}
		return 0, err
	}
	if err := writeJSON(a.stdout, out); err != nil {
		return 0, err
	}
	switch {
	case out.Runs[model.TryOpen] > 0:
		return model.ExitFindings, nil
	case out.Runs[model.TryShut] > 0:
		return model.ExitOK, nil
	}
	fmt.Fprintf(a.stderr, "provaset try: not checked: %s\n", oneLine(strings.TrimSpace(out.Last.Reason)))
	return model.ExitError, nil
}
