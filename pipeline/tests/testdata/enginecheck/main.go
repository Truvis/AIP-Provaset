// Command enginecheck runs three commands of the scanner with the scanner's
// own packages, for the pipeline's tests:
//
//	enginecheck lint <detection.json>
//	enginecheck test <detection.json>
//	enginecheck content pull --source <dir> --trust <dir> --state <dir>
//
// The tests build it when no provaset binary is given, so that what the
// pipeline makes is always judged by the real engine and not by a stand-in.
// The command lines and exit codes are those of docs/SPEC.md section 8. It is
// no part of the product: the go tool skips testdata directories, so "./..."
// does not see it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/probe"
)

func main() {
	args := os.Args[1:]
	switch {
	case len(args) == 2 && args[0] == "lint":
		os.Exit(lint(read(args[1])))
	case len(args) == 2 && args[0] == "test":
		os.Exit(test(read(args[1])))
	case len(args) > 2 && args[0] == "content" && args[1] == "pull":
		os.Exit(pull(args[2:]))
	}
	fmt.Fprintln(os.Stderr, "enginecheck: only lint, test and content pull exist")
	os.Exit(model.ExitError)
}

func read(path string) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(model.ExitError)
	}
	return raw
}

// validate is the wiring of docs/API.md section 11.
func validate(raw []byte) (*model.Detection, []model.Issue) {
	det, issues := eval.Lint(raw)
	if det != nil {
		issues = append(issues, probe.Lint(det)...)
	}
	return det, issues
}

func lint(raw []byte) int {
	det, issues := validate(raw)
	code := 0
	if det == nil {
		code = 1
	}
	for _, issue := range issues {
		fmt.Printf("%s %s %s: %s\n", issue.Severity, issue.Code, issue.Path, issue.Message)
		if issue.Severity == model.SeverityError {
			code = 1
		}
	}
	return code
}

func test(raw []byte) int {
	det, _ := validate(raw)
	results := eval.RunTests(det)
	for _, r := range results {
		if !r.Passed {
			fmt.Printf("FAIL %s: %s\n", r.Name, r.Message)
		}
	}
	fmt.Printf("%d embedded tests run\n", len(results))
	if det == nil || !model.AllPassed(results) {
		return 1
	}
	return 0
}

func pull(args []string) int {
	flags := flag.NewFlagSet("content pull", flag.ExitOnError)
	source := flags.String("source", "", "content directory")
	trust := flags.String("trust", "", "directory of trusted public keys")
	state := flags.String("state", "", "state directory")
	_ = flags.Parse(args) // ExitOnError
	set, err := content.Pull(context.Background(), content.PullOptions{
		Source: *source, TrustDir: *trust, StateDir: *state, Validate: validate, SelfTest: eval.RunTests,
	})
	if errors.Is(err, content.ErrVerification) {
		fmt.Fprintln(os.Stderr, err)
		return model.ExitContent
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return model.ExitError
	}
	fmt.Printf("content version %d, key %s, %d detections loaded, %d skipped\n",
		set.Index.ContentVersion, set.KeyID, len(set.Detections), len(set.Skipped))
	return 0
}
