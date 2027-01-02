// Command enginecheck runs four commands of the scanner with the scanner's
// own packages, for the pipeline's tests:
//
//	enginecheck lint <detection.json>
//	enginecheck test <detection.json>
//	enginecheck content pull --source <dir> --trust <dir> --state <dir>
//	enginecheck content status --state <dir>
//
// and two that the scanner does not have:
//
//	enginecheck compare                     one line "<scheme> <a> <b>" on standard input, one answer per line
//	enginecheck bundle <entry.json> <file>  unpack and parse one bundle file the way a pull does
//
// The tests build it when no provaset binary is given, so that what the
// pipeline makes is always judged by the real engine and not by a stand-in.
// The command lines and exit codes are those of docs/SPEC.md section 8. It is
// no part of the product: the go tool skips testdata directories, so "./..."
// does not see it.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/probe"
	"provaset/internal/rows"
	"provaset/internal/vercmp"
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
	case len(args) == 4 && args[0] == "content" && args[1] == "status" && args[2] == "--state":
		os.Exit(status(args[3]))
	case len(args) == 1 && args[0] == "compare":
		os.Exit(compare())
	case len(args) == 3 && args[0] == "bundle":
		os.Exit(bundle(read(args[1]), read(args[2])))
	}
	fmt.Fprintln(os.Stderr, "enginecheck: only lint, test, content pull, content status, compare and bundle exist")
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
	alone := flags.Bool("only-added", false, "pull the part that may only add alone")
	_ = flags.Parse(args) // ExitOnError
	run := content.Pull
	if *alone {
		run = content.PullAdded
	}
	set, err := run(context.Background(), content.PullOptions{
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
	if t := set.TestsInfo; *alone && len(set.Skipped)+len(t.Skipped)+len(t.Problems) > 0 {
		fmt.Fprintln(os.Stderr, set.Skipped, t.Skipped, t.Problems)
		return model.ExitContent
	}
	return 0
}

func status(state string) int {
	st, err := content.Status(state)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(st)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return model.ExitError
	}
	return 0
}

// compare answers -1, 0, 1 or error for every pair on standard input.
func compare() int {
	in := bufio.NewScanner(os.Stdin)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) != 3 {
			fmt.Fprintf(os.Stderr, "enginecheck: %q is not a scheme and two versions\n", in.Text())
			return model.ExitError
		}
		if c, err := vercmp.Compare(f[0], f[1], f[2]); err != nil {
			fmt.Fprintln(out, "error")
		} else {
			fmt.Fprintln(out, c)
		}
	}
	return model.ExitOK
}

// bundle reads one bundle file with the scanner's own reader and prints how
// many statements it holds and which lines it would not use.
func bundle(entry, packed []byte) int {
	var e model.Bundle
	if err := json.Unmarshal(entry, &e); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return model.ExitError
	}
	raw, err := rows.Unpack(packed, e.RawSize)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return model.ExitContent
	}
	f, err := rows.Parse(e, raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return model.ExitContent
	}
	return print(map[string]any{"rows": f.Rows, "skipped": f.Skipped})
}

func print(v any) int {
	if err := json.NewEncoder(os.Stdout).Encode(v); err != nil {
		return model.ExitError
	}
	return model.ExitOK
}
