package main

import (
	"context"
	"errors"
	"fmt"

	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/schema"
)

const whyUsage = `usage: provaset why --facts <file> (--content <dir> | --state <dir>) [options] <CVE>...

Says why a machine has a CVE or does not have it, in one of ten answers. Five of
them say that nobody knows, which is never good news. The machine is not contacted:
the facts are the output of "provaset facts", or facts.json of a support bundle.
A check that no person has read answers too, and the sentence says so.
Exits 1 when the machine has one of them, and nothing is known to prevent the attack.

  --facts <file>            a facts document
  --state <dir>             use the set that "provaset content pull" activated
  --content <dir>           use a content directory, with --trust and --allow-unsigned as
                            for "provaset scan"
  --strict                  as for "provaset scan"
  --format text|json        default text. json has every step
`

func (a *app) why(ctx context.Context, args []string) (int, error) {
	fs := newFlags("why")
	factsFile := fs.String("facts", "", "")
	contentDir := fs.String("content", "", "")
	stateDir := fs.String("state", "", "")
	trustDir := fs.String("trust", "", "")
	allowUnsigned := fs.Bool("allow-unsigned", false, "")
	strict := fs.Bool("strict", false, "")
	format := fs.String("format", "text", "")
	ids, err := fs.parse(args)
	switch {
	case err != nil:
		return 0, err
	case *factsFile == "":
		return 0, usagef("--facts is required")
	case len(ids) == 0:
		return 0, usagef("at least one CVE is required")
	case (*contentDir == "") == (*stateDir == ""):
		return 0, usagef("exactly one of --content and --state is required")
	case *contentDir == "" && (*trustDir != "" || *allowUnsigned):
		return 0, usagef("--trust and --allow-unsigned go with --content")
	case *trustDir != "" && *allowUnsigned:
		return 0, usagef("--trust and --allow-unsigned exclude each other")
	case *format != "text" && *format != formatJSON:
		return 0, usagef("--format must be text or json")
	}
	facts, err := readFacts(*factsFile)
	if err != nil {
		return 0, err
	}
	set, err := a.loadSet(*contentDir, *stateDir, *trustDir, *allowUnsigned)
	if err != nil {
		return 0, err
	}
	explainer := scan.NewExplainer(set, *strict).WithUnread()
	code := model.ExitOK
	list := []model.Explanation{}
	if facts.LeftOut() {
		a.warnf("the values of settings were left out of these facts, so an answer that depends on a setting can be another one than on the machine")
	}
	for _, text := range ids {
		id, err := explainer.ParseID(text)
		if errors.Is(err, scan.ErrNoSuchID) {
			return 0, usagef("%q is not a CVE", oneLine(text))
		}
		if err != nil {
			return 0, err
		}
		x, err := explainer.Explain(ctx, facts, id)
		if err != nil {
			return 0, err
		}
		if x.Answer == model.AnswerHasIt && x.Verdict.Actionable() {
			code = model.ExitFindings
		}
		list = append(list, x)
	}
	if *format == formatJSON {
		return code, writeJSON(a.stdout, list)
	}
	for _, x := range list {
		fmt.Fprintf(a.stdout, "%s: %s. %s\n", x.ID, oneLine(x.Title), oneLine(x.Sentence))
	}
	return code, nil
}

// readFacts reads the output of "provaset facts".
func readFacts(file string) (*model.Facts, error) {
	raw, err := readCapped(file, maxFactsBytes)
	if err != nil {
		return nil, err
	}
	if err := schema.Validate(schema.FactsID, raw); err != nil {
		return nil, fmt.Errorf("%s is not a facts document: %w", file, err)
	}
	var facts model.Facts
	if err := model.DecodeStrict(raw, &facts); err != nil {
		return nil, fmt.Errorf("%s is not a facts document: %w", file, err)
	}
	return &facts, nil
}
