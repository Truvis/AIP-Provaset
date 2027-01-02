package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/report"
	"provaset/internal/scan"
)

const contentUsage = `usage: provaset content pull --source <url-or-path> --trust <dir> --state <dir> [--max-content-age <duration>]
                            [--added-source <url-or-path>]
       provaset content pull --only-added --source <url-or-path> --trust <dir> --state <dir>
       provaset content status --state <dir>

pull fetches index.json and its signature, verifies them against the public
keys in the trust directory, checks every detection and makes the new set the
active one. When anything about the index cannot be trusted it exits 3, and
the set that was active stays active. A detection that fails a check is
skipped and listed. A bundle with version rows that fails a check is not used:
the last good copy of it stays, and every report on a host of that release says
so.

When the trust directory has a key in only-add/, the part that a program has made
and that may only add is fetched as well (docs/SPEC.md section 7.7). What is wrong
with that part costs that part alone, and the output says it.

  --source <url-or-path>       https:// base URL, file:// URL or directory that holds index.json
  --trust <dir>                directory of trusted public keys, one JSON file per key
  --state <dir>                where the active set and the rollback floor are kept
  --max-content-age <duration> refuse content that is past its expiry and was generated longer ago than this
  --added-source <url-or-path> where the part that may only add is (default: added/ in the source)
  --only-added                 the source is the part that may only add, and nothing else is pulled.
                               Exits 3 as well when a detection or a real test in it was not taken. For
                               whoever delivers it

status prints the stored sets as JSON. It exits 0 when a set is active and 2
when none is.

A bearer token for an https source is read from ` + content.TokenEnv + `.
`

func (a *app) content(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return 0, usagef("want pull or status")
	}
	switch args[0] {
	case "pull":
		return a.contentPull(ctx, args[1:])
	case "status":
		return a.contentStatus(args[1:])
	case "-h", "-help", "--help":
		return 0, errHelp
	}
	return 0, usagef("unknown subcommand %q, want pull or status", args[0])
}

func (a *app) contentPull(ctx context.Context, args []string) (int, error) {
	fs := newFlags("content pull")
	source := fs.String("source", "", "")
	trust := fs.String("trust", "", "")
	state := fs.String("state", "", "")
	added := fs.String("added-source", "", "")
	alone := fs.Bool("only-added", false, "")
	var maxAge age
	fs.Var(&maxAge, "max-content-age", "")
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	for _, f := range []struct{ name, value string }{{"source", *source}, {"trust", *trust}, {"state", *state}} {
		if f.value == "" {
			return 0, usagef("--%s is required", f.name)
		}
	}
	if *alone {
		if *added != "" {
			return 0, usagef("with --only-added the part is named by --source")
		}
		set, err := content.PullAdded(ctx, pullOptions(*source, "", *trust, *state, time.Duration(maxAge), a.now))
		if err != nil {
			return 0, err
		}
		describeSet(a.stdout, set)
		if t := set.TestsInfo; len(set.Skipped)+len(t.Skipped)+len(t.Problems) > 0 {
			return model.ExitContent, nil
		}
		return model.ExitOK, nil
	}
	set, err := content.Pull(ctx, pullOptions(*source, *added, *trust, *state, time.Duration(maxAge), a.now))
	if err != nil {
		return 0, err
	}
	describeSet(a.stdout, set)
	if set.Stale {
		a.warnf("the content expired on %s. Scans run in strict mode until newer content is pulled.", set.Index.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return model.ExitOK, nil
}

func pullOptions(source, added, trust, state string, maxAge time.Duration, now func() time.Time) content.PullOptions {
	return content.PullOptions{
		Source: source, AddedSource: added, TrustDir: trust, StateDir: state,
		Validate: scan.Validate, ValidateWithin: scan.ValidateWithin, SelfTest: eval.RunTests, Checks: scan.Checks(),
		MaxContentAge: maxAge, Now: now,
	}
}

func describeSet(w io.Writer, set *content.Set) {
	fmt.Fprintf(w, "content version %d is active\n", set.Index.ContentVersion)
	fmt.Fprintf(w, "  source      %s\n", oneLine(set.Source))
	fmt.Fprintf(w, "  signed by   %s\n", set.KeyID)
	fmt.Fprintf(w, "  generated   %s\n", set.Index.GeneratedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "  expires     %s\n", set.Index.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "  detections  %d loaded, %d skipped\n", len(set.Detections), len(set.Skipped))
	for _, s := range set.Skipped {
		fmt.Fprintf(w, "    skipped %s: %s\n", oneLine(s.ID), oneLine(s.Reason))
	}
	info := set.Info(set.Index.GeneratedAt)
	describeAdded(w, info.Added)
	describeTests(w, info.Tests)
	bundles := set.Rows.Bundles()
	if len(bundles) == 0 {
		return
	}
	rows, bad := 0, 0
	for _, b := range bundles {
		rows += b.Rows
		if b.Status != model.BundleCurrent {
			bad++
		}
	}
	fmt.Fprintf(w, "  bundles     %d files with %d version rows, %d file(s) not as the index lists them\n", len(bundles), rows, bad)
	for _, b := range bundles {
		if b.Status != model.BundleCurrent {
			fmt.Fprintf(w, "    %s: %s\n", oneLine(b.Path), oneLine(bundleTrouble(b)))
		}
		for _, l := range b.Skipped {
			fmt.Fprintf(w, "    skipped %s line %d %s: %s\n", oneLine(b.Path), l.Line, oneLine(l.Name), oneLine(l.Reason))
		}
	}
}

// describeAdded says what became of the part that may only add. Nothing when it is off.
func describeAdded(w io.Writer, a *model.AddedInfo) {
	if a == nil {
		return
	}
	if a.Status == model.BundleMissing {
		fmt.Fprintf(w, "  automatic   none: %s\n", oneLine(a.Reason))
		return
	}
	fmt.Fprintf(w, "  automatic   %d detections that no person has read, made %s, signed by %s, %d skipped\n", a.DetectionsLoaded, a.GeneratedAt.UTC().Format(time.RFC3339), a.KeyID, len(a.DetectionsSkipped))
	if a.Stale {
		fmt.Fprintf(w, "    WARNING: it was good until %s, and nothing newer came\n", a.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if a.Status == model.BundleLastGood {
		fmt.Fprintf(w, "    an older copy stays in use: %s\n", oneLine(a.Reason))
	}
	for _, s := range a.DetectionsSkipped {
		fmt.Fprintf(w, "    skipped %s: %s\n", oneLine(s.ID), oneLine(s.Reason))
	}
}

// describeTests says what became of the real tests of both parts. Nothing when there are none.
func describeTests(w io.Writer, t *model.TestsInfo) {
	if t == nil {
		return
	}
	fmt.Fprintf(w, "  real tests  %d loaded, %d of the part that only adds, %d skipped\n", t.Loaded, t.Added, len(t.Skipped))
	for _, s := range t.Skipped {
		fmt.Fprintf(w, "    skipped %s: %s\n", oneLine(s.ID), oneLine(s.Reason))
	}
	for _, p := range t.Problems {
		fmt.Fprintf(w, "    %s\n", oneLine(p))
	}
}

// bundleTrouble says what is in use instead of the bundle the index lists.
func bundleTrouble(b model.BundleInfo) string {
	if b.Status == model.BundleLastGood {
		return fmt.Sprintf("the copy from %s stays in use, the newer file was refused: %s", b.FeedTime.UTC().Format(time.RFC3339), b.Reason)
	}
	return "there is no usable copy: " + b.Reason
}

func (a *app) contentStatus(args []string) (int, error) {
	fs := newFlags("content status")
	state := fs.String("state", "", "")
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	if *state == "" {
		return 0, usagef("--state is required")
	}
	st, err := content.Status(*state)
	if err != nil {
		return 0, err
	}
	return model.ExitOK, writeJSON(a.stdout, st)
}

func writeJSON(w io.Writer, v any) error { return report.EncodeJSON(w, v) }
