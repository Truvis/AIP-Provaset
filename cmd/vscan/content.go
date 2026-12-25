package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"vscan/internal/content"
	"vscan/internal/eval"
	"vscan/internal/model"
	"vscan/internal/scan"
)

const contentUsage = `usage: vscan content pull --source <url-or-path> --trust <dir> --state <dir> [--max-content-age <duration>]
       vscan content status --state <dir>

pull fetches index.json and its signature, verifies them against the public
keys in the trust directory, checks every detection and makes the new set the
active one. When anything about the index cannot be trusted it exits 3, and
the set that was active stays active. A detection that fails a check is
skipped and listed.

  --source <url-or-path>       https:// base URL, file:// URL or directory that holds index.json
  --trust <dir>                directory of trusted public keys, one JSON file per key
  --state <dir>                where the active set and the rollback floor are kept
  --max-content-age <duration> refuse content that is past its expiry and was generated longer ago than this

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
	set, err := content.Pull(ctx, pullOptions(*source, *trust, *state, time.Duration(maxAge), a.now))
	if err != nil {
		return 0, err
	}
	describeSet(a.stdout, set)
	if set.Stale {
		a.warnf("the content expired on %s. Scans run in strict mode until newer content is pulled.", set.Index.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return model.ExitOK, nil
}

func pullOptions(source, trust, state string, maxAge time.Duration, now func() time.Time) content.PullOptions {
	return content.PullOptions{
		Source: source, TrustDir: trust, StateDir: state,
		Validate: scan.Validate, SelfTest: eval.RunTests,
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

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
