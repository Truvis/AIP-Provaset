package apicheck_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"vscan/internal/collect"
	"vscan/internal/content"
	"vscan/internal/eval"
	"vscan/internal/model"
	"vscan/internal/probe"
	"vscan/internal/report"
	"vscan/internal/vercmp"
	"vscan/schema"
)

// Each assignment pins one signature from docs/API.md. A mismatch is a
// compile error.
var (
	// vercmp
	_ func(scheme, a, b string) (int, error) = vercmp.Compare
	_ model.CompareFunc                      = vercmp.Compare
	_ func() []string                        = vercmp.Schemes

	// eval
	_ func(*model.Detection, *model.Facts, eval.Options) (*model.Finding, error) = eval.Evaluate
	_ func([]byte) (*model.Detection, []model.Issue)                             = eval.Lint
	_ func(*model.Detection) []model.TestResult                                  = eval.RunTests
	_                                                                            = eval.Options{Strict: true, ContentExpired: true, Compare: vercmp.Compare}

	// collect
	_ func(string, collect.OpenOptions) (collect.Transport, error)                                      = collect.Open
	_ func(context.Context, collect.Transport, []model.FactRequest) (*model.Facts, error)               = collect.Collect
	_ func(model.FactRequest) error                                                                     = collect.ValidateRequest
	_                                                                                                   = collect.OpenOptions{SSHKeyFile: "", SSHKnownHostsFile: "", SSHInsecureHostKey: false, ConnectTimeout: time.Second, DockerPath: "", Warn: io.Discard}
	_ func(collect.Transport, context.Context, []string, time.Duration) (*collect.CommandResult, error) = collect.Transport.Run
	_ func(collect.Transport, context.Context, string, int64) ([]byte, error)                           = collect.Transport.ReadFile
	_ func(collect.Transport, context.Context, string) (collect.FileInfo, error)                        = collect.Transport.Stat
	_ func(collect.Transport, context.Context, string) ([]collect.DirEntry, error)                      = collect.Transport.ReadDir
	_ func(collect.Transport, context.Context, string) (string, error)                                  = collect.Transport.ReadLink
	_ func(collect.Transport) bool                                                                      = collect.Transport.Live
	_ func(collect.Transport) string                                                                    = collect.Transport.Kind
	_ func(collect.Transport) string                                                                    = collect.Transport.ID
	_ func(collect.Transport) error                                                                     = collect.Transport.Close

	// content
	_ func(context.Context, content.PullOptions) (*content.Set, error)             = content.Pull
	_ func(string) (*content.Set, error)                                           = content.LoadActive
	_ func(string, bool) (*content.Set, error)                                     = content.LoadDir
	_ func(string) (*content.State, error)                                         = content.Status
	_ func(string) ([]model.PublicKey, error)                                      = content.LoadTrust
	_ func([]byte, model.PrivateKey) (model.Signature, error)                      = content.SignIndex
	_ func(indexBytes, sigBytes []byte, trusted []model.PublicKey) (string, error) = content.VerifyIndex
	_ func(*content.Set, time.Time) model.ContentInfo                              = (*content.Set).Info
	_ func(*content.Set, content.Validator) error                                  = (*content.Set).Revalidate

	// The injected functions fit without an adapter.
	_ content.Validator  = eval.Lint
	_ content.SelfTester = eval.RunTests
	_                    = content.PullOptions{Validate: eval.Lint, SelfTest: eval.RunTests, Now: time.Now}

	// probe
	_ func(context.Context, string, *model.Detection, probe.Options) ([]model.Finding, error) = probe.Run
	_ func(*model.Detection) []model.Issue                                                    = probe.Lint
	_                                                                                         = probe.Options{Compare: vercmp.Compare}

	// report
	_ func(io.Writer, *model.Report) error = report.WriteJSON
	_ func(io.Writer, *model.Report) error = report.WriteTable
	_ func(*model.Report) int              = report.ExitCode

	// schema
	_ func(ref string, doc []byte) error = schema.Validate
	_ func() map[string][]byte           = schema.All
)

// The validator the scanner injects into content is eval.Lint plus the probe
// safe-check. This is the composition docs/API.md describes. It must type
// check as a content.Validator.
func composedValidator(raw []byte) (*model.Detection, []model.Issue) {
	det, issues := eval.Lint(raw)
	if det != nil {
		issues = append(issues, probe.Lint(det)...)
	}
	return det, issues
}

var _ content.Validator = composedValidator

// These hold for a stub and for the finished package alike: a failure is
// never silent and never looks like a clean result.
func TestFailureIsNeverSilent(t *testing.T) {
	notImpl := func(err error) bool { return errors.Is(err, model.ErrNotImplemented) }

	if _, err := vercmp.Compare(model.SchemeDeb, "1.0-1", "1.0-2"); err != nil && !notImpl(err) {
		t.Errorf("vercmp.Compare: unexpected error for two plain versions: %v", err)
	}
	if _, err := vercmp.Compare("no-such-scheme", "1", "2"); !errors.Is(err, vercmp.ErrUnknownScheme) {
		t.Errorf("vercmp.Compare with an unknown scheme: got %v, want ErrUnknownScheme", err)
	}

	// Lint on something that is not a detection must report an error, stub or not.
	if det, issues := eval.Lint([]byte(`{"not":"a detection"}`)); !model.HasErrors(issues) {
		t.Errorf("eval.Lint accepted a non-detection (det=%v)", det)
	}
	if _, issues := composedValidator([]byte(`not json`)); !model.HasErrors(issues) {
		t.Error("the composed validator accepted bytes that are not JSON")
	}

	// A report with an exposed finding must never exit 0.
	exposed := &model.Report{Targets: []model.TargetReport{{
		Target: "local:", Transport: model.TransportLocal,
		Findings: []model.Finding{{ID: "CVE-2024-0001", Verdict: model.VerdictExposed}},
	}}}
	if code := report.ExitCode(exposed); code == model.ExitOK {
		t.Error("report.ExitCode returned 0 for a report with an exposed finding")
	}

	// Nothing is opened, loaded or verified without an error when it cannot be.
	if _, err := collect.Open("gopher://example", collect.OpenOptions{}); err == nil {
		t.Error("collect.Open accepted an unsupported target")
	}
	if _, err := content.LoadActive(t.TempDir()); err == nil {
		t.Error("content.LoadActive returned no error for an empty state directory")
	}
	if _, err := content.LoadDir(t.TempDir(), false); err == nil {
		t.Error("content.LoadDir returned no error for an empty directory without allowUnsigned")
	}
	if _, err := content.VerifyIndex([]byte(`{}`), nil, nil); err == nil {
		t.Error("content.VerifyIndex accepted an index with no signature and no keys")
	}
}
