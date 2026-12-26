package apicheck_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/kernels"
	"provaset/internal/makers"
	"provaset/internal/model"
	"provaset/internal/origin"
	"provaset/internal/probe"
	"provaset/internal/report"
	"provaset/internal/rows"
	"provaset/internal/scan"
	"provaset/internal/scheme"
	"provaset/internal/vercmp"
	"provaset/internal/windows"
	"provaset/schema"
)

// Each assignment pins one signature from docs/API.md. A mismatch is a
// compile error.
var (
	// vercmp
	_ func(scheme, a, b string) (int, error) = vercmp.Compare
	_ model.CompareFunc                      = vercmp.Compare
	_ func() []string                        = vercmp.Schemes

	// eval
	_ func(*model.Detection, *model.Facts, eval.Options) (*model.Finding, error)                  = eval.Evaluate
	_ func(context.Context, *model.Detection, *model.Facts, eval.Options) (*model.Finding, error) = eval.EvaluateContext
	_ func([]byte) (*model.Detection, []model.Issue)                                              = eval.Lint
	_ func(*model.Detection) []model.TestResult                                                   = eval.RunTests
	_ func(*model.Detection, *model.Facts, eval.Options) []model.FactRequest                      = eval.Need
	_ func(*model.Detection, *model.Facts, eval.Options) map[string]bool                          = eval.Decides
	_ func(*model.Detection, *model.Facts, eval.Options) []eval.Orphan                            = eval.Orphans
	_                                                                                             = eval.Options{Strict: true, ContentExpired: true, Compare: vercmp.Compare, Feeds: (*rows.Data)(nil)}

	// origin
	_ func(origin.World, origin.Package, string, origin.Claim, []origin.Claim) origin.Answer = origin.World.Judge
	_ func(origin.World, origin.Package, string, origin.Release) origin.Origin               = origin.World.Origin
	_ func(origin.World, origin.Package, origin.Claim, origin.Origin) bool                   = origin.World.Holds
	_ func(model.Ecosystem, string, model.PkgFact) origin.Package                            = origin.Of
	_ func(model.PkgFact) string                                                             = origin.Upstream
	_ func(string) string                                                                    = origin.WithoutBackport
	_ func(a, b string) bool                                                                 = origin.Later
	_ func(string) bool                                                                      = origin.Developing
	_ func(distro, release string) string                                                    = origin.Title

	// collect
	_ func(string, collect.OpenOptions) (collect.Transport, error)                                      = collect.Open
	_ func(context.Context, collect.Transport, []model.FactRequest) (*model.Facts, error)               = collect.Collect
	_ func(context.Context, collect.Transport, *model.Facts, []model.FactRequest) error                 = collect.Extend
	_ func(string) error                                                                                = collect.CheckTarget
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
	_ func(context.Context, content.PullOptions, *content.Set) (*content.Catalogue, error) = content.PullCatalogue
	_ func(string, string, *content.Set) (*content.Catalogue, error)                       = content.LoadCatalogue
	_ func(*rows.Data, *rows.HostResult, rows.Question) rows.Answer                        = (*rows.Data).Answer
	_ func(*rows.Data, *model.OSFact) (*windows.File, *rows.Loaded)                        = (*rows.Data).Windows
	_ func(*rows.Data, string) *rows.Maker                                                 = (*rows.Data).System
	_ func(*rows.Data, model.PartKind, string) []*rows.Maker                               = (*rows.Data).About
	_ func(*rows.Data, model.PartKind) bool                                                = (*rows.Data).HasParts
	_ func(*rows.Data, model.RetiredKind, string, time.Time) (model.Retired, bool)         = (*rows.Data).Retired
	_ func([]byte) (*makers.File, error)                                                   = makers.Parse
	_ func(*makers.File, string, makers.Question) ([]makers.Said, bool, error)             = (*makers.File).Judge
	_ func(string) (*scheme.Scheme, bool)                                                  = scheme.Get
	_ func(scheme.Key, scheme.Key) (int, bool)                                             = scheme.Compare
	_ func(*rows.Data) *rows.Listing                                                       = (*rows.Data).Listing
	_ func(*rows.Data, string) []rows.Statement                                            = (*rows.Data).Statements
	_ func(context.Context, content.PullOptions) (*content.Set, error)                     = content.Pull
	_ func(string) (*content.Set, error)                                                   = content.LoadActive
	_ func(string, bool) (*content.Set, error)                                             = content.LoadDir
	_ func(string, string) (*content.Set, error)                                           = content.LoadDirTrusted
	_ func(string) error                                                                   = content.CheckSource
	_ func(string) (*content.State, error)                                                 = content.Status
	_ func(string) ([]model.PublicKey, error)                                              = content.LoadTrust
	_ func([]byte, model.PrivateKey) (model.Signature, error)                              = content.SignIndex
	_ func(indexBytes, sigBytes []byte, trusted []model.PublicKey) (string, error)         = content.VerifyIndex
	_ func(*content.Set, time.Time) model.ContentInfo                                      = (*content.Set).Info
	_ func(*content.Set, content.Validator) error                                          = (*content.Set).Revalidate
	_ func(*content.Set, time.Time, time.Duration) error                                   = (*content.Set).CheckAge
	_ func(*content.Set) bool                                                              = (*content.Set).Empty

	// The injected functions fit without an adapter.
	_ content.Validator  = eval.Lint
	_ content.SelfTester = eval.RunTests
	_                    = content.PullOptions{Validate: eval.Lint, SelfTest: eval.RunTests, Now: time.Now}

	// probe
	_ func(context.Context, string, *model.Detection, probe.Options) ([]model.Finding, error) = probe.Run
	_ func(*model.Detection) []model.Issue                                                    = probe.Lint
	_ func(string) error                                                                      = probe.CheckTarget
	_                                                                                         = probe.Options{Compare: vercmp.Compare, InsecureTLS: true, Warn: io.Discard}

	// report
	_ func(io.Writer, *model.Report) error = report.WriteJSON
	_ func(io.Writer, *model.Report) error = report.WriteTable
	_ func(*model.Report) int              = report.ExitCode

	_ func(io.Writer, *model.Report, report.TableOptions) error = report.WriteTableWith
	_ func([]model.Finding) []*report.Update                    = report.Updates
	_ func(*report.Update, *model.Finding) string               = (*report.Update).Fixed

	// internal/rows and internal/kernels
	_ func([]byte, int64) ([]byte, error)                                        = rows.Unpack
	_ func(model.Bundle, []byte) (*rows.File, error)                             = rows.Parse
	_ func([]rows.Loaded, *model.Index) *rows.Data                               = rows.New
	_ func(*rows.Data) []model.BundleInfo                                        = (*rows.Data).Bundles
	_ func(*rows.Data) bool                                                      = (*rows.Data).HasRows
	_ func(*rows.Data, *model.OSFact) bool                                       = (*rows.Data).Covers
	_ func(*rows.Data, *model.OSFact) bool                                       = (*rows.Data).Complete
	_ func(*rows.Data, string) (rows.KEV, bool)                                  = (*rows.Data).KEV
	_ func(*rows.Data, *model.Finding, string)                                   = (*rows.Data).Mark
	_ func(*rows.Data, string, string) []origin.Release                          = (*rows.Data).Known
	_ func(*rows.Data, string, string, origin.Package, string) []origin.Claim    = (*rows.Data).Claims
	_ func(*rows.Data, *model.OSFact) (model.PlatformSupport, bool)              = (*rows.Data).Support
	_ func(model.PlatformSupport, time.Time) bool                                = rows.Ended
	_ func(*rows.Data, *model.Facts, time.Time) *model.Finding                   = (*rows.Data).PlatformFinding
	_ func(*rows.Data, *model.Facts) *rows.HostResult                            = (*rows.Data).Host
	_ func(*rows.Data, *rows.HostResult, string, map[string]bool) *model.Finding = (*rows.Data).Finding
	_ func(*rows.HostResult) []string                                            = (*rows.HostResult).IDs
	_ func(*rows.HostResult) []string                                            = (*rows.HostResult).Clean
	_ func(*rows.HostResult, string, map[string]bool) rows.State                 = (*rows.HostResult).State
	_ func(*rows.HostResult, string, string) bool                                = (*rows.HostResult).Answers
	_ func(*rows.HostResult, string) bool                                        = (*rows.HostResult).WithoutRow
	_ func(*rows.HostResult) (int, int, int, int)                                = (*rows.HostResult).Counts
	_ func(string) (rows.ID, bool)                                               = rows.ParseCVE
	_ func(string, string) (string, string)                                      = kernels.Alias
	_ func(model.Ecosystem, string) bool                                         = kernels.IsSource
	_ func(model.Ecosystem, string) bool                                         = kernels.IsImage
	_ func(map[string]model.PkgFact) bool                                        = kernels.Installed
	_ func(model.Ecosystem, string) bool                                         = kernels.IsModules
	_ func(*model.Facts) kernels.Current                                         = kernels.Which
	_ func(*model.Facts) string                                                  = kernels.Caveat
	_ func(kernels.Current) string                                               = kernels.ForeignNote
	_ func(kernels.Current) string                                               = kernels.BuildNote
	_ func(*model.Facts, string, int) string                                     = kernels.Note
	_ func(string) string                                                        = kernels.Waiting
	_ func(*model.Facts) (kernels.Build, bool)                                   = kernels.Running
	_ func(*model.Facts) *model.KernelImage                                      = kernels.Next
	_ func(*model.Facts) (*model.Facts, *model.KernelImage)                      = kernels.AfterRestart
	_ func(string, string) (string, bool)                                        = kernels.Rebuilt
	_ func(string, map[string]string) []string                                   = kernels.ToUpgrade
	_ func(string) bool                                                          = kernels.Brings
	_ func(string) bool                                                          = kernels.Named
	_ func(string, string, string, string, []string) string                      = kernels.Missing

	// scan
	_ func(context.Context, *content.Set, []string, scan.Options) (*model.Report, error)    = scan.Run
	_ func(context.Context, string, []*model.Detection, scan.Options) (*model.Facts, error) = scan.Facts
	_ func(string) error                                                                    = scan.CheckTarget
	_ content.Validator                                                                     = scan.Validate
	_                                                                                       = scan.Options{Strict: true, Concurrency: 1, TargetTimeout: time.Second, ProbeInsecureTLS: true, Warn: io.Discard, Now: time.Now}

	// schema
	_ func(ref string, doc []byte) error = schema.Validate
	_ func() map[string][]byte           = schema.All
)

// A failure is never silent and never looks like a clean result.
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
	if _, issues := scan.Validate([]byte(`not json`)); !model.HasErrors(issues) {
		t.Error("scan.Validate accepted bytes that are not JSON")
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
