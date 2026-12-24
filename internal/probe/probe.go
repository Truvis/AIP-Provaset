// Package probe runs declarative, unauthenticated HTTP fingerprint probes
// (docs/SPEC.md section 6) and holds their safe-check lint.
//
// A probe sends one GET, HEAD or OPTIONS request with no body, reads one
// response header, matches it against an RE2 expression and optionally
// compares a captured version with an affected range. A match yields a
// finding with verdict potential and confidence remote_banner. A probe can
// add a finding or raise one. It can never clear or lower one.
//
// Safety rules the package enforces at run time as well as in Lint:
// methods GET, HEAD and OPTIONS only, no request body, at most 3 requests
// per detection, redirects are not followed to another host, the response
// body is not needed and is read with a small cap, and every request has a
// timeout. Nothing here sends a payload, authenticates or tries to evade
// anything.
//
// probe imports model and nothing else from vscan. The version comparator is
// injected.
package probe

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"vscan/internal/model"
)

// Limits from SPEC section 6.
const (
	MaxProbesPerDetection = 3
	MaxPathLen            = 200
	MaxQueryLen           = 100
)

// Issue is a lint finding.
type Issue = model.Issue

// Options configures Run.
type Options struct {
	// Compare compares a fingerprinted version with the affected range.
	// Required when a probe has an "affected" block. Pass vercmp.Compare.
	Compare model.CompareFunc
	// HTTPClient sends the requests. Nil means a client with Timeout that
	// does not follow redirects to another host.
	HTTPClient *http.Client
	// Timeout bounds each request. Zero means 10 seconds.
	Timeout time.Duration
	// UserAgent identifies the scanner. Empty means "vscan/<engine version>".
	UserAgent string
}

// Run sends the probes of one detection to baseURL ("http://host[:port]" or
// "https://host[:port]") and returns one finding per probe that matched.
//
// A probe whose "affected" range does not contain the fingerprinted version
// yields no finding. It does not yield not_affected: a banner cannot clear
// anything. A detection without probes yields an empty result.
//
// Run refuses a detection whose probes fail Lint and returns an error
// without sending anything. An error is also returned when the target
// cannot be reached. Findings from probes that completed are still returned.
func Run(ctx context.Context, baseURL string, det *model.Detection, opts Options) ([]model.Finding, error) {
	return nil, fmt.Errorf("probe.Run: %w", model.ErrNotImplemented)
}

// Lint applies the safe-check rules to a detection's probes: method GET,
// HEAD or OPTIONS, no request body, path at most 200 characters with no
// "..", no percent-encoded dots or slashes and no query longer than 100
// characters, at most 3 probes, a regex that compiles as RE2 with the
// version group it names, protocol "http" and result "potential". Every
// violation is an error with code model.IssueProbeUnsafe.
func Lint(det *model.Detection) []Issue {
	if det == nil || len(det.Probes) == 0 {
		return nil
	}
	return []Issue{{
		Severity: model.SeverityError,
		Code:     "not_implemented",
		Path:     "/probes",
		Message:  "probe.Lint: " + model.ErrNotImplemented.Error(),
	}}
}
