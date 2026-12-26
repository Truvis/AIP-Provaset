// Package probe runs declarative, unauthenticated HTTP fingerprint probes
// (docs/SPEC.md section 6) and holds their safe-check lint.
//
// A probe sends one GET, HEAD or OPTIONS request with no body, reads one
// response header, matches it against an anchored RE2 expression and
// optionally compares a captured version with an affected range. A match
// yields a finding with verdict potential and confidence remote_banner. A
// probe can add a finding or raise one. It can never clear or lower one.
//
// Safety rules. Lint checks the ones that content controls and Run refuses a
// detection that fails Lint before it sends anything. Run enforces the rest
// itself:
//
//   - methods GET, HEAD and OPTIONS only, no request body, no content
//     supplied request headers;
//   - at most 3 probes per detection, sent one after the other;
//   - one request at a time per target host across all concurrent Run calls
//     in this process;
//   - a fixed User-Agent that names the scanner;
//   - a timeout on every probe, redirects included;
//   - redirects are followed only to the same scheme, host and port, and at
//     most 3 per probe. A redirect that is not followed is not an error: the
//     redirect response came from the target and is fingerprinted itself;
//   - response headers are capped at MaxHeaderBytes by the built-in client,
//     at most MaxBodyBytes of the body are read and discarded, and only the
//     first MaxMatchLen bytes of a header value reach the regex;
//   - TLS certificates are verified unless Options.InsecureTLS is set, which
//     is a lab option and is recorded on every finding it produced.
//
// Nothing here sends a payload, authenticates or tries to evade anything.
//
// Response text is hostile input. It is matched, cut to MaxEvidenceLen and
// stripped of non-printable characters before it reaches a finding.
//
// probe imports model and nothing else from provaset. The version comparator is
// injected.
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"provaset/internal/model"
)

// Limits from SPEC section 6.
const (
	MaxProbesPerDetection = 3
	MaxPathLen            = 200
	MaxQueryLen           = 100
)

// Limits the SPEC leaves to the engine.
const (
	// MaxRegexLen is the longest match expression in characters. The
	// detection schema has the same limit.
	MaxRegexLen = 500
	// MaxRegexProg is the largest compiled match program in instructions.
	// It bounds the work one match can cost whatever the expression says.
	MaxRegexProg = 1000
	// MaxRedirects is the number of same-origin redirects followed per probe.
	MaxRedirects = 3
	// MaxHeaderBytes caps the response header block read by the built-in
	// client.
	MaxHeaderBytes = 64 << 10
	// MaxBodyBytes caps how much of a response body is read. The body is
	// discarded: version 0.1 matches headers only.
	MaxBodyBytes = 64 << 10
	// MaxMatchLen is how many bytes of one header value are handed to the
	// regex.
	MaxMatchLen = 1024
	// MaxEvidenceLen is how many characters of a matched header value are
	// kept as evidence.
	MaxEvidenceLen = 200
	// MaxVersionLen is the longest captured version that is compared.
	MaxVersionLen = 128
	// DefaultTimeout bounds one probe when Options.Timeout is zero.
	DefaultTimeout = 10 * time.Second
)

// Errors returned by Run, wrapped. Test with errors.Is.
var (
	// ErrUnsafe: the detection's probes fail Lint. Nothing was sent.
	ErrUnsafe = errors.New("probes fail the safe-check lint")
	// ErrTarget: the base URL is not "http://host[:port]" or
	// "https://host[:port]". Nothing was sent.
	ErrTarget = errors.New("invalid probe target")
	// ErrOptions: the options cannot be used. Nothing was sent.
	ErrOptions = errors.New("invalid probe options")
	// ErrUnreachable: the target did not give a usable answer to a probe:
	// connection refused, timeout, TLS failure or a malformed response. The
	// cause is wrapped too. A caller can stop probing that target.
	ErrUnreachable = errors.New("target did not answer the probe")
	// ErrInconclusive: a header matched but the captured version could not
	// be compared with the affected range, so the probe could not decide.
	ErrInconclusive = errors.New("probe matched but the version could not be compared")
)

// Issue is a lint finding.
type Issue = model.Issue

// Options configures Run.
type Options struct {
	// Compare compares a fingerprinted version with the affected range.
	// Required when a probe has an "affected" block. Pass vercmp.Compare.
	Compare model.CompareFunc
	// HTTPClient sends the requests. Nil means a built-in client that
	// connects directly (no proxy from the environment), verifies TLS,
	// keeps no connections alive and caps the response headers. A client
	// passed here is copied and the redirect rule of this package is put in
	// front of its own CheckRedirect.
	HTTPClient *http.Client
	// Timeout bounds one probe, redirects included. Zero means 10 seconds.
	Timeout time.Duration
	// UserAgent identifies the scanner. Empty means "provaset/<engine version>".
	UserAgent string
	// InsecureTLS turns TLS certificate verification off in the built-in
	// client. It exists for labs with self-signed certificates. Every
	// finding it produced says so in its notes. It cannot be combined with
	// HTTPClient: configure that client's transport instead.
	InsecureTLS bool
	// Warn receives one line when InsecureTLS is in effect. Nil is silent.
	Warn io.Writer
	// Trace takes the log: each request with the names of the headers that came
	// back, and what each probe made of them. The value of a header is never in it.
	Trace *model.Tracer
}

// Run sends the probes of one detection to baseURL ("http://host[:port]" or
// "https://host[:port]") and returns the result: no finding, or exactly one
// finding with verdict potential that carries the evidence of every probe
// that matched (the header name, the matched value cut to MaxEvidenceLen,
// the status, the URL and the captured version).
//
// A probe whose "affected" range does not contain the fingerprinted version
// yields nothing. It does not yield not_affected: a banner cannot clear
// anything. Ask tells that case apart from a header that is missing or cannot
// be read. A detection without probes yields an empty result.
//
// Run refuses a detection whose probes fail Lint and returns an error that
// wraps ErrUnsafe without sending anything. An error is also returned when
// the target does not answer (ErrUnreachable, and the later probes of the
// detection are not sent) and when a header matched but its version could
// not be compared (ErrInconclusive). The finding from probes that completed
// is still returned next to the error, so check both results.
func Run(ctx context.Context, baseURL string, det *model.Detection, opts Options) ([]model.Finding, error) {
	a, err := Ask(ctx, baseURL, det, opts)
	return a.Findings, err
}

// Answer is what the probes of one detection learned about a target. No
// finding can mean two things that Run does not tell apart: the target
// announces a version outside the affected range, or it announces nothing
// that can be read. Whoever follows a finding over time must know which one
// it is, because a server that hides its banner has not been fixed.
type Answer struct {
	// Findings is the result of Run.
	Findings []model.Finding
	// Outside is set when every probe of the detection read a version and all
	// of these versions are outside the affected range. It is nil when a
	// probe matched, failed, found no header, or found one it could not read.
	Outside *Reading
}

// Decided reports whether the detection got an answer: a finding, or a version
// that is not affected. An empty answer without an error is none.
func (a Answer) Decided() bool { return len(a.Findings) > 0 || a.Outside != nil }

// Reading is a version that a target announces.
type Reading struct {
	// Version is the one the first probe captured, made printable.
	Version string
	// Evidence has the same paths as the evidence of a finding.
	Evidence []model.FactValue
}

// Ask is Run with the reason for an empty result.
func Ask(ctx context.Context, baseURL string, det *model.Detection, opts Options) (Answer, error) {
	if det == nil {
		return Answer{}, fmt.Errorf("%w: nil detection", ErrOptions)
	}
	if len(det.Probes) == 0 {
		return Answer{Findings: []model.Finding{}}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if issues := Lint(det); model.HasErrors(issues) {
		return Answer{}, fmt.Errorf("%s: %w: %s", det.ID, ErrUnsafe, summarize(issues))
	}
	plans, err := compile(det.Probes)
	if err != nil {
		return Answer{}, fmt.Errorf("%s: %w: %v", det.ID, ErrUnsafe, err)
	}
	for _, pl := range plans {
		if pl.probe.Affected != nil && opts.Compare == nil {
			return Answer{}, fmt.Errorf("%s: %w: probe %s has an affected range and no comparator was given",
				det.ID, ErrOptions, pl.probe.ID)
		}
	}
	base, err := parseBase(baseURL)
	if err != nil {
		return Answer{}, fmt.Errorf("%w", err)
	}
	r, err := newRunner(base, opts)
	if err != nil {
		return Answer{}, fmt.Errorf("%w", err)
	}
	defer r.close()

	release, err := acquire(ctx, strings.ToLower(base.Hostname()))
	if err != nil {
		return Answer{}, fmt.Errorf("%s: waiting for %s: %w", det.ID, base.Host, err)
	}
	defer release()

	var (
		hits    []hit
		outside []hit
		errs    []error
	)
	for _, pl := range plans {
		resp, err := r.send(ctx, pl)
		if err != nil {
			// The target did not answer. Sending the remaining probes would
			// only repeat the failure against a host that may be struggling.
			errs = append(errs, fmt.Errorf("probe %s: %w", pl.probe.ID, err))
			break
		}
		h, out, err := r.match(pl, resp)
		r.traceProbe(det.ID, pl, resp, h, out, err)
		if err != nil {
			errs = append(errs, fmt.Errorf("probe %s: %w", pl.probe.ID, err))
			continue
		}
		if h != nil {
			hits = append(hits, *h)
		}
		if out != nil {
			outside = append(outside, *out)
		}
	}

	a := Answer{Findings: []model.Finding{}}
	if len(hits) > 0 {
		a.Findings = append(a.Findings, r.finding(det, hits))
	}
	if len(outside) == len(plans) {
		a.Outside = &Reading{Version: outside[0].version}
		for _, h := range outside {
			a.Outside.Evidence = append(a.Outside.Evidence, h.evidence()...)
		}
	}
	if len(errs) > 0 {
		return a, fmt.Errorf("%s on %s: %w", det.ID, base.Host, errors.Join(errs...))
	}
	return a, nil
}

// summarize renders the first lint errors for an error message.
func summarize(issues []Issue) string {
	const show = 3
	var parts []string
	n := 0
	for _, i := range issues {
		if i.Severity != model.SeverityError {
			continue
		}
		n++
		if len(parts) < show {
			parts = append(parts, i.Path+": "+i.Message)
		}
	}
	s := strings.Join(parts, "; ")
	if n > show {
		s += fmt.Sprintf("; and %d more", n-show)
	}
	return s
}
