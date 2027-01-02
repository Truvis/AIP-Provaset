package scan

import (
	"context"
	"errors"
	"fmt"

	"provaset/internal/model"
	"provaset/internal/probe"
	"provaset/internal/vercmp"
)

// maxSilent is how many detections in a row may find that the target does
// not answer before the rest is not tried any more. One slow page is not a
// dead server, and a server that is struggling is not helped by more
// requests.
const maxSilent = 2

// web runs the probes of every detection that has any against an http or
// https target, one detection at a time.
//
// A probe can only add a finding with verdict potential, so detections
// without a probe say nothing about such a target. Their number is in the
// report. A target that never answered, and content without a single probe,
// make the target a failed one: nothing was learned about it.
//
// Many servers do not say which version they run. A detection that read no
// version has decided nothing. It stands among the failed ones with that
// reason, and the target gets an entry in Incomplete, so that nobody takes the
// empty list of findings for a clean server.
func (s *scanner) web(ctx context.Context, tr *model.TargetReport, found *answers, log *model.Tracer) {
	begin := clock(log)
	opts := probe.Options{Compare: vercmp.Compare, HTTPClient: s.opts.HTTPClient, InsecureTLS: s.opts.ProbeInsecureTLS, Trace: log}
	silent, answered, told := 0, false, false
	var silence error
	for _, det := range s.dets {
		if len(det.Probes) == 0 {
			tr.DetectionsWithoutProbe++
			found.missing(det, reasonNoProbe)
			continue
		}
		if silent >= maxSilent || !answered && silent > 0 {
			tr.DetectionsFailed = append(tr.DetectionsFailed, failed(det, reasonSilent))
			found.missing(det, reasonSilent)
			continue
		}
		if answered && !told {
			told = true
			s.step(tr.Target, StepCheck)
		}
		began := clock(log)
		answer, err := s.probe(ctx, tr.Target, det, opts)
		traceWeb(log, began, det.ID, answer, err)
		for i := range answer.Findings {
			for _, id := range det.CVEs() {
				s.data.Mark(&answer.Findings[i], id)
			}
		}
		found.probed(det, answer, err)
		// Findings of probes that completed come back next to an error.
		for _, f := range answer.Findings {
			tr.Counts.Add(f.Verdict)
			if f.Verdict.Listed() {
				tr.Findings = append(tr.Findings, f)
			}
			answered = true
		}
		switch {
		case err == nil && answer.Decided():
			answered, silent = true, 0
			tr.DetectionsEvaluated++
			continue
		case err == nil:
			answered, silent = true, 0
			tr.DetectionsFailed = append(tr.DetectionsFailed, failed(det, reasonNoVersion))
			continue
		case errors.Is(err, probe.ErrUnreachable), ctx.Err() != nil:
			silent++
			silence = err
		default:
			// The target answered and this detection could not decide.
			answered, silent = true, 0
		}
		tr.DetectionsFailed = append(tr.DetectionsFailed, failed(det, err.Error()))
	}
	traceChecks(log, begin, tr)
	switch {
	case tr.DetectionsWithoutProbe == len(s.dets):
		tr.Error = fmt.Sprintf("nothing was checked: none of the %d loaded detections has a probe for http and https targets", len(s.dets))
	case !answered && silence != nil:
		tr.Error = silence.Error()
		tr.DetectionsFailed = nil
	case len(tr.DetectionsFailed) > 0:
		tr.Incomplete = append(tr.Incomplete, fmt.Sprintf("%d of %d detection(s) with a probe got no version from the server that they could compare, so they decided nothing",
			len(tr.DetectionsFailed), len(tr.DetectionsFailed)+tr.DetectionsEvaluated))
	}
	if tr.Error == "" && len(s.tests) > 0 { // without tests no name is looked up
		s.tries(ctx, tr, *found, s.webPlace(ctx, tr.Target))
	}
}

// ReasonNoProbe is Result.Reason of a detection that does not look at web
// addresses at all.
const ReasonNoProbe = "no probe for a web address"

// Reasons why a detection has no result on a web target.
const (
	reasonNoProbe   = ReasonNoProbe
	reasonNoVersion = "the server shows no version"
	reasonSilent    = "not run: the target stopped answering"
)

// probed records what the probes of one detection said. A finding counts also
// next to an error: the probe that found it had completed.
func (r *answers) probed(det *model.Detection, a probe.Answer, err error) {
	switch {
	case len(a.Findings) > 0:
		r.add(det, &a.Findings[0]) // there is never more than one
	case err != nil:
		r.missing(det, err.Error())
	case a.Outside != nil:
		f := &model.Finding{
			ID: det.ID, Title: det.Title, Verdict: model.VerdictNotAffected, Basis: model.BasisRemoteBanner,
			Confidence: model.ConfidenceRemoteBanner, Severity: det.Severity, Priority: det.Severity.Label,
			Tier: det.Validation.Tier, KEV: det.KEV, Reviewed: det.Provenance.Reviewed(),
			InstalledVersion: a.Outside.Version, Evidence: a.Outside.Evidence,
			References: append([]model.Reference(nil), det.References...),
		}
		f.Normalize()
		r.add(det, f)
	default:
		r.missing(det, reasonNoVersion)
	}
}

// probe calls probe.Ask and turns a panic into an error.
func (s *scanner) probe(ctx context.Context, target string, det *model.Detection, opts probe.Options) (a probe.Answer, err error) {
	defer func() {
		if r := recover(); r != nil {
			a, err = probe.Answer{}, fmt.Errorf("the probe panicked: %v", r)
		}
	}()
	if s.opts.runProbes != nil {
		return s.opts.runProbes(ctx, target, det, opts)
	}
	return probe.Ask(ctx, target, det, opts)
}
