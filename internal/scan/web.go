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
func (s *scanner) web(ctx context.Context, tr *model.TargetReport) {
	opts := probe.Options{Compare: vercmp.Compare, InsecureTLS: s.opts.ProbeInsecureTLS}
	silent, answered := 0, false
	var silence error
	for _, det := range s.dets {
		if len(det.Probes) == 0 {
			tr.DetectionsWithoutProbe++
			continue
		}
		if silent >= maxSilent || !answered && silent > 0 {
			tr.DetectionsFailed = append(tr.DetectionsFailed, failed(det, "not run: the target stopped answering"))
			continue
		}
		findings, err := s.probe(ctx, tr.Target, det, opts)
		// Findings of probes that completed come back next to an error.
		for _, f := range findings {
			s.data.Mark(&f)
			tr.Counts.Add(f.Verdict)
			if f.Verdict.Listed() {
				tr.Findings = append(tr.Findings, f)
			}
			answered = true
		}
		switch {
		case err == nil:
			answered, silent = true, 0
			tr.DetectionsEvaluated++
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
	switch {
	case tr.DetectionsWithoutProbe == len(s.dets):
		tr.Error = fmt.Sprintf("nothing was checked: none of the %d loaded detections has a probe for http and https targets", len(s.dets))
	case !answered && silence != nil:
		tr.Error = silence.Error()
		tr.DetectionsFailed = nil
	}
}

// probe calls probe.Run and turns a panic into an error.
func (s *scanner) probe(ctx context.Context, target string, det *model.Detection, opts probe.Options) (f []model.Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			f, err = nil, fmt.Errorf("the probe panicked: %v", r)
		}
	}()
	return s.opts.runProbes(ctx, target, det, opts)
}
