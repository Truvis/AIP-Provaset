package scan

import (
	"context"
	"fmt"
	"strings"

	"provaset/internal/model"
	"provaset/internal/safetest"
	"provaset/internal/vercmp"
)

func isOutside(target string) bool { return strings.HasPrefix(target, safetest.Prefix) }

// Reasons why a detection has no result on a service that was asked from outside.
const (
	reasonNoSafeTest   = "no harmless test for this service"
	reasonOtherService = "its harmless test is for another service"
)

// outside asks one service the harmless questions of every detection that has some for
// it. What a test did not see is in the report and closes nothing.
//
// A device on which the function is switched off makes the target a failed one: nothing
// was learned about it, and the reason names the rule.
func (s *scanner) outside(ctx context.Context, tr *model.TargetReport, found *answers) {
	where, err := safetest.ParseTarget(tr.Target)
	if err != nil {
		tr.Error = err.Error()
		return
	}
	session, err := safetest.Open(ctx, where, safetest.Options{Rules: s.opts.Rules, Compare: vercmp.Compare, Dial: s.opts.DialOutside})
	if err != nil {
		tr.Error = err.Error()
		return
	}
	if allowed := session.Allowed(); !allowed.Allowed {
		tr.Error = "harmless tests were not run: " + allowed.Reason
		return
	}
	s.step(tr.Target, StepCheck)
	tr.SafeTests = []model.SafeTestResult{}
	heard := false
	for _, det := range s.dets {
		switch {
		case det.SafeTest == nil:
			tr.DetectionsWithoutProbe++
			found.missing(det, reasonNoSafeTest)
			continue
		case !session.Understands(det.SafeTest):
			tr.DetectionsWithoutProbe++
			found.missing(det, reasonOtherService)
			continue
		}
		result, finding, err := session.Test(ctx, det)
		if err != nil {
			tr.DetectionsFailed = append(tr.DetectionsFailed, failed(det, err.Error()))
			found.missing(det, err.Error())
			continue
		}
		tr.SafeTests = append(tr.SafeTests, result)
		switch result.Outcome {
		case model.SafeNoAnswer, model.SafeNotAsked:
			tr.DetectionsFailed = append(tr.DetectionsFailed, failed(det, result.Reason))
		default:
			heard = true
			tr.DetectionsEvaluated++
		}
		if finding == nil {
			found.missing(det, "harmless test: "+result.Outcome+". "+result.Reason)
			continue
		}
		tr.Counts.Add(finding.Verdict)
		tr.Findings = append(tr.Findings, *finding)
		found.add(det, finding)
	}
	if session.Gone {
		s.warnf("%s: %v", tr.Target, safetest.ErrGone)
	}
	switch {
	case len(tr.SafeTests) == 0:
		tr.Error = fmt.Sprintf("nothing was checked: none of the %d loaded detections has a harmless test for the service %s", len(s.dets), where.Service)
	case !heard:
		tr.Error = "nothing was learned: " + tr.SafeTests[0].Reason
	}
}
