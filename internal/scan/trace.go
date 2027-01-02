package scan

import (
	"errors"
	"time"

	"provaset/internal/collect"
	"provaset/internal/model"
	"provaset/internal/probe"
)

// What the orchestration adds to the log of a target: which detections wanted a
// fact, those that failed, and the numbers of the version data. Nothing here is
// done for a target without a tracer.

// askers are the detections that want a fact, by its name in a log.
type askers map[string][]string

func (a askers) add(log *model.Tracer, r model.FactRequest, det string) {
	if log == nil {
		return
	}
	name := collect.FactName(r)
	if n := len(a[name]); n == 0 || a[name][n-1] != det {
		a[name] = append(a[name], det)
	}
}

// clock is the time for a tracer, and nothing without one.
func clock(log *model.Tracer) (t time.Time) {
	if log != nil {
		t = time.Now()
	}
	return t
}

// notRun is the line of a detection that has no answer because it failed.
func notRun(id string, err error) model.TraceEvent {
	e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: id, Result: model.TraceFailed, Why: model.CauseOf(err.Error()), Msg: err.Error()}
	if e.Why == model.WhyOther {
		e.Why = model.WhyInternal
	}
	return e
}

func traceResults(log *model.Tracer, begin time.Time, tr *model.TargetReport, r *results) {
	if log == nil {
		return
	}
	if r.rows == nil || r.data == nil {
		traceChecks(log, begin, tr)
		return
	}
	r.rows.Trace(log)
	traceNumbers(log, begin, tr, r.rows.Comparisons())
}

// traceNumbers writes how many detections had an answer, and what the version data said
// in numbers.
func traceNumbers(log *model.Tracer, begin time.Time, tr *model.TargetReport, compared int) {
	if log == nil {
		return
	}
	traceChecks(log, begin, tr)
	if tr.RowData == nil {
		return
	}
	e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceRows, Result: model.TraceOK, Packages: tr.RowData.Packages, Compared: compared,
		Affected: tr.RowData.CVEsAffected, Undetermined: tr.RowData.CVEsUndetermined, NotAffected: tr.RowData.CVEsNotAffected, NoRow: tr.RowData.CVEsWithoutRow}
	for _, n := range tr.RowData.NotChecked {
		e.NotCompared = append(e.NotCompared, n.Package)
	}
	if len(tr.RowData.Files) == 0 {
		e.Result, e.Why = model.TraceUnknown, model.WhyNoData
	}
	log.Add(model.TraceSteps, begin, e)
}

// traceChecks writes how many detections had an answer.
func traceChecks(log *model.Tracer, begin time.Time, tr *model.TargetReport) {
	if log == nil {
		return
	}
	log.Add(model.TraceSteps, begin, model.TraceEvent{Stage: model.StageDecide, Event: model.TraceChecks, Result: model.TraceOK, Count: tr.DetectionsEvaluated, Failed: len(tr.DetectionsFailed), NoProbe: tr.DetectionsWithoutProbe})
}

// traceWeb writes down what a web address said to the probes of a detection.
func traceWeb(log *model.Tracer, begin time.Time, id string, a probe.Answer, err error) {
	if log == nil {
		return
	}
	e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: id, Basis: string(model.BasisRemoteBanner)}
	level := model.TraceNormal
	switch {
	case len(a.Findings) > 0:
		e.Result = string(a.Findings[0].Verdict)
	case err != nil:
		e = notRun(id, err)
		level = model.TraceSteps
		if errors.Is(err, probe.ErrUnreachable) {
			e.Why = model.WhyNoAnswer
		}
	case a.Outside != nil:
		// The server announces a version outside of the range. That proves no fix.
		e.Result, e.Have = string(model.VerdictNotAffected), a.Outside.Version
	default:
		e.Result, e.Why = model.TraceAbsent, model.WhyNoVersion // most servers hide it
	}
	log.Add(level, begin, e)
}
