package scan

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/device"
	"provaset/internal/document"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/windows"
)

// recorded reads the document of a target "facts:<name>" and decides what it
// says. Nothing is asked from any machine.
//
// A document that is too old is no answer about today: the target has failed,
// and its findings are neither confirmed nor resolved.
func (s *scanner) recorded(ctx context.Context, tr *model.TargetReport, found *answers, log *model.Tracer) {
	s.step(tr.Target, StepRead)
	doc, facts, err := s.readRecorded(tr.Target)
	if err != nil {
		tr.Error = err.Error()
		return
	}
	tr.ID, tr.FactsSummary, tr.Unknown = facts.Target.ID, model.Summarize(facts), facts.Unknown
	most := s.opts.FactsMaxAge
	if most <= 0 {
		most = document.MaxAge
	}
	if tr.Error = doc.Stale(s.started, most); tr.Error != "" {
		return
	}
	if err := ctx.Err(); err != nil {
		tr.Error = err.Error()
		return
	}
	s.step(tr.Target, StepCheck)
	if s.opts.OnFacts != nil {
		s.opts.OnFacts(tr.Target, facts)
	}
	s.others(ctx, tr, facts, found, log)
	tr.Incomplete = append(tr.Incomplete, "the facts were recorded on "+doc.CollectedAt.UTC().Format(time.RFC3339)+". What changed since then is not in this report")
}

// device asks a network system or another appliance and decides what its version means.
func (s *scanner) device(ctx context.Context, tr *model.TargetReport, found *answers, log *model.Tracer) {
	s.step(tr.Target, StepRead)
	facts, err := s.readDevice(ctx, tr.Target)
	if err != nil {
		tr.Error = err.Error()
		return
	}
	tr.ID, tr.FactsSummary, tr.Unknown = facts.Target.ID, model.Summarize(facts), facts.Unknown
	s.step(tr.Target, StepCheck)
	if s.opts.OnFacts != nil {
		s.opts.OnFacts(tr.Target, facts)
	}
	s.others(ctx, tr, facts, found, log)
}

func (s *scanner) readDevice(ctx context.Context, target string) (*model.Facts, error) {
	facts, err := device.Read(ctx, target, device.Options{Warn: s.opts.Warn, Access: s.opts.Devices, Dial: s.opts.Open.Dial})
	if errors.Is(err, device.ErrRefused) && s.opts.DeviceRefused != nil {
		s.opts.DeviceRefused(target)
	}
	return facts, err
}

func (s *scanner) readRecorded(target string) (*document.Document, *model.Facts, error) {
	name, err := document.Name(target)
	if err != nil {
		return nil, nil, err
	}
	doc, err := document.Open(s.opts.FactsDir, target)
	if err != nil {
		return nil, nil, err
	}
	return doc, doc.Facts(name), nil
}

// others decides a target that is no Linux host. The detections of the content are about
// programs of Linux distributions: none of them can name Windows or the system of a
// device, so they do not apply.
func (s *scanner) others(ctx context.Context, tr *model.TargetReport, facts *model.Facts, found *answers, log *model.Tracer) {
	begin := clock(log)
	for range s.dets {
		tr.DetectionsEvaluated++
		tr.Counts.Add(model.VerdictNotApplicable)
	}
	j := newJudged(s)
	if facts.IsWindows() {
		j.windows(facts)
	} else {
		j.system(facts)
	}
	if j.parts(ctx, facts); ctx.Err() != nil {
		*tr = model.TargetReport{Target: tr.Target, Transport: tr.Transport, ID: tr.ID, Error: "comparing what was found: " + ctx.Err().Error()}
		return
	}
	j.retired(facts)
	j.report(tr)
	s.support(tr, facts)
	traceNumbers(log, begin, tr, 0)
	slices.SortStableFunc(tr.Findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	for i := range tr.Findings {
		*found = append(*found, Result{DetectionID: tr.Findings[i].ID, Finding: &tr.Findings[i]})
	}
	if s.opts.OnResult != nil && s.opts.Earlier != nil {
		*found = j.later(*found, facts, s.opts.Earlier(tr.Target))
	}
}

var behindRelease = regexp.MustCompile(`^(R?[0-9]+(?:\.[0-9]+)?)([^0-9.].*)$`)

// releaseOfDevice writes the version of a device so that its release stands before a dot:
// "13.0-92.1" of NetScaler belongs to 13.0, "21.4R3-S5" of Junos to 21.4, "R80.40 Take 94"
// of Gaia to R80.40 and "9.12(4)52" of ASA to 9.12. The FIPS builds of NetScaler get
// repairs after the end of their release, so nothing is said about them.
func releaseOfDevice(version string) string {
	if strings.HasSuffix(version, " FIPS") {
		return version
	}
	return behindRelease.ReplaceAllString(strings.ReplaceAll(version, "-", "."), "$1.$2")
}

// support adds the finding about a release without support. The table of the
// content can list a release for long-term servicing under a name of its own.
func (s *scanner) support(tr *model.TargetReport, facts *model.Facts) {
	if facts.OS == nil || facts.OS.VersionID == "" {
		return
	}
	about := *facts
	about.OS = windows.SupportRelease(facts.OS)
	if facts.IsDevice() {
		about.OS.VersionID = releaseOfDevice(facts.OS.VersionID)
	}
	if _, ok := s.data.Support(about.OS); !ok {
		tr.Incomplete = append(tr.Incomplete, "the content does not say how long "+facts.OS.PrettyName+" gets updates")
		return
	}
	if f := s.data.PlatformFinding(&about, s.started); f != nil {
		f.Notes[0] = strings.Replace(f.Notes[0], about.OS.ID+" "+about.OS.VersionID, facts.OS.PrettyName, 1)
		f.Evidence = []model.FactValue{{Path: "os.id", Value: facts.OS.ID}, {Path: "os.version_id", Value: facts.OS.VersionID}}
		if d := facts.Device; d != nil && !d.Trusted() {
			f.Verdict, f.Confidence = model.VerdictPotential, model.ConfidenceRemoteBuild
		}
		tr.Counts.Add(f.Verdict)
		tr.Findings = append(tr.Findings, *f)
		tr.Incomplete = append(tr.Incomplete, rows.FirstSentence(f)+": later flaws are not in the feeds")
	}
}
