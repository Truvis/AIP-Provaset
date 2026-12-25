package scan

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/document"
	"provaset/internal/model"
	"provaset/internal/windows"
)

// recorded reads the document of a target "facts:<name>" and decides what it
// says. Nothing is asked from any machine.
//
// A document that is too old is no answer about today: the target has failed,
// and its findings are neither confirmed nor resolved.
func (s *scanner) recorded(ctx context.Context, tr *model.TargetReport, found *answers) {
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
	s.windows(tr, facts)
	tr.Incomplete = append(tr.Incomplete, "the facts were recorded on "+doc.CollectedAt.UTC().Format(time.RFC3339)+". What changed since then is not in this report")
	for i := range tr.Findings {
		*found = append(*found, Result{DetectionID: tr.Findings[i].ID, Finding: &tr.Findings[i]})
	}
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

// windows decides the flaws of Windows itself. The detections of the content are
// about programs of other systems: none of them can name Windows, so they do
// not apply.
func (s *scanner) windows(tr *model.TargetReport, facts *model.Facts) {
	for range s.dets {
		tr.DetectionsEvaluated++
		tr.Counts.Add(model.VerdictNotApplicable)
	}
	var file *windows.File
	for _, f := range s.opts.WindowsRows {
		if facts.OS != nil && f.Distro == facts.OS.ID && f.Release == facts.OS.VersionID {
			file = f
		}
	}
	r := windows.Decide(file, facts, windows.Proven)
	tr.Incomplete = append(tr.Incomplete, r.Incomplete...)
	tr.RowData = &model.RowData{CVEsAffected: len(r.Affected), CVEsUndetermined: len(r.Unknown), CVEsNotAffected: len(r.NotAffected)}
	if r.Kind != "" {
		tr.RowData.Files, tr.RowData.Packages = []string{file.Path()}, 1
	} else {
		tr.RowData.NotChecked = append(tr.RowData.NotChecked, model.NotChecked{Package: "windows", Reason: r.Incomplete[0]})
	}
	if r.Held > 0 {
		tr.RowData.NotChecked = append(tr.RowData.NotChecked, model.NotChecked{Package: "windows", Reason: fmt.Sprintf("the build has the repairs of %d CVEs, and %s", r.Held, r.HeldWhy)})
	}
	if file != nil && facts.OS != nil {
		for _, f := range file.Findings(r, facts.OS) {
			s.data.Describe(f)
			f.Normalize()
			tr.Counts.Add(f.Verdict)
			tr.Findings = append(tr.Findings, *f)
		}
	}
	slices.SortStableFunc(tr.Findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	for range r.NotAffected {
		tr.Counts.Add(model.VerdictNotAffected)
	}
	s.support(tr, facts)
}

// support adds the finding about a release without support. The table of the
// content can list a release for long-term servicing under a name of its own.
func (s *scanner) support(tr *model.TargetReport, facts *model.Facts) {
	if facts.OS == nil || facts.OS.VersionID == "" {
		return
	}
	about := *facts
	about.OS = windows.SupportRelease(facts.OS)
	if _, ok := s.data.Support(about.OS); !ok {
		tr.Incomplete = append(tr.Incomplete, "the content does not say how long "+facts.OS.PrettyName+" gets updates")
		return
	}
	if f := s.data.PlatformFinding(&about, s.started); f != nil {
		f.Title = strings.Replace(f.Title, about.OS.ID+" "+about.OS.VersionID, facts.OS.PrettyName, 1)
		tr.Counts.Add(f.Verdict)
		tr.Findings = append(tr.Findings, *f)
		tr.Incomplete = append(tr.Incomplete, f.Title+": later flaws are not in the feeds")
	}
}
