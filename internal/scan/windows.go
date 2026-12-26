package scan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"provaset/internal/collect"
	"provaset/internal/document"
	"provaset/internal/model"
)

// windowsMachine asks a target "ssh+windows://user@host" for its facts and decides what
// they say. One connection, one login, one word, one document. A document that is not
// certainly that of this machine and of these days is no answer: the target has failed,
// and its findings are neither confirmed nor resolved.
func (s *scanner) windowsMachine(ctx context.Context, tr *model.TargetReport, found *answers) {
	doc, facts, notes, err := s.readWindows(ctx, tr.Target)
	if facts != nil {
		tr.ID, tr.FactsSummary, tr.Unknown = facts.Target.ID, model.Summarize(facts), facts.Unknown
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		tr.Error = err.Error()
		return
	}
	s.step(tr.Target, StepCheck)
	if s.opts.OnFacts != nil {
		s.opts.OnFacts(tr.Target, facts)
	}
	s.others(ctx, tr, facts, found)
	if tr.Error != "" {
		return
	}
	tr.Incomplete = append(tr.Incomplete, notes...)
	tr.Incomplete = append(tr.Incomplete, "the machine wrote its facts on "+doc.CollectedAt.UTC().Format(time.RFC3339)+", and writes new ones every four hours and after a restart. What changed since then is not in this report")
}

// readWindows returns the document of a machine and its facts. With an error the facts
// can be there all the same: they are known then, and count for nothing.
func (s *scanner) readWindows(ctx context.Context, target string) (*document.Document, *model.Facts, []string, error) {
	machine, err := collect.OpenWindows(ctx, target, s.opts.Open)
	if err != nil {
		return nil, nil, nil, err
	}
	defer machine.Close()
	s.step(target, StepRead)
	word, once := document.Word()
	answer, err := machine.Ask(ctx, word, document.MaxAnswer)
	if err != nil {
		return nil, nil, nil, err
	}
	doc, sent, err := document.Unwrap(answer.Out, answer.Status, once)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ssh %s: %w", machine.ID(), err)
	}
	facts := doc.Facts(machine.ID())
	facts.Target.Transport = model.TransportSSH
	most := s.opts.FactsMaxAge
	if most <= 0 {
		most = document.MaxAgeOverSSH
	}
	now := s.opts.Now()
	for _, doubt := range []string{doc.Tampering(), doc.Doubt(machine.HostKey(), sent, now, most)} {
		if doubt != "" {
			return doc, facts, nil, fmt.Errorf("ssh %s: %s", machine.ID(), doubt)
		}
	}
	notes := doc.Gaps()
	if wrong := document.Clock(sent, now); wrong != "" {
		notes = append(notes, wrong)
	}
	return doc, facts, notes, nil
}

// IsWindowsTarget reports whether a target is a Windows machine over SSH.
func IsWindowsTarget(target string) bool { return collect.UnderstandsWindows(target) }

// NeedsHostKey reports whether a target is one that is logged in to over SSH with the
// host keys of a known_hosts file.
func NeedsHostKey(target string) bool {
	return strings.HasPrefix(target, "ssh://") || IsWindowsTarget(target)
}
