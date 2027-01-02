package scan

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
)

// The detections of the part that may only add (docs/SPEC.md section 7.7). A program has
// made them, no person has read them, and the key that signs them may be stolen. So they
// are judged after everything else, and this file holds them to what they may say:
//
//   - "not affected" and "not installed" are no answer. Everything stays as it was.
//   - "affected and not exposed" becomes "affected, and nobody knows whether exposed".
//   - A finding that is there already keeps its words, versions and severity. Its verdict
//     can become more urgent and never less.
//   - Each one answers for the CVE of its id, and for no alias and no package.
//
// They read facts of their own. What they ask for never changes what another detection
// sees: two that read one file in different forms would make it unknown to both.

// addedShare is the part of the time of a target that is left which reading for them may take,
// and judging them once more, and addedMost the limit of each.
const addedShare = 3

// addedCommands is how many commands they may send to one machine. No person has looked at what
// they ask for, and what one batch brings is asked of every machine at the same time. The
// files that they name are asked for together, so that this is enough for a few hundred.
//
// Variables, so that tests can lower them.
var (
	addedMost     = 3 * time.Minute
	addedCommands = 100
)

// addedSays is what one added detection came to on one target.
type addedSays struct {
	det     *model.Detection
	finding *model.Finding // nil when it says nothing that it may say
	said    model.Automatic
	over    *model.Finding // set when it says that the flaw is not there or not there any more
	failed  string         // why it could not be judged
}

// useAdded prepares the added part of a set for the targets of a run.
func (s *scanner) useAdded(set *content.Set) {
	s.addedLost = set.AddedInfo != nil && set.Added == nil
	s.settled = set.Settles
	s.addedSkipped = map[string]string{}
	if set.Added == nil {
		return
	}
	for _, det := range set.Added.Detections {
		own := *det
		own.Aliases = nil
		s.added = append(s.added, &own)
	}
	for _, x := range set.Added.Skipped {
		if !set.Settles(x.ID) {
			s.addedSkipped[x.ID] = x.Reason
		}
	}
}

// add brings in what the added detections say about a target. The report and the results
// are complete without them, whatever happens here.
func (s *scanner) add(ctx context.Context, t collect.Transport, tr *model.TargetReport, facts *model.Facts, r *results, j *judged, found *answers, earlier []Earlier, log *model.Tracer) {
	place := make(map[string]int, len(*found))
	for i, x := range *found {
		place[x.DetectionID] = i
	}
	s.holdOpen(*found)
	if len(s.added) == 0 {
		return
	}
	at := make(map[string]int, len(tr.Findings))
	for i, f := range tr.Findings {
		at[f.ID] = i
	}
	clean := map[string]bool{}
	for _, id := range r.rows.Clean() {
		clean[id] = !r.done[id]
	}
	for _, id := range j.clean() {
		clean[id] = true
	}
	findings := slices.Clone(tr.Findings)
	var failed []string
	for _, x := range s.judgeAdded(ctx, t, facts, log) {
		id := x.det.ID
		i, both := at[id]
		k, known := place[id]
		if x.failed != "" {
			failed = append(failed, id+": "+x.failed)
			if known && (*found)[k].Gone {
				(*found)[k] = Result{DetectionID: id, Reason: "the automatic detection could not be judged: " + x.failed}
			}
			continue
		}
		if x.over != nil && known && (*found)[k].Gone && !slices.ContainsFunc(earlier, func(e Earlier) bool { return e.ID == id && e.Feed }) {
			// Nothing else says anything about the flaw here, so the finding was its own
			// and ends in any case. This says why.
			(*found)[k] = Result{DetectionID: id, Finding: x.over}
		}
		if x.finding == nil || x.finding.Verdict == model.VerdictVersionUnknown && (both || clean[id]) {
			continue
		}
		var f model.Finding
		if both {
			f = raised(findings[i], x)
			tr.Counts.Take(findings[i].Verdict)
			findings[i] = f
		} else {
			f = *x.finding
			s.data.Mark(&f, id)
			if clean[id] {
				tr.Counts.Take(model.VerdictNotAffected)
				f.Notes = append(f.Notes, "the version data says that the installed version is not affected, and this detection says otherwise")
			}
			f.Normalize()
			findings = append(findings, f)
		}
		tr.Counts.Add(f.Verdict)
		out := Result{DetectionID: id, Finding: &f}
		if known {
			(*found)[k] = out
		} else {
			*found = append(*found, out)
		}
	}
	slices.SortStableFunc(findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	tr.Findings = findings
	if len(failed) > 0 {
		tr.Incomplete = append(slices.Clone(tr.Incomplete), fmt.Sprintf("%d automatic detection(s) could not be judged, the first one %s", len(failed), failed[0]))
	}
}

// holdOpen keeps an earlier finding open when the detection that made it may be one that
// could not be loaded today.
func (s *scanner) holdOpen(found answers) {
	for i, x := range found {
		if !x.Gone || s.settled == nil || s.settled(x.DetectionID) {
			continue
		}
		if why, skipped := s.addedSkipped[x.DetectionID]; skipped {
			found[i] = Result{DetectionID: x.DetectionID, Reason: "the automatic detection could not be loaded: " + why}
		} else if s.addedLost {
			found[i] = Result{DetectionID: x.DetectionID, Reason: "the automatic detections could not be loaded"}
		}
	}
}

// addedTime is what they may take of the time of a target that is left.
func addedTime(ctx context.Context) time.Duration {
	if end, ok := ctx.Deadline(); ok {
		return min(addedMost, time.Until(end)/addedShare)
	}
	return addedMost
}

// judgeAdded reads what the added detections need and judges each one.
//
// What they may ask is a ration, and no context that ends: the end of a context closes the
// connection, and the rest of the scan still needs it. A detection for which the ration was not
// enough is not judged, and the others are.
func (s *scanner) judgeAdded(ctx context.Context, t collect.Transport, facts *model.Facts, log *model.Tracer) []addedSays {
	out := make([]addedSays, len(s.added))
	for i, det := range s.added {
		out[i].det = det
	}
	own := &model.Facts{Target: facts.Target, OS: facts.OS, Pkg: maps.Clone(facts.Pkg), Snaps: facts.Snaps, Kernel: facts.Kernel, Advisories: facts.Advisories}
	for _, u := range facts.Unknown {
		if ref, ok := model.ParseUnknownPath(u.Path); ok && (ref.Fact == model.FactKernel || u.Path == model.UnknownOS || u.Path == model.UnknownPkg) {
			own.Unknown = append(own.Unknown, u)
		}
	}
	options := s.evalFor(facts)
	ration := collect.NewRation(addedCommands, time.Now().Add(addedTime(ctx)))
	if err := s.readForAdded(collect.WithRation(ctx, ration), t, own, options, log); err != nil {
		for i := range out {
			out[i].failed = err.Error()
		}
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, addedTime(ctx))
	defer cancel()
	for i, det := range s.added {
		if ration.Empty() && unserved(det, own, options) {
			out[i].failed = fmt.Sprintf("the automatic detections may send %d commands to a machine in %s, and that was not enough for everything that they ask", addedCommands, addedMost)
			continue
		}
		f, err := evaluate(ctx, det, own, options)
		if err != nil {
			out[i].failed = err.Error()
			continue
		}
		if f.Verdict == model.VerdictNotAffected || f.Verdict == model.VerdictNotApplicable {
			out[i].over = f
			continue
		}
		out[i].finding, out[i].said = held(det, f)
	}
	return out
}

// unserved reports whether something that a detection asks for could not be read.
func unserved(det *model.Detection, facts *model.Facts, options eval.Options) bool {
	for _, r := range slices.Concat(det.Requires, eval.Need(det, facts, options)) {
		for _, path := range r.UnknownPaths() {
			if slices.ContainsFunc(facts.Unknown, func(u model.UnknownFact) bool {
				return model.UnknownCovers(u.Path, path) || model.UnknownCovers(path, u.Path)
			}) {
				return true
			}
		}
	}
	return false
}

// readForAdded collects what the added detections still need. A panic is an error here,
// so that it costs them and not the target.
func (s *scanner) readForAdded(ctx context.Context, t collect.Transport, own *model.Facts, options eval.Options, log *model.Tracer) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("reading what they need panicked: %v", r)
		}
	}()
	_, err = s.guard(ctx, t, func() (*model.Facts, error) {
		_, err := s.ask(ctx, t, own, s.added, options, log)
		return own, err
	})
	return err
}

// held turns what a detection says into what it may say. Nil when that is nothing.
func held(det *model.Detection, f *model.Finding) (*model.Finding, model.Automatic) {
	only := "Unless: "
	var words []string
	if det.Exposure != nil {
		only, words = "Only if: ", []string{det.Exposure.Description}
	}
	for _, m := range det.Mitigations {
		if det.Exposure == nil {
			words = append(words, m.Description)
		}
	}
	condition := only + strings.TrimRight(strings.Join(words, ". Or: "), ". ") + "."
	said := model.Automatic{Verdict: f.Verdict, Basis: f.Basis}
	switch f.Verdict {
	case model.VerdictExposed:
		if said.Text = "The installed version has the flaw"; f.Basis == model.BasisConditionMet {
			said.Text = cmp.Or(det.Exposure.Met, det.Exposure.Description)
		}
	case model.VerdictAffectedExposureUnknown:
		said.Text = condition + " That could not be read"
	case model.VerdictAffectedNotExposed:
		f.Verdict, f.Basis = model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown
		f.MitigationsApplied, f.MissingFacts, f.Lowering = nil, nil, ""
		for _, r := range det.Requires {
			f.MissingFacts = append(f.MissingFacts, r.UnknownPaths()...)
		}
		said = model.Automatic{Verdict: f.Verdict, Basis: f.Basis, HeldBack: model.VerdictAffectedNotExposed,
			Text: condition + " The setting was read and looks shut, and that does not count, because no person has read this detection"}
	case model.VerdictVersionUnknown:
		if f.NoStatement {
			return nil, said
		}
		said.Text = "Nobody can say whether the installed version has the flaw"
	default: // not affected, not installed
		return nil, said
	}
	said.Text = clipText(strings.TrimSuffix(said.Text, "."), 900)
	f.Notes = append(f.Notes, automaticNote(said))
	f.Priority, f.Aliases, f.Reviewed, f.Review, f.Automatic = f.Severity.Label, nil, false, model.AutomaticReview, &said
	if !f.Priority.Valid() {
		f.Priority = model.LevelUnknown
	}
	return f, said
}

// raised is a finding that was there, with what an added detection says about it.
func raised(had model.Finding, x addedSays) model.Finding {
	f, order := *x.finding, model.Verdicts()
	said := x.said
	had.Automatic = &said
	more := slices.Index(order, f.Verdict) - slices.Index(order, had.Verdict)
	if more < 0 {
		had.Verdict, had.MissingFacts, had.Lowering = f.Verdict, f.MissingFacts, ""
	}
	if more < 0 || more == 0 && f.Basis == model.BasisConditionMet {
		had.Basis, had.Evidence, had.Reason = f.Basis, append(slices.Clone(had.Evidence), f.Evidence...), f.Reason
	}
	had.Notes = append(slices.Clone(had.Notes), automaticNote(said))
	had.References = slices.Clone(had.References)
	for _, ref := range f.References {
		if !slices.ContainsFunc(had.References, func(r model.Reference) bool { return r.URL == ref.URL }) {
			had.References = append(had.References, ref)
		}
	}
	had.Normalize()
	return had
}

// automaticNote is the line for those who read notes and do not know the field.
func automaticNote(said model.Automatic) string {
	return "a detection that was made automatically and that no person has read: " + said.Text
}

// clipText cuts a text at a whole character.
func clipText(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return strings.ToValidUTF8(s[:most-3], "") + "..."
}
