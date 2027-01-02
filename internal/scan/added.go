package scan

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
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
//     can become more urgent and never less. One that nobody has rated gets a rating of high or
//     critical, and everybody is told who gives it. One that could not be looked at today stays as it is.
//   - Each one answers for the CVE of its id, and for no alias and no package.
//   - It ends a finding only when nothing else has ever made that finding.
//   - Its links stay with it, and of what it has read from a file only such values are
//     shown as hold no secret.
//
// They read facts of their own. What they ask for never changes what another detection
// sees: two that read one file in different forms would make it unknown to both.

// addedShare is the part of the time of a target that is left which reading for them may take,
// and judging them once more, and addedMost the limit of each.
const addedShare = 3

// addedCommands is how many commands they may send to one machine. No person has looked at what
// they ask for, and what one batch brings is asked of every machine at the same time. Most of it
// goes to the programs that run and their settings, which the engine reads once for all of them:
// the 19 detections of January 2027 took 105 commands on a machine with one ssh server and 202 on
// one with nine servers, and a detection more that asks for the same takes none. The files that
// they name are asked for together.
//
// Variables, so that tests can lower them.
var (
	addedMost     = 3 * time.Minute
	addedCommands = 400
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
	s.takenBack(*found, earlier)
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
		e := slices.IndexFunc(earlier, func(e Earlier) bool { return e.ID == id })
		if x.over != nil && known && (*found)[k].Gone && e >= 0 && earlier[e].Added {
			// The finding was its own and ends in any case. This says why. One that
			// something else has made has left the content, which is no fix.
			(*found)[k] = Result{DetectionID: id, Finding: x.over}
		}
		if x.finding == nil || x.finding.Verdict == model.VerdictVersionUnknown && (both || clean[id]) {
			continue
		}
		if !both && known && (*found)[k].Finding == nil && !(*found)[k].Gone && e >= 0 && earlier[e].ofOthers() {
			// Somebody else has an open finding, and could only not look today. It counts as it
			// is: with this one in its place it would have another rating, version and date, and it
			// would end as gone together with this detection.
			continue
		}
		var f model.Finding
		if both {
			f = raised(findings[i], x)
			tr.Counts.Take(findings[i].Verdict)
			findings[i] = f
		} else {
			f = *x.finding
			said := x.said
			said.TookOver = e >= 0 && !earlier[e].Added
			f.Automatic = &said
			s.data.Mark(&f, id)
			s.exploited(&f)
			if clean[id] {
				tr.Counts.Take(model.VerdictNotAffected)
				said.Denied = &model.Denied{}
				if row := r.rows.Settled(id); row != nil && row.MatchedRow != nil {
					if said.Denied.Source = row.MatchedRow.Source.Name; row.MatchedRow.Status == model.StatusFixed {
						said.Denied.Fixed = row.MatchedRow.Fixed
					}
				}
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

// ofOthers reports whether the finding is open and somebody else holds it than the added part.
func (e Earlier) ofOthers() bool { return !e.Added && !e.TookOver && !e.Closed }

// exploited takes "used in attacks" from a finding when nobody but the added detection says it.
// That decides what stands first and what is due when, so it is a fact of the list of CISA and of
// other sources of the first part. The claim stays beside the finding, with the one who makes it.
func (s *scanner) exploited(f *model.Finding) {
	if !f.KEV || f.Exploited != nil {
		return
	}
	f.KEV, f.Automatic.SaysExploited = false, true
	f.Notes = append(f.Notes, "only this detection says that the flaw is used in attacks. The list of CISA in the content does not have it, so that does not count")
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

// takenBack says of a finding that only an added detection held why it ends: that detection is gone.
// The version data never said anything about it.
func (s *scanner) takenBack(found answers, earlier []Earlier) {
	held := map[string]bool{}
	for _, e := range earlier {
		held[e.ID] = e.Added || e.TookOver
	}
	for _, det := range s.added {
		delete(held, det.ID)
	}
	for i, x := range found {
		if x.Gone && held[x.DetectionID] {
			found[i].Reason = "the automatic check that found it is not in the content any more, and nothing else names the flaw"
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
			f.Title = model.TitleOfUnread(f.ID, f.Title)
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
	for i, e := range f.Evidence {
		f.Evidence[i].Value = harmless(det, e)
	}
	f.Reason = model.ReasonOf(f, det) // with the values that may be shown
	if !slices.ContainsFunc(det.Mitigations, func(m model.Mitigation) bool {
		return slices.Contains(f.MitigationsApplied, m.ID) && m.NotMet != ""
	}) && len(f.MitigationsApplied) > 0 {
		f.Reason.Takes = "" // the setting itself is a step, and that stands on the page of the detection alone
	}
	f.Reason.Means = ""
	const shut = " What was read looks shut, and that does not count, because no person has read this detection"
	said := model.Automatic{Verdict: f.Verdict, Basis: f.Basis}
	switch f.Verdict {
	case model.VerdictExposed:
		if said.Text = "The installed version has the flaw"; f.Basis == model.BasisConditionMet {
			said.Text = cmp.Or(det.Exposure.Met, det.Exposure.Description)
		}
	case model.VerdictAffectedExposureUnknown:
		if said.Text = condition + " " + f.NotReadWords(); f.Reason.Shut { // everything was read
			said.Text, f.MissingFacts = condition+shut, nil
		}
	case model.VerdictAffectedNotExposed:
		f.Verdict, f.Basis = model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown
		f.MitigationsApplied, f.MissingFacts, f.Lowering, f.Reason.Shut = nil, nil, "", true
		said = model.Automatic{Verdict: f.Verdict, Basis: f.Basis, HeldBack: model.VerdictAffectedNotExposed, Text: condition + shut}
	case model.VerdictVersionUnknown:
		if f.NoStatement {
			return nil, said
		}
		said.Text = "Nobody can say whether the installed version has the flaw"
	default: // not affected, not installed
		return nil, said
	}
	said.Text = clipText(strings.TrimSuffix(said.Text, "."), 900)
	said.References, f.References = f.References, nil
	f.Notes = append(f.Notes, automaticNote(said))
	f.Title = model.TitleOfUnread(f.ID, f.Title)
	own := *f
	said.Found = &own
	f.Priority, f.Aliases, f.Reviewed, f.Review, f.Automatic = f.Severity.Label, nil, false, model.AutomaticReview, &said
	if !f.Priority.Valid() {
		f.Priority = model.LevelUnknown
	}
	return f, said
}

// notShown stands for a word that an added detection has read in a file.
const notShown = model.ValueNotShown

var (
	// fromFile are the facts whose values are words out of a file. What sshd says about itself and
	// the settings of a running program are such words too, and sysctl has a key among its values.
	// ofInstance are those of a running program: "label: value [part of the file]".
	fromFile   = regexp.MustCompile(`^(kv|ini|directives|httpd|xmlconf|php|jsonconf|yamlconf|sshd|sysctl|kernel\.args|instances\.[^.]+)\.`)
	ofInstance = regexp.MustCompile(`^(.*?: )(.*)$`)
	// What the engine itself says in the place of a value (internal/eval/instances.go).
	noValue = regexp.MustCompile(`^(unknown|not set|set|present, its words are not shown)( \[.*\])?$`)
	// Numbers with a unit, and paths below a directory that every system has.
	plainNumber = regexp.MustCompile(`^-?[0-9]{1,10}(\.[0-9]{1,10})*([kKmMgGsShHdD%]|[kKmMgG][bB])?$`)
	restOfList  = regexp.MustCompile(`^\.\.\. and [0-9]+ more$`)
	plainPath   = regexp.MustCompile(`^/(bin|dev|etc|home|lib|lib64|media|mnt|opt|proc|root|run|sbin|srv|sys|tmp|usr|var)(/[A-Za-z0-9._@-]+)*/?$`)
)

// harmless is a value that an added detection has read, as far as it can stand in a report.
// The reader of files leaves a secret out by the name of its setting. In some files the
// name says nothing, and nobody has looked which file this detection asks for. So only what
// cannot be a secret is shown: a switch, a number, an address, a path, and a word that the
// detection itself has in its condition.
func harmless(det *model.Detection, e model.FactValue) any {
	if !fromFile.MatchString(e.Path) {
		return e.Value
	}
	expr := ""
	if det.Exposure != nil {
		expr = det.Exposure.Expr
	}
	for _, m := range det.Mitigations {
		expr += "\n" + m.Expr
	}
	known := func(word string) bool {
		_, address := netip.ParseAddr(word)
		_, port := netip.ParseAddrPort(word)
		_, network := netip.ParsePrefix(word)
		return word == "*" || word == collect.Redacted || model.PlainSetting(word) || address == nil || port == nil || network == nil ||
			plainNumber.MatchString(word) || plainPath.MatchString(word) || strings.Contains(expr, `"`+word+`"`) || strings.Contains(expr, `'`+word+`'`)
	}
	// A value can have several words, and behind them in brackets the part of the file.
	shown := func(text string) string {
		if text == model.KVAmbiguous || restOfList.MatchString(text) {
			return text
		}
		label, value := "", text
		if m := ofInstance.FindStringSubmatch(text); m != nil && strings.HasPrefix(e.Path, model.FactInstances+".") {
			if label, value = m[1], m[2]; noValue.MatchString(value) {
				return text
			}
		}
		words := strings.Fields(value)
		for i, word := range words {
			if !known(word) && !known(strings.Trim(word, "[]")) {
				return label + strings.Join(append(words[:i], notShown), " ")
			}
		}
		return text
	}
	switch v := e.Value.(type) {
	case string:
		return shown(v)
	case []string:
		out := make([]string, 0, len(v))
		for _, text := range v {
			if text = shown(text); text != notShown || !slices.Contains(out, notShown) {
				out = append(out, text)
			}
		}
		return out
	case bool, int, int64, float64, nil:
		return v
	}
	return notShown
}

// raised is a finding that was there, with what an added detection says about it.
func raised(had model.Finding, x addedSays) model.Finding {
	f, order := *x.finding, model.Verdicts()
	said, before := x.said, had
	said.Before = &before
	had.Automatic = &said
	more := slices.Index(order, f.Verdict) - slices.Index(order, had.Verdict)
	if more < 0 {
		had.Verdict, had.MissingFacts, had.Lowering = f.Verdict, f.MissingFacts, ""
	}
	had.Notes = slices.Clone(had.Notes)
	if more < 0 || more == 0 && f.Basis == model.BasisConditionMet {
		had.Basis, had.Evidence, had.Reason = f.Basis, append(slices.Clone(had.Evidence), f.Evidence...), f.Reason
		// A setting that could have prevented it and that nobody could read keeps the answer open.
		had.Notes = append(had.Notes, slices.DeleteFunc(slices.Clone(f.Notes), func(note string) bool { return !model.IsUndecidedNote(note) })...)
	}
	if was := had.Severity.Label; (was == model.LevelUnknown || !was.Valid()) && f.Severity.Label.Rank() >= model.LevelHigh.Rank() {
		had.Severity, had.Priority, said.Rates = f.Severity, f.Severity.Label, true
	}
	had.Notes = append(had.Notes, automaticNote(said))
	had.Normalize()
	return had
}

// automaticNote is the line for those who read notes and do not know the field. Notes go further than
// the field: into the evidence for a finding, and into reports.
func automaticNote(said model.Automatic) string {
	return "a detection that was made automatically and that no person has read: " + cmp.Or(model.PlainWords(said.Text), "its words have a command, an address or a claim in them")
}

// clipText cuts a text at a whole character.
func clipText(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return strings.ToValidUTF8(s[:most-3], "") + "..."
}
