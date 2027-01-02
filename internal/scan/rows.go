package scan

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/collect"
	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/rows"
)

// kernelMatters reports whether the kernel fact can change a result: a kernel
// is installed, and rows for the release or a detection say something about
// kernels.
func (s *scanner) kernelMatters(facts *model.Facts) bool {
	if facts.OS == nil || facts.Kernel != nil || !kernels.Installed(facts.Pkg) {
		return false
	}
	if s.data.On(facts, s.started).Covers(facts.OS) {
		return true
	}
	for _, det := range s.dets {
		for _, r := range det.Applicability.Rows {
			if r.Distro == facts.OS.ID && kernels.IsSource(r.Ecosystem, r.Package) {
				return true
			}
		}
	}
	return false
}

// strayKernel asks a machine without any kernel package which kernel it runs. By its
// packages it looks like a container, and the report would not say a word about a
// kernel that somebody has built. What a container says is thrown away: it has none.
func (s *scanner) strayKernel(ctx context.Context, t collect.Transport, facts *model.Facts) error {
	if facts.OS == nil || facts.Pkg == nil || facts.Kernel != nil || kernels.Installed(facts.Pkg) || !t.Live() || t.Kind() == model.TransportDocker || !s.data.Covers(facts.OS) {
		return nil
	}
	one := model.Facts{Target: facts.Target, OS: facts.OS, Pkg: facts.Pkg}
	if err := collect.Extend(ctx, t, &one, []model.FactRequest{{Fact: model.FactKernel}}); err != nil {
		return err
	}
	if kernels.Stray(&one) {
		facts.Kernel = one.Kernel
		for _, u := range one.Unknown {
			facts.AddUnknown(u.Path, u.Reason)
		}
	}
	return nil
}

// results brings the answers of single detections and of the feed data for
// one target together.
type results struct {
	data  *rows.Data
	facts *model.Facts
	rows  *rows.HostResult
	// answers are the results of the detections, and decided the source packages
	// that they decide about, by CVE.
	answers []answer
	decided map[string]map[string]bool
	// done holds the CVEs a detection has answered, said what it said, and
	// through the detection that answers for a CVE among its aliases.
	done     map[string]bool
	said     map[string]Result
	through  map[string]string
	findings []model.Finding
	counts   model.Counts
	// parts is what rows of makers say about programs outside of packages. Nil without any.
	parts *judged
	// without corrects the number of CVEs without a row: a detection may
	// know one the feeds do not mention, or decide one they leave open.
	without int
}

func newResults(data *rows.Data, facts *model.Facts) *results {
	return &results{data: data, facts: facts, rows: data.Host(facts), decided: map[string]map[string]bool{}, done: map[string]bool{}, said: map[string]Result{}, through: map[string]string{}}
}

// answer is the result of one detection.
type answer struct {
	det     *model.Detection
	finding *model.Finding
}

// answer notes the result of one detection. decides are the source packages that
// it decides about. A detection answers for the CVE of its id and for those among
// its aliases, and several detections can name one CVE, each for another product.
// What the feeds have to say can therefore only be told when all of them are
// known.
func (r *results) answer(det *model.Detection, f *model.Finding, decides map[string]bool) {
	r.answers = append(r.answers, answer{det, f})
	for _, id := range det.CVEs() {
		if r.decided[id] == nil {
			r.decided[id] = map[string]bool{}
		}
		for source := range decides {
			r.decided[id][source] = true
		}
	}
}

func (r *results) add(f *model.Finding) {
	r.counts.Add(f.Verdict)
	if f.Verdict.Listed() {
		r.findings = append(r.findings, *f)
	}
}

// aliases adds what the feeds say about the other CVEs that a detection answers
// for. Their rows for the packages that a detection decides about are not used:
// the CVEs share the condition of the detection, and the row does not know it.
// Another package can still have the flaw.
func (r *results) aliases(det *model.Detection, ids map[string]bool) {
	for _, id := range det.CVEs() {
		except := r.decided[id]
		if ids[id] || r.done[id] || len(except) == 0 {
			continue // it has a detection of its own, or no detection says anything about it here
		}
		r.done[id] = true
		if r.rows.WithoutRow(id) {
			r.without--
		}
		r.through[id] = det.ID
		if f := r.data.Finding(r.rows, id, except); f != nil {
			f.Notes = append(f.Notes, fmt.Sprintf("the detection %s answers for this CVE in the packages built from %s", det.ID, sources(except)))
			r.add(f)
		}
	}
}

func sources(set map[string]bool) string { return strings.Join(slices.Sorted(maps.Keys(set)), ", ") }

// detection adds the result of one single detection and returns it. The
// detections decide about the packages they have rows for on this platform. When the feed data has
// an affected row for another package, the CVE is affected there too, and the
// more urgent of the two answers is the finding.
func (r *results) detection(det *model.Detection, f *model.Finding) Result {
	for _, id := range det.CVEs() {
		r.data.Mark(f, id)
	}
	r.done[det.ID] = true
	r.outdated(det, f)
	except := r.decided[det.ID]
	state := r.rows.State(det.ID, except)
	open := r.rows.WithoutRow(det.ID)
	switch {
	case state == rows.Affected, state == rows.Undetermined:
		f = r.merged(det, f, r.data.Finding(r.rows, det.ID, except))
		r.add(f)
	case state == rows.NotAffected && (f.NoStatement || f.Verdict == model.VerdictNotApplicable),
		// The detection says nothing about the target and the feed does.
		state == rows.NotAffected && r.feedAnswers(det.ID, f.Undecided):
		// The detection has a row for the package and cannot use it, for
		// example because the package was built for a later minor release.
		// The feed has one that it can use.
		f.Verdict, f.Basis = model.VerdictNotAffected, model.BasisVersion
		if row := r.rows.Settled(det.ID); row != nil { // for a caller that asks why
			f.MatchedRow, f.Package, f.InstalledVersion, f.FixedVersion = row.MatchedRow, row.Package, row.InstalledVersion, row.FixedVersion
		}
		r.add(f)
	case f.NoStatement && r.data.Complete(r.facts.OS):
		// The feed was read in full and makes no statement either: counted
		// and not listed.
		if !open {
			r.without++
		}
		return Result{DetectionID: det.ID, Gone: true, Reason: "neither the detection nor the feed has a row for this release"}
	default:
		r.add(f)
	}
	if open && f.Verdict != model.VerdictNotApplicable && !f.NoStatement {
		r.without--
	}
	return Result{DetectionID: det.ID, Finding: f}
}

// follow adds what the version rows and the platform table say to the results
// of the detections. finish must have run. skipped holds the detections of the
// index that could not be loaded.
func (r *results) follow(found answers, earlier []Earlier, skipped map[string]string) answers {
	place := make(map[string]int, len(found))
	for i, x := range found {
		if said, evaluated := r.said[x.DetectionID]; evaluated {
			found[i] = said
		}
		place[x.DetectionID] = i
	}
	for i := range r.findings {
		f := &r.findings[i]
		at, known := place[f.ID]
		switch {
		case !known:
			place[f.ID] = len(found)
			found = append(found, Result{DetectionID: f.ID, Finding: f})
		case found[at].Finding == nil || r.parts != nil && r.parts.findings[f.ID] != nil:
			// The detection failed here, and the rows have an answer. Or a program beside
			// the packages has the flaw, whatever the detection says about a package.
			found[at] = Result{DetectionID: f.ID, Finding: f}
		}
	}
	first := len(found)
	for _, e := range earlier {
		if at, known := place[e.ID]; known {
			if e.Feed && found[at].Gone {
				// A detection of the same id has nothing to say here, and the
				// finding rests on the version data: that has to answer.
				found[at] = r.became(e)
			}
			continue
		}
		place[e.ID] = len(found)
		x := r.became(e)
		if why, skip := skipped[e.ID]; skip && x.Finding == nil {
			// It is in the content, so its silence is no withdrawal.
			x.Gone, x.Reason = false, "the detection could not be loaded: "+why
		}
		found = append(found, x)
	}
	slices.SortStableFunc(found[first:], func(a, b Result) int { return strings.Compare(a.DetectionID, b.DetectionID) })
	return found
}

// became decides one earlier finding that this scan does not list and that no
// detection has a result for.
func (r *results) became(e Earlier) Result {
	out := Result{DetectionID: e.ID}
	if r.parts != nil && r.parts.aboutPart(nil, e) {
		return r.parts.became(r.facts, e)
	}
	// A detection that answers for the CVE under one of its aliases has the
	// answer for its packages. The CVE has no second one.
	through, except := r.through[e.ID], map[string]bool(nil)
	if through != "" {
		except = r.decided[e.ID]
		if !slices.ContainsFunc(e.Packages, func(p string) bool { return !except[p] }) {
			out.Gone, out.Reason = true, "the detection "+through+" answers for this CVE"
			return out
		}
	}
	if e.ID == model.PlatformEOLID {
		return stillSupported(r.data, r.facts.OS, e)
	}
	a := r.data.Answer(r.rows, rows.Question{ID: e.ID, Packages: e.Packages, Distro: e.Distro, Release: e.Release, Feed: e.Feed, Except: except})
	switch a.Outcome {
	case rows.Settled:
		out.Finding = a.Finding
	case rows.Withdrawn:
		out.Gone, out.Reason = true, a.Reason
	case rows.NotLooked:
		out.Reason = a.Reason
	case rows.Open: // it is among the findings
		out.Finding = r.data.Finding(r.rows, e.ID, except)
	}
	return out
}

// feedAnswers reports whether the feed decided one CVE for every one of the
// packages. False for none.
// outdated doubts "not affected" by a fixed version of a detection when the feed
// has a row for the same package and release that calls the installed version
// affected. Feeds are new every day and detections are not: a distribution that
// has to fix a flaw a second time raises the version, and only the feed knows.
// Who is right cannot be told here, so the answer is that nobody knows.
func (r *results) outdated(det *model.Detection, f *model.Finding) {
	row := f.MatchedRow
	if f.Verdict != model.VerdictNotAffected || row == nil || row.Status != model.StatusFixed || row.Ecosystem == model.EcosystemProduct || row.Distro != r.facts.OS.ID {
		return
	}
	source := row.Package
	if fact, ok := r.facts.Pkg[f.Package]; ok {
		source, _ = kernels.Alias(fact.EffectiveSource(f.Package), "")
	}
	for _, id := range det.CVEs() {
		said := r.rows.Affected(id, source, row.Release)
		if said == nil {
			continue
		}
		theirs := "names no fixed version"
		if said.Fixed != "" {
			theirs = "says that it is fixed in " + said.Fixed
		}
		f.Verdict, f.Basis = model.VerdictVersionUnknown, model.BasisNoRow
		f.Notes = append(f.Notes, fmt.Sprintf("the detection says that %s is fixed in %s %s, and the feed %s %s. One of the two is outdated: %s %s is installed",
			id, source, row.Fixed, said.Source.Name, theirs, f.Package, f.InstalledVersion))
		f.MatchedRow, f.FixedVersion = nil, ""
		return
	}
}

func (r *results) feedAnswers(id string, sources []string) bool {
	for _, s := range sources {
		if !r.rows.Answers(id, s) {
			return false
		}
	}
	return len(sources) > 0
}

// merged makes one finding of the answer of a detection and that of a row for
// another package. The row says affected, or that the feed has no answer.
func (r *results) merged(det *model.Detection, f, row *model.Finding) *model.Finding {
	if row == nil {
		return f
	}
	order := model.Verdicts()
	if f.Verdict.Listed() && !f.NoStatement && slices.Index(order, f.Verdict) <= slices.Index(order, row.Verdict) {
		if len(row.Affected) > 0 {
			f.Notes = append(f.Notes, "the feed data lists more affected packages: "+names(row.Affected)+". "+row.Review)
			f.Affected = append(f.Affected, row.Affected...)
		} else {
			f.Notes = append(f.Notes, row.Notes...)
		}
		return f
	}
	// The row is more urgent. It knows nothing about conditions, so the
	// answer of the detection for its own packages goes along.
	row.Title, row.Severity, row.Priority, row.Aliases = f.Title, f.Severity, f.Severity.Label, f.Aliases
	for _, ref := range f.References {
		if !slices.Contains(row.References, ref) {
			row.References = append(row.References, ref)
		}
	}
	if f.Verdict.Listed() && !f.NoStatement {
		what := f.Package
		if what == "" {
			what = "its packages"
		}
		about := names(row.Affected)
		if about == "" {
			about = row.Package + " " + row.InstalledVersion
		}
		row.Notes = append(row.Notes, fmt.Sprintf("the detection for %s says %s for %s. This finding is about %s, for which it has no row", det.ID, f.Verdict, what, about))
		row.Affected = append(row.Affected, f.Affected...)
	}
	return row
}

func names(list []model.AffectedPackage) string {
	var out []string
	for _, p := range list {
		out = append(out, p.Source+" "+p.InstalledVersion)
	}
	const most = 10
	if len(out) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(out[:most], ", "), len(out)-most)
	}
	return strings.Join(out, ", ")
}

// finish adds the CVEs that only the feed data knows and the finding about
// the release, and writes everything into the target report.
func (r *results) finish(tr *model.TargetReport, now time.Time) {
	ids := map[string]bool{}
	for _, a := range r.answers {
		ids[a.det.ID] = true
	}
	for _, a := range r.answers {
		r.said[a.det.ID] = r.detection(a.det, a.finding)
	}
	for _, a := range r.answers {
		r.aliases(a.det, ids)
	}
	for _, id := range r.rows.IDs() {
		if !r.done[id] {
			r.add(r.data.Finding(r.rows, id, nil))
		}
	}
	for _, id := range r.rows.Clean() {
		if !r.done[id] {
			r.counts.Add(model.VerdictNotAffected)
		}
	}
	affected, undetermined, notAffected, without := r.rows.Counts()
	tr.RowData = &model.RowData{
		Files: r.rows.Files, Packages: r.rows.Packages,
		CVEsAffected: affected, CVEsUndetermined: undetermined, CVEsNotAffected: notAffected, CVEsWithoutRow: without + r.without,
		NotChecked: r.rows.NotChecked,
	}
	tr.Incomplete = r.rows.Incomplete
	if f := r.data.PlatformFinding(r.facts, now); f != nil {
		r.add(f)
		later := ": later flaws are not in the feeds"
		switch {
		case r.data.Extended(r.facts.OS):
			later = ": repairs of later flaws are not in its repositories"
		case r.data.ForSubscribers(r.facts.OS):
			later = ": repairs of later flaws are for subscribers of Ubuntu Pro alone"
		}
		tr.Incomplete = append(tr.Incomplete, rows.FirstSentence(f)+later)
	}
	slices.SortStableFunc(r.findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	tr.Findings, tr.Counts = r.findings, r.counts
}

// stillSupported decides an earlier finding about a release without support.
func stillSupported(data *rows.Data, os *model.OSFact, e Earlier) Result {
	out := Result{DetectionID: e.ID}
	_, listed := data.Support(os)
	switch same := os != nil && e.Distro == os.ID && model.ReleaseMatches(e.Release, os.VersionID); {
	case os == nil || os.VersionID == "" && e.Distro != os.ID:
		out.Reason = "the distribution could not be read"
	case same && !listed:
		out.Gone, out.Reason = true, "the content no longer says how long this release is supported"
	default:
		// The machine runs another release now, or support goes on.
		out.Finding = supported(e.ID, model.BasisPlatformEOL)
	}
	return out
}

func supported(id string, basis model.Basis) *model.Finding {
	f := &model.Finding{ID: id, Title: id, Kind: model.FindingPlatform, Verdict: model.VerdictNotAffected, Basis: basis,
		Confidence: model.ConfidenceLocal, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT2}
	f.Normalize()
	return f
}
