package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/vercmp"
)

// Explain answers "why does this machine not have this CVE?" from the facts of a
// scan and a content set (docs/research/audiences.md section 3.6). It decides with
// the functions that a scan decides with, so the explanation cannot differ from the
// scan by accident: TestExplainAgreesWithTheScan holds both against each other for
// every CVE of the test data.
//
// The answer says what the facts and the content say. What only a console knows
// comes on top there: that the last login failed, that somebody has accepted the
// risk, that a detection failed on the day of the scan.

// ErrNoSuchID marks text that is neither a CVE nor the id of a detection.
var ErrNoSuchID = errors.New("neither a CVE nor the id of a detection")

// Explainer answers for one content set. It is safe for concurrent use.
type Explainer struct {
	set     *content.Set
	eval    eval.Options
	byID    map[string]*model.Detection
	byCVE   map[string][]*model.Detection
	skipped map[string]string
	// unread has the detections of the part that may only add, when they answer too.
	unread map[string]*model.Detection

	mu    sync.Mutex
	named map[string]rows.Naming // by id and release
}

// NewExplainer prepares the answers for a set. strict is that of the scan.
func NewExplainer(set *content.Set, strict bool) *Explainer {
	e := &Explainer{set: set, eval: eval.Options{Strict: strict}, byID: map[string]*model.Detection{}, byCVE: map[string][]*model.Detection{}, skipped: map[string]string{}, named: map[string]rows.Naming{}}
	if set == nil {
		return e
	}
	for _, det := range set.Detections {
		e.byID[det.ID] = det
		for _, id := range det.CVEs() {
			e.byCVE[id] = append(e.byCVE[id], det)
		}
	}
	for _, x := range set.Skipped {
		if !takenBack(set.Index, x.ID) {
			e.skipped[x.ID] = x.Reason
		}
	}
	if set.Rows.HasRows() {
		e.eval.Feeds = set.Rows
	}
	return e
}

// WithUnread lets the detections answer too that no person has read, as in a scan: behind everything
// else, and never with a word that makes somebody calm. The answer says who it comes from. In a scan
// they read facts of their own, so a question about settings can be open here that a scan can answer.
func (e *Explainer) WithUnread() *Explainer {
	if e.unread = map[string]*model.Detection{}; e.set != nil && e.set.Added != nil {
		for _, det := range e.set.Added.Detections {
			e.unread[det.ID] = det
		}
	}
	return e
}

// Explain is NewExplainer and Explainer.Explain for one question.
func Explain(ctx context.Context, set *content.Set, facts *model.Facts, id string, strict bool) (model.Explanation, error) {
	return NewExplainer(set, strict).Explain(ctx, facts, id)
}

// ParseID reads what a person has typed: a CVE in any case, or the id of a
// detection of the set.
func (e *Explainer) ParseID(text string) (string, error) {
	id := strings.ToUpper(strings.TrimSpace(text))
	if e.byID[id] != nil {
		return id, nil
	}
	if _, ok := rows.ParseCVE(id); ok || id == model.PlatformEOLID || id == model.ModelEOLID {
		return id, nil
	}
	if name, ok := strings.CutPrefix(id, model.ProgramEOLID+"-"); ok && programName.MatchString(name) { // its name is in lower case
		return model.ProgramEOLID + "-" + strings.ToLower(name), nil
	}
	return "", ErrNoSuchID
}

var programName = regexp.MustCompile(`^[A-Z0-9][A-Z0-9._-]{0,63}$`)

// namedFor remembers what the version data says about a CVE for a release.
func (e *Explainer) namedFor(id string, os *model.OSFact) rows.Naming {
	if e.set == nil || os == nil {
		return rows.Naming{}
	}
	key := id + "\x00" + os.ID + "\x00" + os.VersionID
	e.mu.Lock()
	n, known := e.named[key]
	e.mu.Unlock()
	if known {
		return n
	}
	n = e.set.Rows.Named(id, os)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.named) > 2000 { // somebody asks for one after the other
		clear(e.named)
	}
	e.named[key] = n
	return n
}

// Explain answers about one CVE, or one detection by its id. facts are those of a
// scan: os and pkg, and what the detections of that scan asked for.
func (e *Explainer) Explain(ctx context.Context, facts *model.Facts, id string) (x model.Explanation, err error) {
	id, err = e.ParseID(id)
	if err != nil {
		return x, err
	}
	defer func() {
		if r := recover(); r != nil {
			x, err = model.Explanation{}, fmt.Errorf("explaining %s: %v", id, r)
		}
		x.Finish()
	}()
	x.ID = id
	if facts == nil {
		x.Answer = model.AnswerNotRead
		return x, nil
	}
	if facts.OS != nil {
		x.System = strings.TrimSpace(facts.OS.ID + " " + facts.OS.VersionID)
	}
	linux := !facts.IsWindows() && !facts.IsDevice()
	for _, need := range []struct {
		path    string
		missing bool
	}{{model.UnknownOS, facts.OS == nil}, {model.UnknownPkg, facts.Pkg == nil && linux}} {
		if need.missing {
			x.Missing = append(x.Missing, need.path)
			if x.Reason == "" {
				x.Reason = model.WithoutQuotes(reasons(facts, need.path))
			}
		}
	}
	if len(x.Missing) > 0 {
		x.Answer = model.AnswerNotRead
		return x, nil
	}
	if e.set == nil {
		x.Answer, x.Reason = model.AnswerNoData, "there is no detection content"
		return x, nil
	}
	if id == model.PlatformEOLID {
		e.platform(&x, facts)
		return x, nil
	}
	ended := id == model.ModelEOLID || strings.HasPrefix(id, model.ProgramEOLID+"-")
	if linux && !ended {
		if err = e.decide(ctx, &x, facts, id); err != nil {
			return x, err
		}
	}
	e.outside(ctx, &x, facts, id, linux && !ended)
	if det := e.unread[id]; det != nil {
		if err = e.byUnread(ctx, &x, facts, det); err != nil {
			return x, err
		}
	}
	return x, ctx.Err()
}

// byUnread adds the answer of a detection that no person has read (scanner.add).
func (e *Explainer) byUnread(ctx context.Context, x *model.Explanation, facts *model.Facts, det *model.Detection) error {
	nobody := x.Answer == model.AnswerNoData || x.Answer == model.AnswerNoStatement
	f, err := evaluate(ctx, det, facts, e.eval)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		f, _ = held(det, f)
	}
	switch {
	case x.Answer == model.AnswerHasIt: // somebody else says so already
		return nil
	case err != nil || f == nil || f.Verdict == model.VerdictVersionUnknown:
		if nobody {
			x.Answer, x.Detection, x.Unread = model.AnswerNotCompared, det.ID, true
			x.Reason = "Only a check that nobody has reviewed names this CVE, and it has found nothing here. That says nothing about this machine"
		}
		return nil
	}
	said := "Only a check that nobody has reviewed says so"
	if settled := x.Answer.Mark() == model.MarkHasNot && x.Finding != nil && x.Fixed != ""; settled {
		said += ". The maker calls it repaired in " + x.Fixed
	} else if x.Answer.Mark() == model.MarkHasNot {
		said += ". The version data calls the installed version not affected"
	}
	e.fromFinding(x, facts, f)
	if x.Detection, x.Unread, x.Reason = det.ID, true, said; f.Verdict == model.VerdictAffectedExposureUnknown && f.Reason.Unread != "" {
		x.Reason += ". " + f.Reason.Unread
	}
	return nil
}

// platform answers whether the release still gets security fixes.
func (e *Explainer) platform(x *model.Explanation, facts *model.Facts) {
	support, listed := e.set.Rows.Support(facts.OS)
	switch f := e.set.Rows.PlatformFinding(facts, time.Now()); {
	case f != nil:
		x.Finding, x.Answer, x.Verdict, x.Basis, x.Reason = f, model.AnswerHasIt, f.Verdict, f.Basis, f.Title
	case listed:
		x.Answer, x.Package, x.Installed, x.Reason = model.AnswerNotAffected, facts.OS.ID, facts.OS.VersionID, "It gets security fixes until "+support.EndOfSupport
	default:
		x.Answer, x.Reason = model.AnswerNoStatement, "The content does not say how long this release is supported"
	}
}

// steps collects the lines of one explanation.
type steps struct {
	mu   sync.Mutex
	list []model.TraceEvent
}

// maxSteps is how many lines an explanation has at most.
const maxSteps = 60

func (s *steps) tracer() *model.Tracer {
	return model.NewTracer(model.TraceNormal, func(_ model.TraceLevel, _ time.Time, e model.TraceEvent) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.list) < maxSteps {
			e.N = len(s.list) + 1
			s.list = append(s.list, e)
		}
	})
}

// dataFor returns the version data for one machine, as a scan takes it: some
// distributions are judged by the advisories that the machine itself has.
func (e *Explainer) dataFor(facts *model.Facts, id string) (*rows.Data, rows.Naming) {
	data := e.set.Rows.On(facts, time.Now())
	if data != e.set.Rows {
		return data, data.Named(id, facts.OS)
	}
	return data, e.namedFor(id, facts.OS)
}

// outside answers from the rows about something else than packages: programs and
// libraries that no package manager installed, the system of a device, and Windows. The
// answer that the packages gave stands in x when packaged is true. The more urgent one
// counts, as in a scan (results.join).
func (e *Explainer) outside(ctx context.Context, x *model.Explanation, facts *model.Facts, id string, packaged bool) {
	data, named := e.dataFor(facts, id)
	ended := id == model.ModelEOLID || strings.HasPrefix(id, model.ProgramEOLID+"-")
	if packaged && len(named.Programs) == 0 {
		return
	}
	j := newJudged(&scanner{data: data, started: time.Now(), eval: e.eval})
	switch {
	case packaged || ended && !facts.IsDevice():
	case facts.IsWindows():
		if named.Windows {
			j.windows(facts)
		}
	default:
		if j.retired(facts); slices.Contains(named.Systems, facts.OS.ID) {
			j.system(facts)
		}
	}
	// Hundreds of programs on each of hundreds of machines have nothing to do with it.
	some := *facts
	some.Parts = slices.DeleteFunc(slices.Clone(facts.Parts), func(p model.Part) bool { return !ended && !slices.Contains(named.Programs, p.Name) })
	if j.parts(ctx, &some); ctx.Err() != nil {
		return
	}
	fresh := model.Explanation{ID: x.ID, System: x.System, Steps: x.Steps, Others: named.Others}
	if f := j.findings[id]; f != nil {
		if had := x.Finding; had != nil && x.Answer.Mark() != model.MarkHasNot {
			both := *had
			f = joined(&both, f)
		}
		*x = fresh
		e.fromFinding(x, facts, f)
		return
	}
	if packaged && !slices.Contains([]model.WhyAnswer{model.AnswerNotInstalled, model.AnswerNoStatement, model.AnswerNoData}, x.Answer) {
		return // a package has decided, or could not be compared
	}
	why := "" // as in judged.became: whatever could not be looked at can be another installation
	for _, name := range append(slices.Clone(named.Programs), "") {
		why = cmp.Or(why, j.openPart[name])
	}
	there := slices.IndexFunc(some.Parts, func(p model.Part) bool { return p.Version != "" && p.Package == "" })
	fresh.Packages = slices.Concat(named.Programs, named.Systems)
	switch {
	case ended:
		fresh.Answer, fresh.Reason = model.AnswerNoStatement, "The last scan has found nothing on this machine that the content calls out of support under this name"
	case j.goodSystem[id]:
		fresh.Answer, fresh.Package, fresh.Installed, fresh.Reason = model.AnswerNotAffected, facts.OS.ID, cmp.Or(facts.OS.Build, facts.OS.VersionID), saysGood
	case j.goodPart[id] && there >= 0 && why == "":
		p := some.Parts[there]
		fresh.Answer, fresh.Package, fresh.Installed, fresh.Reason = model.AnswerNotAffected, p.Name, p.Version, saysGood
	case j.openSystem != "":
		fresh.Answer, fresh.Reason = model.AnswerNotCompared, capitalOf(model.WithoutQuotes(j.openSystem))
	case len(named.Programs) == 0 && packaged:
		return
	case len(named.Programs) == 0:
		fresh.Answer = model.AnswerNoData
		if len(named.Systems) > 0 || len(named.Here)+len(named.Distro)+len(named.Others) > 0 {
			fresh.Answer, fresh.Reason = model.AnswerNoStatement, "The content names it for other systems"
		}
	default:
		names := someOf(named.Programs)
		switch {
		case why != "":
			fresh.Answer, fresh.Reason = model.AnswerNotCompared, capitalOf(model.WithoutQuotes(why))
		case facts.Parts == nil:
			fresh.Answer, fresh.Reason = model.AnswerNoStatement, "The version data names "+names+", and no scan of this machine has looked for programs outside of packages"
		case packaged && x.Answer == model.AnswerNotInstalled:
			return // neither a package nor a program
		default:
			fresh.Answer, fresh.Reason = model.AnswerNoStatement, "The version data names "+names+", and the last scan has not found that outside of the packages"
		}
	}
	*x = fresh
}

const saysGood = "By its version it is repaired, or it never had the flaw"

func (e *Explainer) decide(ctx context.Context, x *model.Explanation, facts *model.Facts, id string) error {
	data, named := e.dataFor(facts, id)
	dets := e.byCVE[id]
	if own := e.byID[id]; own != nil && len(dets) == 0 {
		dets = []*model.Detection{own} // its id is no CVE
	}
	about := slices.Concat(named.Here, named.Distro)
	for _, det := range dets {
		for _, r := range det.Applicability.Rows {
			if r.Ecosystem != model.EcosystemProduct {
				about = append(append(about, r.Package), r.Binaries...)
			}
		}
	}
	log := &steps{}
	opts := e.eval
	if opts.Trace = log.tracer(); opts.Feeds != nil {
		opts.Feeds = data.For(facts.OS)
	}
	// The packages that no statement is about change nothing, and there are
	// hundreds of them on each of hundreds of machines.
	r := newResults(data, rows.Only(facts, about))
	r.facts = facts

	var own *model.Finding
	var failure error
	for _, det := range dets {
		f, err := evaluate(ctx, det, facts, opts)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if det.ID == id || failure == nil {
				failure = err
			}
			continue
		}
		r.answer(det, f, eval.Decides(det, facts, e.eval))
		if det.ID == id {
			own = f
		}
	}
	r.rows.TraceCVE(opts.Trace, id)
	x.Steps = log.list

	if own != nil {
		det := e.byID[id]
		x.Detection = id
		said := r.detection(det, own)
		if said.Finding != nil && !said.Finding.NoStatement && said.Finding.Verdict != model.VerdictNotApplicable {
			if said.Finding.Kind == model.FindingRows {
				x.Detection = "" // the version data had the more urgent answer
			}
			e.fromFinding(x, facts, said.Finding)
			return nil
		}
		e.silent(x, facts, r, named, e.covers(det, facts), about, own)
		return nil
	}
	if len(r.decided[id]) > 0 {
		// A detection answers for the CVE under one of its aliases, for the packages
		// that it decides about. Another package can still have the flaw.
		if f := r.data.Finding(r.rows, id, r.decided[id]); f != nil {
			e.fromFinding(x, facts, f)
			return nil
		}
	}
	// A detection that found the software and could not decide about it leaves this
	// CVE as open as its own, so its answer counts too.
	for _, a := range r.answers {
		if len(r.decided[id]) > 0 || a.finding.Verdict != model.VerdictNotApplicable && r.rows.State(id, nil) == rows.NoRow {
			x.Answer, x.Through = model.AnswerOtherEntry, a.det.ID
			return nil
		}
	}
	switch r.rows.State(id, nil) {
	case rows.Affected, rows.Undetermined:
		e.fromFinding(x, facts, r.data.Finding(r.rows, id, nil))
	case rows.NotAffected:
		if f := r.rows.Settled(id); f != nil {
			e.fromFinding(x, facts, f)
			return nil
		}
		x.Answer = model.AnswerNotAffected
	default:
		if failure != nil {
			x.Answer, x.Detection, x.Reason = model.AnswerNotRun, id, "It failed on this machine: "+model.TraceText(failure.Error(), 400)
			return nil
		}
		if why, skipped := e.skipped[id]; skipped && !named.Covered {
			x.Answer, x.Detection, x.Reason = model.AnswerNotRun, id, "It could not be loaded: "+model.TraceText(why, 400)
			return nil
		}
		covered := slices.ContainsFunc(dets, func(det *model.Detection) bool { return e.covers(det, facts) })
		e.silent(x, facts, r, named, covered, about, nil)
	}
	return nil
}

// covers reports whether the rows of a detection speak for the release of the
// machine, or for a program wherever it comes from. "Not installed" from any other
// detection would only mean that the package has another name here.
func (e *Explainer) covers(det *model.Detection, facts *model.Facts) bool {
	return slices.ContainsFunc(det.Applicability.Rows, func(r model.Row) bool {
		return r.Ecosystem == model.EcosystemProduct || r.Distro == facts.OS.ID && model.ReleaseMatches(r.Release, facts.OS.VersionID)
	})
}

// fromFinding turns the verdict of the scan into one of the ten answers.
func (e *Explainer) fromFinding(x *model.Explanation, facts *model.Facts, f *model.Finding) {
	x.Finding, x.Verdict, x.Basis = f, f.Verdict, f.Basis
	x.Package, x.Installed, x.Fixed, x.Missing = f.Package, f.InstalledVersion, f.FixedVersion, f.MissingFacts
	row := f.MatchedRow
	if row != nil {
		x.Source, x.From = row.Source, row.Introduced
		x.Packages = []string{row.Package}
	} else if f.Origin != nil && f.Origin.Row != nil {
		x.Source, x.Packages = f.Origin.Row.Source, []string{f.Origin.Row.Package}
	}
	note := func() string {
		if len(f.Notes) == 0 {
			return ""
		}
		return model.WithoutQuotes(f.Notes[0])
	}
	switch f.Verdict {
	case model.VerdictExposed, model.VerdictAffectedNotExposed, model.VerdictAffectedExposureUnknown, model.VerdictPotential:
		x.Answer = model.AnswerHasIt
		if x.Fixed != "" {
			x.Op = "<"
		}
		for _, a := range f.Affected {
			if a.Subscription != "" && a.FixedVersion == x.Fixed {
				if x.Subscription = a.Subscription; a.InstalledIsHigher {
					x.Op = ""
				}
			}
		}
		if f.Verdict == model.VerdictAffectedExposureUnknown {
			x.Reason = model.WithoutQuotes(reasons(facts, f.MissingFacts...))
		}
	case model.VerdictVersionUnknown:
		x.Reason = note()
		switch {
		case len(f.MissingFacts) > 0:
			x.Answer = model.AnswerNotRead
			if why := reasons(facts, f.MissingFacts...); why != "" {
				x.Reason = model.WithoutQuotes(why)
			}
		case f.Basis == model.BasisUndetermined:
			x.Answer = model.AnswerNotCompared
			if x.Reason == "" {
				x.Reason = "The vendor has not said yet whether " + x.Package + " is affected"
			}
		default:
			x.Answer = model.AnswerNotCompared
		}
	default: // not_affected
		x.Answer, x.Op = model.AnswerRepaired, ">="
		older := false
		if row != nil && row.Introduced != "" {
			c, err := compareVersions(row, x.Installed, row.Introduced)
			older = err == nil && c < 0
		}
		switch {
		case row != nil && row.Status == model.StatusNotAffected:
			x.Answer, x.Op, x.From = model.AnswerNotAffected, "", ""
		case older:
			x.Answer, x.Op = model.AnswerNotAffected, "<"
		case x.Fixed == "":
			// Another kernel runs, for example: the reason is in the note.
			x.Answer, x.Op, x.Reason = model.AnswerNotAffected, "", note()
		}
	}
}

func compareVersions(row *model.Row, a, b string) (int, error) {
	return vercmp.Compare(row.Ecosystem.Scheme(), a, b)
}

// silent answers when neither a detection nor a row decided anything. This is
// where a list of findings would show nothing, so every way to end up here has an
// answer of its own, and "not installed" is given only when somebody who speaks for
// this release has named the package.
func (e *Explainer) silent(x *model.Explanation, facts *model.Facts, r *results, named rows.Naming, covered bool, about []string, f *model.Finding) {
	x.Source.Name, x.FeedTime = named.Feed, named.FeedTime
	packages := named.Here
	if len(packages) == 0 {
		packages = named.Distro
	}
	if len(packages) == 0 {
		packages = about
	}
	packages = slices.Compact(slices.Sorted(slices.Values(packages)))
	x.Packages, x.Others = packages, named.Others
	if why, open := r.rows.Open(x.ID, packages); open {
		x.Answer, x.Reason = model.AnswerNotCompared, model.WithoutQuotes(why)
		return
	}
	there := thereOf(facts, packages)
	switch {
	case named.TakenBack && f == nil:
		x.Answer, x.Reason = model.AnswerNoData, "The content has taken back what it said about this CVE"
	case named.Lost != "" && !covered:
		x.Answer, x.Reason = model.AnswerNotRun, capitalOf(named.Lost)
	case f != nil && f.NoStatement, r.rows.WithoutRow(x.ID), len(there) > 0:
		x.Answer = model.AnswerNoStatement
		if len(there) > 0 {
			x.Package = there[0]
			x.Installed = versionOf(facts, there[0])
			x.Reason = strings.TrimSpace(x.Package+" "+x.Installed) + " is installed"
		}
	case covered, len(named.Here) > 0:
		x.Answer = model.AnswerNotInstalled
	case len(named.Others) > 0 || len(named.Distro) > 0 || len(about) > 0:
		// What other releases of the distribution call the package does not say what it
		// is called here: python3.11 is not there, and python3.12 can have the flaw.
		x.Answer = model.AnswerNoStatement
		switch {
		case !named.Covered:
			x.Reason = "The content has no version data for " + x.System
		case len(named.Distro) > 0:
			x.Reason = "Other releases of the distribution name " + someOf(named.Distro) + ", which is not on this machine"
		}
	default:
		x.Answer = model.AnswerNoData
	}
}

// thereOf returns those of some packages that are there, by the name of the
// binary or of the source package.
func thereOf(facts *model.Facts, names []string) []string {
	have := make(map[string]bool, 2*len(facts.Pkg))
	for bin, p := range facts.Pkg {
		source, _ := kernels.Alias(p.EffectiveSource(bin), "")
		have[bin], have[source] = true, true
	}
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !have[name] })
}

// someOf names at most three packages.
func someOf(names []string) string {
	if n := len(names); n > 3 {
		return strings.Join(names[:3], ", ") + fmt.Sprintf(" and %d more", n-3)
	}
	return strings.Join(names, ", ")
}

func capitalOf(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// versionOf is the installed version of a package by its own name or that of its
// source.
func versionOf(facts *model.Facts, name string) string {
	if p, ok := facts.Pkg[name]; ok {
		return p.Version
	}
	for _, bin := range slices.Sorted(maps.Keys(facts.Pkg)) {
		p := facts.Pkg[bin]
		if source, version := kernels.Alias(p.EffectiveSource(bin), p.EffectiveSourceVersion()); source == name {
			return version
		}
	}
	return ""
}
