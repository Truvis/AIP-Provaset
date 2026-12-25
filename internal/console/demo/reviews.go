package demo

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The review workspace of the sample: files that wait for a person.

type reviews struct {
	core.UnimplementedReviews
	services
}

// reviewDir is the directory that the configuration of the sample names.
const reviewDir = "/srv/provaset/detections"

// reviewFile is a detection file in the directory.
type reviewFile struct {
	det    *model.Detection
	at     time.Time
	issues []model.Issue
	failed string // the embedded test that fails
	// edits counts how often somebody saved the file meanwhile.
	edits int
	// names are the reviewers that the file has.
	names []string
	// written is the digest that an approval left.
	written string
}

// digest is that of the bytes. It changes with every edit and with a name.
func (d *reviewFile) digest() string {
	x := *d.det
	x.Provenance.ReviewedBy = d.names
	x.Provenance.PipelineVersion += strings.Repeat("+", d.edits)
	return digestOf(&x)
}

func (d *reviewFile) tests() []model.TestResult {
	out := []model.TestResult{}
	for _, t := range d.det.Tests {
		r := model.TestResult{Name: t.Name, Passed: t.Name != d.failed, Want: t.Expect}
		if !r.Passed {
			r.Got, r.Message = &model.Finding{Verdict: model.VerdictExposed, Basis: model.BasisConditionMet}, "verdict is exposed, want affected_not_exposed"
		}
		out = append(out, r)
	}
	return out
}

// draftOf makes the two files that are no detection of the content yet.
func draftOf(id, title, summary, pkg, fixed, expr, description, quote string, tests ...model.Test) *model.Detection {
	link := "https://www.cve.org/CVERecord?id=" + id
	return &model.Detection{SchemaVersion: "1.0", ID: id, Title: title, Summary: summary, Severity: model.Severity{Label: model.LevelHigh}, References: []model.Reference{{URL: link, Kind: model.RefCVE}},
		Applicability: model.ApplicabilityRows{Rows: []model.Row{{ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: pkg, PackageKind: model.PackageSource, Fixed: fixed, Status: model.StatusFixed,
			Source: model.RowSource{Name: debianTracker.Name, URL: debianTracker.URL + id, Licence: "unstated"}}}},
		Requires:   []model.FactRequest{},
		Exposure:   &model.Condition{Expr: expr, Description: description, Origin: model.OriginModel, Evidence: []model.Quote{{Quote: quote, URL: link}}},
		Validation: model.Validation{Tier: model.TierT3}, Provenance: model.Provenance{AuthoredBy: model.AuthorPipeline, Sources: []model.SourceRef{{URL: link}}}, Tests: tests}
}

func expects(v model.Verdict, names ...string) []model.Test {
	var out []model.Test
	for _, n := range names {
		out = append(out, model.Test{Name: n, Expect: model.Expectation{Verdict: v}})
	}
	return out
}

// addReviews puts the files into the directory, and the decisions of the past.
func (w *World) addReviews() {
	lindqvist, moreau := w.person("r.lindqvist"), w.person("a.moreau")
	all := load().detections
	add := func(d *model.Detection, when time.Time) *reviewFile {
		x := &reviewFile{det: d, at: when, names: d.Provenance.ReviewedBy}
		w.drafts = append(w.drafts, x)
		return x
	}
	changed := add(all["CVE-2024-6387"], at(2026, 12, 24, 21, 10))
	changed.edits = 1
	add(all["CVE-2022-41741"], at(2026, 12, 24, 23, 51))
	add(all["CVE-2025-26465"], at(2026, 12, 24, 23, 52))
	dump := add(draftOf("CVE-2025-4598", "A vulnerability was found in systemd-coredump", "A crash of a program with special rights can leave its memory where another user reads it.", "systemd", "252.38-1~deb12u1",
		`kv["/proc/sys/fs"]["suid_dumpable"][0] != "0"`, "The kernel writes the memory of programs with special rights when they crash.", "A vulnerability was found in systemd-coredump.",
		append(expects(model.VerdictExposed, "Debian 12, suid_dumpable is 2", "Debian 12, the key is absent"), append(expects(model.VerdictAffectedNotExposed, "suid_dumpable is 0"), expects(model.VerdictNotAffected, "Debian 12 with the fixed package")...)...)...), at(2026, 12, 23, 16, 2))
	dump.failed = "suid_dumpable is 0"
	dump.issues = []model.Issue{{Severity: model.SeverityError, Code: model.IssueRequiresMissing, Path: "/exposure/expr", Message: "the expression reads kv and no entry of requires asks for the file"}}
	restart := add(draftOf("CVE-2024-48990", "Qualys discovered that needrestart, before version 3.8, allows local attackers to execute arbitrary code as root", "needrestart runs the Python interpreter with an environment that a local user controls.", "needrestart", "3.6-4+deb12u1",
		`kv["/etc/needrestart/needrestart.conf"]["interpscan"][0] == "1"`, "The scan of interpreters is switched on.", "Qualys discovered that needrestart, before version 3.8, allows local attackers to execute arbitrary code as root",
		append(expects(model.VerdictExposed, "interpscan is 1"), append(expects(model.VerdictAffectedNotExposed, "interpscan is 0", "the key is absent"), expects(model.VerdictNotAffected, "Debian 12 with the fixed package")...)...)...), at(2026, 12, 22, 10, 47))
	if w.opts.Hostile {
		for _, d := range w.drafts {
			d.det = hostileDetection(d.det)
			d.issues = append(slices.Clone(d.issues), model.Issue{Severity: model.SeverityWarning, Code: "sample", Path: Hostile, Message: Hostile})
		}
	}
	past := func(id, sha string, decision core.ReviewDecision, by core.Actor, when time.Time, comment string) {
		w.reviews = append(w.reviews, core.Review{ID: ID("review", id+when.String()), DetectionID: id, SHA256: sha, Decision: decision, Reviewer: by, Answers: []core.ChecklistAnswer{}, Comment: comment, At: when})
	}
	past("CVE-2024-48990", restart.digest(), core.ReviewRejected, moreau, at(2026, 12, 23, 11, 20), "The default is the wrong way round: without the setting, interpreter scanning is on.")
	past("CVE-2024-6387", digestOf(all["CVE-2024-6387"]), core.ReviewApproved, moreau, at(2026, 12, 12, 15, 31), "Row for Alpine 3.21 is missing, does not block.")
	past("CVE-2021-23017", digestOf(all["CVE-2021-23017"]), core.ReviewApproved, moreau, at(2026, 12, 12, 14, 5), "")
	past("CVE-2024-47176", digestOf(all["CVE-2024-47176"]), core.ReviewApproved, lindqvist, at(2026, 12, 11, 9, 12), "")
}

// EditReviewFile saves a file of the review workspace again, as another person
// would do it while somebody reads.
func (w *World) EditReviewFile(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range w.drafts {
		if d.det.ID == id {
			d.edits++
			d.at = w.now().Add(8 * time.Minute)
		}
	}
}

// FinishReviews gives every file the name of a reviewer.
func (w *World) FinishReviews() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range w.drafts {
		d.names = []string{"A. Moreau"}
		d.written = d.digest()
	}
}

func (w *World) reviewItem(d *reviewFile) core.ReviewItem {
	x := core.ReviewItem{DetectionID: d.det.ID, Title: d.det.Title, SHA256: d.digest(), ModifiedAt: d.at, ReviewedBy: d.names, Issues: append([]model.Issue{}, d.issues...)}
	for _, t := range d.tests() {
		x.TestsPassed += btoi(t.Passed)
		x.TestsTotal++
	}
	count := func(c model.Condition) {
		x.Conditions++
		x.ModelConditions += btoi(c.Origin == model.OriginModel)
	}
	if d.det.Exposure != nil {
		count(*d.det.Exposure)
	}
	for _, m := range d.det.Mitigations {
		count(m.Condition)
	}
	for i := range w.reviews { // the newest first
		if r := &w.reviews[i]; r.DetectionID == d.det.ID {
			if x.Last == nil {
				x.Last = r
			}
			x.Changed = x.Changed || r.Decision == core.ReviewApproved && x.SHA256 != d.written
		}
	}
	x.Ready = !model.HasErrors(x.Issues) && x.TestsPassed == x.TestsTotal
	return x
}

// waitingReviews are the files that no person has approved as they are.
func (w *World) waitingReviews() []core.ReviewItem {
	out := []core.ReviewItem{}
	for _, d := range w.drafts {
		if x := w.reviewItem(d); len(d.names) == 0 || x.Changed {
			out = append(out, x)
		}
	}
	return out
}

func (s reviews) Directory(ctx context.Context, p core.Principal) (string, error) {
	_, done := s.open(ctx)
	defer done()
	return reviewDir, p.Require(core.RoleReviewer)
}

func (s reviews) List(ctx context.Context, p core.Principal) ([]core.ReviewItem, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return nil, err
	}
	return w.waitingReviews(), nil
}

func (w *World) reviewed(id string) (*reviewFile, error) {
	i, err := find(w.drafts, "detection file", func(d *reviewFile) bool { return d.det.ID == id })
	if err != nil {
		return nil, err
	}
	return w.drafts[i], nil
}

// checklist are the questions of docs/AUTHORING.md section 8, without the last
// one: the console writes the name itself.
var checklist = []string{
	"Each applicability row matches its feed today: package name, release, fixed version, status. The row's `source.url` opens the entry it was taken from.",
	"No fixed version was typed from memory or taken from a model.",
	"Every `quote` appears word for word at its `url`.",
	"The exposure expression tests the setting the quote names, in the file and under the key where the product really keeps it. This is the most common error in drafted conditions.",
	"The default is handled the right way round: an absent key counts as exposed when the vulnerable value is the default.",
	"`origin` is `model` wherever the vendor did not name the observable.",
	"No `kv` request targets a file that stores secrets as values.",
	"The exposure condition does not rest on runtime state alone.",
	"The tests cover every mitigation and every way a key can be absent, and each expected verdict is the one you would defend to a customer.",
	"Tier is `T3` or `T2` unless lab fixtures exist and are listed. `may_lower` is false unless a named approver has signed off on a `T1` validation.",
	"A change that removes a finding (a deleted row, a status changed to `not_affected`, a new mitigation) has the same evidence as a new condition would need.",
	"`provaset lint` passes with no error, and you have read the warnings.",
}

func (s reviews) Get(ctx context.Context, p core.Principal, id string) (core.ReviewDetail, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return core.ReviewDetail{}, err
	}
	d, err := w.reviewed(id)
	if err != nil {
		return core.ReviewDetail{}, err
	}
	out := core.ReviewDetail{Item: w.reviewItem(d), Detection: d.det, Tests: d.tests(), Earlier: []core.Review{}, Checklist: slices.Clone(checklist)}
	for _, r := range w.reviews {
		if r.DetectionID == id {
			out.Earlier = append(out.Earlier, r)
		}
	}
	return out, nil
}

func (s reviews) Evaluate(ctx context.Context, p core.Principal, detectionID, machineID string) (*model.Finding, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return nil, err
	}
	d, err := w.reviewed(detectionID)
	if err != nil {
		return nil, err
	}
	if model.HasErrors(d.issues) {
		return nil, core.Conflictf("The lint has errors for this file. Correct them first.")
	}
	m, err := w.machine(machineID)
	if err != nil {
		return nil, err
	}
	if m.LastError != "" {
		return nil, &core.Error{Code: core.CodeUnavailable, Message: "The machine could not be read: " + cmp.Or(m.raw, m.LastError)}
	}
	for _, f := range w.findings {
		if f.DetectionID == detectionID && f.Machine.ID == machineID && f.State == core.FindingOpen {
			return f.result, nil
		}
	}
	return &model.Finding{ID: detectionID, Verdict: model.VerdictNotAffected, Basis: model.BasisVersion, Evidence: []model.FactValue{{Path: "os.id", Value: strings.ToLower(strings.Fields(m.OS + " unknown")[0])}}, MissingFacts: []string{}, References: []model.Reference{}}, nil
}

func (s reviews) Decide(ctx context.Context, p core.Principal, in core.ReviewInput) (core.Review, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return core.Review{}, err
	}
	var problems core.Problems
	in.Comment = strings.TrimSpace(in.Comment)
	switch in.Decision {
	case core.ReviewApproved:
		for i, q := range checklist {
			at := slices.IndexFunc(in.Answers, func(a core.ChecklistAnswer) bool { return a.Question == q })
			if at < 0 {
				problems.Addf("answers", "Question %d of the checklist has no answer.", i+1)
			} else if !in.Answers[at].Yes {
				problems.Addf("answers", "Question %d of the checklist is answered with no. Reject the file and say what is missing.", i+1)
			}
		}
	case core.ReviewRejected:
		if in.Comment == "" {
			problems.Addf("comment", "Say what is wrong, so that the author can correct it.")
		}
	default:
		problems.Addf("decision", "The decision is approved or rejected.")
	}
	if err := problems.Err(); err != nil {
		return core.Review{}, err
	}
	d, err := w.reviewed(in.DetectionID)
	switch {
	case err != nil:
		return core.Review{}, err
	case d.digest() != in.SHA256:
		return core.Review{}, core.Conflictf("The file has changed since you opened it. Read it again before you decide.")
	case in.Decision == core.ReviewApproved && !w.reviewItem(d).Ready:
		return core.Review{}, core.Conflictf("This file cannot be approved: lint and tests must be repaired first.")
	}
	r := core.Review{ID: core.NewID(), DetectionID: in.DetectionID, SHA256: in.SHA256, Decision: in.Decision, Reviewer: p.Actor(), Answers: in.Answers, Comment: in.Comment, At: w.now()}
	if in.Decision == core.ReviewApproved {
		d.names = []string{cmp.Or(p.DisplayName, p.Name)}
		d.written = d.digest()
	}
	w.reviews = append([]core.Review{r}, w.reviews...)
	w.record(p, core.Action("review."+string(in.Decision)), "detection", in.DetectionID, in.DetectionID, nil)
	return r, nil
}

func (s reviews) History(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Review], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return core.List[core.Review]{}, err
	}
	return page("reviews", w.reviews, pg)
}
