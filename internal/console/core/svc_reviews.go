package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
)

// Actions of the review workspace in the audit log.
const (
	ActionReviewApprove  Action = "review.approve"
	ActionReviewReject   Action = "review.reject"
	ActionReviewEvaluate Action = "review.evaluate"
)

// ReviewOptions are the parts of the review workspace. The functions come from
// the scan engine, which this package does not import.
type ReviewOptions struct {
	// Dir is the directory of detection files. Empty switches the workspace
	// off.
	Dir string
	// Lint checks the bytes of a detection file. It is scan.Validate, which
	// also runs the embedded tests.
	Lint func(raw []byte) (*model.Detection, []model.Issue)
	// Test runs the embedded tests, for the page that shows each of them.
	Test func(det *model.Detection) []model.TestResult
	// Evaluate runs a detection against facts.
	Evaluate func(ctx context.Context, det *model.Detection, facts *model.Facts) (*model.Finding, error)
	// Gate is that of the dialer. Without one nothing is ever stopped.
	Gate *Gate
	// Now may be nil.
	Now func() time.Time
}

// ReviewService implements Reviews. A file is only ever opened by a name that
// the listing of the directory gave, and never outside of the directory. The
// one thing that is written is the name of the reviewer in a file.
type ReviewService struct {
	UnimplementedReviews
	store  Store
	engine Engine
	opts   ReviewOptions
	now    func() time.Time

	// decide makes one decision after the other.
	decide sync.Mutex
	mu     sync.Mutex
	// checked remembers the lint and the tests by digest: they take some
	// milliseconds for each file, and a list has many.
	checked map[string]reviewCheck
	// waiting is the number of files that wait, as it was at countedAt. Every
	// page of a reviewer shows it, and it takes reading every file.
	waiting   int
	countedAt time.Time
}

// waitingLife is how old that number can be. A decision here counts at once.
const waitingLife = time.Minute

// Waiting returns the number of files that List would return. It is 0 for
// somebody who is no reviewer.
func (s *ReviewService) Waiting(ctx context.Context, p Principal) (on bool, n int, err error) {
	if s.opts.Dir == "" {
		return false, 0, nil
	}
	if !p.Roles.Has(RoleReviewer) {
		return true, 0, nil
	}
	now := s.now()
	s.mu.Lock()
	n, fresh := s.waiting, !s.countedAt.IsZero() && now.Sub(s.countedAt) < waitingLife
	s.mu.Unlock()
	if fresh {
		return true, n, nil
	}
	root, err := s.open(p)
	if err != nil {
		return true, 0, err
	}
	defer root.Close()
	files, err := s.files(root)
	if err != nil {
		return true, 0, err
	}
	approved, err := s.approved(ctx)
	if err != nil {
		return true, 0, err
	}
	n = 0
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return true, 0, err
		}
		if f.read(root) != nil {
			continue
		}
		if waiting, _ := waits(f, approved); waiting {
			n++
		}
	}
	s.mu.Lock()
	s.waiting, s.countedAt = n, now
	s.mu.Unlock()
	return true, n, nil
}

type reviewCheck struct {
	det    *model.Detection
	issues []model.Issue
	tests  []model.TestResult
}

// NewReviewService makes the service.
func NewReviewService(store Store, engine Engine, opts ReviewOptions) *ReviewService {
	return &ReviewService{store: store, engine: engine, opts: opts, now: clock(opts.Now), checked: map[string]reviewCheck{}}
}

// reviewChecklist are the lines of docs/AUTHORING.md section 8, without the
// last one: the console writes the name itself. A test compares them.
var reviewChecklist = []string{
	"Each applicability row matches its feed today: package name, release, fixed version, status. The row's `source.url` opens the entry it was taken from.",
	"No fixed version was typed from memory or taken from a model.",
	"Every `quote` appears word for word at its `url`.",
	"The exposure expression tests the setting the quote names, in the file and under the key where the product really keeps it. This is the most common error in drafted conditions.",
	"The default is handled the right way round: an absent key counts as exposed when the vulnerable value is the default.",
	"`origin` is `model` wherever the vendor did not name the observable.",
	"Each short text (`met`, `not_met`, `setting`, `file`, `side_effect`) is true in every case in which its expression has that value, and a setting is the one that the vendor names.",
	"No `kv` request targets a file that stores secrets as values, or one with sections or repeated keys.",
	"Every default given to `setting` and `setting_on` is the default of the packaged version, with its source.",
	"The exposure condition does not rest on runtime state alone.",
	"The tests cover every mitigation and every way a key can be absent, and each expected verdict is the one you would defend to a customer.",
	"Tier is `T3` or `T2` unless lab fixtures exist and are listed. `may_lower` is false unless a named approver has signed off on a `T1` validation.",
	"A change that removes a finding (a deleted row, a status changed to `not_affected`, a new mitigation) has the same evidence as a new condition would need.",
	"`provaset lint` passes with no error, and you have read the warnings.",
}

// ReviewChecklist returns the questions that an approval answers with yes.
func ReviewChecklist() []string { return slices.Clone(reviewChecklist) }

func (s *ReviewService) open(p Principal) (*os.Root, error) {
	if err := p.Require(RoleReviewer); err != nil {
		return nil, err
	}
	if s.opts.Dir == "" {
		return nil, &Error{Code: CodeNotImplemented, Message: "The review workspace is switched off. It needs review.dir in the configuration."}
	}
	root, err := os.OpenRoot(s.opts.Dir)
	if err != nil {
		return nil, &Error{Code: CodeUnavailable, Message: "The directory of the review workspace cannot be opened.", Err: err}
	}
	return root, nil
}

// reviewName is the name of a detection file. Anything else in the directory
// is not looked at: a README, the files of git, a copy that an editor left.
var reviewName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$`)

// reviewFile is one file of the directory.
type reviewFile struct {
	id     string // the name without .json
	path   string // where it lies after links were followed, inside the directory
	mode   fs.FileMode
	when   time.Time
	raw    []byte
	sha256 string
	// problem is set when the file cannot be read as a detection file.
	problem string
}

// files lists the names. Links that lead out of the directory are left out,
// and so is everything that is not a file.
func (s *ReviewService) files(root *os.Root) ([]reviewFile, error) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, &Error{Code: CodeUnavailable, Message: "The directory of the review workspace cannot be read.", Err: err}
	}
	var out []reviewFile
	for _, e := range entries {
		if !reviewName.MatchString(e.Name()) {
			continue
		}
		where, info, err := follow(root, e.Name())
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, reviewFile{id: strings.TrimSuffix(e.Name(), ".json"), path: where, mode: info.Mode().Perm(), when: info.ModTime()})
	}
	return out, nil
}

// follow resolves links by hand, so that a file is later replaced where it is
// and a link stays a link. Every step goes through root, which refuses to
// leave the directory.
func follow(root *os.Root, name string) (string, fs.FileInfo, error) {
	for range 10 {
		info, err := root.Lstat(name)
		if err != nil {
			return "", nil, err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			return name, info, nil
		}
		to, err := root.Readlink(name)
		if err != nil {
			return "", nil, err
		}
		if filepath.IsAbs(to) {
			return "", nil, errors.New("the link leads out of the directory")
		}
		name = path.Join(path.Dir(name), filepath.ToSlash(to))
	}
	return "", nil, errors.New("too many links")
}

// read fills in the contents.
func (f *reviewFile) read(root *os.Root) error {
	file, err := root.Open(f.path)
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, model.MaxDetectionBytes+1))
	if err != nil {
		return err
	}
	f.raw, f.sha256 = raw, digestOf(raw)
	if len(raw) > model.MaxDetectionBytes {
		f.problem = fmt.Sprintf("The file is larger than %d bytes.", model.MaxDetectionBytes)
	}
	return nil
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// reviewers reads the names in a file without checking the rest of it.
func reviewers(raw []byte) []string {
	var doc struct {
		Provenance struct {
			ReviewedBy []string `json:"reviewed_by"`
		} `json:"provenance"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	return slices.DeleteFunc(doc.Provenance.ReviewedBy, func(s string) bool { return strings.TrimSpace(s) == "" })
}

// waits reports whether a file needs a review, and whether it had one before.
// A name in a file that the console knows nothing about came with git, and
// counts.
func waits(f reviewFile, approved map[string][]string) (waiting, changed bool) {
	if len(reviewers(f.raw)) == 0 {
		return true, false
	}
	written, known := approved[f.id]
	if known && !slices.Contains(written, f.sha256) {
		return true, true
	}
	return false, false
}

// check runs the lint and the tests, or takes them from the memory.
func (s *ReviewService) check(f reviewFile) reviewCheck {
	s.mu.Lock()
	c, ok := s.checked[f.sha256]
	s.mu.Unlock()
	if ok {
		return c
	}
	if f.problem != "" {
		c.issues = []model.Issue{{Severity: model.SeverityError, Code: "parse", Message: f.problem}}
	} else {
		c.det, c.issues = s.opts.Lint(f.raw)
		if c.det != nil {
			c.tests = s.opts.Test(c.det)
		}
	}
	s.mu.Lock()
	s.checked[f.sha256] = c
	s.mu.Unlock()
	return c
}

// item describes a file. last is the newest decision about the detection, nil
// without one.
func (s *ReviewService) item(f reviewFile, c reviewCheck, changed bool, last *Review) ReviewItem {
	item := ReviewItem{DetectionID: f.id, SHA256: f.sha256, ModifiedAt: f.when.UTC(), Changed: changed, ReviewedBy: reviewers(f.raw), Last: last, Issues: slices.Clone(c.issues), TestsTotal: len(c.tests)}
	if c.det != nil {
		item.Title = c.det.Title
		item.Conditions, item.ModelConditions = conditionsOf(c.det)
		if c.det.ID != f.id {
			item.Issues = append(item.Issues, model.Issue{Severity: model.SeverityError, Code: "file_name", Path: "/id",
				Message: fmt.Sprintf("The file is named %s.json and holds the detection %s. The scanner would not load it.", f.id, Visible(c.det.ID, 100))})
		}
	}
	for _, t := range c.tests {
		if t.Passed {
			item.TestsPassed++
		}
	}
	if item.Issues == nil {
		item.Issues = []model.Issue{}
	}
	item.Ready = c.det != nil && !model.HasErrors(item.Issues) && model.AllPassed(c.tests)
	return item
}

// conditionsOf counts the conditions, and those that a model wrote and no
// vendor text names.
func conditionsOf(det *model.Detection) (all, byModel int) {
	count := func(origin model.Origin) {
		if all++; origin == model.OriginModel {
			byModel++
		}
	}
	if det.Exposure != nil {
		count(det.Exposure.Origin)
	}
	for _, m := range det.Mitigations {
		count(m.Origin)
	}
	return all, byModel
}

func (s *ReviewService) approved(ctx context.Context) (map[string][]string, error) {
	return query(ctx, s.store, func(ctx context.Context, r Reader) (map[string][]string, error) { return r.ApprovedFiles(ctx) })
}

func (s *ReviewService) List(ctx context.Context, p Principal) ([]ReviewItem, error) {
	root, err := s.open(p)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files, err := s.files(root)
	if err != nil {
		return nil, err
	}
	approved, err := s.approved(ctx)
	if err != nil {
		return nil, err
	}
	latest, err := query(ctx, s.store, func(ctx context.Context, r Reader) (map[string]Review, error) { return r.LatestReviews(ctx) })
	if err != nil {
		return nil, err
	}
	out := []ReviewItem{}
	inUse := map[string]bool{}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := f.read(root); err != nil {
			continue // gone since the listing, or a link that leaves the directory
		}
		waiting, changed := waits(f, approved)
		if !waiting {
			continue
		}
		inUse[f.sha256] = true
		var last *Review
		if r, ok := latest[f.id]; ok {
			last = &r
		}
		out = append(out, s.item(f, s.check(f), changed, last))
	}
	s.mu.Lock()
	for digest := range s.checked {
		if !inUse[digest] {
			delete(s.checked, digest)
		}
	}
	s.mu.Unlock()
	return out, nil
}

// find returns the file of a detection. The id of the request is compared with
// the names of the listing and is never part of a path.
func (s *ReviewService) find(root *os.Root, detectionID string) (reviewFile, error) {
	files, err := s.files(root)
	if err != nil {
		return reviewFile{}, err
	}
	i := slices.IndexFunc(files, func(f reviewFile) bool { return f.id == detectionID })
	if i >= 0 {
		f := files[i]
		if err := f.read(root); err == nil {
			return f, nil
		}
	}
	return reviewFile{}, NotFoundf("There is no such detection file, or no longer.")
}

func (s *ReviewService) Get(ctx context.Context, p Principal, detectionID string) (ReviewDetail, error) {
	root, err := s.open(p)
	if err != nil {
		return ReviewDetail{}, err
	}
	defer root.Close()
	f, err := s.find(root, detectionID)
	if err != nil {
		return ReviewDetail{}, err
	}
	approved, err := s.approved(ctx)
	if err != nil {
		return ReviewDetail{}, err
	}
	earlier, err := query(ctx, s.store, func(ctx context.Context, r Reader) (List[Review], error) {
		return r.Reviews(ctx, f.id, Page{Limit: MaxPageSize})
	})
	if err != nil {
		return ReviewDetail{}, err
	}
	_, changed := waits(f, approved)
	c := s.check(f)
	var last *Review
	if len(earlier.Items) > 0 {
		last = &earlier.Items[0]
	}
	return ReviewDetail{Item: s.item(f, c, changed, last), Detection: c.det, Tests: c.tests, Earlier: earlier.Items, Checklist: ReviewChecklist()}, nil
}

func (s *ReviewService) Evaluate(ctx context.Context, p Principal, detectionID, machineID string) (*model.Finding, error) {
	root, err := s.open(p)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := checkID(machineID, "machine"); err != nil {
		return nil, err
	}
	f, err := s.find(root, detectionID)
	if err != nil {
		return nil, err
	}
	c := s.check(f)
	// A file with an error can ask for anything. The lint is what keeps a
	// request inside the catalogue of facts.
	if c.det == nil || model.HasErrors(c.issues) {
		return nil, Conflictf("The lint has errors for this file. Correct them first.")
	}
	m, err := query(ctx, s.store, func(ctx context.Context, r Reader) (Machine, error) { return r.Machine(ctx, machineID) })
	if err != nil {
		return nil, err
	}
	if m.Removed() {
		return nil, NotFoundf("This machine does not exist, or no longer.")
	}
	if err := s.opts.Gate.Err(); err != nil {
		return nil, err
	}
	now := s.now()
	entry := p.Entry(now, ActionReviewEvaluate, Object{Kind: "detection", ID: f.id})
	entry.Details = map[string]string{"machine": m.Name, "sha256": f.sha256}
	if err := s.store.Update(ctx, func(tx Tx) error { return tx.AddAudit(ctx, entry) }); err != nil {
		return nil, err
	}
	facts, err := s.collect(ctx, m, c.det)
	if err != nil {
		return nil, err
	}
	finding, err := s.opts.Evaluate(ctx, c.det, facts)
	if err != nil {
		return nil, &Error{Code: CodeConflict, Message: "The detection could not be evaluated on this machine: " + Visible(err.Error(), 500), Err: err}
	}
	return finding, nil
}

// collect reads what a detection needs from a machine, until somebody stops
// everything.
func (s *ReviewService) collect(ctx context.Context, m Machine, det *model.Detection) (*model.Facts, error) {
	ctx, done := s.opts.Gate.Hold(ctx)
	defer done()
	facts, err := s.engine.CollectFacts(ctx, m, det)
	if stopped := StoppedBy(ctx); stopped != nil {
		return nil, stopped // what was read may be a part
	}
	return facts, err
}

func (s *ReviewService) Decide(ctx context.Context, p Principal, in ReviewInput) (Review, error) {
	root, err := s.open(p)
	if err != nil {
		return Review{}, err
	}
	defer root.Close()
	// Only a person reviews. A token has a user behind it, but nobody has read
	// anything when a program sends a decision.
	if p.Kind != KindUser {
		return Review{}, &Error{Code: CodeForbidden, Message: "A review is made by a person who is signed in."}
	}
	in.Comment = strings.TrimSpace(in.Comment)
	if err := checkReview(in); err != nil {
		return Review{}, err
	}

	s.decide.Lock()
	defer s.decide.Unlock()
	f, err := s.find(root, in.DetectionID)
	if err != nil {
		return Review{}, err
	}
	if f.sha256 != in.SHA256 {
		return Review{}, Conflictf("The file has changed since you opened it. Read it again before you decide.")
	}
	approved, err := s.approved(ctx)
	if err != nil {
		return Review{}, err
	}
	waiting, changed := waits(f, approved)
	if !waiting {
		return Review{}, Conflictf("This file has a review already: %s.", Visible(strings.Join(reviewers(f.raw), ", "), 200))
	}
	now := s.now()
	r := Review{ID: NewID(), DetectionID: f.id, SHA256: f.sha256, Decision: in.Decision, Reviewer: p.Actor(), Answers: in.Answers, Comment: in.Comment, At: now}
	entry := p.Entry(now, ActionReviewReject, Object{Kind: "detection", ID: f.id})
	entry.Details = map[string]string{"sha256": f.sha256}
	if r.Decision == ReviewRejected {
		return r, s.store.Update(ctx, func(tx Tx) error {
			return errors.Join(tx.InsertReview(ctx, r), tx.AddAudit(ctx, entry))
		})
	}

	item := s.item(f, s.check(f), changed, nil)
	if !item.Ready {
		return Review{}, Conflictf("This file cannot be approved: %s", notReady(item))
	}
	name := p.DisplayName
	if name == "" {
		name = p.Name
	}
	signed, err := writeReviewer(f.raw, name)
	if err != nil {
		return Review{}, err
	}
	// The file with the name in it must pass everything too.
	after := reviewFile{id: f.id, raw: signed, sha256: digestOf(signed)}
	if again := s.item(after, s.check(after), false, nil); !again.Ready {
		return Review{}, Conflictf("With the name in it, the file would not pass: %s", notReady(again))
	}
	r.Written = after.sha256
	entry.Action, entry.Details["written_sha256"], entry.Details["name"] = ActionReviewApprove, r.Written, name

	// The file is written last. When the record cannot be stored, nothing was
	// written, and when the file cannot be written, there is no record.
	replaced := false
	err = s.store.Update(ctx, func(tx Tx) error {
		if err := errors.Join(tx.InsertReview(ctx, r), tx.AddAudit(ctx, entry)); err != nil {
			return err
		}
		if err := replaceFile(root, f, signed); err != nil {
			return err
		}
		replaced = true
		return nil
	})
	if err != nil && replaced { // the commit failed
		after.path, after.mode = f.path, f.mode
		err = errors.Join(err, replaceFile(root, after, f.raw))
	}
	if err != nil {
		return Review{}, err
	}
	s.mu.Lock()
	s.countedAt = time.Time{} // one file less waits
	s.mu.Unlock()
	return r, nil
}

// checkReview checks what the reviewer sent.
func checkReview(in ReviewInput) error {
	var p Problems
	if utf8.RuneCountInString(in.Comment) > MaxReason {
		p.Addf("comment", "A comment has at most %d characters.", MaxReason)
	}
	answers := map[string]bool{}
	for _, a := range in.Answers {
		if !slices.Contains(reviewChecklist, a.Question) {
			p.Addf("answers", "There is no question %q in the checklist.", Visible(a.Question, 60))
		}
		if utf8.RuneCountInString(a.Note) > MaxReason {
			p.Addf("answers", "A note has at most %d characters.", MaxReason)
		}
		answers[a.Question] = a.Yes
	}
	switch in.Decision {
	case ReviewApproved:
		for i, q := range reviewChecklist {
			if yes, answered := answers[q]; !answered {
				p.Addf("answers", "Question %d of the checklist has no answer.", i+1)
			} else if !yes {
				p.Addf("answers", "Question %d of the checklist is answered with no. Reject the file and say what is missing.", i+1)
			}
		}
	case ReviewRejected:
		if in.Comment == "" {
			p.Addf("comment", "Say what is wrong, so that the author can correct it.")
		}
	default:
		p.Addf("decision", "The decision is approved or rejected.")
	}
	return p.Err()
}

func notReady(item ReviewItem) string {
	for _, i := range item.Issues {
		if i.Severity == model.SeverityError {
			return Visible(i.Message, 300)
		}
	}
	return strconv.Itoa(item.TestsTotal-item.TestsPassed) + " of " + Plural(item.TestsTotal, "embedded test", "embedded tests") + " do not pass."
}

// writeReviewer puts a name into provenance.reviewed_by and leaves every other
// byte of the file as it is, so that the change in git is one line.
func writeReviewer(raw []byte, name string) ([]byte, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 200 || Visible(name, 0) != name {
		return nil, Conflictf("Your display name cannot be written into the file. An admin can change it.")
	}
	var value bytes.Buffer
	enc := json.NewEncoder(&value)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]string{name}); err != nil {
		return nil, err
	}
	names := bytes.TrimSpace(value.Bytes())

	provenance, err := member(raw, 0, "provenance")
	if err != nil {
		return nil, err
	}
	if provenance.count != 1 {
		return nil, Conflictf("The file needs exactly one \"provenance\".")
	}
	at, err := member(raw[:provenance.end], provenance.start, "reviewed_by")
	if err != nil {
		return nil, err
	}
	var out []byte
	switch at.count {
	case 0:
		out = slices.Concat(raw[:at.first], []byte(`"reviewed_by": `), names, []byte(", "), raw[at.first:])
	case 1:
		out = slices.Concat(raw[:at.start], names, raw[at.end:])
	default:
		return nil, Conflictf("The file has more than one \"reviewed_by\".")
	}

	// Whatever the text looked like, only this one value may be different.
	var before, after map[string]any
	if err := errors.Join(json.Unmarshal(raw, &before), json.Unmarshal(out, &after)); err != nil {
		return nil, Conflictf("The name could not be written into this file.")
	}
	p, ok := before["provenance"].(map[string]any)
	if !ok {
		return nil, Conflictf("\"provenance\" is no object.")
	}
	p["reviewed_by"] = []any{name}
	if !reflect.DeepEqual(before, after) {
		return nil, Conflictf("The name could not be written without changing something else in this file.")
	}
	return out, nil
}

// memberPlace is where the value of a key stands in an object.
type memberPlace struct {
	start, end int
	count      int
	first      int // where the first key of the object starts, or its end
}

// member finds a key of the object that starts at from. Text before it is
// skipped as white space only.
func member(raw []byte, from int, key string) (memberPlace, error) {
	var out memberPlace
	bad := Conflictf("The file cannot be read as JSON.")
	dec := json.NewDecoder(bytes.NewReader(raw[from:]))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return out, bad
	}
	out.first = from + int(dec.InputOffset())
	for out.first < len(raw) && strings.ContainsRune(" \t\r\n", rune(raw[out.first])) {
		out.first++
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return out, bad
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return out, bad
		}
		if t == key {
			out.end = from + int(dec.InputOffset())
			out.start = out.end - len(value)
			out.count++
		}
	}
	return out, nil
}

// replaceFile writes a file next to the old one and puts it in its place, so
// that a reader sees the old bytes or the new ones and never a part. It looks
// at the old bytes once more right before that.
func replaceFile(root *os.Root, old reviewFile, data []byte) (err error) {
	temp := path.Join(path.Dir(old.path), "."+NewID()+".tmp")
	w, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return &Error{Code: CodeUnavailable, Message: "The file cannot be written. The console needs write access to the directory of the review workspace.", Err: err}
	}
	defer func() {
		if err != nil {
			root.Remove(temp)
		}
	}()
	_, err = w.Write(data)
	err = errors.Join(err, w.Chmod(old.mode), w.Sync(), w.Close())
	if err != nil {
		return &Error{Code: CodeUnavailable, Message: "The file cannot be written.", Err: err}
	}
	now := reviewFile{path: old.path}
	if err := now.read(root); err != nil || now.sha256 != old.sha256 {
		return Conflictf("The file has changed since you opened it. Read it again before you decide.")
	}
	if err := root.Rename(temp, old.path); err != nil {
		return &Error{Code: CodeUnavailable, Message: "The file cannot be replaced.", Err: err}
	}
	// The new name must survive a power cut. Not every file system can do it.
	if dir, err := root.Open(path.Dir(old.path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

func (s *ReviewService) History(ctx context.Context, p Principal, page Page) (List[Review], error) {
	root, err := s.open(p)
	if err != nil {
		return List[Review]{}, err
	}
	root.Close()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Review], error) { return r.Reviews(ctx, "", page) })
}
