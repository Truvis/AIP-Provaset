package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The review: a file with a check that waits for a person, each question beside what it asks
// about. The list of these files is that of the checks with the filter "Waits for a review".

// newWaitRow says in which state a file is, and why.
func newWaitRow(x core.ReviewItem) waitRow {
	row := waitRow{Href: reviewHref(x.DetectionID), Title: title(x.Title, 200), ID: core.Visible(x.DetectionID, 100), State: "Ready to read", Tests: num(x.TestsPassed) + " of " + num(x.TestsTotal), Lint: "No error"}
	if row.Title == "" {
		row.Title = row.ID
	}
	errorsN := lintErrors(x.Issues)
	if errorsN > 0 {
		row.Lint = count(errorsN, "error", "errors")
	} else if n := len(x.Issues); n > 0 {
		row.Lint = count(n, "warning", "warnings")
	}
	last := x.Last
	switch {
	case x.Rejected():
		row.State, row.Sub = "Rejected", "by "+reviewerName(last.Reviewer)+", "+longDay(last.At)
	case !x.Ready:
		row.State, row.Sub = "Not ready", notReady(x, errorsN)
	case x.Changed, last != nil && last.Decision == core.ReviewRejected:
		row.Sub = "Changed since the last decision"
	}
	return row
}

func reviewHref(id string) string { return "/settings/content/review/" + url.PathEscape(id) }

func lintErrors(list []model.Issue) (n int) {
	for _, i := range list {
		n += btoi(i.Severity == model.SeverityError)
	}
	return n
}

func reviewerName(a core.Actor) string { return core.Visible(cmp.Or(a.DisplayName, a.Name), 100) }

// notReady says what has to be repaired before a file can be approved.
func notReady(x core.ReviewItem, errorsN int) string {
	var what []string
	if errorsN > 0 {
		what = append(what, "lint")
	}
	if n := x.TestsTotal - x.TestsPassed; n > 0 {
		what = append(what, plural(n, "a test", "%s tests"))
	} else if x.TestsTotal == 0 && errorsN == 0 {
		return "It has no tests"
	}
	return sentence(joinWords(what)) + " must be repaired first"
}

// ---------- one file ----------

// reviewQuestion is a line of the checklist in the words of the page, and
// where it stands there.
type reviewQuestion struct {
	ID, Short, Text, Hint string
	// Line is the line of docs/AUTHORING.md section 8. The service asks for an
	// answer to each of its lines, word for word.
	Line string
}

var reviewQuestions = []reviewQuestion{
	{"rows", "version rows", "Each row matches its feed today: package, release, fixed version, status.", "Open the sources of the rows you doubt. Each link leads to the entry.",
		"Each applicability row matches its feed today: package name, release, fixed version, status. The row's `source.url` opens the entry it was taken from."},
	{"memory", "no version from memory", "No fixed version was typed from memory or taken from a model.", "", "No fixed version was typed from memory or taken from a model."},
	{"quotes", "quotes", "Every quote stands word for word at its address.", "Provaset does not open the addresses. You do.", "Every `quote` appears word for word at its `url`."},
	{"tests-setting", "the setting", "The expression tests what the quote names, in the file and under the key where the product really keeps it.", "The most common error in drafted conditions.",
		"The exposure expression tests the setting the quote names, in the file and under the key where the product really keeps it. This is the most common error in drafted conditions."},
	{"default", "the default", "The default is the right way round. A key that is absent counts as exposed when the vulnerable value is the default.", "",
		"The default is handled the right way round: an absent key counts as exposed when the vulnerable value is the default."},
	{"setting-default", "defaults of settings", "Every default that a setting is given is the one of the packaged version, with its source.", "", "Every default given to `setting` and `setting_on` is the default of the packaged version, with its source."},
	{"origin", "who worded it", "The condition is marked as worded by a model wherever the vendor did not name the setting.", "", "`origin` is `model` wherever the vendor did not name the observable."},
	{"texts", "short texts", "Each short sentence is true whenever the expression has that value, and a setting is the one that the vendor names.", "People read these sentences in place of the expression.",
		"Each short text (`met`, `not_met`, `setting`, `file`, `side_effect`) is true in every case in which its expression has that value, and a setting is the one that the vendor names."},
	{"runtime", "running processes", "The condition does not rest on running processes alone.", "", "The exposure condition does not rest on runtime state alone."},
	{"secrets", "secrets", "No file that keeps secrets as values is read, and none with sections or repeated keys.", "", "No `kv` request targets a file that stores secrets as values, or one with sections or repeated keys."},
	{"cover", "tests", "The tests cover every mitigation and every way a key can be absent, and each expected verdict is one you would defend.", "",
		"The tests cover every mitigation and every way a key can be absent, and each expected verdict is the one you would defend to a customer."},
	{"tier", "tier", "The tier is T1 only with lab fixtures that are listed. A priority may be lowered only with a named approver.", "",
		"Tier is `T3` or `T2` unless lab fixtures exist and are listed. `may_lower` is false unless a named approver has signed off on a `T1` validation."},
	{"removes", "what takes a finding away", "What takes a finding away has the same evidence as a new condition: a deleted row, a status of not affected, a new mitigation.", "",
		"A change that removes a finding (a deleted row, a status changed to `not_affected`, a new mitigation) has the same evidence as a new condition would need."},
	{"lint", "lint", "You have read what lint says.", "", "`provaset lint` passes with no error, and you have read the warnings."},
}

// askedOf returns the questions for a checklist in the order of the page. A
// line that this page has no words for is asked in its own.
func askedOf(checklist []string) []reviewQuestion {
	var out []reviewQuestion
	for _, q := range reviewQuestions {
		if slices.Contains(checklist, q.Line) {
			out = append(out, q)
		}
	}
	for i, line := range checklist {
		if !slices.ContainsFunc(reviewQuestions, func(q reviewQuestion) bool { return q.Line == line }) {
			out = append(out, reviewQuestion{ID: "x" + itoa(i+1), Short: "question " + num(i+1), Text: core.Visible(strings.ReplaceAll(line, "`", ""), 600), Line: line})
		}
	}
	return out
}

// proof is a condition beside the sentences that it rests on.
type proof struct {
	Vendor      bool
	Expr        string
	Description string
	// Texts are the short texts, with what each of them is for.
	Texts  []Pair
	Quotes []Said
}

// texts adds those that the author wrote.
func (p *proof) texts(list []Pair) {
	for _, x := range list {
		if x.Text != "" {
			x.Text = core.Visible(x.Text, 200)
			p.Texts = append(p.Texts, x)
		}
	}
}

// testRow is an embedded test with its result.
type testRow struct {
	Name, Want, Message string
	Good                bool
}

// tried is the answer of the detection on one machine, read a moment ago.
type tried struct {
	Name    string
	Verdict string
	At      string
	Pair    *VersionPair
	Reads   [][]Reading
	Notes   []string
	Problem string
}

// stopped says why nothing was recorded.
type stopped struct {
	Lead, Text string
	Links      []Segment
	After      string
}

// verdictWords are the answers of the engine for who reads the tests of a check.
var verdictWords = map[model.Verdict]string{model.VerdictExposed: "Applies", model.VerdictAffectedNotExposed: "Does not apply", model.VerdictAffectedExposureUnknown: "Not checked, a value is missing", model.VerdictVersionUnknown: "Not checked, the version is not known",
	model.VerdictPotential: "Not checked, only a web address", model.VerdictNotAffected: "Has the fix", model.VerdictNotApplicable: "Not for this system"}

func verdictWord(v model.Verdict) string { return cmp.Or(verdictWords[v], core.Visible(string(v), 60)) }

// reviewItemPage is the data of settings-review.html.
type reviewItemPage struct {
	core.ReviewDetail
	ID, Title, File string
	Row             waitRow
	Lead, Text      string // about earlier decisions
	Said            string // the comment of the last decision
	Released        []fixedRow
	RowsSay         string
	Condition       *proof
	Mitigates       []proof
	Reads           []factLine
	Rows            []testRow
	TestsSay        string
	Machine         Field
	Tried           *tried
	Tier            []Pair
	Lint            []model.Issue
	Asked           map[string]Question
	Extra           []Question
	Total, Answered int
	Next            string // the first open question
	Form            *Form
	Comment         Field
	Name            string // of the reviewer
	Stop            *stopped
	// Fresh is set when the file is another one than the person has read.
	Fresh bool
	// Parts are the sections of the page with how many of their questions are answered.
	Parts []reviewPart
}

func (*reviewItemPage) Place() string { return "/settings/content" }
func (*reviewItemPage) Alone() bool   { return true }

func (s *Server) reviewShow(w http.ResponseWriter, r *Request) error {
	page, err := s.reviewData(r.Context(), r, NewForm(nil), nil)
	if err != nil {
		return err
	}
	return s.renderReview(w, r, http.StatusOK, page)
}

func (s *Server) renderReview(w http.ResponseWriter, r *Request, status int, page *reviewItemPage) error {
	title := "Review " + page.File
	if page.Stop != nil {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "settings-review", title, page)
}

// reviewData collects everything about one file. open are the questions that
// need another answer, with the reason.
// reviewPart is a section of the page.
type reviewPart struct {
	ID, Text        string
	Answered, Total int
}

// reviewSections are the sections with the questions that stand in each.
var reviewSections = []struct {
	id, text string
	asks     []string
}{{"rows", "Fixed versions", []string{"rows", "memory"}}, {"cond", "Condition", []string{"quotes", "tests-setting", "default", "setting-default", "origin", "texts", "runtime"}}, {"read", "What is read", []string{"secrets"}},
	{"tests", "Tests", []string{"cover"}}, {"tier", "Tier and lint", []string{"tier", "removes", "lint"}}}

func (s *Server) reviewData(ctx context.Context, r *Request, form *Form, open map[string]string) (*reviewItemPage, error) {
	id := r.PathValue("id")
	if id == "" || len(id) > 200 {
		return nil, core.NotFoundf("There is no such detection file.")
	}
	d, err := s.opts.Services.Reviews.Get(ctx, r.Principal, id)
	if err != nil {
		return nil, err
	}
	page := &reviewItemPage{ReviewDetail: d, ID: d.Item.DetectionID, File: core.Visible(d.Item.DetectionID, 100), Row: newWaitRow(d.Item), Form: form, Asked: map[string]Question{}, Name: core.Visible(cmp.Or(r.Principal.DisplayName, r.Principal.Name), 100), Lint: d.Item.Issues}
	page.Title = page.Row.Title
	page.earlier()
	for _, q := range askedOf(d.Checklist) {
		x := Question{ID: q.ID, Text: q.Text, Hint: q.Hint, Answer: form.Get("q-" + q.ID), Note: form.Get("q-" + q.ID + "-note"), Error: open[q.ID]}
		page.Total++
		if x.Answer == "yes" || x.Answer == "no" {
			page.Answered++
		} else if x.Answer = ""; page.Next == "" {
			page.Next = "#q-" + q.ID
		}
		if strings.HasPrefix(q.ID, "x") {
			page.Extra = append(page.Extra, x)
		} else {
			page.Asked[q.ID] = x
		}
	}
	for _, x := range reviewSections {
		part := reviewPart{ID: x.id, Text: x.text}
		for _, id := range x.asks {
			if q := page.Asked[id]; q.ID != "" {
				part.Total++
				part.Answered += btoi(q.Answer != "")
			}
		}
		page.Parts = append(page.Parts, part)
	}
	if len(page.Extra) > 0 {
		part := reviewPart{ID: "more", Text: "More questions", Total: len(page.Extra)}
		for _, q := range page.Extra {
			part.Answered += btoi(q.Answer != "")
		}
		page.Parts = append(page.Parts, part)
	}
	form.Name("comment", "comment", "the comment")
	page.Comment = form.Field(Field{ID: "comment", Label: "Comment", Type: "area", Rows: 3, MaxLength: core.MaxReason, Hint: "Needed to reject"})
	if d.Detection == nil {
		return page, nil
	}
	page.evidence()
	if page.Item.Ready || !model.HasErrors(page.Lint) {
		if page.Machine, err = s.machineChoice(ctx, r, form, id); err != nil {
			return nil, err
		}
	}
	return page, nil
}

// earlier says what became of the file before.
func (p *reviewItemPage) earlier() {
	x, last := p.Item, p.Item.Last
	if last == nil && len(p.Earlier) > 0 {
		last = &p.Earlier[0]
	}
	comment := func() { p.Said = core.Visible(last.Comment, 2000) }
	switch {
	case x.Rejected():
		p.Lead, p.Text = "Rejected by "+reviewerName(last.Reviewer)+", "+longDay(last.At), "The file has not changed since."
		comment()
	case x.Changed:
		p.Lead, p.Text = "Changed since its last review", "That approval does not count for this file."
	case last != nil && last.Decision == core.ReviewRejected:
		p.Lead, p.Text = "Changed since it was rejected", reviewerName(last.Reviewer)+", "+longDay(last.At)
		comment()
	case len(x.ReviewedBy) > 0:
		p.Lead, p.Text = "This file has a review", core.Visible(strings.Join(x.ReviewedBy, ", "), 200)
	default:
		p.Lead = "Nobody has read this file yet"
	}
}

// evidence puts the parts of the file beside what they rest on.
func (p *reviewItemPage) evidence() {
	d := p.Detection
	sources := map[string]bool{}
	for i := range d.Applicability.Rows {
		row := &d.Applicability.Rows[i]
		x := fixedRow{System: cmp.Or(platformName(core.Fix{Distro: row.Distro, Release: row.Release}.Platform()), "Any system"), Package: core.Visible(row.Package, 100), Fixed: core.Visible(row.Fixed, 120)}
		x.Href, _ = core.SafeLink(row.Source.URL)
		if row.Status == model.StatusNotAffected {
			x.Fixed, x.Note = "", "Not affected, says the maker"
		} else if x.Fixed == "" {
			x.Note = "No fix yet"
		}
		sources[row.Source.Name] = true
		p.Released = append(p.Released, x)
	}
	p.RowsSay = count(len(p.Released), "row", "rows") + " from " + count(len(sources), "source", "sources")
	proofOf := func(c *model.Condition) proof {
		x := proof{Vendor: c.Origin == model.OriginQuoted, Expr: c.Expr, Description: core.Visible(c.Description, 2000)}
		for _, q := range c.Evidence {
			x.Quotes = append(x.Quotes, Said{Text: q.Quote, URL: q.URL})
		}
		x.texts([]Pair{{Name: "When it holds", Text: c.Met}, {Name: "When it does not", Text: c.NotMet}})
		return x
	}
	if d.Exposure != nil {
		x := proofOf(d.Exposure)
		p.Condition = &x
	}
	for i := range d.Mitigations {
		m := &d.Mitigations[i]
		x := proofOf(&m.Condition)
		x.texts([]Pair{{Name: "Setting", Text: m.Setting}, {Name: "File", Text: m.File}, {Name: "Side effect", Text: m.SideEffect}})
		p.Mitigates = append(p.Mitigates, x)
	}
	for _, f := range d.Requires {
		name := strings.TrimSpace(string(f.Fact) + " " + cmp.Or(f.Path, f.Name))
		if f.Key != "" {
			name += " " + f.Key
		}
		from := requestFrom(f)
		if f.Fact == model.FactSSHD {
			from = "sshd -T, or the files when that fails"
		}
		p.Reads = append(p.Reads, factLine{Fact: core.Visible(name, 200), From: from})
	}
	passed := 0
	for _, t := range p.Tests {
		row := testRow{Name: core.Visible(t.Name, 400), Want: verdictWord(t.Want.Verdict), Good: t.Passed}
		if passed += btoi(t.Passed); !t.Passed {
			row.Message = core.Visible(t.Message, 400)
		}
		p.Rows = append(p.Rows, row)
	}
	p.TestsSay = num(passed) + " of " + count(len(p.Tests), "test", "tests") + " as expected"
	v := d.Validation
	p.Tier = []Pair{{Name: "Tier", Text: map[model.Tier]string{model.TierT1: "T1, checked in the lab", model.TierT2: "T2, from structured data alone", model.TierT3: "T3, from an advisory"}[v.Tier]},
		{Name: "Lab fixtures", Text: core.Visible(strings.Join(v.Fixtures, ", "), 400)}, {Name: "May lower a priority", Text: "No"},
		{Name: "Drafted by", Text: map[string]string{model.AuthorHuman: "A person", model.AuthorPipeline: "The pipeline, from its own stages", model.AuthorAIAssisted: "A model, with a person"}[d.Provenance.AuthoredBy]}}
	if p.Tier[0].Text == "" {
		p.Tier[0].Text = core.Visible(string(v.Tier), 40)
	}
	if len(v.Fixtures) == 0 {
		p.Tier[1].Text, p.Tier[1].None = "None", true
	}
	if v.MayLower {
		p.Tier[2].Text = "Yes, approved by " + core.Visible(cmp.Or(strings.Join(v.ApprovedBy, ", "), "nobody"), 200)
	}
	if p.Tier[3].Text == "" {
		p.Tier[3].Text = core.Visible(d.Provenance.AuthoredBy, 100)
	}
}

// machineChoice is the field for the machine that the detection is tried on:
// a list as long as it fits on a page, else the name.
func (s *Server) machineChoice(ctx context.Context, r *Request, form *Form, detectionID string) (Field, error) {
	yes := true
	list, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Enabled: &yes}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return Field{}, err
	}
	hits, err := s.opts.Services.Findings.List(ctx, r.Principal, core.FindingFilter{DetectionID: detectionID, States: openStates()}, core.SortFindingUrgency, core.Descending, core.Page{Limit: 20})
	if err != nil {
		return Field{}, err
	}
	// Those that the detection hits come first.
	first := map[string]int{}
	for i, f := range hits.Items {
		first[f.Machine.ID] = len(hits.Items) - i
	}
	machines := slices.DeleteFunc(slices.Clone(list.Items), func(m core.Machine) bool { return m.Kind == core.AccessWeb })
	slices.SortStableFunc(machines, func(a, b core.Machine) int { return first[b.ID] - first[a.ID] })
	field := Field{ID: "try", Name: "machine", Label: "Try it on a machine", Type: "select"}
	if list.Next != "" {
		field.Type, field.Hint = "text", "Type the name of one of your machines."
	}
	for _, m := range machines {
		if field.Type == "select" {
			field.Options = append(field.Options, Option{Value: m.ID, Text: core.Visible(m.Name, 200)})
		} else {
			field.Suggest = append(field.Suggest, core.Visible(m.Name, 200))
		}
	}
	return form.Field(field), nil
}

// machineNamed finds the machine of the field: an id from the list, or a name
// that somebody typed.
func (s *Server) machineNamed(ctx context.Context, r *Request, text string) (string, error) {
	if core.ValidID(text) {
		return text, nil
	}
	if text == "" {
		return "", core.Invalidf("machine", "Choose a machine.")
	}
	list, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Query: text}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return "", err
	}
	for _, m := range list.Items {
		if strings.EqualFold(m.Name, text) && m.Kind != core.AccessWeb {
			return m.ID, nil
		}
	}
	return "", core.Invalidf("machine", "There is no machine with this name.")
}

// reviewEvaluate reads one machine now and says what the detection makes of
// it. Nothing is stored, and the answers stay on the page.
func (s *Server) reviewEvaluate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	page, err := s.reviewData(r.Context(), r, form, nil)
	if err != nil {
		return err
	}
	out := &tried{At: "Read " + momentUTC(r.Now, r.Now) + ", nothing was stored"}
	page.Tried = out
	machine, err := s.machineNamed(r.Context(), r, form.Get("machine"))
	var f *model.Finding
	if err == nil {
		f, err = s.opts.Services.Reviews.Evaluate(r.Context(), r.Principal, page.Item.DetectionID, machine)
	}
	if err != nil {
		e := core.AsError(err)
		switch e.Code {
		case core.CodeInvalid, core.CodeConflict, core.CodeUnavailable, core.CodeNotFound:
			out.Problem = e.Message
			return s.renderReview(w, r, http.StatusOK, page)
		}
		return err
	}
	out.Verdict = verdictWord(f.Verdict)
	if f.InstalledVersion != "" {
		out.Pair = &VersionPair{Versions: newVersions(f.InstalledVersion, f.FixedVersion), First: "Installed", Second: "Fixed in"}
		if f.FixedVersion == "" {
			out.Pair.Second = ""
		}
	}
	eco := model.Ecosystem("")
	if f.MatchedRow != nil {
		eco = f.MatchedRow.Ecosystem
	}
	var condition, prevents []model.FactValue
	for _, e := range f.Evidence {
		if strings.HasPrefix(e.Path, "os.") || strings.HasPrefix(e.Path, "pkg.") || strings.HasPrefix(e.Path, "product.") {
			continue
		}
		if d := page.Detection; d != nil && slices.ContainsFunc(d.Mitigations, func(m model.Mitigation) bool { return asks(m.Expr, e.Path) }) && (d.Exposure == nil || !asks(d.Exposure.Expr, e.Path)) {
			prevents = append(prevents, e)
		} else {
			condition = append(condition, e)
		}
	}
	var missing []Reading
	for _, m := range f.MissingFacts {
		missing = append(missing, Reading{Path: core.Visible(strings.TrimPrefix(m, "kv."), 160), From: "it has no value that decides", Missing: true})
	}
	for _, group := range [][]model.FactValue{condition, prevents} {
		rows, also := readings(group, missing, eco)
		missing = nil
		if len(rows) > 0 {
			out.Reads = append(out.Reads, rows)
		}
		out.Notes = append(out.Notes, also...)
	}
	for _, n := range f.Notes {
		out.Notes = append(out.Notes, core.Visible(n, 300))
	}
	return s.renderReview(w, r, http.StatusOK, page)
}

// reviewDecide approves or rejects a file.
func (s *Server) reviewDecide(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, reviews := r.Context(), s.opts.Services.Reviews
	page, err := s.reviewData(ctx, r, form, nil)
	if err != nil {
		return err
	}
	in := core.ReviewInput{DetectionID: page.Item.DetectionID, SHA256: form.Get("sha256"), Comment: form.Get("comment")}
	switch form.Get("do") {
	case "approve":
		in.Decision = core.ReviewApproved
	case "reject":
		in.Decision = core.ReviewRejected
	case "count": // the Enter key in a note: nothing is decided, and every answer stays
		return s.renderReview(w, r, http.StatusOK, page)
	default:
		return core.Invalidf("do", "Choose to approve or to reject the file.")
	}
	if in.SHA256 != page.Item.SHA256 {
		return s.reviewChanged(w, r, page, in.SHA256)
	}
	open, unanswered, no := map[string]string{}, []Segment{}, []Segment{}
	for _, q := range askedOf(page.Checklist) {
		answer := form.Get("q-" + q.ID)
		link := Segment{Text: q.Short, Href: "#q-" + q.ID}
		switch {
		case answer == "yes" || answer == "no":
			in.Answers = append(in.Answers, core.ChecklistAnswer{Question: q.Line, Yes: answer == "yes", Note: form.Get("q-" + q.ID + "-note")})
			if answer == "no" && in.Decision == core.ReviewApproved {
				open[q.ID], no = "Approve needs a yes here. If something is wrong, reject the file and say what.", append(no, link)
			}
		case in.Decision == core.ReviewApproved:
			open[q.ID], unanswered = "Answer this before you approve.", append(unanswered, link)
		}
	}
	if len(open) > 0 {
		if page, err = s.reviewData(ctx, r, form, open); err != nil {
			return err
		}
		page.Stop = &stopped{Lead: "Nothing was recorded.", Text: plural(len(unanswered), "1 question has no answer yet: ", "%s questions have no answer yet: "), Links: unanswered, After: "."}
		if len(unanswered) == 0 {
			page.Stop.Text, page.Stop.Links = plural(len(no), "1 question is answered with no: ", "%s questions are answered with no: "), no
		} else if len(no) > 0 {
			page.Stop.After = ". " + plural(len(no), "1 more is answered with no.", "%s more are answered with no.")
		}
		return s.renderReview(w, r, http.StatusBadRequest, page)
	}
	_, err = reviews.Decide(ctx, r.Principal, in)
	switch e := core.AsError(err); {
	case err == nil:
	case e.Code == core.CodeConflict:
		// Somebody can have saved the file since it was read above.
		if page, err = s.reviewData(ctx, r, form, nil); err != nil {
			return err
		}
		if page.Item.SHA256 != in.SHA256 {
			return s.reviewChanged(w, r, page, in.SHA256)
		}
		page.Stop = &stopped{Lead: "Nothing was recorded.", Text: e.Message}
		return s.renderReview(w, r, http.StatusConflict, page)
	case form.Refuse(err):
		if page, err = s.reviewData(ctx, r, form, nil); err != nil {
			return err
		}
		page.Stop = &stopped{Lead: "Nothing was recorded.", Text: "The decision needs a look: ", Links: []Segment{{Text: "the comment", Href: "#comment"}}, After: "."}
		if general := form.General(); len(general) > 0 {
			page.Stop = &stopped{Lead: "Nothing was recorded.", Text: strings.Join(general, " ")}
		}
		return s.renderReview(w, r, http.StatusBadRequest, page)
	default:
		return err
	}
	name := core.Visible(in.DetectionID, 60)
	f := Flash{Lead: name + " is approved", Text: "Your name stands in the file now. Commit it in git, and the next release takes it in."}
	if in.Decision == core.ReviewRejected {
		f = Flash{Lead: name + " is rejected", Text: "It stays in the list until the file changes."}
	}
	return s.Done(w, r, "/settings/content/checks?st=wait", f)
}

// shortSum is a sha256 as the page shows it. The one of the form is whatever
// somebody sent.
func shortSum(s string) string {
	if len(s) != 64 || strings.Trim(s, "0123456789abcdef") != "" {
		return "another version"
	}
	return s[:12]
}

// reviewChanged says that the file is another one than the person has read.
func (s *Server) reviewChanged(w http.ResponseWriter, r *Request, page *reviewItemPage, seen string) error {
	page.Fresh = true
	page.Stop = &stopped{Lead: "The file changed while you were reading, so nothing was recorded.", Text: "You saw " + shortSum(seen) + ", now it is " + shortSum(page.Item.SHA256)}
	if !page.Item.ModifiedAt.IsZero() {
		page.Stop.Text += ", saved " + strings.Replace(moment(r.Now, page.Item.ModifiedAt), ", ", " at ", 1) + " UTC"
	}
	page.Stop.Text += ". Your answers are kept below. Read the file again before you decide."
	return s.renderReview(w, r, http.StatusConflict, page)
}
