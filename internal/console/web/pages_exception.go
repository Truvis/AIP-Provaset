package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The form that makes an exception. It is quickest from a finding, where the
// flaw and the machine are known. Without one the person names them.

// exceptionPage is the data of pages/exception-new.html.
type exceptionPage struct {
	Form *Form
	// Finding is set when the form was opened from one.
	Finding *core.Finding
	Host    Host
	Due     string
	Back    string
	Kinds   map[string]Choice
	Scopes  map[string]Choice
	Faults  Field
	Tag     Field
	Flaw    []Field // without a finding
	Reason  Field
	Until   Field
	Ticket  Field
	// What each scope covers today.
	TagText string
	AllText string
	Names   []Segment
	Button  string
}

func (exceptionPage) Place() string { return "/exceptions" }

func (s *Server) exceptionNew(w http.ResponseWriter, r *Request) error {
	form := NewForm(url.Values{})
	for _, name := range []string{"finding", "detection", "kind", "scope", "tag"} {
		if v := r.URL.Query().Get(name); v != "" {
			form.Values.Set(name, core.Visible(v, 200))
		}
	}
	return s.exceptionForm(w, r, http.StatusOK, form)
}

// exceptionForm shows the form, for the first time or again after a problem.
func (s *Server) exceptionForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page := exceptionPage{Form: form, Back: "/exceptions", Button: "See what it covers"}
	form.Name("cve", "detection_id", "the flaw")
	form.Name("on", "machine", "the machine")
	form.Name("wrong", "fault", "what is wrong")
	form.Name("tag", "tag", "the tag")
	form.Name("why", "reason", "the reason")
	form.Name("until", "expires_at", "the end date")
	form.Name("ticket", "ticket_url", "the ticket")
	form.Set("until", isoDate(r.Now.AddDate(0, 1, 0)))
	tags, err := services.Machines.Tags(ctx, p)
	if err != nil {
		return err
	}
	var own []string // tags of the machine
	detection := form.Get("detection")
	if id := form.Get("finding"); id != "" {
		if !core.ValidID(id) {
			return core.NotFoundf("There is no such finding, or no longer.")
		}
		d, err := services.Findings.Get(ctx, p, id)
		if err != nil {
			return err
		}
		if d.Finding.Status != core.FindingOpen {
			return core.Conflictf("This finding is not open: %s. An exception covers open findings only.", strings.ToLower(core.StatusLabel(d.Finding.Status)))
		}
		m, err := services.Machines.Get(ctx, p, d.Finding.Machine.ID)
		if err != nil {
			return err
		}
		own, detection = m.Tags, d.Finding.DetectionID
		page.Finding, page.Host, page.Back, page.Button = &d.Finding, newHost(m.Name, "/findings/"+id), "/findings/"+id, "Make the exception"
		if x := dueAt(r.Now, d.Finding.DueAt, false); x.Date != "" {
			page.Due = "Due " + x.In
			if x.Late != "" {
				page.Due = sentence(x.Late)
			}
		}
	}
	// The tags of the machine come first: they are what is meant most often.
	var choices []Option
	for _, t := range own {
		choices = append(choices, Option{Value: t, Text: core.Visible(t, 60)})
	}
	for _, t := range tags {
		if !contains(own, t.Tag) {
			choices = append(choices, Option{Value: t.Tag, Text: core.Visible(t.Tag, 60)})
		}
	}
	if len(choices) > 0 {
		form.Set("tag", choices[0].Value)
	}
	page.Tag = form.Field(Field{ID: "tag", Label: "Tag", Type: "select", InputClass: "short", Options: choices})
	if err := s.exceptionScopes(ctx, r, &page, detection, tags); err != nil {
		return err
	}
	var faults []Option
	for _, x := range core.Faults() {
		faults = append(faults, Option{Value: string(x), Text: core.FaultLabel(x)})
	}
	page.Faults = form.Field(Field{ID: "wrong", Label: "What is wrong?", Type: "select", Options: faults, Hint: "Provaset sends this to nobody. The next page has a text for the support that names no machine."})
	page.Kinds = map[string]Choice{
		"risk":  form.Choice("kind", "risk", "Accepted risk", "Provaset is right, and the update has to wait. Counted as accepted in every report.", true),
		"alarm": form.Choice("kind", "alarm", "False alarm", "Provaset is wrong here, for example because you built the package yourself with the patch. Ends early when the detection changes.", false),
	}
	last := longDay(r.Now.AddDate(0, 0, core.MaxExceptionDays))
	page.Reason = form.Field(Field{ID: "why", Label: "Reason", Type: "area", Rows: 3, MaxLength: core.MaxReason, Hint: "Why is this acceptable, or what is wrong with the finding? One or two sentences that make sense without you. An auditor reads this."})
	page.Until = form.Field(Field{ID: "until", Label: "Until", Type: "date", Required: true, Min: isoDate(r.Now.AddDate(0, 0, 1)), Max: isoDate(r.Now.AddDate(0, 0, core.MaxExceptionDays)), Hint: "At most " + itoa(core.MaxExceptionDays) + " days, so " + last + " at the latest. A message comes " + itoa(core.EndsSoonDays) + " days before."})
	page.Ticket = form.Field(Field{ID: "ticket", Label: "Ticket", Type: "url", Placeholder: "https://", MaxLength: core.MaxTicketURL, Hint: "Optional. An https address."})
	if page.Finding == nil {
		form.Set("cve", detection)
		page.Flaw = []Field{form.Field(Field{ID: "cve", Label: "CVE", Required: true, Hint: "The number of the flaw, for example CVE-2024-6387."}),
			form.Field(Field{ID: "on", Label: "Machine", Hint: "Name or address. Leave it empty for a tag or for all machines."})}
	}
	title := "New exception"
	if page.Finding != nil {
		title = "Exception for " + core.Visible(page.Finding.DetectionID, 60)
	}
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "exception-new", title, page)
}

// exceptionScopes says what each scope covers today.
func (s *Server) exceptionScopes(ctx context.Context, r *Request, page *exceptionPage, detection string, tags []core.TagCount) error {
	form := page.Form
	if page.Finding == nil {
		page.Scopes = map[string]Choice{
			"one": form.Choice("scope", "one", "One machine", "Give its name above.", true),
			"tag": form.Choice("scope", "tag", "All machines with a tag", "Machines that get the tag later are covered too.", false),
			"all": form.Choice("scope", "all", "All machines", "Also machines that are added later.", false),
		}
		return nil
	}
	open := core.FindingFilter{States: []core.FindingState{core.FindingOpen}, DetectionID: detection}
	list, err := s.opts.Services.Findings.List(ctx, r.Principal, open, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	total, err := s.opts.Services.Findings.Total(ctx, r.Principal, open)
	if err != nil {
		return err
	}
	tag := form.Get("tag")
	tagged := open
	tagged.Tags = []string{tag}
	n, names := 0, ""
	if tag != "" {
		with, err := s.opts.Services.Findings.List(ctx, r.Principal, tagged, core.SortFindingMachine, core.Ascending, core.Page{Limit: 5})
		if err != nil {
			return err
		}
		t, err := s.opts.Services.Findings.Total(ctx, r.Principal, tagged)
		if err != nil {
			return err
		}
		n = t.N
		var short []string
		for _, f := range with.Items {
			name, _, _ := strings.Cut(f.Machine.Name, ".")
			short = append(short, core.Visible(name, 60))
		}
		if names = strings.Join(short, ", "); n > len(short) {
			names += " and " + num(n-len(short)) + " more"
		}
		machines := 0
		if i := slices.IndexFunc(tags, func(c core.TagCount) bool { return c.Tag == tag }); i >= 0 {
			machines = tags[i].Machines
		}
		page.TagText = plural(machines, "1 machine has", "%s machines have") + " the tag " + core.Visible(tag, 40) + ". The finding is on " + names + "."
	}
	verdicts := map[model.Verdict]int{}
	for i, f := range list.Items {
		verdicts[f.Shown()]++
		if i < 40 {
			name, _, _ := strings.Cut(f.Machine.Name, ".")
			page.Names = append(page.Names, Segment{Text: core.Visible(name, 60), Href: "/findings/" + f.ID})
		}
	}
	if len(list.Items) == total.N {
		var words []string
		for _, v := range core.ShownVerdicts() {
			if verdicts[v] > 0 {
				words = append(words, num(verdicts[v])+" "+strings.ToLower(core.VerdictLabel(v)))
			}
		}
		page.AllText = "Today they are " + strings.Join(words, ", ") + ":"
	} else {
		page.AllText = "The first of them:"
	}
	page.Scopes = map[string]Choice{
		"one": form.Choice("scope", "one", "This finding only", core.Visible(detection, 60)+" on "+core.Visible(page.Finding.Machine.Name, 200)+". Covers 1 finding.", true),
		"tag": form.Choice("scope", "tag", "This flaw on all machines with a tag", "Covers "+count(n, "finding", "findings")+" today with the tag "+core.Visible(tag, 40)+", and machines that get the tag later.", false),
		"all": form.Choice("scope", "all", "This flaw on all machines", "Covers "+count(total.N, "finding", "findings")+" today, and machines that are added later.", false),
	}
	return nil
}

// exceptionCreate makes an exception: from the form, or for the findings that
// were chosen in a list.
func (s *Server) exceptionCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	var problems core.Problems
	in := core.NewException{Reason: form.Get("why"), ExpiresAt: form.DateEnd("until", &problems, "expires_at"), TicketURL: form.Get("ticket"), Kind: core.ExceptionAcceptedRisk}
	if form.Get("kind") == "alarm" || form.Get("do") == "alarm" {
		in.Kind, in.Fault = core.ExceptionFalseAlarm, core.Fault(form.Get("wrong"))
	}
	fromList := form.Has("do")
	again := func() error {
		if fromList {
			sel, err := s.chosenFindings(ctx, r, form)
			if err != nil {
				return err
			}
			return s.confirmChosen(w, r, http.StatusBadRequest, form, sel)
		}
		return s.exceptionForm(w, r, http.StatusBadRequest, form)
	}
	to := "/exceptions"
	switch {
	case fromList:
		in.Scope = core.ScopeFinding
		if in.Findings, err = s.chosenFindings(ctx, r, form); err != nil {
			return err
		}
		to, _ = findingsBack(form, nil)
	case form.Get("scope") == "tag":
		in.Scope, in.Tag = core.ScopeTag, form.Get("tag")
	case form.Get("scope") == "all":
		in.Scope = core.ScopeAll
	default:
		in.Scope = core.ScopeFinding
	}
	if !fromList && !form.Has("finding") {
		// The person has named the flaw and the machines. Before anything is
		// made the same form says what that covers.
		id, err := s.exceptionTarget(ctx, r, form, in.Scope, &problems)
		if err != nil {
			return err
		}
		form.Lead = "The exception was not made."
		if form.Refuse(problems.Err()) {
			return again()
		}
		form.Values.Set("finding", id)
		return s.exceptionForm(w, r, http.StatusOK, form)
	}
	if id := form.Get("finding"); !fromList {
		if !core.ValidID(id) {
			return core.NotFoundf("There is no such finding, or no longer.")
		}
		if in.Findings = (core.FindingSelection{IDs: []string{id}}); in.Scope != core.ScopeFinding {
			d, err := services.Findings.Get(ctx, p, id)
			if err != nil {
				return err
			}
			in.Findings, in.DetectionID = core.FindingSelection{}, d.Finding.DetectionID
		}
	}
	// A date that cannot be read has its problem already.
	if problems.Has("expires_at") {
		in.ExpiresAt = r.Now.Add(24 * time.Hour)
	}
	problems.Add(in.Check(r.Now))
	if err := problems.Err(); err != nil {
		form.Lead = "The exception was not made."
		if form.Refuse(friendly(err, r.Now, in)) {
			return again()
		}
		return err
	}
	made, n, err := services.Exceptions.Create(ctx, p, in)
	form.Lead = "The exception was not made."
	if form.Refuse(err) {
		return again()
	}
	if err != nil {
		return err
	}
	what := "The risk of " + count(n, "finding", "findings") + " is accepted until " + longDay(in.ExpiresAt) + "."
	if in.Kind == core.ExceptionFalseAlarm {
		what = count(n, "finding is marked", "findings are marked") + " as a false alarm until " + longDay(in.ExpiresAt) + "."
	}
	f := Flash{Lead: what, Text: plural(n, "It comes back by itself when the date is reached or when it gets worse.", "Each one comes back by itself when the date is reached or when it gets worse.")}
	if len(made) == 1 {
		f.Href, f.Link = "/exceptions/"+made[0].ID, "Open the exception"
		if !fromList {
			if id := form.Get("finding"); core.ValidID(id) {
				to = "/findings/" + id
			}
		}
	}
	return s.Done(w, r, to, f)
}

// exceptionTarget finds a finding of the flaw that a person has named by its
// number: the one on the machine, or the most urgent one for a wide scope.
func (s *Server) exceptionTarget(ctx context.Context, r *Request, form *Form, scope core.ExceptionScope, problems *core.Problems) (string, error) {
	flaw, name := strings.ToUpper(form.Get("cve")), form.Get("on")
	if flaw == "" {
		problems.Addf("detection_id", "Give the number of the flaw, for example CVE-2024-6387.")
		return "", nil
	}
	f := core.FindingFilter{States: []core.FindingState{core.FindingOpen}, DetectionID: flaw}
	if scope == core.ScopeTag {
		f.Tags = []string{form.Get("tag")}
	}
	page := core.Page{Limit: core.MaxPageSize}
	found := ""
	for {
		list, err := s.opts.Services.Findings.List(ctx, r.Principal, f, core.SortFindingUrgency, core.Descending, page)
		if err != nil {
			return "", err
		}
		for _, x := range list.Items {
			if found == "" {
				found = x.ID
			}
			if scope != core.ScopeFinding || strings.EqualFold(x.Machine.Name, name) {
				return x.ID, nil
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	switch {
	case found == "" && scope == core.ScopeTag:
		problems.Addf("tag", "No open finding of this flaw is on a machine with this tag.")
	case found == "":
		problems.Addf("detection_id", "No open finding has this number.")
	case name == "":
		problems.Addf("machine", "Name the machine, or choose a tag or all machines below.")
	default:
		problems.Addf("machine", "This flaw is not open on a machine with this name.")
	}
	return "", nil
}

// friendly says the two problems that people meet most often in the words of
// the form.
func friendly(err error, now time.Time, in core.NewException) error {
	e := core.AsError(err)
	if e.Code != core.CodeInvalid {
		return err
	}
	var out core.Problems
	for _, f := range e.FieldErrors() {
		switch {
		case f.Field == "reason" && in.Reason == "":
			f.Message = "Write a reason. It is the only thing an auditor will see."
		case f.Field == "expires_at" && in.ExpiresAt.IsZero():
			f.Message = "Give the day on which it ends."
		case f.Field == "expires_at" && !in.ExpiresAt.After(now):
			f.Message = "The end has to be in the future. Tomorrow is the first possible day."
		case f.Field == "expires_at" && in.ExpiresAt.After(now):
			f.Message = longDay(in.ExpiresAt) + " is too far away. The last possible day is " + longDay(now.AddDate(0, 0, core.MaxExceptionDays)) + "."
		}
		out.Addf(f.Field, "%s", f.Message)
	}
	return out.Err()
}
