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

// A bulk action takes two steps. The first page says how many findings it is
// about, what will happen, and asks for what is missing. The second step
// changes them. Nothing in the first one changes anything.

// keepsSelection is the most ids that the way back carries in its address.
const keepsSelection = 40

// selectionPage is the data of pages/findings-confirm.html (some findings,
// one action) and pages/findings-confirm-all.html (a whole filter).
type selectionPage struct {
	// Do is the action: again, owner, due, note, accept, alarm or work.
	Do      string
	Preview core.SelectionPreview
	Title   string
	Lead    string
	Button  string
	// Happens are the consequences, one sentence each.
	Happens []string
	Form    *Form
	Fields  []Field
	// IDs are the chosen findings, Filter the query of a filter that stands
	// for all of its matches.
	IDs    []string
	Filter string
	// List is the query of the list, for the way back. From is the page of an
	// update that the findings were chosen on, "" for the list of findings.
	List     string
	From     string
	Back     string
	BackText string
	Rows     []findingRow
	More     int
	// Mixed is set when an exception was asked for findings of several
	// detections, which is not offered (decision U2).
	Mixed []DetectionLink
	// The page about a whole filter.
	Counts   []Pair
	NoFilter bool
	Tokens   []Token
	Choices  map[string]Choice
	Machines int // of the estate
	ByField  map[string]Field
}

func (selectionPage) Place() string { return "/findings" }

// DetectionLink is a detection with the list of its findings.
type DetectionLink struct {
	ID, Title, Href string
	N               int
}

// chosenFindings reads which findings a form of the list names: single ones,
// closed groups, or a whole filter.
func (s *Server) chosenFindings(ctx context.Context, r *Request, form *Form) (core.FindingSelection, error) {
	if text := form.Get("query"); text != "" {
		q, err := url.ParseQuery(text)
		if err != nil {
			return core.FindingSelection{}, core.Invalidf("query", "The filter cannot be read.")
		}
		f, err := readFindingQuery(q)
		if err != nil {
			return core.FindingSelection{}, err
		}
		return core.FindingSelection{Filter: &f.filter}, nil
	}
	var ids []string
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, id := range form.Values["finding"] {
		if !core.ValidID(id) {
			return core.FindingSelection{}, core.Invalidf("finding", "The selection cannot be read. Go back and choose again.")
		}
		add(id)
	}
	if groups := form.Values["group"]; len(groups) > 0 {
		list, err := url.ParseQuery(form.Get("list"))
		if err != nil {
			return core.FindingSelection{}, core.Invalidf("list", "The filter cannot be read.")
		}
		q, err := readFindingQuery(list)
		if err != nil {
			return core.FindingSelection{}, err
		}
		// One group alone is a filter, whatever its size.
		if len(groups) == 1 && len(ids) == 0 {
			f, err := inGroup(q.filter, groups[0])
			return core.FindingSelection{Filter: &f}, err
		}
		for _, key := range groups {
			f, err := inGroup(q.filter, key)
			if err != nil {
				return core.FindingSelection{}, err
			}
			page := core.Page{Limit: core.MaxPageSize}
			for {
				rows, err := s.opts.Services.Findings.List(ctx, r.Principal, f, "", core.Ascending, page)
				if err != nil {
					return core.FindingSelection{}, err
				}
				for _, x := range rows.Items {
					add(x.ID)
				}
				if page.Cursor = rows.Next; page.Cursor == "" || len(ids) > core.MaxSelection {
					break
				}
			}
		}
	}
	if len(ids) > core.MaxSelection {
		return core.FindingSelection{}, core.Conflictf("These are more than %s findings. Set a filter that leaves the ones you mean, and use \"Select all that match the filter\".", num(core.MaxSelection))
	}
	return core.FindingSelection{IDs: ids}, nil
}

// findingsBack is the way back to the list.
func findingsBack(form *Form, ids []string) (href, text string) {
	if from := form.Get("from"); from != "" && SafeNext(from) == from {
		switch {
		case from == "/fixes" || strings.HasPrefix(from, "/fixes?"):
			return from, "Back to the fixes"
		case strings.HasPrefix(from, "/fixes/"):
			return from, "Back to the update"
		}
	}
	list, err := url.ParseQuery(form.Get("list"))
	if err != nil {
		list = url.Values{}
	}
	if _, err := readFindingQuery(list); err != nil {
		list = url.Values{}
	}
	if len(ids) > 0 && len(ids) <= keepsSelection {
		q := with(list)
		q["selected"] = ids
		return address("/findings", q), "Back to the list, selection kept"
	}
	return address("/findings", list), "Back to the list"
}

// findingSelection is the page between a selection and its effect.
func (s *Server) findingSelection(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel, err := s.chosenFindings(r.Context(), r, form)
	if err != nil {
		return err
	}
	if sel.Filter == nil && len(sel.IDs) == 0 {
		to, _ := findingsBack(form, nil)
		return s.Done(w, r, to, Flash{Stop: true, Lead: "Nothing is selected.", Text: "Tick the findings that you mean, then choose what to do."})
	}
	return s.confirmChosen(w, r, http.StatusOK, form, sel)
}

// confirmChosen shows the page for one action when it is known, and the one
// that offers all of them for a whole filter.
func (s *Server) confirmChosen(w http.ResponseWriter, r *Request, status int, form *Form, sel core.FindingSelection) error {
	if sel.Filter != nil && (form.Get("do") == "" || form.Has("all")) {
		return s.confirmAll(w, r, status, form, sel)
	}
	return s.confirm(w, r, status, form, sel)
}

// findingSelectAll is the same page for everything that matches a filter. It
// has an address, because a link leads to it.
func (s *Server) findingSelectAll(w http.ResponseWriter, r *Request) error {
	q, err := readFindingQuery(r.URL.Query())
	if err != nil {
		return err
	}
	return s.confirmAll(w, r, http.StatusOK, NewForm(url.Values{"query": {q.encoded().Encode()}, "list": {q.url.Encode()}}), core.FindingSelection{Filter: &q.filter})
}

// confirm shows the page for chosen findings and one action.
func (s *Server) confirm(w http.ResponseWriter, r *Request, status int, form *Form, sel core.FindingSelection) error {
	ctx, findings := r.Context(), s.opts.Services.Findings
	preview, err := findings.Preview(ctx, r.Principal, sel)
	if err != nil {
		return err
	}
	list, err := findings.Selected(ctx, r.Principal, sel, core.Page{Limit: core.DefaultPageSize})
	if err != nil {
		return err
	}
	page := selectionPage{Do: form.Get("do"), Preview: preview, Form: form, IDs: sel.IDs, List: form.Get("list"), From: form.Get("from")}
	if sel.Filter != nil {
		page.Filter = core.EncodeFindingFilter(*sel.Filter).Encode()
	}
	page.Back, page.BackText = findingsBack(form, sel.IDs)
	if preview.Open == 0 {
		return s.Done(w, r, page.Back, Flash{Stop: true, Lead: "Nothing can be done with these findings.", Text: "They are closed, or they are gone. Open the list again."})
	}
	for _, f := range list.Items {
		row := findingRow{Finding: f, Now: r.Now, Href: "/findings/" + f.ID, Due: newDue(r.Now, f), System: f.DetectionID}
		h := newHost(f.Machine.Name, row.Href)
		row.Name = &h
		page.Rows = append(page.Rows, row)
	}
	page.More = preview.Findings - len(list.Items)
	n := count(preview.Findings, "finding", "findings")
	page.Lead = known(preview)
	form.Name("why", "reason", "the reason")
	form.Name("until", "expires_at", "the end date")
	form.Name("own", "owner", "the owner")
	form.Name("dd", "due_at", "the due date")
	form.Name("nt", "note", "the note")
	switch page.Do {
	case "accept", "alarm":
		if preview.Detections > 1 {
			for _, g := range countDetections(list.Items) {
				page.Mixed = append(page.Mixed, g)
			}
			page.Title = "One reason has to fit all of them"
			page.Lead = n + " of " + count(preview.Detections, "detection", "detections") + " are chosen. An exception is about one detection, because its reason has to be true for every finding under it."
			return s.Render(w, r, status, "findings-confirm", page.Title, page)
		}
		page.Fields = exceptionTerms(form, r.Now)
		if page.Title, page.Button = "Accept the risk of "+n+"?", "Accept the risk of "+n; page.Do == "alarm" {
			page.Title, page.Button = "Mark "+n+" as a false alarm?", "Mark "+n+" as a false alarm"
			page.Happens = []string{"They leave the open list and are counted as false alarms, apart from accepted risks. Nothing is hidden.", "Each one comes back when the date is reached, when its verdict gets worse or when the detection changes.", "Your name and the reason are kept in the history and in the report on accepted risks."}
		} else {
			page.Happens = []string{"They leave the open list and are counted as accepted. Nothing is hidden.", "Each one comes back when the date is reached, when its verdict gets worse or when its priority rises.", "Your name and the reason are kept in the history and in the report on accepted risks."}
		}
	case "owner":
		page.Title, page.Button = "Set the owner of "+n+"?", "Set the owner of "+n
		page.Happens = []string{ownedNow(preview.Owned), "Later findings of these machines keep the owner of the machine.", "The change is in the history of each finding, with your name."}
		owner, err := s.ownerField(ctx, r, form)
		if err != nil {
			return err
		}
		page.Fields = []Field{owner}
	case "due":
		page.Title, page.Button = "Set the due date of "+n+"?", "Set the due date of "+n
		page.Happens = []string{"The date replaces the one that the due date rule has set. A later change of the rule leaves it alone.", "A due date never closes anything. It only says what is late."}
		page.Fields = []Field{dueField(form, r.Now)}
	case "note":
		page.Title, page.Button = "Add a note to "+n+"?", "Add the note to "+n
		page.Happens = []string{"It is added to the notes that are there.", "Everybody who can open the console can read it."}
		page.Fields = []Field{noteField(form)}
	case "work":
		page.Title, page.Button = "Report "+n+" as fixed?", "Report "+n+" as fixed"
		page.Happens = []string{"They stay open until a scan has read the fixed version. Nobody can close a finding by hand.", "When the next scan still finds the flaw, the finding goes back to \"in progress\", and the history says so."}
	case "again":
		m := count(preview.Machines, "machine", "machines")
		page.Title, page.Button = "Check "+m+" again?", "Check "+m+" again"
		page.Lead = plural(preview.Findings, "The chosen finding is on it.", "The %s chosen findings are on them.")
		page.Happens = []string{"A scan of these machines is queued now, also outside of their scan hours. It checks everything on them, not only these findings.", "Nothing on the machines is changed. The findings show before and after when it is done."}
	default:
		return core.Invalidf("do", "Choose what to do with the findings.")
	}
	title := page.Title
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "findings-confirm", strings.TrimSuffix(title, "?"), page)
}

// known says what a selection holds that asks for attention.
func known(p core.SelectionPreview) string {
	var out []string
	if p.KEV > 0 {
		out = append(out, plural(p.KEV, "1 rests on a flaw that attackers are known to use", "%s rest on flaws that attackers are known to use"))
	}
	if p.Overdue > 0 {
		out = append(out, plural(p.Overdue, "1 is past its due date", "%s are past their due date"))
	}
	if n := p.Findings - p.Open; n > 0 {
		out = append(out, plural(n, "1 is closed by now and stays as it is", "%s are closed by now and stay as they are"))
	}
	if p.Accepted > 0 {
		out = append(out, plural(p.Accepted, "1 is under an exception already", "%s are under an exception already"))
	}
	switch n := len(out); n {
	case 0:
		return "They are on " + count(p.Machines, "machine", "machines") + "."
	case 1:
		return out[0] + "."
	default:
		return strings.Join(out[:n-1], ", ") + ", and " + out[n-1] + "."
	}
}

func countDetections(list []core.Finding) []DetectionLink {
	var out []DetectionLink
	at := map[string]int{}
	for _, f := range list {
		i, ok := at[f.DetectionID]
		if !ok {
			i = len(out)
			at[f.DetectionID] = i
			out = append(out, DetectionLink{ID: f.DetectionID, Title: f.Title, Href: address("/findings", url.Values{"detection": {f.DetectionID}, "group": {byNothing}})})
		}
		out[i].N++
	}
	return out
}

// exceptionTerms are the two fields that every exception needs.
func exceptionTerms(form *Form, now time.Time) []Field {
	last := now.UTC().AddDate(0, 0, core.MaxExceptionDays)
	return []Field{
		form.Field(Field{ID: "why", Label: "Why is this acceptable?", Type: "area", Rows: 3, Required: true, MaxLength: core.MaxReason, Hint: "One or two sentences that make sense without you."}),
		form.Field(Field{ID: "until", Label: "Until", Type: "date", Required: true, Min: isoDate(now.UTC().AddDate(0, 0, 1)), Max: isoDate(last), Hint: "At most " + itoa(core.MaxExceptionDays) + " days. A message comes " + itoa(core.EndsSoonDays) + " days before."}),
	}
}

func (s *Server) ownerField(ctx context.Context, r *Request, form *Form) (Field, error) {
	owners, err := s.opts.Services.Findings.Owners(ctx, r.Principal)
	if err != nil {
		return Field{}, err
	}
	return form.Field(Field{ID: "own", Name: "owner", Label: "Owner", MaxLength: core.MaxOwner, Autocomplete: "off", Suggest: owners, Hint: "A team or a person. Empty means the owner of the machine."}), nil
}

func dueField(form *Form, now time.Time) Field {
	return form.Field(Field{ID: "dd", Name: "due", Label: "Due date", Type: "date", Min: isoDate(now), Hint: "Empty means the date of the rule."})
}

func noteField(form *Form) Field {
	return form.Field(Field{ID: "nt", Name: "note", Label: "Note", Type: "area", Rows: 2, MaxLength: core.MaxNotes})
}

// confirmAll shows the page for everything that matches a filter.
func (s *Server) confirmAll(w http.ResponseWriter, r *Request, status int, form *Form, sel core.FindingSelection) error {
	ctx, findings, p := r.Context(), s.opts.Services.Findings, r.Principal
	preview, err := findings.Preview(ctx, p, sel)
	if err != nil {
		return err
	}
	counts, err := findings.Count(ctx, p, *sel.Filter)
	if err != nil {
		return err
	}
	state, err := s.opts.Services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	page := selectionPage{Preview: preview, Form: form, Filter: form.Get("query"), List: form.Get("list"), From: form.Get("from"), Machines: state.Machines, Do: form.Get("do")}
	page.Back, page.BackText = findingsBack(form, nil)
	n, m := count(preview.Findings, "finding", "findings"), count(preview.Machines, "machine", "machines")
	page.Title = "Change all " + num(preview.Findings) + " findings that match the filter"
	page.Lead = "They are on " + num(preview.Machines) + " of " + count(state.Machines, "machine", "machines") + ". The list was read " + moment(r.Now, r.Now) + " UTC. Findings that a scan adds before you press the button are changed too."
	page.Button = "Change " + n
	shownAs, statuses := map[model.Verdict]int{}, map[core.FindingState]int{}
	for _, c := range counts {
		if c.Status == core.FindingOpen {
			shownAs[c.Verdict] += c.N
		} else {
			statuses[c.Status] += c.N
		}
	}
	for _, v := range core.ShownVerdicts() {
		if shownAs[v] > 0 || v != core.ExposedByVersion {
			page.Counts = append(page.Counts, Pair{Name: strings.TrimSuffix(core.VerdictLabel(v), " (banner only)"), Text: num(shownAs[v])})
		}
	}
	for _, x := range core.FindingStates()[1:] {
		if statuses[x] > 0 {
			page.Counts = append(page.Counts, Pair{Name: core.StatusLabel(x), Text: num(statuses[x])})
		}
	}
	listed, err := url.ParseQuery(form.Get("list"))
	if err != nil {
		listed = url.Values{}
	}
	if q, err := readFindingQuery(listed); err == nil {
		page.Tokens = s.findingTokens(ctx, r, q)
		// Open and accepted ones are what a list shows without a filter.
		page.NoFilter = len(page.Tokens) == 0 || len(page.Tokens) == 1 && len(q.filter.States) == 2 &&
			slices.Contains(q.filter.States, core.FindingOpen) && slices.Contains(q.filter.States, core.FindingAccepted)
	}
	if page.NoFilter {
		page.Lead = strings.Replace(page.Lead, ". The list", ", open or with an accepted risk. The list", 1)
	}
	form.Name("own", "owner", "the owner")
	form.Name("dd", "due_at", "the due date")
	form.Name("nt", "note", "the note")
	owner, err := s.ownerField(ctx, r, form)
	if err != nil {
		return err
	}
	owner.Hint = plural(preview.Owned, "1 of these findings has an owner now. It is replaced.", "%s of these findings have an owner now. It is replaced.")
	due := dueField(form, r.Now)
	due.Hint = "Replaces the dates that the due date rule set. Empty means the date of the rule."
	page.ByField = map[string]Field{"owner": owner, "due": due, "note": noteField(form)}
	page.Choices = map[string]Choice{
		"owner": form.Choice("do", "owner", "Set the owner", "A team or a person. Future findings of these machines keep the owner of the machine.", true),
		"due":   form.Choice("do", "due", "Set the due date", "One date for all of them.", false),
		"note":  form.Choice("do", "note", "Add a note", "Added to the notes that are there.", false),
		"work":  form.Choice("do", "work", "Report them as fixed", "They stay open until a scan has read the fixed version.", false),
		"again": form.Choice("do", "again", "Check the "+m+" again", "Queues a scan of these machines now, also outside their scan hours.", false),
	}
	title := "Change many findings"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "findings-confirm-all", title, page)
}

// findingsChange does what the page before has announced: owner, target date,
// note or work state. "again" goes to the scan.
func (s *Server) findingsChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel, err := s.chosenFindings(r.Context(), r, form)
	if err != nil {
		return err
	}
	if err := sel.Check(); err != nil {
		return err
	}
	var change core.WorkChange
	var problems core.Problems
	var said func(n string) string
	switch form.Get("do") {
	case "again":
		return s.checkSelection(w, r, form, sel)
	case "owner":
		v := form.Get("owner")
		change.Owner = &v
		said = func(n string) string {
			if v == "" {
				return n + " have the owner of their machine again."
			}
			return n + " belong to " + v + " now."
		}
	case "due":
		v := form.DateEnd("due", &problems, "due_at")
		change.DueAt = &v
		said = func(n string) string {
			if v.IsZero() {
				return n + " have the date of the rule again."
			}
			return n + " are due on " + longDay(v) + " now."
		}
	case "note":
		v := form.Get("note")
		change.AddNote = &v
		said = func(n string) string { return "The note was added to " + n + "." }
	case "work":
		v := core.WorkReportedFixed
		change.State = &v
		said = func(n string) string {
			return n + " are reported as fixed. They stay open until a scan has read the fixed version."
		}
	default:
		return core.Invalidf("do", "Choose what to do with the findings.")
	}
	n := 0
	if err = problems.Err(); err == nil {
		n, err = s.opts.Services.Findings.Change(r.Context(), r.Principal, sel, change)
	}
	if form.Refuse(err) {
		return s.confirmChosen(w, r, http.StatusBadRequest, form, sel)
	}
	if err != nil {
		return err
	}
	to, _ := findingsBack(form, nil)
	if n == 0 {
		return s.Done(w, r, to, Flash{Lead: "Nothing was different.", Text: "The findings are as they were."})
	}
	text := said(count(n, "finding", "findings"))
	if n == 1 {
		text = strings.NewReplacer(" have ", " has ", " belong ", " belongs ", " are ", " is ", "They stay", "It stays", " their ", " its ").Replace(text)
	}
	return s.Done(w, r, to, Flash{Lead: text})
}

// findingsCheck starts a scan of the machines of a selection.
func (s *Server) findingsCheck(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel, err := s.chosenFindings(r.Context(), r, form)
	if err != nil {
		return err
	}
	return s.checkSelection(w, r, form, sel)
}

func (s *Server) checkSelection(w http.ResponseWriter, r *Request, form *Form, sel core.FindingSelection) error {
	scan, err := s.opts.Services.Findings.CheckAgain(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	to, _ := findingsBack(form, nil)
	return s.Done(w, r, to, Flash{Lead: count(scan.Machines, "machine is", "machines are") + " being checked now.", Text: "The findings change when the scan is done.", Href: "/scans/" + scan.ID, Link: "Open the scan"})
}

// ownedNow says how many of the chosen findings have an owner that a new one
// replaces.
func ownedNow(n int) string {
	if n == 0 {
		return "None of them has an owner now."
	}
	return plural(n, "1 of them has an owner now. It is replaced.", "%s of them have an owner now. It is replaced.")
}
