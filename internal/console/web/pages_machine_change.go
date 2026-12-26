package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
)

// Changing many machines takes two steps, like the findings: a page that says
// what will happen to how many, then the change.

// machineChangePage is the data of pages/machines-confirm.html (chosen
// machines, one action) and pages/machines-all.html (a whole filter).
type machineChangePage struct {
	Form   *Form
	Do     string
	Title  string
	Lead   string
	Note   string // beside the name of the section
	Button string
	// Happens are the consequences, one sentence each.
	Happens []string
	Fields  []Field
	Keys    []KeyChoice
	Radios  []Choice // importance, internet
	Label   string   // what the radios are about
	IDs     []string
	Filter  string
	List    string
	Back    string
	BackTo  string
	N       int
	Rows    []machineRow
	More    int
	// The page about a whole filter.
	Choices map[string]Choice
	ByField map[string]Field
	Owners  []core.MachineCount
	Tokens  []Token
	Today   bool
}

func (machineChangePage) Place() string { return "/machines" }

// chosenMachines reads which machines a form names: single ones, closed
// groups, or a whole filter.
func (s *Server) chosenMachines(ctx context.Context, r *Request, form *Form) (core.MachineSelection, error) {
	if len(form.Values["query"]) > 0 {
		q, err := url.ParseQuery(form.Get("query"))
		if err != nil {
			return core.MachineSelection{}, core.Invalidf("query", "The filter cannot be read.")
		}
		f, err := core.ParseMachineFilter(q, core.PageParameters()...)
		if err != nil {
			return core.MachineSelection{}, err
		}
		return core.MachineSelection{Filter: &f}, nil
	}
	var ids []string
	seen := map[string]bool{}
	add := func(id string) error {
		if !core.ValidID(id) {
			return core.Invalidf("machine", "The selection cannot be read. Go back and choose again.")
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
		return nil
	}
	for _, id := range form.Values["machine"] {
		if err := add(id); err != nil {
			return core.MachineSelection{}, err
		}
	}
	for _, key := range form.Values["group"] {
		list, err := url.ParseQuery(form.Get("list"))
		if err != nil {
			return core.MachineSelection{}, core.Invalidf("list", "The filter cannot be read.")
		}
		q, err := readMachineQuery(list)
		if err != nil {
			return core.MachineSelection{}, err
		}
		value, ok := strings.CutPrefix(key, "g.")
		if !ok || q.group == groupNone {
			return core.MachineSelection{}, core.Invalidf("group", "There is no such group of machines.")
		}
		filter := q.encoded()
		filter[q.group] = []string{value}
		f, err := core.ParseMachineFilter(filter)
		if err != nil {
			return core.MachineSelection{}, err
		}
		machines, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
			return s.opts.Services.Machines.List(ctx, r.Principal, f, core.SortMachineName, core.Ascending, page)
		}, core.MaxSelection+1)
		if err != nil {
			return core.MachineSelection{}, err
		}
		for _, m := range machines {
			if err := add(m.ID); err != nil {
				return core.MachineSelection{}, err
			}
		}
	}
	if len(ids) > core.MaxSelection {
		return core.MachineSelection{}, core.Conflictf("These are more than %s machines. Set a filter that leaves the ones you mean, and use \"Select all that match the filter\".", num(core.MaxSelection))
	}
	return core.MachineSelection{IDs: ids}, nil
}

// machinesBack is the way back to the list, or to the page that the selection
// was made on.
func machinesBack(form *Form, ids []string) (href, text string) {
	if from := form.Get("from"); from == "/access" || from == "/host-keys" || strings.HasPrefix(from, "/credentials/") && core.ValidID(strings.TrimPrefix(from, "/credentials/")) {
		return from, map[bool]string{true: "Back to Access", false: "Back"}[from == "/access"]
	}
	list, err := url.ParseQuery(form.Get("list"))
	if err != nil {
		list = url.Values{}
	}
	if _, err := readMachineQuery(list); err != nil {
		list = url.Values{}
	}
	if len(ids) > 0 && len(ids) <= keepsSelection {
		q := with(list)
		q["selected"] = ids
		return address("/machines", q), "Back to the list, selection kept"
	}
	return address("/machines", list), "Back to the list"
}

// machineSelection is the page between a selection and its effect.
func (s *Server) machineSelection(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel, err := s.chosenMachines(r.Context(), r, form)
	if err != nil {
		return err
	}
	if sel.Filter == nil && len(sel.IDs) == 0 {
		to, _ := machinesBack(form, nil)
		return s.Done(w, r, to, Flash{Stop: true, Lead: "Nothing is selected.", Text: "Tick the machines that you mean, then choose what to do."})
	}
	if sel.Filter != nil && !form.Has("do") {
		return s.confirmAllMachines(w, r, http.StatusOK, form, sel)
	}
	return s.confirmMachines(w, r, http.StatusOK, form, sel)
}

// machineSelectAll is the page for everything that matches a filter. It has an
// address, because a link leads to it.
func (s *Server) machineSelectAll(w http.ResponseWriter, r *Request) error {
	q, err := readMachineQuery(r.URL.Query())
	if err != nil {
		return err
	}
	return s.confirmAllMachines(w, r, http.StatusOK, NewForm(url.Values{"query": {q.encoded().Encode()}, "list": {q.url.Encode()}}), core.MachineSelection{Filter: &q.filter})
}

// selected reads the machines of a selection, at most limit of them, and how
// many there are.
func (s *Server) selectedMachines(ctx context.Context, r *Request, sel core.MachineSelection, limit int) ([]core.Machine, int, error) {
	machines := s.opts.Services.Machines
	if sel.Filter != nil {
		n, err := machines.Count(ctx, r.Principal, *sel.Filter, core.GroupNothing)
		if err != nil {
			return nil, 0, err
		}
		list, err := machines.List(ctx, r.Principal, *sel.Filter, core.SortMachineName, core.Ascending, core.Page{Limit: limit})
		return list.Items, oneCount(n).Machines, err
	}
	var out []core.Machine
	for _, id := range sel.IDs {
		m, err := machines.Get(ctx, r.Principal, id)
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	return out[:min(limit, len(out))], len(out), nil
}

// confirmMachines shows the page for one action.
func (s *Server) confirmMachines(w http.ResponseWriter, r *Request, status int, form *Form, sel core.MachineSelection) error {
	ctx := r.Context()
	list, n, err := s.selectedMachines(ctx, r, sel, core.DefaultPageSize)
	if err != nil {
		return err
	}
	page := machineChangePage{Form: form, Do: form.Get("do"), IDs: sel.IDs, N: n, List: form.Get("list"), Filter: form.Get("query")}
	page.Back, page.BackTo = machinesBack(form, sel.IDs)
	if n == 0 {
		return s.Done(w, r, page.Back, Flash{Stop: true, Lead: "These machines are gone.", Text: "Somebody has removed them. Open the list again."})
	}
	open, err := s.openOn(ctx, r, list)
	if err != nil {
		return err
	}
	findings, exposed := 0, 0
	for _, m := range list {
		row := newMachineRow(r.Now, m, open[m.ID])
		findings, exposed = findings+row.Open, exposed+row.Exposed
		page.Rows = append(page.Rows, row)
	}
	page.More = n - len(list)
	what := count(n, "machine", "machines")
	form.Name("own", "owner", "the owner")
	form.Name("newtag", "tags", "the tag")
	form.Name("keys", "credential", "the key")
	form.Name("why", "reason", "the reason")
	switch page.Do {
	case "again":
		page.Title, page.Button = "Check "+what+" again?", "Check "+what+" again"
		page.Happens = []string{"A scan of these machines is queued now, also outside of their scan hours.", "Nothing on the machines is changed. A machine that cannot be checked keeps its findings."}
	case "access":
		page.Title, page.Button = "Check the access of "+what+"?", "Check the access of "+what
		page.Happens = []string{"One login per machine. It makes no finding and closes none.", "The page then shows for each machine what could be read before and what can be read now."}
	case "owner":
		page.Title, page.Button = "Set the owner of "+what+"?", "Set the owner of "+what
		page.Happens = []string{"Findings that have an owner of their own keep it. All others move with the machine.", "The change is in the audit log, with your name."}
		owner, err := s.ownerInput(ctx, r, form, "own", "A team or a person. Empty means nobody.")
		if err != nil {
			return err
		}
		page.Fields = []Field{owner}
	case "tag":
		page.Title, page.Button = "Add a tag to "+what+"?", "Add the tag to "+what
		page.Happens = []string{"Schedules and exceptions that name the tag then count for these machines too.", "The tags that they have stay."}
		tag, err := s.tagInput(ctx, r, form)
		if err != nil {
			return err
		}
		page.Fields = []Field{tag}
	case "key":
		page.Title, page.Button, page.Note = "Use another SSH key on "+what+"?", "Change the key of "+what, "The old key stays stored until you delete it."
		page.Lead = "The console logs in with the key you choose from the next scan on."
		if page.Keys, err = s.keyChoices(ctx, r, form, list); err != nil {
			return err
		}
	case "importance":
		page.Title, page.Button, page.Label = "Set the importance of "+what+"?", "Set the importance of "+what, "Importance"
		page.Happens = []string{"A high importance shortens the due dates, when a rule for due dates says so. Dates that a person has set stay."}
		page.Radios = importanceChoices(form, "")
	case "internet":
		page.Title, page.Button, page.Label = "Say whether "+what+" can be reached from the internet?", "Set it for "+what, "Reachable from the internet"
		page.Happens = []string{"Provaset does not test this. It is what you know about the network, and rules for due dates can use it."}
		page.Radios = internetChoices(form, "")
	case "pause":
		page.Title, page.Button = "Pause the scans of "+what+"?", "Pause the scans of "+what
		page.Happens = []string{"No schedule takes them until somebody goes on with the scans.", "Their findings stay open and grow old."}
	case "resume":
		page.Title, page.Button = "Go on with the scans of "+what+"?", "Go on with the scans of "+what
		page.Happens = []string{"Schedules take them again. The next scan says what has changed since."}
	case "remove":
		page.Title, page.Button = "Remove "+what+"?", "Remove "+what
		if page.More == 0 {
			page.Lead = "They have " + count(findings, "open finding", "open findings") + ", " + num(exposed) + " of them exposed."
			if n == 1 {
				page.Lead = "It has " + count(findings, "open finding", "open findings") + ", " + num(exposed) + " of them exposed."
			}
		}
		page.Happens = []string{"Their open findings end with the reason \"machine removed\". They are not counted as fixed.", "Schedules and new reports leave the machines out. Reports that exist do not change.",
			"Their history" + s.historyKept(), "The account and the key stay on the machines themselves. The settings of each machine have the command that takes them away."}
		page.Fields = []Field{removeReason(form)}
	default:
		return core.Invalidf("do", "Choose what to do with the machines.")
	}
	if n == 1 {
		page.Title, page.Button = strings.Replace(page.Title, what, page.Rows[0].Name, 1), strings.Replace(page.Button, "1 machine", "this machine", 1)
	}
	title := strings.TrimSuffix(core.Visible(page.Title, 120), "?")
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machines-confirm", title, page)
}

func removeReason(form *Form) Field {
	return form.Field(Field{ID: "why", Label: "Reason", Type: "area", Rows: 2, MaxLength: core.MaxReason, Required: true, Hint: "It stands in the audit log."})
}

func (s *Server) tagInput(ctx context.Context, r *Request, form *Form) (Field, error) {
	tags, err := s.opts.Services.Machines.Tags(ctx, r.Principal)
	if err != nil {
		return Field{}, err
	}
	f := Field{ID: "newtag", Label: "Tag", MaxLength: core.MaxTagLength, Autocomplete: "off", Hint: "At most " + itoa(core.MaxTagLength) + " characters."}
	for _, t := range tags {
		f.Suggest = append(f.Suggest, t.Tag)
	}
	return form.Field(f), nil
}

func importanceChoices(form *Form, now string) []Choice {
	form.Set("importance", now)
	return []Choice{form.Choice("importance", "low", "Low", "", false), form.Choice("importance", "normal", "Normal", "", false), form.Choice("importance", "high", "High", "", false)}
}

func internetChoices(form *Form, now string) []Choice {
	form.Set("internet", now)
	return []Choice{form.Choice("internet", "yes", "Yes", "", false), form.Choice("internet", "no", "No", "", false), form.Choice("internet", "unknown", "Not known", "", false)}
}

// keyChoices are the stored keys. A key that all of the machines have already
// is left out.
func (s *Server) keyChoices(ctx context.Context, r *Request, form *Form, list []core.Machine) ([]KeyChoice, error) {
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return nil, err
	}
	same := ""
	for i, m := range list {
		if i == 0 {
			same = m.CredentialID
		} else if m.CredentialID != same {
			same = ""
		}
	}
	var out []KeyChoice
	for _, k := range keys {
		if k.ID != same || same == "" {
			out = append(out, KeyChoice{Credential: k, On: form.Is("key", k.ID)})
		}
	}
	if len(out) > 0 && !form.Has("key") {
		out[0].On = true
	}
	return out, nil
}

// confirmAllMachines shows the page for everything that matches a filter.
func (s *Server) confirmAllMachines(w http.ResponseWriter, r *Request, status int, form *Form, sel core.MachineSelection) error {
	ctx, machines := r.Context(), s.opts.Services.Machines
	owners, err := machines.Count(ctx, r.Principal, *sel.Filter, core.GroupOwner)
	if err != nil {
		return err
	}
	page := machineChangePage{Form: form, Do: form.Get("do"), Filter: form.Get("query"), List: form.Get("list"), Owners: owners}
	for _, o := range owners {
		page.N += o.Machines
	}
	page.Back, page.BackTo = machinesBack(form, nil)
	if page.N == 0 {
		return s.Done(w, r, page.Back, Flash{Stop: true, Lead: "No machine matches the filter any more."})
	}
	page.Title, page.Button = plural(page.N, "What should happen to this machine?", "What should happen to all %s machines?"), "Do this for "+count(page.N, "machine", "machines")
	page.Lead = "You selected everything that the filter shows, also what is not on this page."
	if list, err := url.ParseQuery(page.List); err == nil {
		if q, err := readMachineQuery(list); err == nil {
			keys, err := s.credentialList(ctx, r)
			if err != nil {
				return err
			}
			page.Tokens = machineTokens(q, keys)
		}
	}
	state, err := s.opts.Services.Dashboard.State(ctx, r.Principal)
	if err != nil {
		return err
	}
	page.Today = days(r.Now, state.LastScanAt) == 0
	form.Name("own", "owner", "the owner")
	form.Name("newtag", "tags", "the tag")
	form.Name("newkey", "credential", "the key")
	owner, err := s.ownerInput(ctx, r, form, "own", "A team or a person. Empty means nobody.")
	if err != nil {
		return err
	}
	tag, err := s.tagInput(ctx, r, form)
	if err != nil {
		return err
	}
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return err
	}
	page.ByField = map[string]Field{"owner": owner, "tag": tag, "key": form.Field(Field{ID: "newkey", Name: "key", Label: "SSH key", Type: "select", Options: keyOptions(keys)})}
	page.Choices = map[string]Choice{
		"again":  form.Choice("do", "again", "Check them again", "Queues one scan. Machines that are being scanned now are taken after that.", true),
		"access": form.Choice("do", "access", "Check the access", "One login per machine. It makes no finding and closes none.", false),
		"owner":  form.Choice("do", "owner", "Set the owner", "Findings that have an owner of their own keep it.", false),
		"tag":    form.Choice("do", "tag", "Add a tag", "Schedules and exceptions that name the tag then count for these machines too.", false),
		"key":    form.Choice("do", "key", "Use another SSH key", "The public half has to be on every one of them first.", false),
		"pause":  form.Choice("do", "pause", "Pause scans", "Their findings stay open and grow old. No schedule takes them until somebody goes on.", false),
		"resume": form.Choice("do", "resume", "Go on with scans", "For machines whose scans are paused.", false),
	}
	title := plural(page.N, "1 machine", "All %s machines")
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machines-all", title, page)
}

// machineChange does what the page before has announced.
func (s *Server) machineChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	sel, err := s.chosenMachines(ctx, r, form)
	if err != nil {
		return err
	}
	if err := sel.Check(); err != nil {
		return err
	}
	to, _ := machinesBack(form, nil)
	again := func() error {
		if sel.Filter != nil && !form.Has("one") {
			return s.confirmAllMachines(w, r, http.StatusBadRequest, form, sel)
		}
		return s.confirmMachines(w, r, http.StatusBadRequest, form, sel)
	}
	var change core.MachineBulkChange
	var problems core.Problems
	said := ""
	switch do := form.Get("do"); do {
	case "again":
		return s.scanSelection(w, r, form, sel)
	case "access":
		scan, err := services.Machines.CheckAccessMany(ctx, p, sel)
		if err != nil {
			return err
		}
		SeeOther(w, r, "/scans/"+scan.ID)
		return nil
	case "remove":
		if !form.Has("why") {
			problems.Addf("reason", "Say why. It is what the audit log keeps of these machines.")
		}
		err := problems.Err()
		n := 0
		if err == nil {
			n, err = services.Machines.Delete(ctx, p, sel, form.Get("why"))
		}
		form.Lead = "No machine was removed."
		if form.Refuse(err) {
			return again()
		}
		if err != nil {
			return err
		}
		return s.Done(w, r, to, Flash{Lead: plural(n, "1 machine is removed.", "%s machines are removed."), Text: "Their open findings ended with the reason \"machine removed\". Reports and the audit log keep the names."})
	case "owner":
		v := form.Get("own")
		change.Owner = &v
		said = "belong to " + core.Visible(v, 60) + " now."
		if v == "" {
			said = "have no owner now."
		}
	case "tag":
		change.AddTags = splitTags(form.Get("newtag"))
		if len(change.AddTags) == 0 {
			problems.Addf("tags", "Write a tag.")
		}
		said = "have the tag " + core.Visible(strings.Join(change.AddTags, ", "), 80) + " now."
	case "key":
		v := form.Get("key")
		if change.CredentialID = &v; !core.ValidID(v) {
			problems.Addf("credential", "Choose a key.")
		}
		said = "have another key now. The next login uses it."
	case "importance":
		v := core.Importance(form.Get("importance"))
		if change.Importance = &v; v == "" {
			problems.Addf("importance", "Choose low, normal or high.")
		}
		said = "have the importance " + strings.ToLower(importanceLabel(v)) + " now."
	case "internet":
		v := core.Reach(form.Get("internet"))
		if change.Internet = &v; v == "" {
			problems.Addf("internet", "Choose one of the three.")
		}
		said = map[core.Reach]string{core.ReachYes: "are marked as reachable from the internet.", core.ReachNo: "are marked as not reachable from the internet.", core.ReachUnknown: "say again that nobody knows whether the internet reaches them."}[v]
	case "pause", "resume":
		on := do == "resume"
		change.Enabled = &on
		said = map[bool]string{true: "are scanned again.", false: "are not scanned until somebody goes on with it."}[on]
	default:
		return core.Invalidf("do", "Choose what to do with the machines.")
	}
	n := 0
	if err = problems.Err(); err == nil {
		n, err = services.Machines.ChangeMany(ctx, p, sel, change)
	}
	if form.Refuse(err) {
		return again()
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return s.Done(w, r, to, Flash{Lead: "Nothing was different.", Text: "The machines are as they were."})
	}
	text := count(n, "machine", "machines") + " " + said
	if n == 1 {
		text = strings.NewReplacer(" have ", " has ", " belong ", " belongs ", " are ", " is ", " say ", " says ").Replace(text)
	}
	if form.Get("do") == "key" && form.Is("check", "yes") {
		scan, err := services.Machines.CheckAccessMany(ctx, p, sel)
		if err != nil {
			return err
		}
		return s.Done(w, r, "/scans/"+scan.ID, Flash{Lead: text})
	}
	return s.Done(w, r, to, Flash{Lead: text})
}

// scanSelection starts a scan of chosen machines.
func (s *Server) scanSelection(w http.ResponseWriter, r *Request, form *Form, sel core.MachineSelection) error {
	ctx := r.Context()
	in := core.NewScan{MachineIDs: sel.IDs}
	if sel.Filter != nil {
		if len(core.EncodeMachineFilter(*sel.Filter)) == 0 {
			in.All = true
		} else {
			list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
				return s.opts.Services.Machines.List(ctx, r.Principal, *sel.Filter, core.SortMachineName, core.Ascending, page)
			}, core.MaxSelection+1)
			if err != nil {
				return err
			}
			if len(list) > core.MaxSelection {
				return core.Conflictf("One scan takes at most %s machines that are named one by one. Set a narrower filter, scan a tag, or scan all machines.", num(core.MaxSelection))
			}
			for _, m := range list {
				in.MachineIDs = append(in.MachineIDs, m.ID)
			}
		}
	}
	scan, err := s.opts.Services.Scans.Start(ctx, r.Principal, in)
	if err != nil {
		return err
	}
	to, _ := machinesBack(form, nil)
	if form.Get("then") == "scan" {
		to = "/scans/" + scan.ID
	}
	return s.Done(w, r, to, Flash{Lead: scanBegun(scan), Text: "Their findings change machine by machine. This page does not follow it.", Href: "/scans/" + scan.ID, Link: "Open the scan"})
}

// scanBegun is said on a page that does not ask again: it has to be true for as long as
// somebody leaves that page open.
func scanBegun(x core.Scan) string {
	return "A scan of " + count(x.Machines, "machine", "machines") + " has begun."
}

// machineCheck is the button "Check again" of one machine.
func (s *Server) machineCheck(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	if form.Get("what") == "access" {
		// A check in the background, so that the page can say how far it is.
		scan, err := services.Machines.CheckAccessMany(ctx, p, core.MachineSelection{IDs: []string{id}})
		if err != nil {
			return err
		}
		if form.Is("from", "new") {
			SeeOther(w, r, "/machines/new?machine="+id+"&step=access")
			return nil
		}
		SeeOther(w, r, "/scans/"+scan.ID)
		return nil
	}
	scan, err := services.Scans.Start(ctx, p, core.NewScan{MachineIDs: []string{id}})
	if err != nil {
		return err
	}
	if form.Is("from", "new") {
		SeeOther(w, r, "/machines/new?machine="+id+"&step=scan")
		return nil
	}
	return s.Done(w, r, machineHref(id), Flash{Begun: true, Lead: shortName(m.Name) + " is being checked now.", Text: "Its findings change when the scan is done.", Href: "/scans/" + scan.ID, Link: "Open the scan"})
}
