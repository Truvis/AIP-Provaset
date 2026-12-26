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

// machineChangePage is the data of pages/machines-change.html: one page for one
// machine, for some and for all that match a filter.
type machineChangePage struct {
	Form   *Form
	Title  string
	Lead   string
	Button string
	// Ways are the actions, the chosen one is on. Each has what belongs to it.
	Ways   []machineWay
	IDs    []string
	Filter string
	List   string
	Back   string
	BackTo string
	N      int
	Rows   []machineRow
	More   int
	// Owners are the owners of what a filter leaves.
	Owners []core.MachineCount
	Today  bool
	Named  bool // chosen one by one, and not by a filter
}

// machineWay is one action with its own fields.
type machineWay struct {
	Choice
	Field *Field
	Pills *Pills
	// HasKeys is set for the choice of another key, with the Keys there are.
	HasKeys bool
	Keys    []KeyChoice
	Check   bool
	// ID and Error are for a choice that is no Field: the summary of a refused
	// form leads to it.
	ID, Error string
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
		return from, map[string]string{"/access": "Access", "/host-keys": "Host keys"}[from]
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
		return address("/machines", q), "Machines"
	}
	return address("/machines", list), "Machines"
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
	return s.confirmMachines(w, r, http.StatusOK, form, sel)
}

// machineSelectAll is the page for everything that matches a filter. It has an
// address, because a link leads to it.
func (s *Server) machineSelectAll(w http.ResponseWriter, r *Request) error {
	q, err := readMachineQuery(r.URL.Query())
	if err != nil {
		return err
	}
	return s.confirmMachines(w, r, http.StatusOK, NewForm(url.Values{"query": {q.encoded().Encode()}, "list": {q.url.Encode()}}), core.MachineSelection{Filter: &q.filter})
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

// selectionRows is how many machines stand beside the actions.
const selectionRows = 8

// machineActions are what can be done to many machines.
var machineActions = []string{"again", "access", "owner", "tag", "key", "importance", "internet", "pause", "resume", "remove"}

// confirmMachines shows what can be done to the machines of a selection. Nothing
// is changed by it.
func (s *Server) confirmMachines(w http.ResponseWriter, r *Request, status int, form *Form, sel core.MachineSelection) error {
	ctx := r.Context()
	list, n, err := s.selectedMachines(ctx, r, sel, core.DefaultPageSize)
	if err != nil {
		return err
	}
	page := machineChangePage{Form: form, IDs: sel.IDs, N: n, List: form.Get("list"), Filter: form.Get("query"), Named: sel.Filter == nil}
	page.Back, page.BackTo = machinesBack(form, sel.IDs)
	if page.BackTo == "" {
		page.BackTo = "SSH keys"
	}
	if n == 0 {
		lead, text := "These machines are gone.", "Somebody has removed them. Open the list again."
		if !page.Named {
			lead, text = "No machine matches the filter any more.", ""
		}
		return s.Done(w, r, page.Back, Flash{Stop: true, Lead: lead, Text: text})
	}
	do := form.Get("do")
	if do == "" {
		do = "again"
	}
	if !contains(machineActions, do) || do == "remove" && !page.Named {
		return core.Invalidf("do", "Choose what to do with the machines.")
	}
	form.Values.Set("do", do)
	for _, m := range list[:min(selectionRows, len(list))] {
		page.Rows = append(page.Rows, newMachineRow(r.Now, m, core.MachineGroup{}))
	}
	page.More = n - len(page.Rows)
	if page.Lead = "Selected in the list."; !page.Named {
		if err := s.selectionByFilter(ctx, r, &page, sel); err != nil {
			return err
		}
	}
	what := count(n, "machine", "machines")
	page.Title, page.Button = "What should happen to "+what+"?", "Do this for "+what
	if n == 1 {
		page.Title = "What should happen to " + shortName(list[0].Name) + "?"
	}
	if err := s.machineWays(ctx, r, form, &page, list, sel); err != nil {
		return err
	}
	title := "Change " + what
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machines-change", title, page)
}

// selectionByFilter says what a filter has selected, also what is not on the
// page that the person saw.
func (s *Server) selectionByFilter(ctx context.Context, r *Request, page *machineChangePage, sel core.MachineSelection) error {
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return err
	}
	var words []string
	for _, t := range machineTokens(machineQuery{filter: *sel.Filter}, keys) {
		words = append(words, t.Text)
	}
	if page.Lead = "Everything that matches the filter, also what was not on the page. " + strings.Join(words, ", ") + "."; len(words) == 0 {
		page.Lead = "All machines of the list, also those that were not on the page."
	}
	if page.Owners, err = s.opts.Services.Machines.Count(ctx, r.Principal, *sel.Filter, core.GroupOwner); err != nil {
		return err
	}
	state, err := s.opts.Services.Dashboard.State(ctx, r.Principal)
	page.Today = err == nil && days(r.Now, state.LastScanAt) == 0
	return err
}

// machineWays are the actions of the page with their fields.
func (s *Server) machineWays(ctx context.Context, r *Request, form *Form, page *machineChangePage, list []core.Machine, sel core.MachineSelection) error {
	form.Name("own", "owner", "the owner")
	form.Name("newtag", "tags", "the tag")
	form.Name("keys", "credential", "the key")
	form.Name("importance", "importance", "the importance")
	form.Name("internet", "internet", "whether the internet reaches them")
	form.Name("why", "reason", "the reason")
	owner, err := s.ownerInput(ctx, r, form, "own", "A team or a person. Empty means nobody.")
	if err != nil {
		return err
	}
	tag, err := s.tagInput(ctx, r, form)
	if err != nil {
		return err
	}
	keys, err := s.keyChoices(ctx, r, form, list, page.N == len(list))
	if err != nil {
		return err
	}
	way := func(do, head, text string) machineWay {
		return machineWay{Choice: form.Choice("do", do, head, text, false)}
	}
	add := func(x machineWay) { page.Ways = append(page.Ways, x) }
	add(way("again", "Check them again", "One scan, also outside of the hours of a schedule. Machines that are being scanned now are taken after that"))
	add(way("access", "Check the access", "One login for each machine. It makes no finding and closes none"))
	x := way("owner", "Set the owner", "Findings that have an owner of their own keep it")
	x.Field = &owner
	add(x)
	x = way("tag", "Add a tag", "Schedules and exceptions that name the tag then count for these machines too")
	x.Field = &tag
	add(x)
	x = way("key", "Use another SSH key", "Its public half has to be on every one of them first. The old key stays stored")
	x.ID, x.Error = "keys", form.Error("keys")
	x.HasKeys, x.Keys, x.Check = true, keys, !form.Refused || form.Is("check", "yes")
	add(x)
	x = way("importance", "Set the importance", "It can shorten due dates, when the rule says so. Dates that a person has set stay")
	x.ID, x.Error = "importance", form.Error("importance")
	x.Pills = &Pills{Legend: "Importance", Hide: true, Items: importanceChoices(form, "")}
	add(x)
	x = way("internet", "Set reachable from the internet", "Provaset does not test this. It is what you know about the network, and rules for due dates can use it")
	x.ID, x.Error = "internet", form.Error("internet")
	x.Pills = &Pills{Legend: "Reachable from the internet", Hide: true, Items: internetChoices(form, "")}
	add(x)
	add(way("pause", "Pause scans", "Their findings stay open and grow old. These machines count as not checked"))
	add(way("resume", "Go on with scans", "For machines whose scans are paused. The next scan says what has changed since"))
	if !page.Named {
		return nil
	}
	preview, err := s.opts.Services.Machines.Preview(ctx, r.Principal, sel)
	if err != nil {
		return err
	}
	text := "No finding is open on them."
	if n := preview.OpenFindings; n.N > 0 {
		text = "Their " + num(n.N) + map[bool]string{true: "+"}[n.More] + " open " + map[bool]string{true: "finding ends", false: "findings end"}[n.N == 1 && !n.More] + " with the reason: machine removed. They are not counted as repaired."
	}
	x = way("remove", plural(page.N, "Remove it", "Remove them"), text+" Schedules and new reports leave them out, and their history"+strings.TrimSuffix(s.historyKept(), ".")+". The account and the key stay on the machines: the settings of each have the command that takes them away")
	reason := removeReason(form)
	x.Field = &reason
	add(x)
	return nil
}

func removeReason(form *Form) Field {
	return form.Field(Field{ID: "why", Label: "Reason", Type: "area", Rows: 2, MaxLength: core.MaxReason, Required: true, Hint: "It stands in the audit log."})
}

func (s *Server) tagInput(ctx context.Context, r *Request, form *Form) (Field, error) {
	tags, err := s.opts.Services.Machines.Tags(ctx, r.Principal)
	if err != nil {
		return Field{}, err
	}
	f := Field{ID: "newtag", Label: "Tag", MaxLength: core.MaxTagLength, Autocomplete: "off", InputClass: "mid2", Hint: "At most " + itoa(core.MaxTagLength) + " characters. A name in front makes a group, such as unit:finance."}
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
func (s *Server) keyChoices(ctx context.Context, r *Request, form *Form, list []core.Machine, whole bool) ([]KeyChoice, error) {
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
	if !whole { // some of the machines are not in the list
		same = ""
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
