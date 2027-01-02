package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"provaset/internal/console/core"
)

// Changing one machine or several, and taking them away. Each is one form on a page of its
// own, and it says what follows from it.

// machineEditPage is the data of areas/machines/machine-edit.html.
type machineEditPage struct {
	Form *Form
	// ID is empty for a change of several machines.
	ID, Name, Title, Back, BackText, Action string
	// Names are the machines of a change of several, More how many stand behind them.
	Names []string
	More  int
	// Filter selects them, IDs name them one by one.
	Filter string
	IDs    []string
	N      int

	Fields []Field // one below the other
	Pairs  []machinePair
	Facts  []Pair
	Scan   *Choice
	Save   string
	Remove bool
}

// machinePair are two short fields beside each other.
type machinePair struct {
	Fields []Field
}

func (machineEditPage) Place() string { return "/machines" }

var (
	importanceOptions = []Option{{Value: "low", Text: "Low"}, {Value: "normal", Text: "Normal"}, {Value: "high", Text: "High"}}
	internetOptions   = []Option{{Value: "unknown", Text: "Not known"}, {Value: "yes", Text: "Yes"}, {Value: "no", Text: "No"}}
)

// same is the first choice of a field in a change of several machines.
const same = "="

func keep(options []Option) []Option {
	return append([]Option{{Value: same, Text: "Do not change"}}, options...)
}

func (s *Server) machineEdit(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return s.machineEditForm(w, r, http.StatusOK, m, NewForm(machineValues(m)).Stored(machineValues(m), machineShared))
}

func (s *Server) machineEditForm(w http.ResponseWriter, r *Request, status int, m core.Machine, form *Form) error {
	ctx, name := r.Context(), core.Visible(m.Name, core.MaxMachineName)
	page := machineEditPage{Form: form, ID: m.ID, Name: name, Title: "Edit " + name, Back: machineHref(m.ID), BackText: name, Action: machineHref(m.ID), Save: "Save", Remove: true}
	names := map[string][2]string{"mname": {"name", "the name"}, "mowner": {"owner", "the owner"}, "mtags": {"tags", "the tags"}, "mnote": {"notes", "the note"}, "mkey": {"credential", "the login"}, "muser": {"user", "the user"}, "mport": {"port", "the port"},
		"importance": {"importance", "the importance"}, "internet": {"internet", "whether the internet reaches it"}, "enabled": {"enabled", "whether it is scanned"}}
	for _, x := range machineShared {
		form.Name(x.Key, names[x.Key][0], names[x.Key][1])
	}
	page.Fields = append(page.Fields, form.Field(Field{ID: "mname", Label: "Name", MaxLength: core.MaxMachineName, Required: true}))
	host, _ := hostAndPort(m)
	page.Facts = []Pair{{Name: "Address", Text: core.Visible(cmp.Or(host, m.Address()), 200), Mono: true}}
	owner, err := s.ownerInput(ctx, r, form, "mowner", "")
	if err != nil {
		return err
	}
	tags := form.Field(Field{ID: "mtags", Label: "Tags", Placeholder: "shop, internet"})
	page.Pairs = append(page.Pairs, machinePair{Fields: []Field{owner, tags}})
	if m.Kind == core.AccessSSH {
		keys, err := s.credentialList(ctx, r)
		if err != nil {
			return err
		}
		options := keyOptions(keys)
		if m.CredentialID == "" {
			options = append([]Option{{Value: "", Text: "None yet"}}, options...)
		}
		page.Pairs = append(page.Pairs, machinePair{Fields: []Field{form.Field(Field{ID: "mkey", Label: "Login", Type: "select", Options: options}),
			form.Field(Field{ID: "muser", Label: "User on the machine", Plain: true, MaxLength: 32, Autocomplete: "off"}), form.Field(Field{ID: "mport", Label: "Port", InputMode: "numeric", MaxLength: 5})}})
	}
	page.Pairs = append(page.Pairs, machinePair{Fields: []Field{form.Field(Field{ID: "importance", Label: "Importance", Type: "select", Options: clone(importanceOptions)}), form.Field(Field{ID: "internet", Label: "Reachable from the internet", Type: "select", Options: clone(internetOptions)})}})
	page.Pairs = append(page.Pairs, machinePair{Fields: []Field{form.Field(Field{ID: "mnote", Label: "Note", Type: "area", Rows: 2, MaxLength: core.MaxNotes})}})
	page.Scan = &Choice{Name: "enabled", Value: "yes", Many: true, On: form.Is("enabled", "yes"), Head: "Scan this machine"}
	title := page.Title
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-edit", title, page)
}

func clone(list []Option) []Option { return append([]Option(nil), list...) }

// machineValues are the settings of a machine as the form has them.
func machineValues(m core.Machine) url.Values {
	v := url.Values{"mname": {m.Name}, "mowner": {m.Owner}, "mtags": {strings.Join(m.Tags, ", ")}, "importance": {string(m.Importance)}, "internet": {string(m.Internet)}, "mnote": {m.Notes}, "mkey": {m.CredentialID}}
	if m.Enabled {
		v.Set("enabled", "yes")
	}
	if m.Kind == core.AccessSSH {
		_, port := hostAndPort(m)
		v.Set("muser", m.Account())
		v.Set("mport", port)
	}
	return v
}

var machineShared = []Shared{{Key: "mname", Words: "the name"}, {Key: "mowner", Words: "the owner"}, {Key: "mtags", Words: "the tags"}, {Key: "mkey", Words: "the login"}, {Key: "muser", Words: "the user"}, {Key: "mport", Words: "the port"},
	{Key: "importance", Words: "the importance"}, {Key: "internet", Words: "whether the internet reaches it"}, {Key: "mnote", Words: "the note"}, {Key: "enabled", Words: "whether it is scanned", Box: true}}

// hostAndPort are the address of a machine with SSH and its port.
func hostAndPort(m core.Machine) (host, port string) {
	host, port = m.Address(), "22"
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") && !strings.Contains(host[:i], ":") {
		return host[:i], host[i+1:]
	}
	if i := strings.LastIndex(host, "]:"); i > 0 { // an IPv6 address
		return host[:i+1], host[i+2:]
	}
	return host, port
}

func (s *Server) machineUpdate(w http.ResponseWriter, r *Request) error {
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
	form.Lead = "Nothing was saved."
	if !form.Rebase(machineValues(m), machineShared, map[string]string{"importance": importanceLabel(m.Importance), "internet": internetLabel(m.Internet), "mkey": m.CredentialName, "enabled": yesNo(m.Enabled)}) {
		form.Refused = true
		return s.machineEditForm(w, r, http.StatusConflict, m, form)
	}
	name, owner, notes, tags, enabled := form.Get("mname"), form.Get("mowner"), strings.TrimSpace(form.Values.Get("mnote")), splitTags(form.Get("mtags")), form.Is("enabled", "yes")
	in := core.MachineChange{Name: &name, Owner: &owner, Notes: &notes, Tags: &tags, Enabled: &enabled}
	if v := core.Importance(form.Get("importance")); v != "" {
		in.Importance = &v
	}
	if v := core.Reach(form.Get("internet")); v != "" {
		in.Internet = &v
	}
	if m.Kind == core.AccessSSH {
		was := machineValues(m)
		sent := func(name string) (string, bool) {
			_, there := form.Values[name]
			v := form.Get(name)
			return v, there && v != was.Get(name)
		}
		if v, changed := sent("mkey"); changed {
			in.CredentialID = &v
		}
		if v, changed := sent("muser"); changed {
			in.User = &v
		}
		if v, changed := sent("mport"); changed {
			n, err := strconv.Atoi(v)
			if err != nil {
				n = 0 // the service names the problem
			}
			in.Port = &n
		}
	}
	_, err = services.Machines.Update(ctx, p, id, in)
	if form.Refuse(err) {
		return s.machineEditForm(w, r, http.StatusBadRequest, m, form)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "Saved"}
	if in.CredentialID != nil || in.User != nil || in.Port != nil { // nobody knows yet whether the new login works
		f = Flash{Lead: "Saved. Check the login now", Href: wizardHref(id, stepAccess), Link: "Check the login"}
	}
	return s.Done(w, r, machineHref(id), f)
}

// ---------- several machines ----------

// machinesOf reads which machines a form or an address names: one by one, or by a filter.
func machinesOf(values url.Values) (core.MachineSelection, error) {
	if len(values["query"]) > 0 {
		q, err := url.ParseQuery(values.Get("query"))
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
	for _, id := range values["machine"] {
		if !core.ValidID(id) {
			return core.MachineSelection{}, core.Invalidf("machine", "The selection cannot be read. Go back and choose again.")
		}
		if !seen[id] {
			seen[id], ids = true, append(ids, id)
		}
	}
	if len(ids) > core.MaxSelection {
		return core.MachineSelection{}, core.Conflictf("These are more than %s machines. Choose fewer.", num(core.MaxSelection))
	}
	return core.MachineSelection{IDs: ids}, nil
}

// machineNamed is how many names stand above the form.
const machineNamed = 12

// machineMany is the form for several machines: /machines/change?machine=ID&machine=ID, or
// all machines of a filter: /machines/change?tag=web.
func (s *Server) machineMany(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	if len(q["machine"])+len(q["query"]) == 0 {
		f, err := core.ParseMachineFilter(q, core.PageParameters()...)
		if err != nil {
			return err
		}
		if all := core.EncodeMachineFilter(f); len(all) > 0 {
			q = url.Values{"query": {all.Encode()}}
		}
	}
	return s.machineManyForm(w, r, http.StatusOK, NewForm(q))
}

// machineSelection takes the boxes of an old list to the same form, and its button for a
// check of the logins begins that check.
func (s *Server) machineSelection(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	if form.Get("do") == "access" {
		sel, err := machinesOf(form.Values)
		if err != nil {
			return err
		}
		if err := sel.Check(); err != nil {
			return err
		}
		scan, err := s.opts.Services.Machines.CheckAccessMany(r.Context(), r.Principal, sel)
		if err != nil {
			return err
		}
		return s.Done(w, r, "/scans/"+scan.ID, Flash{Lead: "The login is tried on " + count(scan.Machines, "machine", "machines")})
	}
	return s.machineManyForm(w, r, http.StatusOK, NewForm(url.Values{"machine": form.Values["machine"], "query": form.Values["query"]}))
}

// selectionMoved finds the form for a filter of before. Without one there is nothing to change.
func (s *Server) selectionMoved(r *Request) (string, error) {
	if len(r.URL.Query()) == 0 {
		return "/machines", nil
	}
	return address("/machines/change", r.URL.Query()), nil
}

func (s *Server) machineManyForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx := r.Context()
	sel, err := machinesOf(form.Values)
	if err != nil {
		return err
	}
	if sel.Filter == nil && len(sel.IDs) == 0 {
		return s.Done(w, r, "/machines", Flash{Stop: true, Lead: "Nothing is selected", Text: "Tick the machines first."})
	}
	list, n, err := s.selectedMachines(ctx, r, sel, machineNamed)
	if err != nil {
		return err
	}
	if n == 0 {
		return s.Done(w, r, "/machines", Flash{Stop: true, Lead: "These machines are gone"})
	}
	what := count(n, "machine", "machines")
	page := machineEditPage{Form: form, Title: "Edit " + what, Back: "/machines", BackText: "Machines", Action: "/machines/change", IDs: sel.IDs, Filter: form.Get("query"), N: n, More: n - len(list), Save: "Save"}
	for _, m := range list {
		page.Names = append(page.Names, core.Visible(m.Name, 60))
	}
	form.Name("mowner", "owner", "the owner")
	form.Name("mkey", "credential", "the login")
	form.Name("mtags", "tags", "the tags")
	owners, err := s.ownerNames(ctx, r)
	if err != nil {
		return err
	}
	owned := []Option{{Value: "", Text: "Nobody"}}
	for _, o := range owners {
		owned = append(owned, Option{Value: same + o, Text: core.Visible(o, 60)})
	}
	for _, name := range []string{"mowner", "mkey", "importance", "internet", "scans"} {
		form.Set(name, same)
	}
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return err
	}
	field := func(id, label string, options []Option) Field {
		return form.Field(Field{ID: id, Label: label, Type: "select", Options: keep(options)})
	}
	page.Pairs = []machinePair{{Fields: []Field{field("mowner", "Owner", owned), field("mkey", "Login", keyOptions(keys))}},
		{Fields: []Field{form.Field(Field{ID: "mtags", Label: "Add tags", Placeholder: "shop, internet"}), field("scans", "Scans", []Option{{Value: "on", Text: "Scan"}, {Value: "off", Text: "Pause"}})}},
		{Fields: []Field{field("importance", "Importance", importanceOptions), field("internet", "Reachable from the internet", internetOptions)}}}
	title := page.Title
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-edit", title, page)
}

// selectedMachines reads the machines of a selection, at most limit of them, and how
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
	n := 0
	for _, id := range sel.IDs {
		m, err := machines.Get(ctx, r.Principal, id)
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if n++; len(out) < limit {
			out = append(out, m)
		}
	}
	return out, n, nil
}

// machineChange saves what the form for several machines says.
func (s *Server) machineChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	sel, err := machinesOf(form.Values)
	if err != nil {
		return err
	}
	if err := sel.Check(); err != nil {
		return err
	}
	if form.Get("do") == "scan" {
		return s.scanSelection(w, r, sel)
	}
	var change core.MachineBulkChange
	chosen := func(name string) (string, bool) {
		v, sent := form.Get(name), len(form.Values[name]) > 0
		return v, sent && v != same
	}
	if v, changed := chosen("mowner"); changed {
		v = strings.TrimPrefix(v, same)
		change.Owner = &v
	}
	if v, changed := chosen("mkey"); changed {
		if !core.ValidID(v) {
			return core.Invalidf("credential", "There is no such login.")
		}
		change.CredentialID = &v
	}
	if v, changed := chosen("importance"); changed {
		x := core.Importance(v)
		change.Importance = &x
	}
	if v, changed := chosen("internet"); changed {
		x := core.Reach(v)
		change.Internet = &x
	}
	if v, changed := chosen("scans"); changed {
		on := v == "on"
		change.Enabled = &on
	}
	change.AddTags = splitTags(form.Get("mtags"))
	if change.Empty() {
		return s.Done(w, r, "/machines", Flash{Lead: "Nothing was changed"})
	}
	n, err := services.Machines.ChangeMany(ctx, p, sel, change)
	form.Lead = "Nothing was saved."
	if form.Refuse(err) {
		return s.machineManyForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: count(n, "machine", "machines") + " changed"}
	if n == 0 {
		f.Lead = "They were like that already"
	}
	if change.CredentialID != nil && n > 0 { // the new login has to be on them
		scan, err := services.Machines.CheckAccessMany(ctx, p, sel)
		if e := core.AsError(err); errors.Is(err, core.ErrConflict) { // everything is stopped. The login is stored all the same
			return s.Done(w, r, "/machines", Flash{Lead: f.Lead + ". The new login was not tried", Text: core.Visible(e.Message, 300)})
		}
		if err != nil {
			return err
		}
		return s.Done(w, r, "/scans/"+scan.ID, Flash{Lead: f.Lead + ". The new login is tried now"})
	}
	return s.Done(w, r, "/machines", f)
}

// scanSelection starts a scan of chosen machines.
func (s *Server) scanSelection(w http.ResponseWriter, r *Request, sel core.MachineSelection) error {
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
				return core.Conflictf("One scan takes at most %s machines that are named one by one.", num(core.MaxSelection))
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
	return s.Done(w, r, "/scans/"+scan.ID, Flash{Lead: scanBegun(scan)})
}

// scanBegun is said on a page that does not ask again: it has to be true for as long as
// somebody leaves that page open.
func scanBegun(x core.Scan) string {
	return "A scan of " + count(x.Machines, "machine", "machines") + " has begun."
}

// machineCheck is "Scan now" on the page of a machine, and the check of its login while it is
// being added.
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
	if form.Get("what") == "access" {
		// A check in the background, so that the page can say how far it is.
		scan, err := services.Machines.CheckAccessMany(ctx, p, core.MachineSelection{IDs: []string{id}})
		if err != nil {
			return err
		}
		if form.Is("from", "new") {
			SeeOther(w, r, wizardHref(id, stepAccess))
			return nil
		}
		SeeOther(w, r, "/scans/"+scan.ID)
		return nil
	}
	running, _, err := s.runningOf(r, id, core.KindScan)
	if err != nil {
		return err
	}
	if running == nil { // who presses twice gets the scan that runs, and not a second one
		scan, err := services.Scans.Start(ctx, p, core.NewScan{MachineIDs: []string{id}})
		if err != nil {
			return err
		}
		running = &scan
	}
	if form.Get("then") == "scan" {
		SeeOther(w, r, "/scans/"+running.ID)
		return nil
	}
	SeeOther(w, r, machineHref(id))
	return nil
}

// ---------- taking away ----------

// machineRemovePage is the data of areas/machines/machine-take-away.html.
type machineRemovePage struct {
	Form     *Form
	ID, Name string
	Lead     string
	Reason   Field
	Command  *Command
}

func (machineRemovePage) Place() string { return "/machines" }

func (s *Server) machineRemove(w http.ResponseWriter, r *Request) error {
	return s.machineRemoveForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) machineRemoveForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	on, err := services.Vulnerabilities.OnMachines(ctx, p, []string{id})
	if err != nil {
		return err
	}
	form.Name("why", "reason", "the reason")
	page := machineRemovePage{Form: form, ID: id, Name: core.Visible(m.Name, core.MaxMachineName), Reason: form.Field(Field{ID: "why", Label: "Reason", MaxLength: core.MaxReason, Required: true, Placeholder: "Replaced by web-03"})}
	page.Lead = "Its history goes too" + s.historyGoes()
	if n := on[id].Severities.Total() + on[id].Waiting; n > 0 {
		page.Lead = plural(n, "Its open vulnerability and its history go", "Its %s open vulnerabilities and its history go") + " too" + s.historyGoes()
	}
	if page.Lead += " Reports that exist stay."; on[id].Severities.Total()+on[id].Waiting > 0 {
		page.Lead += " Nothing of it counts as fixed."
	}
	if m.CredentialID != "" && p.Roles.Has(core.RoleOperator) {
		c, err := services.Credentials.Get(ctx, p, m.CredentialID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if setup, err := core.NewAccountSetup(m, c); err == nil && len(setup.Systems) > 0 {
			var lines []string
			for _, x := range setup.Systems[0].Remove {
				lines = append(lines, x.Text)
			}
			c := newCommand(strings.Join(lines, "\n"))
			page.Command = &c
		}
	}
	title := "Remove " + page.Name
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-take-away", title, page)
}

// historyGoes says when the history of a machine that was removed is deleted.
func (s *Server) historyGoes() string {
	if s.opts.ScanReportDays > 0 {
		return ", after " + count(s.opts.ScanReportDays, "day", "days") + "."
	}
	return "."
}

func (s *Server) machineDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, machines := r.Context(), r.Principal, s.opts.Services.Machines
	m, err := machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	if !form.Has("why") {
		err = core.Invalidf("reason", "Say why. The audit log keeps it.")
	} else {
		_, err = machines.Delete(ctx, p, core.MachineSelection{IDs: []string{id}}, form.Get("why"))
	}
	form.Lead = "The machine was not removed."
	if form.Refuse(err) {
		return s.machineRemoveForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/machines", Flash{Lead: core.Visible(m.Name, 100) + " is removed"})
}
