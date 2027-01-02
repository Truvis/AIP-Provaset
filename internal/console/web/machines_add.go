package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// "Add a machine" in steps, one below the other and one open at a time. The first one stores
// the machine. From then on the address is /machines/new?machine=ID, and what is stored says
// at which step it goes on, so everybody can leave and come back at any point. A step that
// failed says what it is and shows the command that repairs it. The page of a machine and
// "Login refused" lead to the same step later on.
const (
	stepAddress  = "address"
	stepKey      = "key"
	stepIdentity = "identity"
	stepAccess   = "access"
)

// addKind is a kind of machine that can be added. addKinds has those that this console can
// scan, and no other one: a kind stands there when its services do.
//
// A network device and VMware: the scanner reads them, and the console has no login for them
// yet (core.NewMachine). Each needs one entry here and one case in letInOf.
type addKind struct {
	Value, Name, Sub, Icon string
	Say                    string // in a sentence
	// input puts what was typed into a new machine.
	input func(form *Form, in *core.NewMachine)
	// is reports whether a stored machine is one of this kind.
	is func(core.Machine) bool
}

func addKinds(mounts []string) []addKind {
	kinds := []addKind{
		{Value: "linux", Name: "Linux", Say: "Linux over SSH", Sub: "Over SSH", Icon: "server", is: func(m core.Machine) bool { return m.Kind == core.AccessSSH && !m.Windows() },
			input: func(form *Form, in *core.NewMachine) {
				in.Kind, in.Address, in.User = core.AccessSSH, form.Get("addr"), form.Get("user")
			}},
		// For the service it is a machine with SSH too. Its script makes the one user that it has.
		{Value: "windows", Name: "Windows", Say: "Windows over SSH", Sub: "Over SSH", Icon: "desktop", is: core.Machine.Windows,
			input: func(form *Form, in *core.NewMachine) {
				in.Kind, in.System, in.Address = core.AccessSSH, core.SystemWindows, form.Get("addr")
			}},
		{Value: "web", Name: "Web address", Say: "a web address", Sub: "Without a login", Icon: "globe", is: func(m core.Machine) bool { return m.Kind == core.AccessWeb },
			input: func(form *Form, in *core.NewMachine) { in.Kind, in.URL = core.AccessWeb, form.Get("url") }},
	}
	if len(mounts) > 0 { // the configuration names them
		kinds = append(kinds, addKind{Value: "disk", Name: "Mounted disk", Say: "a mounted disk", Sub: "Nothing runs on it", Icon: "box", is: func(m core.Machine) bool { return m.Kind == core.AccessRootfs },
			input: func(form *Form, in *core.NewMachine) { in.Kind, in.Mount = core.AccessRootfs, form.Get("mount") }})
	}
	return kinds
}

// kindsSaid names what can be added: "Linux over SSH or a web address".
func kindsSaid(mounts []string) string {
	var all []string
	for _, k := range addKinds(mounts) {
		all = append(all, k.Say)
	}
	n := len(all)
	return strings.Join(all[:n-1], ", ") + " or " + all[n-1]
}

// addPage is the data of areas/machines/machine-add.html.
type addPage struct {
	Form  *Form
	Steps []addStep
	// ID is set from the second step on.
	ID, Name       string
	Title          string
	Back, BackText string
	// List leads to the other way, a file with many.
	List bool

	First  *addFirst
	LetIn  *letIn
	Key    *addKey
	Access *addAccess
}

func (*addPage) Place() string { return "/machines" }

// addStep is a line of the steps: done, now, or to come.
type addStep struct {
	N          int
	Class      string // "done", "now" or ""
	Head, Said string
	Href       string // "Change"
}

type addFirst struct {
	Kinds      []addKind
	Kind       string
	Addr, Name Field
	URL        Field
	Mount      Field
	Owner      Field
	Port, User Field
	Tags       Field
	Internet   Field
	More       bool
	Like       string
	// There is the machine that has this address already.
	There *Button
}

// letIn is the second step: what a person does on the machine.
type letIn struct {
	Name string
	// Setup has the commands of a Linux machine, Script the one file of a Windows one.
	Setup  *linuxSetup
	Script *scriptSetup
	// Login is the key that it uses, and Logins are all of them.
	Login      string
	Logins     []Option
	NewName    Field
	MayMake    bool
	Error      string
	LoginsOpen bool
}

type linuxSetup struct {
	On     string // the machine
	Root   bool
	Main   Command
	Red    Command // one line more on Red Hat and its relatives
	Alpine *Command
	There  *Command // an account that exists
	User   string
}

// scriptSetup is what the page needs to know about the set-up script of Windows.
type scriptSetup struct {
	File, Href, SHA256 string
	Lines              []Task // what an administrator pastes, one by one
	Check, Undo        Command
	// From is the address of the console in the last line, "" when a person has to write it
	// there: in a container the console does not know it.
	From string
}

// addKey is the third step: the key of the machine beside the one that it prints.
type addKey struct {
	// State is "ask", "new", "differs", "refused", "silent" or "same".
	State       string
	ID, Print   string
	Address     string
	Shown, Seen []string
	Command     Command
	Line        Field
	Problem     *addProblem
}

// addAccess is the last step: one login that says what can be read.
type addAccess struct {
	// State is "ready", "running", "read" or "failed".
	State   string
	Reads   []addRead
	Let     []Command // lets the scanner read what it could not
	Problem *addProblem
	Login   bool
	// Done is true for a machine that was scanned before: the button is another one.
	Done bool
}

// addRead is one thing that the check reads.
type addRead struct{ Class, Icon, Head, Text string }

// addProblem says what went wrong, in a sentence, and what repairs it.
type addProblem struct {
	Lead, Text string
	Say        string
	Command    *Command
	// Setup is the whole second step, for a machine that has never let anybody in.
	Setup *linuxSetup
	// Folds are behind lines that open.
	Folds []addFold
	Raw   string
	Href  string
	Link  string
	// Address is true when the address itself can be wrong.
	Address bool
}

type addFold struct {
	Head, Say string
	Command   *Command
}

// ---------- the first step ----------

func (s *Server) machineNew(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	id := q.Get("machine")
	if id == "" {
		form := NewForm(nil)
		if like := q.Get("like"); core.ValidID(like) {
			if err := s.fillLike(r, form, like); err != nil {
				return err
			}
		}
		for _, name := range []string{"addr", "url", "mname", "mtags", "kind"} { // from a search or a page that leads here
			if v := q.Get(name); v != "" {
				form.Set(name, core.Visible(v, 253))
			}
		}
		return s.addForm(w, r, http.StatusOK, form)
	}
	if !core.ValidID(id) {
		return core.NotFoundf("There is no such machine, or no longer.")
	}
	return s.wizard(w, r, http.StatusOK, id, q.Get("step"), NewForm(nil), nil)
}

// fillLike takes over what a machine that was just added has.
func (s *Server) fillLike(r *Request, form *Form, id string) error {
	m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	form.Values = url.Values{"like": {id}, "mowner": {m.Owner}, "mtags": {strings.Join(m.Tags, ", ")}}
	if m.Kind == core.AccessSSH {
		_, port := hostAndPort(m)
		form.Values.Set("port", port)
		if m.Windows() {
			form.Values.Set("kind", "windows")
		} else {
			form.Values.Set("user", m.Account())
		}
	}
	return nil
}

// addedBefore is the machine that has the address of a form already, with the step that is next
// there: a form that somebody sends twice, or a name that somebody else has added.
func (s *Server) addedBefore(r *Request, form *Form) *Button {
	field, kind := "addr", core.AccessSSH
	if form.Get("kind") == "web" {
		field, kind = "url", core.AccessWeb
	}
	if !strings.Contains(form.Error(field), "in the list already") {
		return nil
	}
	list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, core.MachineFilter{Query: strings.TrimRight(form.Get(field), "/"), Kind: kind}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil
	}
	for _, m := range list.Items {
		if !strings.HasSuffix(form.Error(field), " as "+m.Name+".") {
			continue
		}
		if m.NextStep() == core.StepDone {
			return &Button{Href: machineHref(m.ID), Text: "Open " + shortName(m.Name)}
		}
		return &Button{Href: wizardHref(m.ID, ""), Text: "Go on with " + shortName(m.Name)}
	}
	return nil
}

func (s *Server) addForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p := r.Context(), r.Principal
	mounts, err := s.opts.Services.Machines.Mounts(ctx, p)
	if err != nil {
		return err
	}
	for _, x := range [][3]string{{"addr", "address", "the address"}, {"url", "url", "the web address"}, {"mount", "mount", "the disk"}, {"mname", "name", "the name"}, {"mowner", "owner", "the owner"}, {"mtags", "tags", "the tags"}, {"user", "user", "the user"}, {"port", "port", "the port"}, {"internet", "internet", "whether the internet reaches it"}} {
		form.Name(x[0], x[1], x[2])
	}
	x := &addFirst{Kinds: addKinds(mounts), Like: form.Get("like"),
		Addr: form.Field(Field{ID: "addr", Label: "Address", Autocomplete: "off", Plain: true, MaxLength: 253, Placeholder: "10.20.0.73"}),
		URL:  form.Field(Field{ID: "url", Label: "Web address", Plain: true, Placeholder: "https://shop.example.com", MaxLength: 300}),
		Name: form.Field(Field{ID: "mname", Label: "Name", MaxLength: core.MaxMachineName, Placeholder: "shop-03"}),
		Port: form.Field(Field{ID: "port", Label: "Port", InputMode: "numeric", MaxLength: 5, Placeholder: "22"}),
		User: form.Field(Field{ID: "user", Label: "User on the machine", Plain: true, MaxLength: 32, Autocomplete: "off", Placeholder: core.DefaultSSHUser}),
		Tags: form.Field(Field{ID: "mtags", Label: "Tags", Placeholder: "shop, internet"}),
	}
	form.Set("internet", "unknown")
	x.Internet = form.Field(Field{ID: "internet", Label: "Reachable from the internet", Type: "select", Options: clone(internetOptions)})
	x.Kind = cmp.Or(form.Get("kind"), x.Kinds[0].Value)
	if !slices.ContainsFunc(x.Kinds, func(k addKind) bool { return k.Value == x.Kind }) {
		x.Kind = x.Kinds[0].Value
	}
	var options []Option
	for _, m := range mounts {
		options = append(options, Option{Value: m, Text: core.Visible(m, 60)})
	}
	x.Mount = form.Field(Field{ID: "mount", Label: "Disk", Type: "select", Options: options})
	if x.Owner, err = s.ownerInput(ctx, r, form, "mowner", ""); err != nil {
		return err
	}
	x.There = s.addedBefore(r, form)
	x.More = form.Has("port") && form.Get("port") != "22" || form.Has("user") || form.Has("mtags") || form.Get("internet") != "unknown" || form.Error("port")+form.Error("user")+form.Error("mtags") != ""
	page := &addPage{Form: form, First: x, List: s.mayOpen(p, "/machines/import"), Steps: addSteps(nil, "", stepAddress), Title: "Add a machine", Back: "/machines", BackText: "Machines"}
	title := page.Title
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-add", title, page)
}

// machineCreate stores the machine of the first step.
func (s *Server) machineCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, machines := r.Context(), r.Principal, s.opts.Services.Machines
	mounts, err := machines.Mounts(ctx, p)
	if err != nil {
		return err
	}
	kinds := addKinds(mounts)
	i := slices.IndexFunc(kinds, func(k addKind) bool { return k.Value == cmp.Or(form.Get("kind"), kinds[0].Value) })
	if i < 0 {
		return core.Invalidf("kind", "Choose what kind of machine it is.")
	}
	in := core.NewMachine{Name: form.Get("mname"), Owner: form.Get("mowner"), Tags: splitTags(form.Get("mtags")), Internet: core.Reach(form.Get("internet"))}
	kinds[i].input(form, &in)
	form.Lead = "The machine was not added."
	if port := form.Get("port"); port != "" && in.Kind == core.AccessSSH {
		if in.Port = number(port, 0, 1<<20); in.Port < 1 || in.Port > 65535 {
			// Whatever else is wrong is said at the same time, and nothing is stored.
			form.Refuse(core.Invalidf("port", "The port is a number from 1 to 65535."))
			if strings.TrimSpace(in.Address) == "" {
				form.Refuse(core.Invalidf("address", "Enter a name or an IP address."))
			}
			return s.addForm(w, r, http.StatusBadRequest, form)
		}
	}
	if like := form.Get("like"); core.ValidID(like) && in.Kind == core.AccessSSH {
		if m, err := machines.Get(ctx, p, like); err == nil {
			in.CredentialID = m.CredentialID
		}
	}
	m, err := machines.Create(ctx, p, in)
	if form.Refuse(err) {
		return s.addForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	// The commands have to run on this machine too, also when its key is known from one like it.
	step := ""
	if m.Kind == core.AccessSSH {
		step = stepKey
	}
	SeeOther(w, r, wizardHref(m.ID, step))
	return nil
}

func wizardHref(id, step string) string {
	q := url.Values{"machine": {id}}
	if step != "" {
		q.Set("step", step)
	}
	return address("/machines/new", q)
}

// addSteps are the steps with what is known so far. m is nil in the first one.
func addSteps(m *core.Machine, kind, current string) []addStep {
	heads := map[string]string{stepAddress: "The machine", stepKey: "Let Provaset in", stepIdentity: "Compare the key", stepAccess: "Check and scan"}
	order := []string{stepAddress, stepKey, stepIdentity, stepAccess}
	if m != nil && m.Kind != core.AccessSSH { // no login and no key
		order = []string{stepAddress, stepAccess}
	}
	at := slices.Index(order, current)
	var out []addStep
	for i, step := range order {
		x := addStep{N: i + 1, Head: heads[step]}
		switch {
		case i == at:
			x.Class = "now"
		case i < at && m != nil:
			x.Class = "done"
			if step == stepKey && !m.LetIn() || step == stepIdentity && m.HostKey != core.HostKeyApproved {
				x.Class = "" // somebody says so, and nobody has seen it
			}
			switch step {
			case stepAddress:
				x.Said = kind
				for _, part := range []string{m.Name, m.Address()} {
					if part = core.Visible(part, 80); !strings.HasSuffix(x.Said, ", "+part) {
						x.Said += ", " + part
					}
				}
				x.Href = machineHref(m.ID) + "/edit"
			case stepKey:
				x.Said, x.Href = core.Visible(cmp.Or(m.Account(), m.CredentialName), 60), wizardHref(m.ID, stepKey)
			case stepIdentity:
				if x.Class == "done" {
					x.Said = "Confirmed"
				}
			}
		}
		out = append(out, x)
	}
	return out
}

// wizard shows the step of a machine that is stored: the one that was asked for, or the first
// one that is not done. form and problem come from a form of this step that was refused,
// problem also from a machine that did not answer.
func (s *Server) wizard(w http.ResponseWriter, r *Request, status int, id, want string, form *Form, problem *core.Error) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	order := []string{stepKey, stepIdentity, stepAccess}
	reached := stepAccess
	switch m.NextStep() {
	case core.StepCredential:
		reached = stepKey
	case core.StepHostKey:
		reached = stepIdentity
	case core.StepDone: // it is a machine like all others, unless somebody asks for a step
		if want == "" && form.Values.Get("line") == "" && !form.Refused && problem == nil {
			SeeOther(w, r, machineHref(id))
			return nil
		}
	}
	step := reached
	if want == "" && reached != stepKey && !m.LetIn() && m.AccessCheckedAt.IsZero() && m.LastError == "" && !form.Refused && problem == nil {
		step = stepKey // nobody knows whether the commands have run there
	}
	if at := slices.Index(order, want); at >= 0 && at <= slices.Index(order, reached) || want == stepKey { // a login can be chosen again at any time
		step = want
	}
	if m.Kind != core.AccessSSH {
		step = stepAccess
	}
	if m.HostKey == core.HostKeyChanged && step != stepKey { // another key than the confirmed one is a decision of its own
		SeeOther(w, r, "/settings/logins/host-keys/"+id)
		return nil
	}
	kind := "Machine"
	for _, k := range addKinds([]string{""}) {
		if k.is(m) {
			kind = k.Name
			break
		}
	}
	page := &addPage{Form: form, ID: m.ID, Name: shortName(m.Name), Steps: addSteps(&m, kind, step), Back: "/machines", BackText: "Machines"}
	page.Title = "Add " + page.Name
	if !m.LastGoodScanAt.IsZero() { // it is in the list since long, and only its login is looked at
		page.Title, page.Back, page.BackText = "Check "+page.Name, machineHref(m.ID), page.Name
	}
	switch step {
	case stepKey:
		page.LetIn, err = s.letInOf(r, form, m)
	case stepIdentity:
		page.Key, err = s.addKeyOf(r, form, m, problem)
	case stepAccess:
		page.Access, err = s.addAccessOf(r, m)
	}
	if err != nil {
		return err
	}
	title := page.Title
	if form.Refused {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-add", title, page)
}

// ---------- let Provaset in ----------

func (s *Server) letInOf(r *Request, form *Form, m core.Machine) (*letIn, error) {
	ctx := r.Context()
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return nil, err
	}
	x := &letIn{Name: shortName(m.Name), MayMake: r.Principal.Roles.Has(core.RoleAdmin), LoginsOpen: form.Refused}
	form.Name("kname", "name", "the name of the login")
	// One login is enough for all machines, so the first one is not named after the first
	// machine.
	form.Set("name", map[bool]string{false: "provaset-linux", true: "provaset-windows"}[m.Windows()])
	x.NewName = form.Field(Field{ID: "kname", Name: "name", Label: "Name", MaxLength: core.MaxMachineName})
	i := slices.IndexFunc(keys, func(k core.Credential) bool { return k.ID == m.CredentialID })
	if i < 0 && len(keys) > 0 {
		if i, err = s.suggestKey(ctx, r, m, keys); err != nil {
			return nil, err
		}
	}
	if i < 0 {
		return x, nil
	}
	x.Login = keys[i].ID
	for j, k := range keys {
		x.Logins = append(x.Logins, Option{Value: k.ID, Text: core.Visible(k.Name, 60), Selected: j == i})
	}
	if m.Windows() {
		x.Script, err = s.scriptFor(ctx, r, keys[i])
		if e := core.AsError(err); e != nil && e.Code == core.CodeConflict {
			x.Error, err = e.Message, nil
		}
		return x, err
	}
	setup, err := newLinuxSetup(m, keys[i])
	if e := core.AsError(err); e != nil {
		x.Error = e.Message
		return x, nil
	}
	x.Setup = setup
	return x, nil
}

// newLinuxSetup are the commands that let Provaset into a machine.
func newLinuxSetup(m core.Machine, key core.Credential) (*linuxSetup, error) {
	setup, err := core.SetupFor(m.Account(), key)
	if err != nil {
		return nil, err
	}
	x := &linuxSetup{On: shortName(m.Name), User: setup.Account, Root: setup.Root}
	one := func(list []core.Command) *Command {
		var lines []string
		for _, c := range list {
			lines = append(lines, c.Text)
		}
		c := newCommand(strings.Join(lines, "\n"))
		return &c
	}
	x.There = one(setup.Existing)
	if len(setup.Systems) == 0 { // root is there already
		x.Main, x.There = *x.There, nil
		return x, nil
	}
	// The third command is for systems with SELinux alone.
	main := setup.Systems[0].Commands
	if x.Main = *one(main[:min(2, len(main))]); len(main) > 2 {
		x.Red = newCommand(main[2].Text)
	}
	if len(setup.Systems) > 1 {
		x.Alpine = one(setup.Systems[1].Commands)
	}
	return x, nil
}

// scriptFor has the lines for a Windows machine.
func (s *Server) scriptFor(ctx context.Context, r *Request, c core.Credential) (*scriptSetup, error) {
	limits, err := s.opts.Services.Machines.Limits(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	w, err := core.WindowsSetupFor(c, core.WindowsFrom(limits.Sources))
	if err != nil {
		return nil, err
	}
	return &scriptSetup{File: w.File, Href: scriptHref, SHA256: w.SHA256, Lines: tasksOf(w.Commands), Check: newCommand(w.Check.Text), Undo: newCommand(w.Undo.Text), From: w.From}, nil
}

// suggestKey takes the login that the machines with the same tag use, else the one that most
// machines use.
func (s *Server) suggestKey(ctx context.Context, r *Request, m core.Machine, keys []core.Credential) (int, error) {
	for _, tag := range m.Tags {
		list, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Tag: tag, Kind: core.AccessSSH}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return -1, err
		}
		n := make([]int, len(keys))
		best := -1
		for _, x := range list.Items {
			if i := slices.IndexFunc(keys, func(k core.Credential) bool { return k.ID == x.CredentialID }); i >= 0 {
				if n[i]++; best < 0 || n[i] > n[best] {
					best = i
				}
			}
		}
		if best >= 0 {
			return best, nil
		}
	}
	best := 0
	for i, k := range keys {
		if k.Machines > keys[best].Machines {
			best = i
		}
	}
	return best, nil
}

// machineKey gives a machine the login that was chosen in the second step. A new one is made
// by an admin who has just typed the password.
func (s *Server) machineKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	key := form.Get("key")
	if key == "new" {
		if err := r.Principal.Require(core.RoleAdmin); err != nil {
			return err
		}
		form.Values.Set("machine", id)
		if r.Principal.RequireProof(r.Now) != nil {
			return s.proofForm(w, r, http.StatusForbidden, NewForm(nil), "/credentials/generate", wizardHref(id, stepKey), form.Values)
		}
		return s.credentialGenerate(w, r)
	}
	if !core.ValidID(key) {
		form.Refuse(core.Invalidf("credential", "Choose a login."))
		return s.wizard(w, r, http.StatusBadRequest, id, stepKey, form, nil)
	}
	if _, err := s.opts.Services.Machines.Update(r.Context(), r.Principal, id, core.MachineChange{CredentialID: &key}); err != nil {
		return err
	}
	SeeOther(w, r, wizardHref(id, stepKey))
	return nil
}

// ---------- compare the key ----------

// hostKeyFetch asks the machine for its host key. It is the end of the second step, and the
// button "Try again" of the third.
func (s *Server) hostKeyFetch(w http.ResponseWriter, r *Request) error {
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
	if key := form.Get("key"); core.ValidID(key) && key != m.CredentialID {
		if m, err = services.Machines.Update(ctx, p, id, core.MachineChange{CredentialID: &key}); err != nil {
			return err
		}
	}
	if m.HostKey == core.HostKeyApproved && form.Get("from") == "new" { // another login for a machine whose key is known
		return s.checkNow(w, r, id)
	}
	_, err = services.HostKeys.Fetch(ctx, p, id)
	if e := core.AsError(err); e != nil && (e.Code == core.CodeUnavailable || e.Code == core.CodeForbidden && p.Require(core.RoleOperator) == nil) {
		// Nothing answers, or the console may not connect there. The page says what to look at.
		return s.wizard(w, r, http.StatusOK, id, stepIdentity, NewForm(nil), e)
	}
	if err != nil {
		return err
	}
	if m.HostKey == core.HostKeyChanged {
		SeeOther(w, r, "/settings/logins/host-keys/"+id)
		return nil
	}
	SeeOther(w, r, wizardHref(id, stepIdentity))
	return nil
}

// checkNow starts the check of the login and shows the last step while it runs.
func (s *Server) checkNow(w http.ResponseWriter, r *Request, id string) error {
	if _, err := s.opts.Services.Machines.CheckAccessMany(r.Context(), r.Principal, core.MachineSelection{IDs: []string{id}}); err != nil && !errors.Is(err, core.ErrConflict) {
		return err
	}
	SeeOther(w, r, wizardHref(id, stepAccess))
	return nil
}

// machineHostKey is the third step: the line that the machine prints, or the word of a person
// who has compared it. When both keys are the same, the check of the login begins at once.
func (s *Server) machineHostKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, keys := r.Context(), r.Principal, s.opts.Services.HostKeys
	key := form.Get("hostkey")
	if !core.ValidID(key) {
		return core.Invalidf("hostkey", "The form cannot be read. Open the step again.")
	}
	approval := core.FirstApproval{Keys: []core.SeenKey{{ID: key, Fingerprint: form.Get("fingerprint")}}, ByHand: form.Is("by", "hand")}
	if !approval.ByHand {
		if form.Lead = "Nothing was compared."; !form.Has("line") {
			err = core.Invalidf("text", "Paste the line that the machine printed.")
		} else {
			var compared []core.HostKey
			compared, err = keys.Compare(ctx, p, key, form.Get("line"))
			if err == nil && (len(compared) != 1 || compared[0].Compared == nil || !compared[0].Compared.Match) {
				SeeOther(w, r, wizardHref(id, stepIdentity)) // it says that they differ
				return nil
			}
		}
		if form.Refuse(err) {
			return s.wizard(w, r, http.StatusBadRequest, id, stepIdentity, form, nil)
		}
		if err != nil {
			return err
		}
	}
	if _, err := keys.ApproveFirst(ctx, p, approval); err != nil {
		return err
	}
	return s.checkNow(w, r, id)
}

func (s *Server) addKeyOf(r *Request, form *Form, m core.Machine, problem *core.Error) (*addKey, error) {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	host, port := hostAndPort(m)
	x := &addKey{State: "ask", Address: core.Visible(m.Address(), 200), Command: newCommand("for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -f \"$f\"; done")}
	if m.Windows() {
		x.Command = newCommand(core.WindowsHostKeyCommand(""))
	}
	form.Name("line", "text", "the line")
	x.Line = form.Field(Field{ID: "line", Label: "Line from " + shortName(m.Name), Plain: true, Autocomplete: "off", MaxLength: 2000, Placeholder: "256 SHA256:"})
	if problem != nil {
		limits, err := services.Machines.Limits(ctx, p)
		if err != nil {
			return nil, err
		}
		x.State, x.Problem = "silent", noAnswer(host, port, problem.Message, limits.Sources, m.Windows())
		return x, nil
	}
	keys, err := services.HostKeys.List(ctx, p, m.ID)
	if err != nil {
		return nil, err
	}
	var k *core.HostKey
	for i := range keys {
		switch y := &keys[i]; {
		case y.State == core.HostKeyTrusted:
			k, x.State = y, "same"
		case y.State == core.HostKeyPending && x.State != "same" && (k == nil || k.State != core.HostKeyPending || y.LastSeenAt.After(k.LastSeenAt)):
			k, x.State = y, "new"
		case y.State == core.HostKeyRejected && k == nil:
			k, x.State = y, "refused"
		}
	}
	if k == nil {
		return x, nil
	}
	x.ID, x.Print, x.Command = k.ID, k.Fingerprint, printCommand(k.Type) // the kind that it has shown, so that one line comes out
	if m.Windows() {                                                     // it prints one key at a time
		x.Command = newCommand(core.WindowsHostKeyCommand(k.Type))
	}
	blocks := func(print string) []string {
		f := fingerprintBlocks(print)
		if f.Prefix != "" {
			return append([]string{f.Prefix}, f.Blocks...)
		}
		return f.Blocks
	}
	x.Shown = blocks(k.Fingerprint)
	if c := k.Compared; x.State == "new" && c != nil && !c.Match && !form.Refused && r.URL.Query().Get("again") == "" {
		x.State = "differs"
		if c.Fingerprint != "" {
			x.Seen = blocks(c.Fingerprint)
		}
	}
	return x, nil
}

// noAnswer is the problem of a machine that does not let anybody connect.
func noAnswer(host, port, message string, sources []string, windows bool) *addProblem {
	host, port = core.Visible(host, 120), core.Visible(port, 10)
	c, runs := newCommand("sudo ss -lntp | grep sshd"), "This shows on the machine whether sshd runs, and at which port:"
	if windows {
		c, runs = newCommand("Get-Service sshd"), "This shows on the machine whether the SSH server runs:"
	}
	x := &addProblem{Lead: "Nobody answers at " + host, Text: "Port " + port, Command: &c, Say: "Is it on, and is the address right? " + runs, Address: true}
	switch {
	case strings.Contains(message, "has no address"), strings.Contains(message, "no such host"):
		return &addProblem{Lead: "This server does not know the name " + host, Say: "Is it written as in your network? The IP address works too.", Address: true}
	case strings.Contains(message, "network") && strings.Contains(message, "allow"): // the console may not go there
		return &addProblem{Lead: "Provaset may not connect to " + host, Text: core.Visible(message, 300), Address: true}
	case strings.Contains(message, "refused"):
		x.Lead, x.Text, x.Say = "Port "+port+" is closed at "+host, "", "Somebody answers there, and no SSH server does. This shows on the machine whether sshd runs, and at which port:"
	}
	if len(sources) > 0 {
		x.Folds = append(x.Folds, addFold{Head: "A firewall stands between them", Say: "Let " + core.Visible(joinWords(sources), 200) + " through to port " + port + "."})
	}
	return x
}

// webProblem says why a web address gave no answer. raw is what the scanner says: which
// detection has asked is of no use here.
func webProblem(raw string) *addProblem {
	if _, rest, ok := strings.Cut(raw, "did not answer the probe: "); ok {
		raw = rest
	}
	x := &addProblem{Lead: "The web server did not answer", Say: "Is it on, and is the address right?", Raw: core.Visible(raw, 300), Address: true}
	_, why, certificate := strings.Cut(raw, "failed to verify certificate: ")
	switch {
	case !certificate:
	case strings.Contains(why, "expired"):
		x.Lead, x.Say = "Its certificate has expired, or is not valid yet", "Provaset goes on when the web server has a new one."
	case strings.Contains(why, "certificate is valid for"), strings.Contains(why, "doesn't contain any IP SANs"), strings.Contains(why, "not valid for any names"):
		x.Lead, x.Say = "Its certificate is for another name", "Add it with the name that stands in the certificate."
		if _, names, ok := strings.Cut(why, "certificate is valid for "); ok {
			names, _, _ = strings.Cut(names, ", not ")
			x.Text = core.Visible(names, 200)
		}
	default:
		c := newCommand("environment:\n  SSL_CERT_DIR: /ca\nvolumes:\n  - ./ca:/ca:ro")
		x.Lead, x.Say, x.Command = "Nobody that Provaset knows has signed its certificate", "Is it from an authority of your own? Put the certificate of this authority into the folder ca beside docker-compose.yml, and add this to the service:", &c
		x.Address = false
	}
	return x
}

// ---------- check and scan ----------

func (s *Server) addAccessOf(r *Request, m core.Machine) (*addAccess, error) {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	x := &addAccess{State: "ready", Login: m.Kind == core.AccessSSH, Done: !m.LastGoodScanAt.IsZero()}
	scan, phase, err := s.runningOf(r, m.ID, core.KindAccess)
	if err != nil {
		return nil, err
	}
	if scan != nil {
		x.State, x.Reads = "running", readsNow(m, phase)
		return x, nil
	}
	result, err := services.Machines.AccessResult(ctx, p, m.ID)
	none := errors.Is(err, core.ErrNotFound)
	if (err == nil || none) && m.LastError != "" && m.LastScanAt.After(result.CheckedAt) {
		// A scan has failed since the last check, and what that one could read is over.
		result, none, err = core.AccessResult{CheckedAt: m.LastScanAt, Error: m.LastError, ErrorKind: m.Access.ErrorKind}, false, nil
	}
	if none {
		x.Reads = readsNow(m, core.PhaseNone)
		return x, nil
	}
	if err != nil {
		return nil, err
	}
	if result.Error != "" {
		x.State = "failed"
		x.Problem, err = s.accessProblem(ctx, r, m, result)
		return x, err
	}
	x.State, x.Reads = "read", readsOf(m, result)
	for _, y := range result.Sources {
		if y.Read {
			continue
		}
		if commands, _ := openAgain(m.Account(), y.Fact); len(commands) > 0 && !m.Windows() {
			x.Let = append(x.Let, commands...)
		}
	}
	return x, nil
}

// readHeads are the lines of the last step. A web address has one.
func readHeads(m core.Machine) []string {
	if m.Kind == core.AccessWeb {
		return []string{"Answer of the web server"}
	}
	heads := []string{"Login", "Software", "What runs", "Settings"}
	if m.Kind == core.AccessRootfs { // a disk has no login, and nothing runs on it
		heads = []string{"Software", "Settings"}
	}
	return heads
}

// readsNow are the lines while the check runs.
func readsNow(m core.Machine, phase core.ScanPhase) []addRead {
	var out []addRead
	at := max(0, int(phase)-1)
	for i, head := range readHeads(m) {
		y := addRead{"", "clock", head, ""}
		switch {
		case phase == core.PhaseNone:
		case i < at:
			y.Class, y.Icon = "d", "check"
		case i == at:
			y.Class, y.Icon = "n", "scans"
		}
		out = append(out, y)
	}
	return out
}

// readsOf says what the check could read. What it could not is named, and never a tick.
func readsOf(m core.Machine, result core.AccessResult) []addRead {
	type group struct {
		said, not []string
		any       bool
		ports     int
		hidden    int // ports without their program
	}
	groups := map[string]*group{}
	for _, head := range readHeads(m) {
		groups[head] = &group{}
	}
	for _, x := range result.Sources {
		kind, _, _ := strings.Cut(x.Fact, ".")
		head := "Settings"
		switch kind {
		case "http":
			head = "Answer of the web server"
		case "os", "pkg":
			head = "Software"
		case "listeners", "listening", "proc", "unit", "instances":
			head = "What runs"
		}
		g := groups[head]
		if g == nil {
			continue
		}
		g.any = true
		row := newSourceRow(x, ecosystemOf(m.OS))
		switch {
		case !x.Read:
			name := sourceName(x.Fact)
			if file, ok := settingsFile(x.Fact); ok {
				name = core.Visible(file, 120)
			}
			g.not = append(g.not, name)
		case kind == "listeners":
			g.ports, g.hidden = x.N, x.Hidden
			g.said = append(g.said, row.Result.Text)
		case kind == "pkg", kind == "http":
			g.said = append(g.said, row.Result.Text)
		}
	}
	var out []addRead
	for _, head := range readHeads(m) {
		g := groups[head]
		y := addRead{"d", "check", head, strings.Join(g.said, ", ")}
		switch {
		case head == "Login":
			y.Text = core.Visible(m.Account(), 60)
		case g.hidden > 0 && m.Account() != "root": // root is told all, and what is left has no program
			y.Class, y.Icon, y.Text = "q", "c-q", count(g.ports, "port", "ports")+". "+onlyRootSees(g.hidden, g.ports)
		case len(g.not) > 0:
			y.Class, y.Icon, y.Text = "q", "c-q", someNames(g.not, 2)+map[bool]string{true: " could not be read", false: " could not be opened"}[head == "What runs"]
		case head == "What runs" && len(g.said) == 0: // a tick needs the list that the page of the machine will have
			y.Class, y.Icon, y.Text = "q", "c-q", "The open ports could not be read"
		case !g.any:
			y.Class, y.Icon, y.Text = "", "dash", "Nothing was asked"
		case head == "Settings":
			y.Text = "All"
		}
		out = append(out, y)
	}
	return out
}

// onlyRootSees says of how many open ports this account is not told the program.
func onlyRootSees(hidden, ports int) string {
	switch {
	case ports == 1:
		return "Only root sees its program"
	case hidden == ports:
		return "Only root sees their programs"
	}
	return "Only root sees the programs of " + num(hidden)
}

// accessProblem says why a check did not get in, and what repairs it.
func (s *Server) accessProblem(ctx context.Context, r *Request, m core.Machine, result core.AccessResult) (*addProblem, error) {
	p, services := r.Principal, s.opts.Services
	host, port := hostAndPort(m)
	shown, raw := core.Visible(host, 120), core.Visible(result.Error, 300)
	now := m
	now.LastError, now.Access.ErrorKind, now.Access.Level = result.Error, result.ErrorKind, core.AccessNone
	now.LastGoodScanAt = cmp.Or(now.LastGoodScanAt, result.CheckedAt)
	trouble := core.TroubleOf(now)
	switch m.Kind {
	case core.AccessWeb:
		return webProblem(result.Error), nil
	case core.AccessRootfs:
		return &addProblem{Lead: "The disk could not be read", Say: "Is it mounted where the configuration says?", Raw: raw}, nil
	}
	switch trouble {
	case core.TroubleLogin:
		x := &addProblem{Lead: "The login was refused", Text: shown + " does not take the key of " + core.Visible(m.Account(), 60), Raw: raw}
		if m.Windows() {
			x.Say = "This puts the key on the machine again. The key works only from the address behind -From:"
			return x, s.windowsAgain(ctx, r, m, x, false)
		}
		more := newCommand("sudo journalctl -u ssh -u sshd -n 20 --no-pager")
		why := addFold{"It still does not work", "The machine writes down why. “Invalid user” means that the user is missing.", &more}
		if m.CredentialID != "" {
			c, err := services.Credentials.Get(ctx, p, m.CredentialID)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				return nil, err
			}
			again, err1 := newKeySetup(m.Account(), c)
			whole, err2 := newLinuxSetup(m, c)
			switch {
			case err1 != nil || err2 != nil:
			case !m.LetIn(): // the commands have never worked, or nobody has run them
				x.Setup = whole
			default:
				x.Say, x.Command = "This puts the key on the machine again:", &again.Again
				if !whole.Root {
					x.Folds = append(x.Folds, addFold{"The user " + core.Visible(m.Account(), 60) + " is gone", "This makes it again, with its key:", &whole.Main})
				}
			}
		}
		x.Folds = append(x.Folds, why)
		return x, nil
	case core.TroubleNoAnswer, core.TroubleRefused:
		limits, err := services.Machines.Limits(ctx, p)
		if err != nil {
			return nil, err
		}
		message := result.Error
		if trouble == core.TroubleRefused {
			message = "refused"
		}
		x := noAnswer(host, port, message, limits.Sources, m.Windows())
		x.Raw = raw
		return x, nil
	case core.TroubleTimeout:
		return &addProblem{Lead: shortName(m.Name) + " is too slow", Text: "The login works, and the reading did not end in time", Say: "Is it under heavy load? Try again when it has less to do.", Raw: raw}, nil
	case core.TroublePlatform:
		what := "It is no Linux with dpkg, rpm or apk"
		if m.Windows() {
			what = "It is no Windows"
		}
		return &addProblem{Lead: "This system cannot be read over this way", Text: what, Raw: raw, Say: "Remove it here and add it as what it is.", Href: machineHref(m.ID) + "/remove", Link: "Remove it"}, nil
	case core.TroubleNoFacts:
		if m.Windows() { // the text says what is wrong with the document that did not come
			x := &addProblem{Lead: "The login works, and there is nothing to read", Text: raw, Say: "This says on the machine what is right and what is not:"}
			return x, s.windowsAgain(ctx, r, m, x, true)
		}
		x := &addProblem{Lead: "The login works, and no command gives an answer", Say: "The user needs /bin/sh as its shell. This sets it:", Raw: raw}
		if c := newCommand("sudo usermod --shell /bin/sh " + m.Account()); core.ReadCommand(m.Account(), "/x") != "" {
			x.Command = &c
		}
		return x, nil
	case core.TroubleKeyWaits:
		return &addProblem{Lead: "Its key is not confirmed yet", Href: wizardHref(m.ID, stepIdentity), Link: "Compare the key"}, nil
	}
	return &addProblem{Lead: "The check did not work", Text: raw, Say: "Try again. When it stays like this, the log has more."}, nil
}

// windowsAgain adds to a problem of a Windows machine the line of the set-up script that
// repairs it, or with check the one that says what is wrong.
func (s *Server) windowsAgain(ctx context.Context, r *Request, m core.Machine, x *addProblem, check bool) error {
	c, err := s.opts.Services.Credentials.Get(ctx, r.Principal, m.CredentialID)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	setup, err := s.scriptFor(ctx, r, c)
	if e := core.AsError(err); e != nil && e.Code == core.CodeConflict { // no login, or one that is no command
		x.Say = ""
		return nil
	}
	if err != nil {
		return err
	}
	if x.Command = &setup.Check; !check {
		x.Command = setup.Lines[len(setup.Lines)-1].Command
	}
	return nil
}

// runningOf is the scan that has a machine now, nil without one, and how far it is.
func (s *Server) runningOf(r *Request, id string, kind core.ScanKind) (*core.Scan, core.ScanPhase, error) {
	list, err := s.opts.Services.Scans.List(r.Context(), r.Principal, core.ScanFilter{MachineID: id, Kind: kind, States: []core.ScanState{core.ScanQueued, core.ScanRunning}}, core.Page{Limit: 1})
	if err != nil || len(list.Items) == 0 {
		return nil, 0, err
	}
	x := list.Items[0]
	targets, err := everything(r.Context(), func(ctx context.Context, page core.Page) (core.List[core.ScanTarget], error) {
		return s.opts.Services.Scans.Targets(ctx, r.Principal, x.ID, nil, page)
	}, core.MaxSelection)
	if err != nil {
		return nil, 0, err
	}
	for _, t := range targets {
		switch {
		case t.Machine.ID != id:
		case t.State.Ended(): // it is done, and the rest of the scan goes on
			return nil, 0, nil
		case t.State == core.TargetRunning:
			return &x, max(t.Phase, core.PhaseConnect), nil
		}
	}
	return &x, core.PhaseNone, nil
}
