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
	"provaset/internal/model"
)

// "Add a machine" leads through five steps (CONSOLE.md section 6). The first
// one stores the machine. From then on its address is
// /machines/new?machine=ID, and what is stored says at which step it goes on,
// so everybody can leave and come back at any point.
const (
	stepAddress  = "address"
	stepKey      = "key"
	stepIdentity = "identity"
	stepAccess   = "access"
	stepScan     = "scan"
	stepDone     = "done"
)

// howWindows is the choice for a Windows machine. For the service it is an SSH machine too.
const howWindows = "windows"

// newMachinePage is the data of pages/machine-new.html.
type newMachinePage struct {
	Step    string
	Steps   []Step
	Number  int
	Of      int
	Form    *Form
	Machine *core.Machine
	Name    string // the short name, for sentences
	// The first step.
	Address *addressStep
	Key     *keyStep
	Host    *identityStep
	Access  *accessStep
	Scan    *scanStep
	Back    string
}

func (*newMachinePage) Place() string { return "/machines" }

type addressStep struct {
	SSH, Web, Mount      Choice
	Windows              Choice
	Addr, Port, User     Field
	WinAddr, WinPort     Field
	URL                  Field
	MountField           Field
	Name, Owner, Tags    Field
	Note                 Field
	Importance, Internet []Choice
	MoreOpen             bool
	Like                 string
	Refused              bool
}

type keyStep struct {
	Chosen *core.Credential
	Why    string
	Others []KeyChoice
	Setup  *KeySetup
	Admin  bool
	Name   Field // of a new key
	Error  string
	NoKeys bool
}

type identityStep struct {
	Key *core.HostKey
	// State is "none", "new", "same", "differs", "refused", "silent" or
	// "approved".
	State   string
	Shown   []Print
	Seen    string
	Print   Command
	Line    Field
	Message string
	Sources []string
	Address string
	Port    int
}

type accessStep struct {
	// State is "ready", "running", "read" or "failed".
	State   string
	ScanID  string
	Work    *Work
	Flash   *Flash
	Points  []Point
	Now     string // the bold line of the points
	Later   []Point
	Rows    []SourceRow
	System  string
	Missing []LostFact
	Trouble *repair
	Again   *KeySetup
	Raw     string
}

type scanStep struct {
	// State is "ready", "running" or "failed".
	State   string
	Work    *Work
	Content int64
	Plan    []Pair
	// Planned is true when a schedule that is switched on takes the machine.
	Planned bool
	Ended   bool
}

// machineDonePage is the data of pages/machine-new-done.html.
type machineDonePage struct {
	core.Machine
	Host     Host
	Open     int
	Shown    string // the mark of the answer, "" when it is not known
	Lead     string
	Answer   string
	Took     string
	Tone     string // the colour of the answer
	Compared []Pair
	Schedule Segment
}

func (machineDonePage) Place() string { return "/machines" }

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
		for _, name := range []string{"addr", "mname", "mtags"} { // from a search or a page that leads here
			if v := q.Get(name); v != "" {
				form.Set(name, core.Visible(v, 253))
			}
		}
		return s.newMachineForm(w, r, http.StatusOK, form)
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
	how := string(m.Kind)
	if m.Windows() {
		how = howWindows
	}
	form.Values = url.Values{"like": {id}, "how": {how}, "mowner": {m.Owner}, "mtags": {strings.Join(m.Tags, ", ")}, "importance": {string(m.Importance)}, "internet": {string(m.Internet)}}
	if m.Kind == core.AccessSSH {
		form.Values.Set("user", m.Account())
		if i := strings.LastIndexByte(m.Address(), ':'); i > 0 && !strings.HasSuffix(m.Address(), "]") {
			form.Values.Set("port", m.Address()[i+1:])
			form.Values.Set("winport", m.Address()[i+1:])
		}
	}
	return nil
}

// newMachineForm is the first step.
func (s *Server) newMachineForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p := r.Context(), r.Principal
	mounts, err := s.opts.Services.Machines.Mounts(ctx, p)
	if err != nil {
		return err
	}
	form.Name("addr", "address", "the address")
	form.Name("port", "port", "the port")
	form.Name("user", "user", "the account")
	form.Name("url", "url", "the web address")
	form.Name("mount", "mount", "the file system")
	form.Name("mname", "name", "the name")
	form.Name("mowner", "owner", "the owner")
	form.Name("mtags", "tags", "the tags")
	form.Name("mnote", "notes", "the note")
	form.Set("port", "22")
	form.Set("winport", "22")
	form.Set("user", core.DefaultSSHUser)
	if form.Get("how") == howWindows { // the same fields of the service have other names on the page
		form.Name("winaddr", "address", "the address")
		form.Name("winport", "port", "the port")
	}
	if form.Get("winaddr") == "" { // from a page that leads here
		form.Set("winaddr", form.Get("addr"))
	}
	x := &addressStep{Like: form.Get("like"), Refused: form.Refused,
		SSH:     form.Choice("how", "ssh", "Linux, over SSH", "The full answer: installed packages, services and settings", true),
		Windows: form.Choice("how", howWindows, "Windows, over SSH", "Windows 10 and 11, Windows Server 2019 and later. The next step gives you one script. Not for domain controllers", false),
		WinAddr: form.Field(Field{ID: "winaddr", Label: "Address", InputClass: "mono", Autocomplete: "off", Plain: true, MaxLength: 253, Hint: "A name or an IP address"}),
		WinPort: form.Field(Field{ID: "winport", Label: "Port", InputMode: "numeric", InputClass: "mono short", MaxLength: 5}),
		Web:     form.Choice("how", "web", "Web address", "Only what the web server says about itself. No login, one request", false),
		Mount:   form.Choice("how", "rootfs", "Mounted file system", "A disk or an image that is mounted on the console. Nothing runs there, so services and ports stay unknown", false),
		Addr:    form.Field(Field{ID: "addr", Label: "Address", InputClass: "mono", Autocomplete: "off", Plain: true, MaxLength: 253, Hint: "A name or an IP address"}),
		Port:    form.Field(Field{ID: "port", Label: "Port", InputMode: "numeric", InputClass: "mono short", MaxLength: 5}),
		User:    form.Field(Field{ID: "user", Label: "Account on the machine", InputClass: "mono mid2", Plain: true, MaxLength: 32, Hint: "An ordinary account of its own. The next step gives you the commands that make it"}),
		URL:     form.Field(Field{ID: "url", Label: "Web address", Plain: true, Placeholder: "https://shop.example.com", MaxLength: 300, Hint: "Starts with https:// or http://. Provaset sends one request and reads the answer header"}),
		Name:    form.Field(Field{ID: "mname", Label: "Name", MaxLength: core.MaxMachineName, Hint: "Empty means the address"}),
		Tags:    form.Field(Field{ID: "mtags", Label: "Tags", Hint: "Separated by commas. Schedules use them. A name in front makes a group, such as unit:finance"}),
		Note:    form.Field(Field{ID: "mnote", Label: "Note", Type: "area", Rows: 2, MaxLength: core.MaxNotes}),
	}
	var options []Option
	for _, m := range mounts {
		options = append(options, Option{Value: m, Text: core.Visible(m, 60)})
	}
	x.MountField = form.Field(Field{ID: "mount", Label: "File system", Type: "select", Options: options, Hint: "From the list in the configuration. An admin can add one there"})
	if x.Owner, err = s.ownerInput(ctx, r, form, "mowner", "Who installs updates on it"); err != nil {
		return err
	}
	x.Importance, x.Internet = importanceChoices(form, "normal"), internetChoices(form, "unknown")
	x.MoreOpen = form.Has("mnote") || form.Get("importance") != "normal" || form.Get("internet") != "unknown" || form.Error("mnote") != ""
	page := &newMachinePage{Step: stepAddress, Form: form, Address: x, Number: 1, Of: 5}
	page.Steps = wizardSteps(nil, stepAddress)
	title := "Add a machine, step 1 of 5: Address"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-new", title, page)
}

// machineCreate stores the machine of the first step.
func (s *Server) machineCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, machines := r.Context(), r.Principal, s.opts.Services.Machines
	how, addr, port := cmp.Or(form.Get("how"), "ssh"), "addr", "port"
	var system core.MachineSystem
	if how == howWindows {
		how, system, addr, port = string(core.AccessSSH), core.SystemWindows, "winaddr", "winport"
	}
	in := core.NewMachine{Kind: core.AccessKind(how), System: system, Name: form.Get("mname"), Owner: form.Get("mowner"), Tags: splitTags(form.Get("mtags")), Notes: form.Get("mnote"),
		Importance: core.Importance(form.Get("importance")), Internet: core.Reach(form.Get("internet"))}
	var problems core.Problems
	switch in.Kind {
	case core.AccessSSH:
		if in.Address = form.Get(addr); system != core.SystemWindows {
			in.User = form.Get("user")
		}
		if port := form.Get(port); port != "" {
			if in.Port = number(port, 0, 1<<20); in.Port < 1 || in.Port > 65535 {
				problems.Addf("port", "The port is a number from 1 to 65535.")
				in.Port = 0
			}
		}
	case core.AccessWeb:
		in.URL = form.Get("url")
	case core.AccessRootfs:
		in.Mount = form.Get("mount")
	default:
		return core.Invalidf("how", "Choose how the machine is reached.")
	}
	if like := form.Get("like"); core.ValidID(like) && in.Kind == core.AccessSSH {
		if m, err := machines.Get(ctx, p, like); err == nil {
			in.CredentialID = m.CredentialID
		}
	}
	form.Lead = "The machine was not added."
	if problems.Err() != nil {
		// The port is wrong. Whatever else is wrong is said at the same time,
		// and nothing is stored.
		form.Refuse(problems.Err())
		if strings.TrimSpace(in.Address) == "" {
			form.Refuse(core.Invalidf("address", "Enter a name or an IP address."))
		}
		return s.newMachineForm(w, r, http.StatusBadRequest, form)
	}
	m, err := machines.Create(ctx, p, in)
	if form.Refuse(err) {
		return s.newMachineForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	// The commands have to run on this machine too, also when its key is known
	// from one like it.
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

// wizardSteps are the steps with what was entered so far. m is nil in the
// first one.
func wizardSteps(m *core.Machine, current string) []Step {
	steps := []Step{{Text: "Address", Sub: "Where it is"}, {Text: "Key", Sub: "Let Provaset in"}, {Text: "Identity", Sub: "Compare the host key"}, {Text: "Access check", Sub: "See what can be read"}, {Text: "First scan", Sub: "Get the first answer"}}
	names := []string{stepAddress, stepKey, stepIdentity, stepAccess, stepScan}
	if m == nil {
		steps[0].Current = true
		return steps
	}
	next := m.NextStep()
	done := map[string]bool{stepAddress: true, stepKey: m.CredentialID != "", stepIdentity: m.HostKey == core.HostKeyApproved, stepAccess: next == core.StepScan || next == core.StepDone, stepScan: next == core.StepDone}
	for i := range steps {
		x := &steps[i]
		x.Current, x.Done = names[i] == current, done[names[i]] && names[i] != current
		if !x.Done {
			continue
		}
		x.Href = wizardHref(m.ID, names[i])
		switch names[i] {
		case stepAddress:
			x.Sub, x.Href = core.Visible(m.Address(), 60), machineHref(m.ID)+"/edit"
			if m.Kind == core.AccessSSH && !strings.Contains(strings.TrimPrefix(m.Address(), "["), ":") {
				x.Sub += ", port 22"
			}
		case stepKey:
			x.Sub = core.Visible(m.CredentialName, 60)
		case stepIdentity:
			x.Sub = "Approved"
		case stepAccess:
			x.Sub = "Checked"
		}
	}
	if m.Kind != core.AccessSSH { // no key and no host key
		steps = []Step{steps[0], steps[3], steps[4]}
	}
	return steps
}

// wizard shows the step of a machine that is stored: the one that was asked
// for, or the first one that is not done. form and problem come from a form of
// this step that was refused, problem also from a machine that did not answer.
func (s *Server) wizard(w http.ResponseWriter, r *Request, status int, id, want string, form *Form, problem *core.Error) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	// What the last check of the access said decides whether the way goes on.
	result, err := services.Machines.AccessResult(ctx, p, id)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	read, unread := 0, err == nil && result.Error != ""
	for _, x := range result.Sources {
		if x.Read {
			read++
		}
	}
	order := []string{stepKey, stepIdentity, stepAccess, stepScan, stepDone}
	reached := map[core.SetupStep]string{core.StepCredential: stepKey, core.StepHostKey: stepIdentity, core.StepCheck: stepAccess, core.StepScan: stepScan, core.StepDone: stepDone}[m.NextStep()]
	if reached == stepScan && unread {
		reached = stepAccess
	}
	step := reached
	if at := slices.Index(order, want); at >= 0 && at <= slices.Index(order, reached) {
		step = want
	}
	if want == stepKey { // a key can be chosen again at any time
		step = stepKey
	}
	if want == stepScan && reached == stepDone { // there is one first scan: its page leads to the result
		step = stepDone
	}
	if m.Kind != core.AccessSSH && (step == stepKey || step == stepIdentity) {
		step = stepAccess
	}
	page := &newMachinePage{Step: step, Form: form, Machine: &m, Name: shortName(m.Name), Back: "/machines"}
	switch step {
	case stepKey:
		page.Key, err = s.stepKey(r, form, m)
	case stepIdentity:
		page.Host, err = s.stepIdentity(r, form, m, problem)
	case stepAccess:
		if m.HostKey == core.HostKeyChanged {
			SeeOther(w, r, machineHref(id)+"/host-key")
			return nil
		}
		page.Access, err = s.stepAccess(r, m)
	case stepScan:
		page.Scan, err = s.stepScan(r, m)
	case stepDone:
		if live(r) { // the page that waits for the first scan
			page.Step, page.Scan = stepScan, &scanStep{State: "running", Ended: true, Work: &Work{ID: "state", Lead: "The first scan is done."}}
			break
		}
		return s.machineDone(w, r, m)
	}
	if err != nil {
		return err
	}
	page.Steps = wizardSteps(&m, page.Step)
	for i := range page.Steps {
		switch x := &page.Steps[i]; {
		case x.Text == "Access check" && unread: // it was tried, and it did not get in
			x.Done, x.Href, x.Sub = false, "", "See what can be read"
		case x.Text == "Access check" && x.Done && len(result.Sources) > 0:
			x.Sub = num(read) + " of " + count(len(result.Sources), "part", "parts") + " read"
		case x.Text == "Identity" && x.Done:
			if x.Sub, err = s.approvedOn(r, id); err != nil {
				return err
			}
		}
	}
	page.Of = len(page.Steps)
	name := ""
	for i, x := range page.Steps {
		if x.Current {
			page.Number, name = i+1, x.Text
		}
	}
	title := "Add a machine, step " + itoa(page.Number) + " of " + itoa(page.Of) + ": " + name
	if form.Refused {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-new", title, page)
}

// approvedOn says when the host key of a machine was approved.
func (s *Server) approvedOn(r *Request, id string) (string, error) {
	keys, err := s.opts.Services.HostKeys.List(r.Context(), r.Principal, id)
	for _, k := range keys {
		if k.State == core.HostKeyTrusted && !k.DecidedAt.IsZero() {
			if days(r.Now, k.DecidedAt) == 0 {
				return "Approved today", err
			}
			return "Approved on " + sinceDay(r.Now, k.DecidedAt), err
		}
	}
	return "Approved", err
}

// stepKey is the second step: which key, and the commands that install it.
func (s *Server) stepKey(r *Request, form *Form, m core.Machine) (*keyStep, error) {
	ctx := r.Context()
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return nil, err
	}
	x := &keyStep{Admin: r.Principal.Roles.Has(core.RoleAdmin), NoKeys: len(keys) == 0}
	form.Name("kname", "name", "the name of the key")
	// One key is enough for all machines, so the first one is not named after
	// the first machine.
	name := core.Visible(shortName(m.Name), core.MaxMachineName)
	if x.NoKeys {
		name = "fleet"
	}
	form.Set("name", name)
	x.Name = form.Field(Field{ID: "kname", Name: "name", Label: "Name of the key", MaxLength: core.MaxMachineName, Hint: "Asks for your password again when you gave it more than 10 minutes ago"})
	i := slices.IndexFunc(keys, func(k core.Credential) bool { return k.ID == m.CredentialID })
	if x.Why = "Chosen for this machine."; i < 0 && len(keys) > 0 {
		if i, x.Why, err = s.suggestKey(ctx, r, m, keys); err != nil {
			return nil, err
		}
	}
	if i < 0 {
		return x, nil
	}
	x.Chosen = &keys[i]
	for j, k := range keys {
		x.Others = append(x.Others, KeyChoice{Credential: k, On: j == i})
	}
	limits, err := s.opts.Services.Machines.Limits(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	setup, err := keySetupOf(m, keys[i], limits.Sources)
	if e := core.AsError(err); e != nil {
		x.Error = e.Message
		return x, nil
	}
	x.Setup = setup
	return x, nil
}

// suggestKey takes the key that the machines with the same tag use, else the
// one that most machines use.
func (s *Server) suggestKey(ctx context.Context, r *Request, m core.Machine, keys []core.Credential) (int, string, error) {
	for _, tag := range m.Tags {
		list, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Tag: tag, Kind: core.AccessSSH}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return -1, "", err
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
			return best, "Suggested because other machines with the tag " + core.Visible(tag, 40) + " use it.", nil
		}
	}
	best := 0
	for i, k := range keys {
		if k.Machines > keys[best].Machines {
			best = i
		}
	}
	if keys[best].Machines == 0 {
		return best, "No machine uses it yet.", nil
	}
	return best, "Suggested because most machines use it.", nil
}

// machineKey gives a machine the key that was chosen in the second step.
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
		form.Refuse(core.Invalidf("credential", "Choose a key."))
		return s.wizard(w, r, http.StatusBadRequest, id, stepKey, form, nil)
	}
	if _, err := s.opts.Services.Machines.Update(r.Context(), r.Principal, id, core.MachineChange{CredentialID: &key}); err != nil {
		return err
	}
	SeeOther(w, r, wizardHref(id, stepKey))
	return nil
}

// hostKeyFetch asks the machine for its host key. It is the end of the second
// step, and the button "Try again" of the third.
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
	if m.HostKey == core.HostKeyApproved && form.Get("from") == "new" {
		SeeOther(w, r, wizardHref(id, ""))
		return nil
	}
	_, err = services.HostKeys.Fetch(ctx, p, id)
	if e := core.AsError(err); e != nil && (e.Code == core.CodeUnavailable || e.Code == core.CodeForbidden && p.Require(core.RoleOperator) == nil) {
		// Nothing answers, or the console may not connect there. The page says
		// what to look at.
		return s.wizard(w, r, http.StatusOK, id, stepIdentity, form, e)
	}
	if err != nil {
		return err
	}
	if m.HostKey == core.HostKeyChanged {
		SeeOther(w, r, machineHref(id)+"/host-key")
		return nil
	}
	SeeOther(w, r, wizardHref(id, stepIdentity))
	return nil
}

// stepIdentity is the third step: the host key beside the one that the
// machine prints.
func (s *Server) stepIdentity(r *Request, form *Form, m core.Machine, problem *core.Error) (*identityStep, error) {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	x := &identityStep{State: "none", Address: core.Visible(m.Address(), 200), Port: 22, Print: printCommandOf(m, "")}
	if issue, ok := issueOf(m); ok && issue.Port > 0 {
		x.Port = issue.Port
	}
	form.Name("line", "text", "the line")
	x.Line = form.Field(Field{ID: "line", Label: "The line that the machine printed", Type: "area", Rows: 2, InputClass: "mono", Plain: true, Hint: "The whole line or only the part after SHA256. Provaset compares it for you"})
	if problem != nil {
		limits, err := services.Machines.Limits(ctx, p)
		if err != nil {
			return nil, err
		}
		x.State, x.Message, x.Sources = "silent", core.Visible(problem.Message, 300), limits.Sources
		return x, nil
	}
	keys, err := services.HostKeys.List(ctx, p, m.ID)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		switch k := &keys[i]; {
		case k.State == core.HostKeyTrusted:
			x.Key, x.State = k, "approved"
		case k.State == core.HostKeyPending && x.State != "approved" && (x.Key == nil || x.Key.State != core.HostKeyPending || k.LastSeenAt.After(x.Key.LastSeenAt)):
			x.Key, x.State = k, "new"
		case k.State == core.HostKeyRejected && x.Key == nil:
			x.Key, x.State = k, "refused"
		}
	}
	if x.Key == nil {
		return x, nil
	}
	k := x.Key
	x.Print, x.Seen = printCommandOf(m, k.Type), "by "+core.Visible(k.Address, 100)+", "+moment(r.Now, k.LastSeenAt)+" UTC"
	x.Shown = []Print{{Name: "Shown to Provaset", Sub: x.Seen, Key: fingerprintBlocks(k.Fingerprint), Type: core.Visible(k.Type, 40)}}
	if c := k.Compared; x.State == "new" && c != nil && !form.Refused && r.URL.Query().Get("again") == "" {
		x.State = "differs"
		if c.Match {
			x.State = "same"
		}
		by := "pasted by you"
		if c.By.ID != p.UserID {
			by = "pasted by " + core.Visible(c.By.Public(), 60) + ", " + moment(r.Now, c.At) + " UTC"
		}
		if x.Shown[0].Tone = "u"; c.Match {
			x.Shown[0].Tone = "d"
		}
		if c.Fingerprint != "" {
			x.Shown = append(x.Shown, Print{Name: "Printed by the machine", Sub: by, Key: fingerprintBlocks(c.Fingerprint), Tone: x.Shown[0].Tone})
		}
	}
	return x, nil
}

// runningOf is the scan that has a machine now, nil without one.
func (s *Server) runningOf(r *Request, id string, kind core.ScanKind) (*core.Scan, core.ScanPhase, error) {
	list, err := s.opts.Services.Scans.List(r.Context(), r.Principal, core.ScanFilter{MachineID: id, Kind: kind, States: []core.ScanState{core.ScanQueued, core.ScanRunning}}, core.Page{Limit: 1})
	if err != nil || len(list.Items) == 0 {
		return nil, 0, err
	}
	x := list.Items[0]
	targets, err := s.opts.Services.Scans.Targets(r.Context(), r.Principal, x.ID, []core.TargetState{core.TargetRunning}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, 0, err
	}
	for _, t := range targets.Items {
		if t.Machine.ID == id {
			return &x, max(t.Phase, core.PhaseConnect), nil
		}
	}
	return &x, core.PhaseNone, nil
}

// stepAccess is the fourth step: one login that lists what can be read.
func (s *Server) stepAccess(r *Request, m core.Machine) (*accessStep, error) {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	scan, phase, err := s.runningOf(r, m.ID, core.KindAccess)
	if err != nil {
		return nil, err
	}
	name := shortName(m.Name)
	if scan != nil {
		x := runningAccess(m, name, *scan, phase)
		x.ScanID = scan.ID
		if p.Roles.Has(core.RoleOperator) {
			x.Work.Stop, x.Work.StopText = "/scans/"+scan.ID+"/cancel?machine="+m.ID, "Stop"
		}
		return x, nil
	}
	x := &accessStep{State: "ready", System: core.Visible(m.OS, 80)}
	result, err := services.Machines.AccessResult(ctx, p, m.ID)
	if errors.Is(err, core.ErrNotFound) {
		return x, nil
	}
	if err != nil {
		return nil, err
	}
	x.Raw = core.Visible(result.Error, 300)
	if result.Error != "" {
		return s.failedAccess(r, m, result, x)
	}
	x.State = "read"
	unread := 0
	for _, y := range result.Sources {
		x.Rows = append(x.Rows, newSourceRow(y, ecosystemOf(m.OS)))
		if y.Read {
			continue
		}
		unread++
		lost := LostFact{Fact: y.Fact, Name: sourceName(y.Fact), Detections: y.Detections, Reason: core.Visible(y.Reason, 300)}
		lost.Commands, lost.Text = openAgain(m.Account(), y.Fact)
		x.Missing = append(x.Missing, lost)
	}
	if x.System != "" {
		x.System += ", "
	}
	x.System += "read " + moment(r.Now, result.CheckedAt) + " UTC."
	total := len(result.Sources)
	x.Flash = &Flash{Lead: "The login works", Text: "Provaset read " + num(total-unread) + " of " + count(total, "part", "parts") + " on " + name + "."}
	if m.Kind == core.AccessWeb {
		x.Flash.Lead = "The web server answers"
	}
	if unread == 1 {
		x.Flash.Lead += ", and one part is closed"
		x.Flash.Text += " You can go on without the last one."
	} else if unread > 1 {
		x.Flash.Lead += ", and " + num(unread) + " parts are closed"
		x.Flash.Text += " You can go on without the others."
	}
	return x, nil
}

func runningAccess(m core.Machine, name string, scan core.Scan, phase core.ScanPhase) *accessStep {
	x := &accessStep{State: "running", Work: &Work{ID: "state", Running: true, Lead: "Reading " + name, Text: "Started " + scan.CreatedAt.UTC().Format("15:04") + " UTC. Usually done in less than a minute",
		Total: 5, Label: "Access check", Reload: wizardHref(m.ID, stepAccess)}}
	first := []string{"Connect", "Compare the host key with the approved one", "Log in as " + core.Visible(m.Account(), 60)}
	past := []string{"Connected", "The host key is the approved one", "Logged in as " + core.Visible(m.Account(), 60) + " with the key " + core.Visible(m.CredentialName, 60)}
	later := []string{"Read the system, its packages, services, ports and running programs", "Read the settings that the detections ask for"}
	if m.Windows() {
		later = []string{"Take the facts that the machine has written"}
	}
	if m.Kind != core.AccessSSH {
		first, past = first[:1], past[:1]
	}
	switch {
	case phase < core.PhaseRead:
		if x.Now = "Connecting"; phase == core.PhaseNone {
			x.Now, x.Work.Lead = "Waiting for a free place", name+" waits for its turn."
		}
		x.Later = points("clock", append(first[1:], later...)...)
	default:
		x.Points, x.Now = points("check", past...), "Reading the system, its packages, services and settings"
		if x.Work.Done = 3; phase > core.PhaseRead {
			x.Points, x.Now, x.Work.Done = append(x.Points, points("check", "Read what the detections ask for")...), "Storing what was read", 4
		}
	}
	return x
}

// failedAccess says why the check did not get in, and what to do.
func (s *Server) failedAccess(r *Request, m core.Machine, result core.AccessResult, x *accessStep) (*accessStep, error) {
	ctx, p, services, name := r.Context(), r.Principal, s.opts.Services, shortName(m.Name)
	x.State = "failed"
	limits, err := services.Machines.Limits(ctx, p)
	if err != nil {
		return nil, err
	}
	issue := m
	issue.LastError, issue.Access.ErrorKind, issue.Access.Level = result.Error, result.ErrorKind, core.AccessNone
	issue.LastGoodScanAt = cmp.Or(issue.LastGoodScanAt, result.CheckedAt)
	switch t := core.TroubleOf(issue); t {
	case core.TroubleLogin:
		x.Flash = &Flash{Stop: true, Lead: "The machine refused the key", Text: "It answered and showed the approved host key, then it did not let the key " + core.Visible(m.CredentialName, 60) + " in. Nothing was read."}
		x.Trouble = &repair{Head: "Most often the key is not in the right place", Text: "Run this again on " + name + ". It puts the public key and the rights of the files in place.", Journal: true}
		c, err := services.Credentials.Get(ctx, p, m.CredentialID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return nil, err
		}
		if setup, err := keySetupOf(m, c, limits.Sources); err == nil {
			x.Again = setup
		}
		if m.Windows() {
			x.Trouble.Text = "Run this again on " + name + ". It puts the public key back, and shows what else is not right."
			x.Trouble.Journal = false
		}
	case core.TroubleNoAnswer, core.TroubleRefused:
		x.Flash = &Flash{Stop: true, Lead: name + " did not answer", Text: core.Visible(sentence(result.Error), 200)}
		x.Trouble = &repair{Head: "What to look at", Port: 22, Sources: limits.Sources}
	default:
		x.Flash = &Flash{Stop: true, Lead: "The access check did not succeed", Text: core.ErrorKindLabel(cmp.Or(result.ErrorKind, core.ErrorOther)) + "."}
		x.Trouble = &repair{Head: "What to do", Text: "The error stands below. Repair what it names and check again."}
	}
	return x, nil
}

// stepScan is the last step.
func (s *Server) stepScan(r *Request, m core.Machine) (*scanStep, error) {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	x := &scanStep{State: "ready"}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return nil, err
	}
	x.Content = state.ContentVersion
	scan, phase, err := s.runningOf(r, m.ID, core.KindScan)
	if err != nil {
		return nil, err
	}
	if scan != nil {
		x.State = "running"
		x.Work = &Work{ID: "state", Running: true, Lead: shortName(m.Name) + " waits for its first scan.", Total: 4, Done: max(0, int(phase)-1), Label: "Steps of the scan", Reload: wizardHref(m.ID, stepScan)}
		if phase > core.PhaseNone {
			x.Work.Lead = "The first scan of " + shortName(m.Name) + " runs."
			x.Work.Text = "Step " + itoa(int(phase)) + " of 4, " + strings.ToLower(core.ScanPhaseLabel(phase)) + "."
		}
		return x, nil
	}
	if live(r) { // it ended, and not well
		x.Work = &Work{ID: "state", Lead: "The first scan has ended.", Text: "It could not read the machine."}
	}
	if m.LastError != "" {
		x.State = "failed"
	}
	next, err := services.Machines.NextScans(ctx, p, m.ID)
	if err != nil {
		return nil, err
	}
	plan := []Pair{{Name: "Schedule", Text: "None takes it", None: true, Sub: "Somebody has to start its scans"}}
	if len(next) > 0 {
		why := ""
		switch {
		case next[0].All:
			why = "It takes all machines"
		case next[0].Tag != "":
			why = "Because of the tag " + core.Visible(next[0].Tag, 60)
		}
		if next[0].NextRunAt.IsZero() {
			why = "switched off, so somebody has to start its scans"
		}
		plan = []Pair{{Name: "Schedule", Text: core.Visible(next[0].Name, 80), Href: "/schedules/" + next[0].ScheduleID, Sub: why}}
		if !next[0].NextRunAt.IsZero() {
			x.Planned = true
			plan = append(plan, Pair{Name: "Next run", Text: next[0].NextRunAt.UTC().Format("2 January, 15:04") + " UTC"})
		}
	}
	x.Plan = append(plan, Pair{Name: "Owner of its findings", Text: cmp.Or(core.Visible(m.Owner, 60), "No owner")})
	return x, nil
}

// machineDone is the page after the first scan.
func (s *Server) machineDone(w http.ResponseWriter, r *Request, m core.Machine) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page := &machineDonePage{Machine: m, Host: newHost(m.Name, machineHref(m.ID))}
	open, err := s.openOn(ctx, r, []core.Machine{m})
	if err != nil {
		return err
	}
	page.Open = openIn(open[m.ID])
	if err := s.firstAnswer(ctx, r, page, open[m.ID]); err != nil {
		return err
	}
	scans, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Limit: 1})
	if err != nil {
		return err
	}
	if len(scans.Items) > 0 {
		x := scans.Items[0]
		if t := x.Target; !t.FinishedAt.IsZero() && !t.StartedAt.IsZero() {
			page.Took = "The first scan took " + longDuration(t.FinishedAt.Sub(t.StartedAt)) + "."
		}
		if m.Versions != nil && m.Versions.Packages > 0 {
			page.Compared = append(page.Compared, Pair{Name: "Packages", Text: num(m.Versions.Packages)})
		}
		checked := Pair{Name: "Detections", Text: num(x.Target.Evaluated)}
		if x.Target.Evaluated == 0 {
			checked.Text, checked.Late = "None got an answer", true
		}
		page.Compared = append(page.Compared, checked, Pair{Name: "Content", Text: num(x.Scan.ContentVersion)})
	}
	next, err := services.Machines.NextScans(ctx, p, m.ID)
	if err != nil {
		return err
	}
	if page.Schedule = (Segment{Text: "No schedule takes it. Without one its findings get older until somebody scans it", Href: "/schedules/new"}); len(next) > 0 {
		why := ""
		if next[0].Tag != "" {
			why = ", because it has the tag " + core.Visible(next[0].Tag, 60)
		}
		text := core.Visible(next[0].Name, 80) + " takes it from now on" + why
		if next[0].NextRunAt.IsZero() {
			text = core.Visible(next[0].Name, 80) + " would take it, but it is switched off. Its findings get older until somebody scans it."
		}
		page.Schedule = Segment{Text: text, Href: "/schedules/" + next[0].ScheduleID}
	}
	return s.Render(w, r, http.StatusOK, "machine-new-done", shortName(m.Name)+" is checked", page)
}

// answer says in one or two sentences what the first scan has found.
func (s *Server) firstAnswer(ctx context.Context, r *Request, page *machineDonePage, g core.MachineGroup) error {
	m, open := page.Machine, openIn(g)
	worst, gap := worstOf(g), m.VersionText()
	if m.Versions != nil {
		gap = m.Versions.Text()
	}
	gap = strings.TrimSpace(gap + " " + core.Visible(m.Containers.Text(), 600))
	defer func() {
		if gap != "" {
			page.Answer = strings.TrimSpace(page.Answer + " " + gap)
		}
		if old := core.OldProgramsText(m.OldPrograms); old != "" {
			page.Answer = strings.TrimSpace(page.Answer + " " + old)
		}
	}()
	page.Shown, page.Tone = string(worst), map[model.Verdict]string{"": "d", model.VerdictExposed: "x", core.ExposedByVersion: ""}[worst]
	if worst != "" && worst != model.VerdictExposed && worst != core.ExposedByVersion {
		page.Tone = "u"
	}
	fixes, err := s.opts.Services.Findings.Fixes(ctx, r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Machines: []string{m.ID}, FixKinds: []core.FixKind{core.FixUpdate}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	closes := 0
	for _, f := range fixes.Items {
		closes += f.Findings
	}
	updates := ""
	switch n := len(fixes.Items); {
	case n == 0:
	case closes == open && open == 1:
		updates = " 1 update closes it."
	case closes == open:
		updates = " " + plural(n, "1 update closes", "%s updates close") + " all " + num(open) + "."
	default:
		updates = " " + plural(n, "1 update closes", "%s updates close") + " " + num(closes) + " of them."
	}
	if k := g.Findings - open; k > 0 && open > 0 {
		updates += " " + plural(k, "1 more is under an exception.", "%s more are under exceptions.")
	}
	exposed, version := g.Verdicts[model.VerdictExposed], g.Verdicts[core.ExposedByVersion]
	switch worst {
	case "":
		page.Shown, page.Lead = "nothing", "Nothing is open"
		page.Answer = "The last scan found no flaw that the detection content knows."
		if gap != "" { // no green mark for a machine that was compared in part
			page.Shown, page.Tone, page.Lead = "", "u", "Nothing is open in what could be compared"
			page.Answer = ""
			if m.VersionState == core.VersionUndecided {
				page.Lead = "Not decided"
			}
		}
		if g.Findings > 0 {
			page.Answer = plural(g.Findings, "1 finding is open, and an exception covers it.", "%s findings are open, and exceptions cover all of them.")
		}
	case model.VerdictExposed:
		page.Lead = "Exposed"
		known, err := s.opts.Services.Findings.Total(ctx, r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Machines: []string{m.ID}, KEV: new(true), Verdicts: []model.Verdict{model.VerdictExposed}})
		if err != nil {
			return err
		}
		if open == 1 {
			page.Answer = "1 finding is open."
			if known.N > 0 {
				page.Answer = "1 finding is open, on a flaw that attackers are known to use."
			}
		} else {
			page.Answer = num(exposed) + " of " + num(open) + " open findings " + map[bool]string{true: "is", false: "are"}[exposed == 1] + " exposed"
			if known.N > 0 {
				page.Answer += ", " + num(known.N) + " on " + map[bool]string{true: "a flaw", false: "flaws"}[known.N == 1] + " that attackers are known to use"
			}
			if version > 0 {
				page.Answer += ", " + plural(version, "1 more is", "%s more are") + " exposed by version alone"
			}
			page.Answer += "."
		}
		page.Answer += updates
	case model.VerdictPotential:
		page.Lead, page.Answer = "Potential", "The web server names a version with a known flaw. Only a login can show whether it is fixed."
	default:
		page.Lead = core.VerdictLabel(worst)
		page.Answer = plural(open, "1 finding is open.", "%s findings are open.") + updates
	}
	return nil
}
