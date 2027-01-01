package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Settings, Logins and keys: how the console gets into machines, where it is refused, and
// the host keys that wait for a person. A secret never comes back to a page: there is the
// public half of a key and nothing else.

// loginsPage is the data of settings-logins.html.
type loginsPage struct {
	Logins []loginRow
	Foot   Pager
	// Refused and Keys are the first of each list, with how many there are and the page that
	// has all of them.
	Refused      []refusedRow
	RefusedTotal int
	Less         int // machines that are read less well than before
	Keys         []keyRow
	KeysTotal    int
}

// loginRow is one login in the list. Kind is a word for people, so that an account of
// Windows, of VMware or of SNMP stands beside an SSH key as soon as there are any.
type loginRow struct {
	Href, Name, Kind, Used string
	Machines               int
}

// loginKind is the kind of a login, in words.
func loginKind(c core.Credential) string {
	if c.Kind == core.CredentialSSHKey || c.Kind == "" {
		return "SSH key"
	}
	return core.Visible(sentence(strings.ReplaceAll(c.Kind, "_", " ")), 40)
}

const fewRows = 5 // rows of a list that has a page of its own

func (s *Server) loginsShow(w http.ResponseWriter, r *Request) error {
	ctx, p := r.Context(), r.Principal
	list, err := s.opts.Services.Credentials.List(ctx, p, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: 50})
	if err != nil {
		return err
	}
	page := loginsPage{Foot: newPager(r, len(list.Items), list.Next, "")}
	for _, c := range list.Items {
		x := loginRow{Href: loginHref(c.ID), Name: core.Visible(c.Name, core.MaxMachineName), Kind: loginKind(c), Machines: c.Machines}
		if !c.LastUsedAt.IsZero() {
			x.Used = sentence(moment(r.Now, c.LastUsedAt))
		}
		page.Logins = append(page.Logins, x)
	}
	refused, err := s.refusedMachines(ctx, r)
	if err != nil {
		return err
	}
	page.RefusedTotal = len(refused)
	if page.Refused, err = s.refusedRows(ctx, r, refused[:min(len(refused), fewRows)]); err != nil {
		return err
	}
	access, err := s.opts.Services.Machines.Access(ctx, p)
	if err != nil {
		return err
	}
	page.Less = access.ReadLess
	if page.Keys, page.KeysTotal, err = s.waitingKeys(ctx, r, fewRows); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-logins", "Logins and keys", page)
}

func loginHref(id string) string { return "/settings/logins/" + id }

// ---------- one login ----------

// loginPage is the data of settings-login.html.
type loginPage struct {
	ID, Name, Kind string
	Facts          []Pair
	Line           Command
	Setup          *KeySetup // nil for a key that no command can install
	// Machines are the first that use it, and More the list of all of them.
	Machines []Pair
	N        int
	More     string
	Admin    bool
	// Made is set for a login that was added a moment ago, Refused says why it was not
	// deleted.
	Made    bool
	Refused string
}

func (loginPage) Place() string { return "/settings/logins" }
func (loginPage) Alone() bool   { return true }

const machinesOfLogin = 24

func (s *Server) loginShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	c, err := s.opts.Services.Credentials.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return s.loginRender(w, r, http.StatusOK, c, "")
}

// keyKind is the name of a type of key for people.
func keyKind(kind string) string {
	switch {
	case kind == "ssh-ed25519":
		return "Ed25519"
	case kind == "ssh-rsa":
		return "RSA"
	case strings.HasPrefix(kind, "ecdsa-"):
		return "ECDSA"
	}
	return core.Visible(kind, 40)
}

func (s *Server) loginRender(w http.ResponseWriter, r *Request, status int, c core.Credential, refused string) error {
	page := loginPage{ID: c.ID, Name: core.Visible(c.Name, core.MaxMachineName), Kind: loginKind(c), N: c.Machines, Admin: r.Principal.Roles.Has(core.RoleAdmin), Refused: refused,
		Line: newCommand("restrict " + c.PublicKey), Made: r.URL.Query().Get("made") != ""}
	kind, _, _ := strings.Cut(c.PublicKey, " ")
	made := "Imported"
	if c.Generated {
		made = "Made here"
	} else if c.HasPassphrase {
		made += ", with a passphrase"
	}
	page.Facts = []Pair{{Name: "Kind", Text: page.Kind + ", " + keyKind(kind)}, {Name: "Fingerprint", Text: core.Visible(c.Fingerprint, 200), Mono: true}, {Name: "Since", Text: longDay(c.CreatedAt), Sub: made + " by " + core.Visible(cmp.Or(c.CreatedBy.Public(), "somebody"), 60)}}
	used := Pair{Name: "Last used", Text: "Never", None: true}
	if !c.LastUsedAt.IsZero() {
		used = Pair{Name: "Last used", Text: sentence(moment(r.Now, c.LastUsedAt))}
	}
	page.Facts = append(page.Facts, used)
	if setup, err := newKeySetup(core.DefaultSSHUser, c); err == nil {
		page.Setup = setup
	}
	list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, core.MachineFilter{CredentialID: c.ID}, core.SortMachineName, core.Ascending, core.Page{Limit: machinesOfLogin})
	if err != nil {
		return err
	}
	for _, m := range list.Items {
		page.Machines = append(page.Machines, Pair{Text: core.Visible(m.Name, core.MaxMachineName), Href: machineHref(m.ID)})
	}
	if c.Machines > len(list.Items) {
		page.More = address("/machines", url.Values{"credential": {c.ID}})
	}
	return s.Render(w, r, status, "settings-login", page.Name, page)
}

func (s *Server) loginDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx, p, credentials := r.Context(), r.Principal, s.opts.Services.Credentials
	c, err := credentials.Get(ctx, p, id)
	if err != nil {
		return err
	}
	err = credentials.Delete(ctx, p, id)
	if errors.Is(err, core.ErrConflict) {
		return s.loginRender(w, r, http.StatusConflict, c, core.Visible(core.AsError(err).Message, 500))
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/logins", Flash{Lead: core.Visible(c.Name, 60) + " is deleted", Text: "Take its public key off the machines too."})
}

// ---------- a new login ----------

// loginFormPage is the data of settings-login-new.html.
type loginFormPage struct {
	Form     *Form
	Fields   map[string]Field
	Make     Choice
	Own      Choice
	KeyError string
}

func (loginFormPage) Place() string { return "/settings/logins" }
func (loginFormPage) Alone() bool   { return true }

// loginNew is the form for a login. A private key is never carried through the page that asks
// for the password, so an old proof is renewed before somebody pastes one.
func (s *Server) loginNew(w http.ResponseWriter, r *Request) error {
	if r.Principal.RequireProof(r.Now) != nil {
		return s.proofForm(w, r, http.StatusOK, NewForm(nil), "", r.URL.RequestURI(), nil)
	}
	return s.loginForm(w, r, http.StatusOK, NewForm(url.Values{"how": {cmp.Or(map[string]string{"own": "own"}[r.URL.Query().Get("how")], "new")}}))
}

func (s *Server) loginForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Forget("private_key", "passphrase")
	form.Name("kname", "name", "the name")
	form.Name("priv", "private_key", "the private key")
	form.Name("pp", "passphrase", "the passphrase")
	// The names on the wire are those that no page may send back: see secretField.
	page := loginFormPage{Form: form, Make: form.Choice("how", "new", "Make a new key", "The private half never leaves this server", true), Own: form.Choice("how", "own", "Use a key that I have", "", false),
		Fields: fieldsOf(form, Field{ID: "kname", Name: "name", Label: "Name", Required: true, Plain: true, MaxLength: core.MaxMachineName, Placeholder: "linux-shop", Autocomplete: "off"},
			Field{ID: "priv", Name: "private_key", Label: "Private key", Type: "area", Rows: 6, InputClass: "mono", Plain: true, Autocomplete: "off", Hint: "OpenSSH or PEM, from the line BEGIN to the line END"},
			Field{ID: "pp", Name: "passphrase", Label: "Passphrase, if it has one", Type: "password", Autocomplete: "off"})}
	if form.Refused && form.Is("how", "own") { // the page never sends the key back
		f := page.Fields["priv"]
		f.Error = cmp.Or(f.Error, "Paste the key again")
		page.Fields["priv"] = f
	}
	return s.Render(w, r, status, "settings-login-new", titleOf(form, "Add a login"), page)
}

func (s *Server) loginCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "No login was added."
	var c core.Credential
	if form.Is("how", "own") {
		in := core.ImportedKey{Name: form.Get("name"), PrivateKey: []byte(form.Values.Get("private_key")), Passphrase: []byte(form.Values.Get("passphrase"))}
		c, err = s.opts.Services.Credentials.Import(r.Context(), r.Principal, in)
		clear(in.PrivateKey)
		clear(in.Passphrase)
	} else {
		c, err = s.opts.Services.Credentials.Generate(r.Context(), r.Principal, form.Get("name"))
	}
	if form.Refuse(err) {
		return s.loginForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	SeeOther(w, r, loginHref(c.ID)+"?made=1")
	return nil
}

// credentialGenerate makes a key for a machine in the steps of "Add a machine", which shows
// what is wrong with it.
func (s *Server) credentialGenerate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	machine := form.Get("machine")
	if !core.ValidID(machine) {
		return core.Invalidf("machine", "Say which machine the key is for.")
	}
	form.Lead = "No key was made."
	c, err := services.Credentials.Generate(ctx, p, form.Get("name"))
	if form.Refuse(err) {
		return s.wizard(w, r, http.StatusBadRequest, machine, stepKey, form, nil)
	}
	if err != nil {
		return err
	}
	if _, err := services.Machines.Update(ctx, p, machine, core.MachineChange{CredentialID: &c.ID}); err != nil {
		return err
	}
	return s.Done(w, r, wizardHref(machine, stepKey), Flash{Lead: "The key " + core.Visible(c.Name, 60) + " is made.", Text: "Its private half is stored encrypted on this server and is never shown."})
}

// ---------- machines that do not let the console in ----------

// refusedRow is a machine that could not be read, with the page that repairs it.
type refusedRow struct {
	ID, Name, Login, Answer, Since, Href string
	Owner                                string
}

// refusedTroubles are the reasons why nothing was read that somebody has to repair on the
// machine or in the network. What only waits for a scan or for a host key is none of them.
var refusedTroubles = []core.Trouble{core.TroubleLogin, core.TroubleNoAnswer, core.TroubleRefused, core.TroubleTimeout, core.TroublePlatform, core.TroubleNoFacts, core.TroubleNotSetUp, core.TroubleOther}

// refusedSays are the words for each of them in a list.
var refusedSays = map[core.Trouble]string{
	core.TroubleLogin: "The key is not accepted", core.TroubleNoAnswer: "No answer", core.TroubleRefused: "Nothing listens there", core.TroubleTimeout: "Too slow, it was not finished", core.TroublePlatform: "A system that cannot be read",
	core.TroubleNoFacts: "The account cannot run anything", core.TroubleNotSetUp: "The key is not on it yet", core.TroubleOther: "Another error",
}

// refusedMachines are all machines that could not be read, those that refuse the login first.
func (s *Server) refusedMachines(ctx context.Context, r *Request) ([]core.Machine, error) {
	enabled := true
	var out []core.Machine
	for _, t := range refusedTroubles {
		list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
			return s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Trouble: t, Enabled: &enabled}, core.SortMachineName, core.Ascending, page)
		}, core.MaxSelection)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
	}
	return out, nil
}

func (s *Server) refusedRows(ctx context.Context, r *Request, list []core.Machine) ([]refusedRow, error) {
	names := map[string]string{}
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return nil, err
	}
	for _, c := range keys {
		names[c.ID] = core.Visible(c.Name, 60)
	}
	var out []refusedRow
	for _, m := range list {
		t := core.TroubleOf(m)
		issue, _ := m.Issue(time.Time{})
		x := refusedRow{ID: m.ID, Name: core.Visible(m.Name, core.MaxMachineName), Login: names[m.CredentialID], Answer: refusedSays[t], Href: "/settings/logins/refused/" + m.ID, Owner: core.Visible(m.Owner, 60)}
		if issue.Port > 0 && (t == core.TroubleNoAnswer || t == core.TroubleRefused) {
			x.Answer += " on port " + itoa(issue.Port)
		}
		if !issue.Since.IsZero() {
			x.Since = dueDay(r.Now, issue.Since)
		}
		out = append(out, x)
	}
	return out, nil
}

// refusedPage is the data of settings-refused.html.
type refusedPage struct {
	Rows     []refusedRow
	Total    int
	Foot     PageOf
	Operator bool
	// Less are machines that got a login and are read less well than before.
	Less []lessRow
}

func (refusedPage) Place() string { return "/settings/logins" }
func (refusedPage) Alone() bool   { return true }

type lessRow struct{ Name, Href, Lost, Until, Owner string }

const refusedOnPage = 25

func (s *Server) refusedShow(w http.ResponseWriter, r *Request) error {
	ctx, p := r.Context(), r.Principal
	all, err := s.refusedMachines(ctx, r)
	if err != nil {
		return err
	}
	at := pageNumber(r.URL.Query())
	from := min((at-1)*refusedOnPage, len(all))
	page := refusedPage{Total: len(all), Operator: p.Roles.Has(core.RoleOperator)}
	if page.Rows, err = s.refusedRows(ctx, r, all[from:min(from+refusedOnPage, len(all))]); err != nil {
		return err
	}
	page.Foot = listQuery{path: "/settings/logins/refused", q: r.URL.Query()}.pageOf(at, refusedOnPage, len(page.Rows), len(all))
	enabled := true
	less, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
		return s.opts.Services.Machines.List(ctx, p, core.MachineFilter{ReadLess: true, Enabled: &enabled}, core.SortMachineName, core.Ascending, page)
	}, core.MaxSelection)
	if err != nil {
		return err
	}
	for _, m := range less {
		var lost []string
		for _, f := range m.Access.Lost {
			if name := sourceName(f); !slices.Contains(lost, name) {
				lost = append(lost, name)
			}
		}
		page.Less = append(page.Less, lessRow{Name: core.Visible(m.Name, core.MaxMachineName), Href: "/settings/logins/refused/" + m.ID, Lost: someNames(lost, 3), Until: dueDay(r.Now, m.Access.ReadUntil), Owner: core.Visible(m.Owner, 60)})
	}
	return s.Render(w, r, http.StatusOK, "settings-refused", "Login refused", page)
}

// repairPage is the data of settings-repair.html: one machine, what it answered, and what
// somebody can do about it.
type repairPage struct {
	ID, Name string
	// Now is a check that runs, or what has just been found out.
	Now    *Result
	Answer string
	Text   string
	Steps  []repairStep
	// More is what helps when the steps did not.
	More []repairStep
	Raw  string
	// Lost are parts that could be read before, Closed those that never were.
	Lost, Closed []LostFact
	Facts        []Pair
	Operator     bool
	CanLogin     bool
	KeyHref      string // where a host key waits
}

type repairStep struct {
	Text    string
	Command *Command
	Href    string
	Link    string
}

func (repairPage) Place() string { return "/settings/logins" }
func (repairPage) Alone() bool   { return true }

func step(text string, command string) repairStep {
	x := repairStep{Text: text}
	if command != "" {
		c := newCommand(command)
		x.Command = &c
	}
	return x
}

func (s *Server) repairShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	t := core.TroubleOf(m)
	page := repairPage{ID: m.ID, Name: core.Visible(m.Name, core.MaxMachineName), Operator: p.Roles.Has(core.RoleOperator), CanLogin: m.Kind == core.AccessSSH && m.CredentialID != "" && m.HostKey == core.HostKeyApproved}
	if scan := r.URL.Query().Get("scan"); core.ValidID(scan) {
		x, err := services.Scans.Get(ctx, p, scan)
		if err != nil {
			return err
		}
		switch {
		case !x.State.Ended():
			page.Now = &Result{Icon: "again", Lead: "Trying the login", Follow: true}
		case t == core.TroubleRepaired || t == core.TroubleNone || t == core.TroubleNeverScanned || t == core.TroubleOutdated:
			page.Now = &Result{Icon: "check", Lead: "The login works"}
		}
	}
	var key *core.Credential
	if page.Operator && core.ValidID(m.CredentialID) {
		c, err := services.Credentials.Get(ctx, p, m.CredentialID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err == nil {
			key = &c
		}
	}
	issue, _ := m.Issue(time.Time{})
	if page.Answer = refusedSays[t]; page.Answer != "" && page.Operator {
		limits, err := services.Machines.Limits(ctx, p)
		if err != nil {
			return err
		}
		page.steps(t, m, issue.Port, key, limits.Sources)
		page.Raw = core.Visible(m.LastError, 500)
	}
	if page.Answer != "" && !issue.Since.IsZero() {
		page.Answer += ", since " + lowerDay(dueDay(r.Now, issue.Since))
	}
	switch t {
	case core.TroubleKeyChanged, core.TroubleKeyWaits:
		page.Answer, page.KeyHref = map[core.Trouble]string{core.TroubleKeyChanged: "It shows another host key", core.TroubleKeyWaits: "Its host key waits for you"}[t], "/settings/logins/host-keys/"+m.ID
	case core.TroubleRepaired:
		page.Answer = "The login works again. The next scan reads it."
	case core.TroubleNone, core.TroubleNeverScanned, core.TroubleOutdated:
		page.Answer = "The login works"
	}
	needs := map[string][]string{}
	overview, err := services.Machines.Access(ctx, p)
	if err != nil {
		return err
	}
	for _, g := range slices.Concat(overview.Groups, overview.Unreadable) {
		needs[g.Fact] = g.Detections
	}
	account := cmp.Or(m.Account(), core.DefaultSSHUser)
	for _, f := range m.Access.Unknown {
		x := LostFact{Fact: f, Name: sourceName(f), Detections: needs[f]}
		if from, mono := sourceFrom(f, ""); mono {
			x.From = from
		}
		if page.Operator && m.Kind == core.AccessSSH {
			x.Commands, x.Text = openAgain(account, f)
		}
		if slices.Contains(m.Access.Lost, f) {
			x.Until = dueDay(r.Now, m.Access.ReadUntil)
			page.Lost = append(page.Lost, x)
		} else {
			page.Closed = append(page.Closed, x)
		}
	}
	page.Facts = s.accessFacts(r, m, key)
	return s.Render(w, r, http.StatusOK, "settings-repair", "Login of "+page.Name, page)
}

// accessFacts are how the console gets into a machine.
func (s *Server) accessFacts(r *Request, m core.Machine, key *core.Credential) []Pair {
	out := []Pair{{Name: "Address", Text: core.Visible(m.Address(), 120), Mono: true}}
	if m.Kind != core.AccessSSH {
		return append(out, Pair{Name: "Kind", Text: kindLabel(m)})
	}
	out = append(out, Pair{Name: "Account", Text: core.Visible(m.Account(), 60), Mono: true})
	if key != nil {
		out = append(out, Pair{Name: "Login", Text: core.Visible(key.Name, 60), Href: loginHref(key.ID)})
	} else if m.CredentialID == "" {
		out = append(out, Pair{Name: "Login", Text: "None", None: true})
	}
	if !m.LastGoodScanAt.IsZero() {
		out = append(out, Pair{Name: "Last read", Text: sentence(moment(r.Now, m.LastGoodScanAt))})
	}
	return out
}

// steps are what helps against a cause, in the order in which somebody does them.
func (p *repairPage) steps(t core.Trouble, m core.Machine, port int, key *core.Credential, sources []string) {
	where := strings.Join(sources, " or ")
	again := func() *Command {
		if key == nil {
			return nil
		}
		setup, err := newKeySetup(m.Account(), *key)
		if err != nil {
			return nil
		}
		return &setup.Again
	}
	log := step("Look at the last lines of its log", "sudo journalctl -u ssh -u sshd -n 20 --no-pager")
	switch t {
	case core.TroubleLogin, core.TroubleNotSetUp:
		if c := again(); c != nil {
			p.Steps = append(p.Steps, repairStep{Text: "Put the key on " + p.Name, Command: c})
		} else {
			p.Steps = append(p.Steps, repairStep{Text: "Choose a login for it", Href: machineHref(m.ID) + "/edit", Link: "Settings of the machine"})
		}
		p.More = []repairStep{step("Red Hat, Rocky and Alma: label the new files", "sudo restorecon -R /home/"+m.Account()), log}
		if m.Account() == "root" || m.Account() == "" {
			p.More = p.More[1:]
		}
		if again() != nil {
			p.More = append(p.More, repairStep{Text: "Another login may fit", Href: machineHref(m.ID) + "/edit", Link: "Choose another login"})
		}
	case core.TroubleNoAnswer, core.TroubleRefused:
		p.Steps = []repairStep{step("Look whether it is on, and still has the address "+core.Visible(m.Address(), 120), ""), step("Look whether its SSH server listens", "sudo ss -lntp | grep sshd")}
		if where != "" && port > 0 {
			p.Steps = append(p.Steps, step("Let "+where+" reach port "+itoa(port)+" in the firewall", ""))
		}
	case core.TroubleTimeout:
		p.Steps = []repairStep{step("Look at what keeps it busy", "uptime")}
	case core.TroublePlatform:
		p.Text = "Linux with dpkg, rpm or apk can be read."
	case core.TroubleNoFacts:
		p.Steps = []repairStep{step("Give the account a shell", "sudo usermod --shell /bin/sh "+cmp.Or(m.Account(), core.DefaultSSHUser))}
	default:
		p.Steps = []repairStep{log}
	}
}

// refusedCheck tries the login again: of one machine, of chosen ones, or of all that were not
// read.
func (s *Server) refusedCheck(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, machines := r.Context(), s.opts.Services.Machines
	var sel core.MachineSelection
	if form.Is("which", "all") {
		all, err := s.refusedMachines(ctx, r)
		if err != nil {
			return err
		}
		enabled := true
		less, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
			return machines.List(ctx, r.Principal, core.MachineFilter{ReadLess: true, Enabled: &enabled}, core.SortMachineName, core.Ascending, page)
		}, core.MaxSelection)
		if err != nil {
			return err
		}
		for _, m := range append(all, less...) {
			if !slices.Contains(sel.IDs, m.ID) && len(sel.IDs) < core.MaxSelection {
				sel.IDs = append(sel.IDs, m.ID)
			}
		}
	} else if sel, err = s.chosenMachines(ctx, r, form); err != nil {
		return err
	}
	if sel.Filter == nil && len(sel.IDs) == 0 {
		return s.Done(w, r, "/settings/logins/refused", Flash{Stop: true, Lead: "There is no machine to try"})
	}
	scan, err := machines.CheckAccessMany(ctx, r.Principal, sel)
	if err != nil {
		return err
	}
	if len(sel.IDs) == 1 {
		SeeOther(w, r, "/settings/logins/refused/"+sel.IDs[0]+"?scan="+scan.ID)
		return nil
	}
	SeeOther(w, r, "/scans/"+scan.ID)
	return nil
}

// refusedFine says that what a machine no longer shows is meant to be closed. It stays not
// read, and a flaw that needs it stays not checked.
func (s *Server) refusedFine(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel, err := s.chosenMachines(r.Context(), r, form)
	if err != nil {
		return err
	}
	n, err := s.opts.Services.Machines.AcknowledgeAccess(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	to := "/settings/logins/refused"
	if len(sel.IDs) == 1 {
		to += "/" + sel.IDs[0]
	}
	if n == 0 {
		return s.Done(w, r, to, Flash{Lead: "Nothing was different"})
	}
	return s.Done(w, r, to, Flash{Lead: "Noted", Text: "What cannot be read stays not checked."})
}

// refusedAsk sends each owner the list of the machines that cannot be read in full.
func (s *Server) refusedAsk(w http.ResponseWriter, r *Request) error {
	x, err := s.opts.Services.Requests.AskAboutAccess(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	f := Flash{Lead: plural(x.Owners, "One owner has the list now", "%s owners have the list now"), Text: sentence(count(x.Machines, "machine", "machines")) + "."}
	if x.Owners == 0 {
		f = Flash{Lead: "Nobody was asked", Text: "There is no owner who could be."}
		if x.Before > 0 {
			f.Text = "Everybody was asked in the last 24 hours already."
		}
	} else if x.Before > 0 {
		f.Text += " " + plural(x.Before, "One other was", "%s others were") + " asked in the last 24 hours already."
	}
	if x.WithoutOwner > 0 {
		f.Text += " " + plural(x.WithoutOwner, "One machine has", "%s machines have") + " no owner."
	}
	return s.Done(w, r, "/settings/logins/refused", f)
}
