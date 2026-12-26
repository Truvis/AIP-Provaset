package web

import (
	"cmp"
	"errors"
	"net/http"
	"strings"

	"provaset/internal/console/core"
)

// credentialsPage is the data of pages/credentials.html.
type credentialsPage struct {
	Head  string
	Empty Empty
	Admin bool
	Rows  []credentialRow
	Pager Pager
}

type credentialRow struct {
	core.Credential
	How       string // "made here"
	Shown     Fingerprint
	LastLogin string
}

func (s *Server) credentialsShow(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Credentials.List(r.Context(), r.Principal, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: 50})
	if err != nil {
		return err
	}
	page := credentialsPage{Admin: r.Principal.Roles.Has(core.RoleAdmin)}
	for _, c := range list.Items {
		row := credentialRow{Credential: c, How: "imported", Shown: fingerprintBlocks(c.Fingerprint)}
		if c.Generated {
			row.How = "made here"
		} else if c.HasPassphrase {
			row.How += ", with passphrase"
		}
		if !c.LastUsedAt.IsZero() {
			row.LastLogin = sentence(moment(r.Now, c.LastUsedAt))
		}
		page.Rows = append(page.Rows, row)
	}
	page.Pager = newPager(r, len(page.Rows), list.Next, "")
	used := 0
	for _, c := range page.Rows {
		if c.Machines > 0 {
			used++
		}
	}
	switch page.Head = num(used) + " of " + num(len(page.Rows)) + plural(used, " is in use", " are in use"); {
	case page.Pager.Next != "" || page.Pager.First != "":
		page.Head = "The keys"
	case used == len(page.Rows):
		page.Head = plural(used, "It is in use", "All "+num(used)+" are in use")
	}
	page.Empty = Empty{Icon: "key", Head: "No key is stored yet", Text: "Let the console make one. Its private half then exists in one place only, encrypted on this server. Provaset accepts no passwords for SSH."}
	if page.Admin {
		page.Empty.Actions = []Button{{Text: "Make a key", Href: "/credentials/new", Icon: "plus", Main: true}, {Text: "Import a key", Href: "/credentials/import"}}
	} else {
		page.Empty.Text = "An admin has to make one first. Provaset accepts no passwords for SSH."
	}
	return s.Render(w, r, http.StatusOK, "credentials", "SSH keys", page)
}

// credentialPage is the data of pages/credential.html.
type credentialPage struct {
	core.Credential
	Admin    bool
	Lead     string
	Prints   []Print
	Line     Command
	File     string
	Setup    *KeySetup // nil for a key that no command can install
	Rows     []credentialMachine
	NextName string
	// Refused are the machines that stopped a deletion.
	Refused  []Segment
	NRefused int
	Why      string
	LastUsed string
}

func (credentialPage) Place() string { return "/credentials" }

type credentialMachine struct {
	ID, Name string
	Host     Host
	System   string
	State    Mark
	LastGood LastGood
	Owner    string
}

// credentialReadyPage is the data of pages/credential-made.html.
type credentialReadyPage struct {
	core.Credential
	Facts  []Pair
	Prints []Print
	Line   Command
	File   string
	Setup  *KeySetup
}

func (credentialReadyPage) Place() string { return "/credentials" }

// keyFile is where the public half belongs.
const keyFile = "/home/" + core.DefaultSSHUser + "/.ssh/authorized_keys"

// printOf shows the fingerprint of a key block by block.
func printOf(c core.Credential) []Print {
	return []Print{{Name: "Fingerprint", Key: fingerprintBlocks(c.Fingerprint)}}
}

// publicLine is what belongs into the file of the account, with the word that
// switches terminals and forwarding off.
func publicLine(c core.Credential) Command { return newCommand("restrict " + c.PublicKey) }

func (s *Server) credentialShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	c, err := s.opts.Services.Credentials.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if r.URL.Query().Get("made") == "" {
		return s.credentialPage(w, r, http.StatusOK, c, nil)
	}
	page := credentialReadyPage{Credential: c, Prints: printOf(c), Line: publicLine(c), File: keyFile}
	page.Facts = []Pair{{Name: "When", Text: sentence(moment(r.Now, c.CreatedAt)) + " UTC"}, {Name: "By", Text: core.Visible(c.CreatedBy.Public(), 60)}}
	if kind, _, ok := strings.Cut(c.PublicKey, " "); ok {
		page.Facts = append(page.Facts, Pair{Name: "Kind", Text: keyKind(kind)})
	}
	if page.Setup, err = newKeySetup(core.DefaultSSHUser, c); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "credential-made", "The key is ready", page)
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

// machinesOfKey is how many machines the page of a key shows.
const machinesOfKey = 8

func (s *Server) credentialPage(w http.ResponseWriter, r *Request, status int, c core.Credential, refused *core.Error) error {
	page := credentialPage{Credential: c, Admin: r.Principal.Roles.Has(core.RoleAdmin), Prints: printOf(c), Line: publicLine(c), File: keyFile}
	page.Lead = map[bool]string{true: "Made on this server", false: "Imported"}[c.Generated] + " on " + longDay(c.CreatedAt) + " by " + core.Visible(c.CreatedBy.Public(), 60) + ". " + plural(c.Machines, "1 machine uses it.", "%s machines use it.")
	if setup, err := newKeySetup(core.DefaultSSHUser, c); err == nil {
		page.Setup = setup
	}
	if c.Machines == 0 {
		page.Lead = page.Lead[:len(page.Lead)-len("0 machines use it.")] + "No machine uses it."
	}
	if !c.LastUsedAt.IsZero() {
		page.LastUsed = longDay(c.LastUsedAt)
	}
	page.NextName = core.Visible(c.Name, 60) + "-" + r.Now.UTC().AddDate(1, 0, 0).Format("2006")
	list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, core.MachineFilter{CredentialID: c.ID}, core.SortMachineName, core.Ascending, core.Page{Limit: machinesOfKey})
	if err != nil {
		return err
	}
	for _, m := range list.Items {
		page.Rows = append(page.Rows, credentialMachine{ID: m.ID, Name: core.Visible(m.Name, 0), Host: newHost(m.Name, machineHref(m.ID)), System: systemOf(m), State: accessMark(m), LastGood: newLastGood(r.Now, m), Owner: m.Owner})
	}
	if refused != nil {
		page.NRefused, page.Why = c.Machines, core.Visible(refused.Message, 500)
		for i, x := range page.Rows {
			if i < 3 {
				page.Refused = append(page.Refused, Segment{Text: x.Name, Href: machineHref(x.ID)})
			}
		}
	}
	return s.Render(w, r, status, "credential", core.Visible(c.Name, 60), page)
}

// credentialFormPage is the data of pages/credential-new.html and
// pages/credential-import.html.
type credentialFormPage struct {
	Form            *Form
	Name            Field
	Private, Phrase Field
}

func (credentialFormPage) Place() string { return "/credentials" }

func (s *Server) credentialNew(w http.ResponseWriter, r *Request) error {
	return s.credentialNewForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) credentialNewForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("kname", "name", "the name")
	page := credentialFormPage{Form: form, Name: form.Field(Field{ID: "kname", Name: "name", Label: "Name", Required: true, Plain: true, InputClass: "mid2", MaxLength: core.MaxMachineName, Hint: "Say who or what it is for, like payments or fleet-" + r.Now.UTC().AddDate(1, 0, 0).Format("2006") + ". The name also stands at the end of the public line"})}
	return s.Render(w, r, status, "credential-new", titleOf(form, "Make an SSH key"), page)
}

// credentialGenerate makes a key. In "Add a machine" the machine gets it at
// once.
func (s *Server) credentialGenerate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	machine := form.Get("machine")
	form.Lead = "No key was made."
	c, err := services.Credentials.Generate(ctx, p, form.Get("name"))
	if form.Refuse(err) {
		if core.ValidID(machine) {
			return s.wizard(w, r, http.StatusBadRequest, machine, stepKey, form, nil)
		}
		return s.credentialNewForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	if core.ValidID(machine) {
		if _, err := services.Machines.Update(ctx, p, machine, core.MachineChange{CredentialID: &c.ID}); err != nil {
			return err
		}
		return s.Done(w, r, wizardHref(machine, stepKey), Flash{Lead: "The key " + core.Visible(c.Name, 60) + " is made.", Text: "Its private half is stored encrypted on this server and is never shown."})
	}
	SeeOther(w, r, "/credentials/"+c.ID+"?made=1")
	return nil
}

// credentialImport is the form for a key that exists. A private key is never
// carried through the page that asks for the password, so an old proof is
// renewed before somebody pastes one.
func (s *Server) credentialImport(w http.ResponseWriter, r *Request) error {
	if r.Principal.RequireProof(r.Now) != nil {
		return s.proofForm(w, r, http.StatusOK, NewForm(nil), "", "/credentials/import", nil)
	}
	return s.credentialImportForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) credentialImportForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Forget("private_key")
	form.Name("kname", "name", "the name")
	form.Name("pp", "passphrase", "the passphrase")
	form.Name("priv", "private_key", "the private key")
	// The names on the wire are those that no page may send back: see
	// secretField. An old proof of identity must not carry a key along.
	page := credentialFormPage{Form: form,
		Name:    form.Field(Field{ID: "kname", Name: "name", Label: "Name", Required: true, Plain: true, InputClass: "mid2", MaxLength: core.MaxMachineName, Hint: "How it is called in lists. At most 100 characters"}),
		Private: form.Field(Field{ID: "priv", Name: "private_key", Label: "Private key", Type: "area", Rows: 7, InputClass: "mono", Plain: true, Required: true, Autocomplete: "off", Hint: "In the OpenSSH or PEM format, from the line BEGIN to the line END. Ed25519, ECDSA, or RSA with at least 2048 bits"}),
		Phrase:  form.Field(Field{ID: "pp", Name: "passphrase", Label: "Passphrase", Type: "password", InputClass: "mid2", Autocomplete: "off", Hint: "Empty if it has none. It is stored encrypted next to the key"}),
	}
	if form.Refused { // the page never sends the key back
		page.Private.Error = cmp.Or(page.Private.Error, "Paste the key again. This page never shows it.")
	}
	return s.Render(w, r, status, "credential-import", titleOf(form, "Import an SSH key"), page)
}

func (s *Server) credentialImportPost(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "The key was not stored."
	key := core.ImportedKey{Name: form.Get("name"), PrivateKey: []byte(form.Values.Get("private_key")), Passphrase: []byte(form.Values.Get("passphrase"))}
	c, err := s.opts.Services.Credentials.Import(r.Context(), r.Principal, key)
	clear(key.PrivateKey)
	clear(key.Passphrase)
	if form.Refuse(err) {
		return s.credentialImportForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	SeeOther(w, r, "/credentials/"+c.ID+"?made=1")
	return nil
}

func (s *Server) credentialDelete(w http.ResponseWriter, r *Request) error {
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
		if c, err2 := credentials.Get(ctx, p, id); err2 == nil {
			return s.credentialPage(w, r, http.StatusConflict, c, core.AsError(err))
		}
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/credentials", Flash{Lead: "The key " + core.Visible(c.Name, 60) + " is deleted.", Text: "Take its public line off the machines as well."})
}
