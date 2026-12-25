package web

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// MachineRow is a machine with its open findings. Mark is one of the letters
// of core.Mark: a machine without a current answer is "n", whatever was found
// before.
type MachineRow struct {
	core.Machine
	Open     int                   `json:"open"`
	KEV      int                   `json:"kev"`
	Verdicts map[model.Verdict]int `json:"verdicts"`
	Priority model.Level           `json:"priority,omitempty"`
	Mark     string                `json:"mark"`
}

// machineRows adds the open findings to a page of machines.
func (s *Server) machineRows(r *Request, machines []core.Machine) ([]MachineRow, error) {
	out := make([]MachineRow, len(machines))
	if len(machines) == 0 {
		return out, nil
	}
	ids := make([]string, len(machines))
	for i, m := range machines {
		ids[i] = m.ID
	}
	groups := map[string]core.MachineGroup{}
	f := core.FindingFilter{Machines: ids, States: []core.FindingState{core.FindingOpen}}
	page := core.Page{Limit: core.MaxPageSize}
	for {
		list, err := s.opts.Services.Findings.ByMachine(r.Context(), r.Principal, f, page)
		if err != nil {
			return nil, err
		}
		for _, g := range list.Items {
			groups[g.Machine.ID] = g
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	for i, m := range machines {
		g := groups[m.ID]
		if g.Verdicts == nil {
			g.Verdicts = map[model.Verdict]int{}
		}
		out[i] = MachineRow{Machine: m, Open: g.Findings, KEV: g.KEV, Verdicts: g.Verdicts, Priority: g.Priority, Mark: string(rune(m.MarkOf(g.Verdicts, r.Now)))}
	}
	return out, nil
}

// MachinesPage is the inventory.
type MachinesPage struct {
	Filter   Query              `json:"filter"`
	Sort     core.MachineSort   `json:"sort"`
	Desc     bool               `json:"desc"`
	Machines []MachineRow       `json:"machines"`
	Next     string             `json:"next,omitempty"`
	Health   core.MachineHealth `json:"health"`
	// Matches is the number of machines that the filter selects.
	Matches int                `json:"matches"`
	Tags    []core.TagCount    `json:"tags"`
	Owners  []string           `json:"owners"`
	Saved   []core.SavedFilter `json:"saved"`
	// Credentials is empty for people who may not see them.
	Credentials []core.Credential `json:"credentials,omitempty"`
}

func (s *Server) countMachines(r *Request, f core.MachineFilter) (int, error) {
	p, err := s.opts.Services.Machines.Preview(r.Context(), r.Principal, core.MachineSelection{Filter: &f})
	return p.Machines, err
}

func (s *Server) machines(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	f, err := core.ParseMachineFilter(url.Values(q), core.PageParameters()...)
	if err != nil {
		return err
	}
	data := MachinesPage{Filter: q}
	var order core.Order
	if data.Sort, order, err = sorting(q, []core.MachineSort{core.SortMachineName, core.SortMachineLastScan, core.SortMachineCreated}, core.SortMachineName, core.SortMachineLastScan, core.SortMachineCreated); err != nil {
		return err
	}
	data.Desc = bool(order)
	services := s.opts.Services
	list, err := services.Machines.List(r.Context(), r.Principal, f, data.Sort, order, r.Page())
	if err != nil {
		return err
	}
	data.Next = next(r, list.Next)
	if data.Machines, err = s.machineRows(r, list.Items); err != nil {
		return err
	}
	o, err := services.Machines.Health(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	data.Health = o
	if data.Matches, err = s.countMachines(r, f); err != nil {
		return err
	}
	if data.Tags, err = services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return err
	}
	if data.Owners, err = services.Findings.Owners(r.Context(), r.Principal); err != nil {
		return err
	}
	if data.Saved, err = services.SavedFilters.List(r.Context(), r.Principal, core.FilterMachines); err != nil {
		return err
	}
	if data.Credentials, err = s.keys(r); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machines", "Machines", data)
}

// keys lists the stored keys for a choice, and nothing for people without the
// role.
func (s *Server) keys(r *Request) ([]core.Credential, error) {
	if !r.Principal.Roles.Has(core.RoleOperator) {
		return nil, nil
	}
	list, err := s.opts.Services.Credentials.List(r.Context(), r.Principal, core.Page{Limit: core.MaxPageSize})
	return list.Items, err
}

// MachineForm is a new machine, or a change of one. The address of a machine
// cannot be changed: another address is another machine. Tags are separated by
// commas.
type MachineForm struct {
	Name         string `form:"name" json:"name"`
	Kind         string `form:"kind" json:"kind"`
	Address      string `form:"address" json:"address"`
	Port         int    `form:"port" json:"port"`
	User         string `form:"user" json:"user"`
	URL          string `form:"url" json:"url"`
	Mount        string `form:"mount" json:"mount"`
	CredentialID string `form:"credential_id" json:"credential_id"`
	Tags         string `form:"tags" json:"tags"`
	Owner        string `form:"owner" json:"owner"`
	Importance   string `form:"importance" json:"importance"`
	Internet     string `form:"internet" json:"internet"`
	Notes        string `form:"notes" json:"notes"`
}

// MachineNewPage is step 1 of "Add a machine".
type MachineNewPage struct {
	Form MachineForm `json:"form"`
	// Mounts are the names of the offline mounts of the configuration.
	Mounts      []string          `json:"mounts"`
	Credentials []core.Credential `json:"credentials"`
	Tags        []core.TagCount   `json:"tags"`
	Owners      []string          `json:"owners"`
	Problems    Problems          `json:"problems"`
}

func (s *Server) machineNewData(r *Request, f MachineForm, p Problems) (data MachineNewPage, err error) {
	data = MachineNewPage{Form: f, Problems: p}
	services := s.opts.Services
	if data.Mounts, err = services.Machines.Mounts(r.Context(), r.Principal); err != nil {
		return data, err
	}
	if data.Credentials, err = s.keys(r); err != nil {
		return data, err
	}
	if data.Tags, err = services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return data, err
	}
	data.Owners, err = services.Findings.Owners(r.Context(), r.Principal)
	return data, err
}

func (s *Server) machineNew(w http.ResponseWriter, r *Request) error {
	data, err := s.machineNewData(r, MachineForm{Kind: string(core.AccessSSH), Port: 22, User: core.DefaultSSHUser, Importance: string(core.ImportanceNormal), Internet: string(core.ReachUnknown)}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-new", "Add a machine", data)
}

func (s *Server) createMachine(w http.ResponseWriter, r *Request) error {
	var f MachineForm
	err := readForm(r, &f)
	var m core.Machine
	if err == nil {
		in := core.NewMachine{Name: f.Name, Kind: core.AccessKind(f.Kind), CredentialID: f.CredentialID, Tags: words(f.Tags), Notes: f.Notes,
			Importance: core.Importance(f.Importance), Internet: core.Reach(f.Internet), Owner: f.Owner}
		// The form shows the fields of all three ways in. Only those of the
		// chosen one count.
		switch in.Kind {
		case core.AccessSSH:
			in.Address, in.Port, in.User = f.Address, f.Port, f.User
		case core.AccessWeb:
			in.URL = f.URL
		case core.AccessRootfs:
			in.Mount = f.Mount
		}
		m, err = s.opts.Services.Machines.Create(r.Context(), r.Principal, in)
	}
	if err != nil {
		return s.again(w, r, err, "machine-new", "Add a machine", func(p Problems) (any, error) { return s.machineNewData(r, f, p) })
	}
	return done(w, r, "/machines/"+m.ID+"/setup", "machine_saved", 1)
}

// MachinePage is one machine: its findings, how it is reached and its last
// scans.
type MachinePage struct {
	Machine MachineRow `json:"machine"`
	// Next is the step of "Add a machine" that is still open, "done" when
	// there is none.
	Step  core.SetupStep  `json:"step"`
	Fixes []core.FixGroup `json:"fixes"`
	// Findings are the open ones, the most urgent first.
	Findings []core.Finding `json:"findings"`
	Next     string         `json:"next,omitempty"`
	// Covered are findings under an exception, Closed those that ended.
	Covered int `json:"covered"`
	Closed  int `json:"closed"`
	// LastScans are the last ten, Checking one that waits or runs.
	LastScans []core.Scan    `json:"last_scans"`
	Checking  string         `json:"checking,omitempty"`
	HostKeys  []core.HostKey `json:"host_keys"`
}

func (s *Server) machine(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	services := s.opts.Services
	m, err := services.Machines.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	rows, err := s.machineRows(r, []core.Machine{m})
	if err != nil {
		return err
	}
	data := MachinePage{Machine: rows[0], Step: m.NextStep()}
	f := core.FindingFilter{Machines: []string{id}, States: []core.FindingState{core.FindingOpen}}
	fixes, err := services.Findings.Fixes(r.Context(), r.Principal, f, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	list, err := services.Findings.List(r.Context(), r.Principal, f, core.SortFindingUrgency, core.Descending, r.Page())
	if err != nil {
		return err
	}
	data.Fixes, data.Findings, data.Next = fixes.Items, list.Items, next(r, list.Next)
	counts, err := services.Findings.Count(r.Context(), r.Principal, core.FindingFilter{Machines: []string{id}})
	if err != nil {
		return err
	}
	for _, c := range counts {
		switch c.Status {
		case core.FindingAccepted, core.FindingFalseAlarm:
			data.Covered += c.N
		case core.FindingResolved, core.FindingRetired:
			data.Closed += c.N
		}
	}
	scans, err := services.Scans.List(r.Context(), r.Principal, core.ScanFilter{MachineID: id}, core.Page{Limit: 10})
	if err != nil {
		return err
	}
	data.LastScans = scans.Items
	if data.Checking, err = s.running(r, id); err != nil {
		return err
	}
	if data.HostKeys, err = services.HostKeys.List(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine", core.Visible(m.Name, 100), data)
}

// MachineAccessPage says what can be read on a machine and what not. Result is
// nil when nobody has checked the access yet.
type MachineAccessPage struct {
	Machine  core.Machine       `json:"machine"`
	Result   *core.AccessResult `json:"result"`
	HostKeys []core.HostKey     `json:"host_keys"`
	Checking string             `json:"checking,omitempty"`
	Readable []core.Command     `json:"readable,omitempty"`
}

func (s *Server) accessData(r *Request, id string) (data MachineAccessPage, err error) {
	services := s.opts.Services
	if data.Machine, err = services.Machines.Get(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	result, err := services.Machines.AccessResult(r.Context(), r.Principal, id)
	switch e := core.AsError(err); {
	case e == nil:
		data.Result = &result
		missing := []string{}
		for _, u := range result.Unknown {
			missing = append(missing, u.Path)
		}
		data.Readable = readable(data.Machine, missing)
	case e.Code != core.CodeNotFound:
		return data, err
	}
	if data.HostKeys, err = services.HostKeys.List(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	data.Checking, err = s.running(r, id)
	return data, err
}

func (s *Server) machineAccess(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.accessData(r, id)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-access", core.Visible(data.Machine.Name, 100), data)
}

// MachineScansPage is the scan history of one machine.
type MachineScansPage struct {
	Machine core.Machine `json:"machine"`
	Scans   []core.Scan  `json:"scans"`
	Next    string       `json:"next,omitempty"`
}

func (s *Server) machineScans(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Scans.List(r.Context(), r.Principal, core.ScanFilter{MachineID: id}, r.Page())
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-scans", core.Visible(m.Name, 100), MachineScansPage{Machine: m, Scans: list.Items, Next: next(r, list.Next)})
}

// MachineSettingsForm changes a machine. Enabled is a box: without it the
// machine is switched off.
type MachineSettingsForm struct {
	Name         string  `form:"name" json:"name"`
	CredentialID *string `form:"credential_id" json:"credential_id"`
	Tags         string  `form:"tags" json:"tags"`
	Owner        string  `form:"owner" json:"owner"`
	Importance   string  `form:"importance" json:"importance"`
	Internet     string  `form:"internet" json:"internet"`
	Notes        string  `form:"notes" json:"notes"`
	Enabled      bool    `form:"enabled" json:"enabled"`
}

// MachineSettingsPage changes what a person says about a machine.
type MachineSettingsPage struct {
	Machine     core.Machine        `json:"machine"`
	Form        MachineSettingsForm `json:"form"`
	Credentials []core.Credential   `json:"credentials"`
	Tags        []core.TagCount     `json:"tags"`
	Owners      []string            `json:"owners"`
	Problems    Problems            `json:"problems"`
}

func (s *Server) machineSettingsData(r *Request, id string, f *MachineSettingsForm, p Problems) (data MachineSettingsPage, err error) {
	services := s.opts.Services
	if data.Machine, err = services.Machines.Get(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	data.Problems = p
	if m := data.Machine; f == nil {
		f = &MachineSettingsForm{Name: m.Name, CredentialID: &m.CredentialID, Tags: strings.Join(m.Tags, ", "), Owner: m.Owner, Importance: string(m.Importance), Internet: string(m.Internet), Notes: m.Notes, Enabled: m.Enabled}
	}
	data.Form = *f
	if data.Credentials, err = s.keys(r); err != nil {
		return data, err
	}
	if data.Tags, err = services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return data, err
	}
	data.Owners, err = services.Findings.Owners(r.Context(), r.Principal)
	return data, err
}

func (s *Server) machineSettings(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.machineSettingsData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-settings", core.Visible(data.Machine.Name, 100), data)
}

func (s *Server) changeMachine(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f MachineSettingsForm
	if err = readForm(r, &f); err == nil {
		tags, importance, internet := words(f.Tags), core.Importance(f.Importance), core.Reach(f.Internet)
		_, err = s.opts.Services.Machines.Update(r.Context(), r.Principal, id, core.MachineChange{
			Name: &f.Name, CredentialID: f.CredentialID, Tags: &tags, Owner: &f.Owner, Importance: &importance, Internet: &internet, Notes: &f.Notes, Enabled: &f.Enabled})
	}
	if err != nil {
		return s.again(w, r, err, "machine-settings", "Settings of the machine", func(p Problems) (any, error) { return s.machineSettingsData(r, id, &f, p) })
	}
	return done(w, r, "/machines/"+id+"/edit", "machine_saved", 1)
}

// CheckForm says what to repeat for a machine: "access" checks what can be
// read and makes no finding, "scan" is "check again".
type CheckForm struct {
	Do   string `form:"do" json:"do"`
	Next string `form:"next" json:"next,omitempty"`
}

func (s *Server) checkMachine(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f CheckForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	otherwise := "/machines/" + id
	switch f.Do {
	case "access":
		_, err = s.opts.Services.Machines.CheckAccessMany(r.Context(), r.Principal, core.MachineSelection{IDs: []string{id}})
		otherwise += "/access"
	case "scan":
		_, err = s.opts.Services.Scans.Start(r.Context(), r.Principal, core.NewScan{MachineIDs: []string{id}})
	default:
		err = core.Invalidf("do", "Choose what to check: the access, or the machine.")
	}
	if err != nil {
		return err
	}
	return done(w, r, back(f.Next, otherwise), "scan_queued", 1)
}

// MachineSetupPage leads through "Add a machine" after step 1, and can be left
// and opened again. Step says what is next: choose a key, compare the host key,
// check the access, scan, done.
type MachineSetupPage struct {
	MachineAccessPage
	Step        core.SetupStep    `json:"step"`
	Credentials []core.Credential `json:"credentials"`
	// Setup has the commands for the machine. It is nil until a key is
	// chosen, and for machines that are not reached over SSH.
	Setup *core.AccountSetup `json:"setup"`
	// Waiting are the host keys that need a comparison.
	Waiting []core.HostKey `json:"waiting"`
	// Findings are the open findings after the first scan.
	Findings []core.Finding `json:"findings"`
	Problems Problems       `json:"problems"`
}

func (s *Server) machineSetupData(r *Request, id string, p Problems) (data MachineSetupPage, err error) {
	if data.MachineAccessPage, err = s.accessData(r, id); err != nil {
		return data, err
	}
	m := data.Machine
	data.Step, data.Problems, data.Waiting, data.Findings = m.NextStep(), p, []core.HostKey{}, []core.Finding{}
	for _, k := range data.HostKeys {
		if k.State == core.HostKeyPending {
			data.Waiting = append(data.Waiting, k)
		}
	}
	if data.Credentials, err = s.keys(r); err != nil {
		return data, err
	}
	if m.Kind == core.AccessSSH && m.CredentialID != "" {
		c, err := s.opts.Services.Credentials.Get(r.Context(), r.Principal, m.CredentialID)
		if err != nil {
			return data, err
		}
		setup, err := core.NewAccountSetup(m, c)
		if err != nil {
			return data, err
		}
		data.Setup = &setup
	}
	if data.Step == core.StepDone {
		list, err := s.opts.Services.Findings.List(r.Context(), r.Principal, core.FindingFilter{Machines: []string{id}, States: []core.FindingState{core.FindingOpen}}, core.SortFindingUrgency, core.Descending, core.Page{Limit: 10})
		if err != nil {
			return data, err
		}
		data.Findings = list.Items
	}
	return data, nil
}

func (s *Server) machineSetup(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.machineSetupData(r, id, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-setup", "Add "+core.Visible(data.Machine.Name, 100), data)
}

// ChooseKeyForm is step 2 of "Add a machine".
type ChooseKeyForm struct {
	CredentialID string `form:"credential_id" json:"credential_id"`
}

func (s *Server) chooseKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f ChooseKeyForm
	if err = readForm(r, &f); err == nil {
		_, err = s.opts.Services.Machines.Update(r.Context(), r.Principal, id, core.MachineChange{CredentialID: &f.CredentialID})
	}
	if err != nil {
		return s.again(w, r, err, "machine-setup", "Add a machine", func(p Problems) (any, error) { return s.machineSetupData(r, id, p) })
	}
	return done(w, r, "/machines/"+id+"/setup", "machine_saved", 1)
}

// MachinesForm is a bulk action on machines, with the same steps as for
// findings: /machines/selection shows number and effect, /machines/change does
// it. Do is owner, tag, key, importance, internet, enable, disable, delete,
// access or check.
type MachinesForm struct {
	Selection
	Do           string `form:"do" json:"do"`
	Owner        string `form:"owner" json:"owner"`
	AddTags      string `form:"add_tags" json:"add_tags"`
	RemoveTags   string `form:"remove_tags" json:"remove_tags"`
	CredentialID string `form:"credential_id" json:"credential_id"`
	Importance   string `form:"importance" json:"importance"`
	Internet     string `form:"internet" json:"internet"`
	Reason       string `form:"reason" json:"reason"`
}

// MachinesConfirmPage stands between a selection of machines and its effect.
type MachinesConfirmPage struct {
	Form        MachinesForm        `json:"form"`
	Preview     core.MachinePreview `json:"preview"`
	Credentials []core.Credential   `json:"credentials"`
	Tags        []core.TagCount     `json:"tags"`
	Owners      []string            `json:"owners"`
	Problems    Problems            `json:"problems"`
}

var machineActions = map[string]string{
	"owner": "Set the owner", "tag": "Change tags", "key": "Change the key", "importance": "Set the importance", "internet": "Reachable from the internet",
	"enable": "Switch on", "disable": "Switch off", "delete": "Remove machines", "access": "Check the access again", "check": "Check again",
}

func (s *Server) machinesConfirmData(r *Request, f MachinesForm, p Problems) (data MachinesConfirmPage, err error) {
	sel, err := f.machines()
	if err != nil {
		return data, err
	}
	data = MachinesConfirmPage{Form: f, Problems: p}
	services := s.opts.Services
	if data.Preview, err = services.Machines.Preview(r.Context(), r.Principal, sel); err != nil {
		return data, err
	}
	if data.Credentials, err = s.keys(r); err != nil {
		return data, err
	}
	if data.Tags, err = services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return data, err
	}
	data.Owners, err = services.Findings.Owners(r.Context(), r.Principal)
	return data, err
}

func (s *Server) selectMachines(w http.ResponseWriter, r *Request) error {
	var f MachinesForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	if machineActions[f.Do] == "" {
		return core.Invalidf("do", "Choose what to do with the selection.")
	}
	f.Next = back(f.Next, "/machines")
	data, err := s.machinesConfirmData(r, f, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machines-confirm", machineActions[f.Do], data)
}

func (s *Server) changeMachines(w http.ResponseWriter, r *Request) error {
	var f MachinesForm
	err := readForm(r, &f)
	f.Next = back(f.Next, "/machines")
	var sel core.MachineSelection
	if err == nil {
		sel, err = f.machines()
	}
	notice, n := "machines_changed", 0
	if err == nil {
		notice, n, err = s.doMachines(r, &f, sel)
	}
	if err != nil {
		return s.again(w, r, err, "machines-confirm", machineActions[f.Do], func(p Problems) (any, error) { return s.machinesConfirmData(r, f, p) })
	}
	return done(w, r, f.Next, notice, n)
}

// doMachines carries a bulk action out and says what to tell about it. A scan
// has a page of its own, where the browser goes next.
func (s *Server) doMachines(r *Request, f *MachinesForm, sel core.MachineSelection) (notice string, n int, err error) {
	machines := s.opts.Services.Machines
	var change core.MachineBulkChange
	switch f.Do {
	case "owner":
		change.Owner = &f.Owner
	case "tag":
		change.AddTags, change.RemoveTags = words(f.AddTags), words(f.RemoveTags)
	case "key":
		change.CredentialID = &f.CredentialID
	case "importance":
		v := core.Importance(f.Importance)
		change.Importance = &v
	case "internet":
		v := core.Reach(f.Internet)
		change.Internet = &v
	case "enable", "disable":
		on := f.Do == "enable"
		change.Enabled = &on
	case "delete":
		n, err = machines.Delete(r.Context(), r.Principal, sel, f.Reason)
		return "machines_removed", n, err
	case "access":
		scan, err := machines.CheckAccessMany(r.Context(), r.Principal, sel)
		if err == nil {
			f.Next = "/scans/" + scan.ID
		}
		return "scan_queued", scan.Machines, err
	case "check":
		scan, err := s.scanSelection(r, sel)
		if err == nil {
			f.Next = "/scans/" + scan.ID
		}
		return "scan_queued", scan.Machines, err
	default:
		return "", 0, core.Invalidf("do", "Choose what to do with the selection.")
	}
	n, err = machines.ChangeMany(r.Context(), r.Principal, sel, change)
	return "machines_changed", n, err
}

// scanSelection scans the machines of a selection. A filter becomes the ids
// that it selects now.
func (s *Server) scanSelection(r *Request, sel core.MachineSelection) (core.Scan, error) {
	ids := sel.IDs
	if sel.Filter != nil {
		page := core.Page{Limit: core.MaxPageSize}
		for {
			list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, *sel.Filter, core.SortMachineName, core.Ascending, page)
			if err != nil {
				return core.Scan{}, err
			}
			for _, m := range list.Items {
				ids = append(ids, m.ID)
			}
			if page.Cursor = list.Next; page.Cursor == "" || len(ids) > core.MaxSelection {
				break
			}
		}
	}
	return s.opts.Services.Scans.Start(r.Context(), r.Principal, core.NewScan{MachineIDs: ids})
}

// RemoveForm deletes one machine.
type RemoveForm struct {
	Reason string `form:"reason" json:"reason"`
}

// machineRemove is the page before one machine is deleted: the one for many,
// with one.
func (s *Server) machineRemove(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if _, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id); err != nil {
		return err
	}
	data, err := s.machinesConfirmData(r, MachinesForm{Selection: Selection{IDs: []string{id}, Next: "/machines"}, Do: "delete"}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machines-confirm", machineActions["delete"], data)
}

func (s *Server) deleteMachine(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f RemoveForm
	n := 0
	if err = readForm(r, &f); err == nil {
		n, err = s.opts.Services.Machines.Delete(r.Context(), r.Principal, core.MachineSelection{IDs: []string{id}}, f.Reason)
	}
	if err != nil {
		form := MachinesForm{Selection: Selection{IDs: []string{id}, Next: "/machines"}, Do: "delete", Reason: f.Reason}
		return s.again(w, r, err, "machines-confirm", machineActions["delete"], func(p Problems) (any, error) { return s.machinesConfirmData(r, form, p) })
	}
	return done(w, r, "/machines", "machines_removed", n)
}

// ImportForm is a list of machines, as a file (File) or as text (CSV). The
// page with the preview sends the text again: nothing is stored in between. Do
// is "preview" or "import". Expect is the number of good lines that the person
// saw.
type ImportForm struct {
	File         *Upload `form:"file" json:"file,omitempty"`
	CSV          string  `form:"csv" json:"csv"`
	CredentialID string  `form:"credential_id" json:"credential_id"`
	Tag          string  `form:"tag" json:"tag"`
	Do           string  `form:"do" json:"do"`
	SkipBad      bool    `form:"skip_bad" json:"skip_bad"`
	Expect       int     `form:"expect" json:"expect"`
}

// ImportPage takes a list and shows what an import would do. Preview is nil
// before a list was sent.
type ImportPage struct {
	Form        ImportForm          `json:"form"`
	Columns     []string            `json:"columns"`
	Preview     *core.ImportPreview `json:"preview"`
	Credentials []core.Credential   `json:"credentials"`
	Problems    Problems            `json:"problems"`
}

func (s *Server) importPage(w http.ResponseWriter, r *Request) error {
	keys, err := s.keys(r)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machines-import", "Import a list of machines", ImportPage{Columns: core.ImportColumns(), Credentials: keys})
}

func (s *Server) importMachines(w http.ResponseWriter, r *Request) error {
	var f ImportForm
	err := readForm(r, &f)
	if f.File != nil {
		f.CSV = string(f.File.Data)
	}
	opts := core.ImportOptions{CredentialID: f.CredentialID, Tag: strings.TrimSpace(f.Tag), SkipBad: f.SkipBad, Expect: f.Expect}
	data := func(p Problems) (any, error) {
		keys, err := s.keys(r)
		if err != nil {
			return nil, err
		}
		page := ImportPage{Form: f, Columns: core.ImportColumns(), Credentials: keys, Problems: p}
		// A list that can be read is shown with its lines, also when the import
		// was refused.
		if preview, err := s.opts.Services.Machines.PreviewImport(r.Context(), r.Principal, strings.NewReader(f.CSV), opts); err == nil {
			page.Preview = &preview
		}
		return page, nil
	}
	if err == nil && strings.TrimSpace(f.CSV) == "" {
		err = core.Invalidf("csv", "Choose a file, or paste its lines.")
	}
	if err == nil {
		switch f.Do {
		case "import":
			var n int
			if n, err = s.opts.Services.Machines.Import(r.Context(), r.Principal, strings.NewReader(f.CSV), opts); err == nil {
				return done(w, r, "/host-keys", "machines_imported", n)
			}
		case "", "preview":
			if _, err = s.opts.Services.Machines.PreviewImport(r.Context(), r.Principal, strings.NewReader(f.CSV), opts); err == nil {
				page, err := data(Problems{})
				if err != nil {
					return err
				}
				return s.Render(w, r, http.StatusOK, "machines-import", "Import a list of machines", page)
			}
		default:
			err = core.Invalidf("do", "Look at the list, or store it.")
		}
	}
	return s.again(w, r, err, "machines-import", "Import a list of machines", data)
}

// importTemplate is an empty list with the columns and one example line.
func (s *Server) importTemplate(w http.ResponseWriter, r *Request) error {
	var b bytes.Buffer
	c := csv.NewWriter(&b)
	example := map[string]string{"name": "web-01", "address": "192.0.2.10", "port": "22", "user": core.DefaultSSHUser, "tags": "web;production", "owner": "Platform"}
	row := []string{}
	for _, name := range core.ImportColumns() {
		row = append(row, example[name])
	}
	if err := c.WriteAll([][]string{core.ImportColumns(), row}); err != nil {
		return err
	}
	s.download(w, "machines.csv", "text/csv; charset=utf-8")
	_, err := w.Write(b.Bytes())
	return ignoreWrite(err)
}

// AccessPage lists the machines that cannot be read, or are read less well
// than before, by cause, with the first machines of each. The whole list of a
// cause is /machines with Filter as the query.
type AccessPage struct {
	Overview core.AccessOverview `json:"overview"`
	Groups   []AccessCause       `json:"groups"`
	Health   core.MachineHealth  `json:"health"`
}

// AccessCause is one group of /access.
type AccessCause struct {
	core.AccessGroup
	Filter string         `json:"filter"`
	First  []core.Machine `json:"first"`
}

const machinesOfCause = 20

func (s *Server) access(w http.ResponseWriter, r *Request) error {
	services := s.opts.Services
	o, err := services.Machines.Access(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	data := AccessPage{Overview: o, Groups: []AccessCause{}}
	if data.Health, err = services.Machines.Health(r.Context(), r.Principal); err != nil {
		return err
	}
	for _, g := range o.Groups {
		yes := true
		f := core.MachineFilter{Enabled: &yes, ErrorKind: g.ErrorKind, LostFact: g.Fact}
		list, err := services.Machines.List(r.Context(), r.Principal, f, core.SortMachineName, core.Ascending, core.Page{Limit: machinesOfCause})
		if err != nil {
			return err
		}
		data.Groups = append(data.Groups, AccessCause{AccessGroup: g, Filter: core.EncodeMachineFilter(f).Encode(), First: list.Items})
	}
	return s.Render(w, r, http.StatusOK, "access", "Access", data)
}

func (s *Server) checkAccess(w http.ResponseWriter, r *Request) error {
	var f Selection
	if err := readForm(r, &f); err != nil {
		return err
	}
	sel, err := f.machines()
	if err != nil {
		return err
	}
	scan, err := s.opts.Services.Machines.CheckAccessMany(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	return done(w, r, back(f.Next, "/scans/"+scan.ID), "scan_queued", scan.Machines)
}

func (s *Server) acknowledgeAccess(w http.ResponseWriter, r *Request) error {
	var f Selection
	if err := readForm(r, &f); err != nil {
		return err
	}
	sel, err := f.machines()
	if err != nil {
		return err
	}
	n, err := s.opts.Services.Machines.AcknowledgeAccess(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	return done(w, r, back(f.Next, "/access"), "access_acknowledged", n)
}

// HostKeysPage lists the keys that wait for a decision: first keys, which an
// operator approves after a comparison, and changed ones, which an admin
// decides one by one.
type HostKeysPage struct {
	New     []core.HostKey `json:"new"`
	Changed []core.HostKey `json:"changed"`
	Next    string         `json:"next,omitempty"`
	Form    CompareForm    `json:"form"`
	// Compared has the ids of the keys that the pasted text spoke about.
	Compared []string `json:"compared,omitempty"`
	Problems Problems `json:"problems"`
}

func (s *Server) hostKeysData(r *Request, f CompareForm, p Problems) (data HostKeysPage, err error) {
	list, err := s.opts.Services.HostKeys.Waiting(r.Context(), r.Principal, r.Page())
	if err != nil {
		return data, err
	}
	data = HostKeysPage{New: []core.HostKey{}, Changed: []core.HostKey{}, Next: next(r, list.Next), Form: f, Problems: p}
	changed := map[string]bool{}
	for _, k := range list.Items {
		is, known := changed[k.Machine.ID]
		if !known {
			m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, k.Machine.ID)
			if err != nil {
				return data, err
			}
			is = m.HostKey == core.HostKeyChanged
			changed[k.Machine.ID] = is
		}
		if is {
			data.Changed = append(data.Changed, k)
		} else {
			data.New = append(data.New, k)
		}
	}
	return data, nil
}

func (s *Server) hostKeys(w http.ResponseWriter, r *Request) error {
	data, err := s.hostKeysData(r, CompareForm{}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "host-keys", "Host keys", data)
}

// CompareForm is what somebody pasted from the machine: a fingerprint, or
// lines of ssh-keygen, ssh-keyscan or .pub files.
type CompareForm struct {
	Text string `form:"text" json:"text"`
	Next string `form:"next" json:"next,omitempty"`
}

func (s *Server) compareHostKeys(w http.ResponseWriter, r *Request) error {
	var f CompareForm
	err := readForm(r, &f)
	var keys []core.HostKey
	if err == nil {
		keys, err = s.opts.Services.HostKeys.Compare(r.Context(), r.Principal, "", f.Text)
	}
	if err != nil {
		return s.again(w, r, err, "host-keys", "Host keys", func(p Problems) (any, error) { return s.hostKeysData(r, f, p) })
	}
	data, err := s.hostKeysData(r, f, Problems{})
	if err != nil {
		return err
	}
	for _, k := range keys {
		data.Compared = append(data.Compared, k.ID)
	}
	return s.Render(w, r, http.StatusOK, "host-keys", "Host keys", data)
}

// ApproveForm approves first host keys. Each value of Keys is the id of a key,
// a space and the fingerprint that the page showed. Without a stored
// comparison somebody has to say that they compared by hand, or why that is
// not needed.
type ApproveForm struct {
	Keys   []string `form:"keys" json:"keys"`
	ByHand bool     `form:"by_hand" json:"by_hand"`
	Reason string   `form:"reason" json:"reason"`
	Next   string   `form:"next" json:"next,omitempty"`
}

// HostKeysConfirmPage asks what the comparison was, when nobody has made one.
type HostKeysConfirmPage struct {
	Form     ApproveForm    `json:"form"`
	Keys     []core.HostKey `json:"keys"`
	Problems Problems       `json:"problems"`
}

func (f ApproveForm) seen() []core.SeenKey {
	out := []core.SeenKey{}
	for _, k := range f.Keys {
		id, fingerprint, _ := strings.Cut(k, " ")
		out = append(out, core.SeenKey{ID: id, Fingerprint: strings.TrimSpace(fingerprint)})
	}
	return out
}

func (s *Server) approveHostKeys(w http.ResponseWriter, r *Request) error {
	var f ApproveForm
	err := readForm(r, &f)
	return s.approveFirst(w, r, f, err)
}

func (s *Server) approveFirst(w http.ResponseWriter, r *Request, f ApproveForm, err error) error {
	n := 0
	if err == nil {
		n, err = s.opts.Services.HostKeys.ApproveFirst(r.Context(), r.Principal, core.FirstApproval{Keys: f.seen(), ByHand: f.ByHand, Reason: f.Reason})
	}
	if err != nil {
		return s.again(w, r, err, "host-keys-confirm", "Approve host keys", func(p Problems) (any, error) {
			data := HostKeysConfirmPage{Form: f, Keys: []core.HostKey{}, Problems: p}
			seen := f.seen()
			page := core.Page{Limit: core.MaxPageSize}
			for {
				list, err := s.opts.Services.HostKeys.Waiting(r.Context(), r.Principal, page)
				if err != nil {
					return nil, err
				}
				for _, k := range list.Items {
					if slices.ContainsFunc(seen, func(s core.SeenKey) bool { return s.ID == k.ID }) {
						data.Keys = append(data.Keys, k)
					}
				}
				if page.Cursor = list.Next; page.Cursor == "" || len(data.Keys) == len(seen) {
					return data, nil
				}
			}
		})
	}
	return done(w, r, back(f.Next, "/host-keys"), "host_keys_approved", n)
}

// ApproveOneForm approves the first host key of one machine.
type ApproveOneForm struct {
	Fingerprint string `form:"fingerprint" json:"fingerprint"`
	ByHand      bool   `form:"by_hand" json:"by_hand"`
	Reason      string `form:"reason" json:"reason"`
	Next        string `form:"next" json:"next,omitempty"`
}

func (s *Server) approveHostKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f ApproveOneForm
	err = readForm(r, &f)
	return s.approveFirst(w, r, ApproveForm{Keys: []string{id + " " + f.Fingerprint}, ByHand: f.ByHand, Reason: f.Reason, Next: f.Next}, err)
}

// HostKeyPage is one key that waits, next to the approved ones of its
// machine. Changed is true when there is an approved one: then only an admin
// decides, with a fresh proof of identity.
type HostKeyPage struct {
	Key      core.HostKey   `json:"key"`
	Machine  core.Machine   `json:"machine"`
	Trusted  []core.HostKey `json:"trusted"`
	Changed  bool           `json:"changed"`
	Compare  CompareForm    `json:"compare"`
	Form     ChangedKeyForm `json:"form"`
	Problems Problems       `json:"problems"`
}

// ChangedKeyForm approves a changed host key. History is "keep" (the same
// machine, its findings go on) or "new" (it was rebuilt, a new machine starts).
type ChangedKeyForm struct {
	Fingerprint string `form:"fingerprint" json:"fingerprint"`
	History     string `form:"history" json:"history"`
	Reason      string `form:"reason" json:"reason"`
}

func (s *Server) hostKeyData(r *Request, id string, compare CompareForm, f ChangedKeyForm, p Problems) (data HostKeyPage, err error) {
	k, err := s.opts.Services.HostKeys.Get(r.Context(), r.Principal, id)
	if err != nil {
		return data, err
	}
	data = HostKeyPage{Key: k, Trusted: []core.HostKey{}, Compare: compare, Form: f, Problems: p}
	if data.Machine, err = s.opts.Services.Machines.Get(r.Context(), r.Principal, k.Machine.ID); err != nil {
		return data, err
	}
	keys, err := s.opts.Services.HostKeys.List(r.Context(), r.Principal, k.Machine.ID)
	for _, other := range keys {
		if other.State == core.HostKeyTrusted {
			data.Trusted = append(data.Trusted, other)
		}
	}
	data.Changed = len(data.Trusted) > 0 && k.State != core.HostKeyTrusted
	return data, err
}

func (s *Server) hostKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.hostKeyData(r, id, CompareForm{}, ChangedKeyForm{}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "host-key", "Host key of "+core.Visible(data.Machine.Name, 100), data)
}

func (s *Server) compareHostKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f CompareForm
	n := 0
	if err = readForm(r, &f); err == nil {
		var keys []core.HostKey
		keys, err = s.opts.Services.HostKeys.Compare(r.Context(), r.Principal, id, f.Text)
		n = len(keys)
	}
	if err != nil {
		return s.again(w, r, err, "host-key", "Host key", func(p Problems) (any, error) { return s.hostKeyData(r, id, f, ChangedKeyForm{}, p) })
	}
	return done(w, r, back(f.Next, "/host-keys/"+id), "host_keys_compared", n)
}

func (s *Server) approveChangedKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f ChangedKeyForm
	machine := ""
	if err = readForm(r, &f); err == nil {
		machine, err = s.opts.Services.HostKeys.ApproveChanged(r.Context(), r.Principal, id, core.ChangedKey{Fingerprint: f.Fingerprint, History: core.HistoryChoice(f.History), Reason: f.Reason})
	}
	if err != nil {
		return s.again(w, r, err, "host-key", "Host key", func(p Problems) (any, error) { return s.hostKeyData(r, id, CompareForm{}, f, p) })
	}
	return done(w, r, "/machines/"+machine, "host_keys_approved", 1)
}

// NextForm is a form with one button, and the page to go to afterwards.
type NextForm struct {
	Next string `form:"next" json:"next,omitempty"`
}

func (s *Server) rejectHostKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f NextForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	if err := s.opts.Services.HostKeys.Reject(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return done(w, r, back(f.Next, "/host-keys"), "host_key_rejected", 1)
}

func (s *Server) fetchHostKey(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f NextForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	if _, err := s.opts.Services.HostKeys.Fetch(r.Context(), r.Principal, id); err != nil {
		return s.again(w, r, err, "machine-setup", "Add a machine", func(p Problems) (any, error) { return s.machineSetupData(r, id, p) })
	}
	return done(w, r, back(f.Next, "/machines/"+id+"/setup"), "host_key_fetched", 1)
}

// CredentialsPage lists the SSH keys, the public halves.
type CredentialsPage struct {
	Credentials []core.Credential `json:"credentials"`
	Next        string            `json:"next,omitempty"`
}

func (s *Server) credentials(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Credentials.List(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "credentials", "SSH keys", CredentialsPage{Credentials: list.Items, Next: next(r, list.Next)})
}

// CredentialPage is one key with the machines that use it.
type CredentialPage struct {
	Credential core.Credential `json:"credential"`
	Machines   []core.Machine  `json:"machines"`
	Next       string          `json:"next,omitempty"`
	// Setup has the commands that install the key for the default account.
	Setup    core.AccountSetup `json:"setup"`
	Problems Problems          `json:"problems"`
}

func (s *Server) credentialData(r *Request, id string, p Problems) (data CredentialPage, err error) {
	data.Problems = p
	if data.Credential, err = s.opts.Services.Credentials.Get(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	if data.Setup, err = core.SetupFor(core.DefaultSSHUser, data.Credential); err != nil {
		return data, err
	}
	list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, core.MachineFilter{CredentialID: id}, core.SortMachineName, core.Ascending, r.Page())
	data.Machines, data.Next = list.Items, next(r, list.Next)
	return data, err
}

func (s *Server) credential(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.credentialData(r, id, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "credential", core.Visible(data.Credential.Name, 100), data)
}

// CredentialForm makes a key pair, or takes a private key from somewhere
// else. The private key and its passphrase are never sent back.
type CredentialForm struct {
	Name       string `form:"name" json:"name"`
	PrivateKey Secret `form:"private_key" json:"-"`
	Passphrase Secret `form:"passphrase" json:"-"`
	Next       string `form:"next" json:"next,omitempty"`
}

// CredentialNewPage makes or imports a key. Import says which form had a
// problem.
type CredentialNewPage struct {
	Form     CredentialForm `json:"form"`
	Import   bool           `json:"import"`
	Problems Problems       `json:"problems"`
}

func (s *Server) credentialNew(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	if err := only(q, "import", "next"); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "credential-new", "New SSH key", CredentialNewPage{Import: q.Get("import") != "", Form: CredentialForm{Next: back(q.Get("next"), "")}})
}

func (s *Server) generateCredential(w http.ResponseWriter, r *Request) error {
	var f CredentialForm
	err := readForm(r, &f)
	if err == nil && f.PrivateKey+f.Passphrase != "" {
		err = core.Invalidf("private_key", "The console makes this key. To store one that you have, import it.")
	}
	var c core.Credential
	if err == nil {
		c, err = s.opts.Services.Credentials.Generate(r.Context(), r.Principal, f.Name)
	}
	if err != nil {
		return s.again(w, r, err, "credential-new", "New SSH key", func(p Problems) (any, error) { return CredentialNewPage{Form: f, Problems: p}, nil })
	}
	return done(w, r, back(f.Next, "/credentials/"+c.ID), "credential_made", 1)
}

func (s *Server) importCredential(w http.ResponseWriter, r *Request) error {
	var f CredentialForm
	err := readForm(r, &f)
	var c core.Credential
	if err == nil {
		c, err = s.opts.Services.Credentials.Import(r.Context(), r.Principal, core.ImportedKey{Name: f.Name, PrivateKey: []byte(string(f.PrivateKey)), Passphrase: []byte(string(f.Passphrase))})
	}
	if err != nil {
		return s.again(w, r, err, "credential-new", "New SSH key", func(p Problems) (any, error) { return CredentialNewPage{Form: f, Import: true, Problems: p}, nil })
	}
	return done(w, r, back(f.Next, "/credentials/"+c.ID), "credential_made", 1)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.opts.Services.Credentials.Delete(r.Context(), r.Principal, id); err != nil {
		return s.again(w, r, err, "credential", "SSH key", func(p Problems) (any, error) { return s.credentialData(r, id, p) })
	}
	return done(w, r, "/credentials", "credential_deleted", 1)
}
