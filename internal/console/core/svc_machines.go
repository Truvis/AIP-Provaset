package core

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Addresses resolves a host and returns the addresses that the console may
// connect to. CheckedDialer implements it.
type Addresses interface {
	Addresses(ctx context.Context, host string) ([]netip.Addr, error)
}

// MachineOptions are the parts of the inventory.
type MachineOptions struct {
	Store  Store
	Engine Engine
	// Network checks an address before a machine is stored. The connection
	// itself is checked again by the dialer.
	Network Addresses
	// Mounts are the offline mounts of the configuration.
	Mounts []MachineMount
	// Content says which detections ask for a fact. It may be nil.
	Content ActiveContent
	// Limits is what the configuration says about the way to the machines.
	Limits MachineLimits
	// Imported is called after an import, so that somebody fetches the host
	// keys. It is HostKeyWorker.Wake. It may be nil.
	Imported func()
	// Now may be nil.
	Now func() time.Time
}

// MachineService implements Machines.
type MachineService struct {
	UnimplementedMachines
	MachineOptions
	now func() time.Time
}

// NewMachineService makes the service.
func NewMachineService(opts MachineOptions) *MachineService {
	return &MachineService{MachineOptions: opts, now: clock(opts.Now)}
}

// lookupTimeout bounds how long adding a machine waits for a name.
const lookupTimeout = 5 * time.Second

// machinePart is how many machines a bulk change writes in one transaction, so
// that a scan that wants to store a result does not wait for all of them.
// Tests lower it.
var machinePart = 100

func (s *MachineService) List(ctx context.Context, p Principal, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[Machine]{}, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) (List[Machine], error) {
		return r.Machines(ctx, f, sort, order, page)
	})
}

func (s *MachineService) Get(ctx context.Context, p Principal, id string) (Machine, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Machine{}, err
	}
	if err := checkID(id, "machine"); err != nil {
		return Machine{}, err
	}
	m, err := query(ctx, s.Store, func(ctx context.Context, r Reader) (Machine, error) { return live(ctx, r, id) })
	if c, ok := s.Content.(SupportContent); ok && err == nil && m.Versions != nil {
		m.SupportEnds = c.SupportEnds(m.Versions.Platform)
	}
	return m, err
}

func (s *MachineService) Tags(ctx context.Context, p Principal) ([]TagCount, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) ([]TagCount, error) { return r.MachineTags(ctx) })
}

func (s *MachineService) Mounts(_ context.Context, p Principal) ([]string, error) {
	if err := p.Require(RoleOperator); err != nil {
		return nil, err
	}
	out := []string{}
	for _, m := range s.MachineOptions.Mounts {
		out = append(out, m.Name)
	}
	return out, nil
}

// draft is a machine that was read from a form or a file.
type draft struct {
	in      NewMachine
	machine Machine
}

// prepare checks everything about an input that needs nothing but the input.
func (s *MachineService) prepare(p Principal, in NewMachine, now time.Time) (draft, error) {
	var problems Problems
	target, err := in.target(s.MachineOptions.Mounts)
	problems.Add(err)
	if strings.TrimSpace(in.Name) == "" && err == nil {
		if in.Name = targetHost(target); in.Kind == AccessRootfs {
			in.Name = in.Mount
		}
		if len(in.Name) > MaxMachineName {
			in.Name = in.Name[:MaxMachineName]
		}
	}
	if in.Name != "" || err == nil {
		in.Name, err = checkName("name", "The name of a machine", in.Name)
		problems.Add(err)
	}
	in.Tags, err = cleanTags(in.Tags)
	problems.Add(err)
	problems.Add(checkNotes(in.Notes))
	problems.Add(CheckMachineDetails(&in.Importance, &in.Internet, &in.Owner))
	switch {
	case in.CredentialID == "":
	case in.Kind != AccessSSH:
		problems.Addf("credential_id", "Only a machine that is reached over SSH has a key.")
	case !ValidID(in.CredentialID):
		problems.Addf("credential_id", "The chosen key does not exist, or no longer.")
	}
	m := Machine{ID: NewID(), Name: in.Name, Kind: in.Kind, Target: target, CredentialID: in.CredentialID, Tags: in.Tags, Enabled: true, Notes: in.Notes,
		Importance: in.Importance, Internet: in.Internet, Owner: in.Owner, HostKey: HostKeyNone, CreatedBy: p.Actor(), CreatedAt: now}
	return draft{in, m}, problems.Err()
}

// addressField is the field of a form that has the address.
func addressField(k AccessKind) string {
	switch k {
	case AccessWeb:
		return "url"
	case AccessRootfs:
		return "mount"
	}
	return "address"
}

// reachable refuses an address that the console may not connect to. A name
// that has no address yet is fine: the machine may come later, and every
// connection is checked again.
func (s *MachineService) reachable(ctx context.Context, m Machine) error {
	host := targetHost(m.Target)
	if host == "" || s.Network == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	if _, err := s.Network.Addresses(ctx, host); errors.Is(err, ErrForbidden) {
		return Invalidf(addressField(m.Kind), "%s", AsError(err).Message)
	}
	return nil
}

// machineAt finds a machine with the same address, also with another account.
func machineAt(ctx context.Context, r Reader, m Machine) (Machine, bool, error) {
	at := place(m.Target)
	_, tail, _ := strings.Cut(at, ":")
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := r.Machines(ctx, MachineFilter{Query: strings.TrimPrefix(tail, "//"), Kind: m.Kind}, SortMachineName, Ascending, page)
		if err != nil {
			return Machine{}, false, err
		}
		for _, x := range list.Items {
			if place(x.Target) == at {
				return x, true, nil
			}
		}
		if page.Cursor = list.Next; list.Next == "" {
			return Machine{}, false, nil
		}
	}
}

func alreadyThere(kind AccessKind, name string) *Error {
	return &Error{Code: CodeConflict, Field: addressField(kind), Message: "This address is in the list already, as " + name + "."}
}

func (s *MachineService) Create(ctx context.Context, p Principal, in NewMachine) (Machine, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Machine{}, err
	}
	now := s.now()
	d, err := s.prepare(p, in, now)
	var problems Problems
	problems.Add(err)
	if d.machine.Target != "" {
		problems.Add(s.reachable(ctx, d.machine))
	}
	if err := problems.Err(); err != nil {
		return Machine{}, err
	}
	var out Machine
	err = s.Store.Update(ctx, func(tx Tx) error {
		if old, ok, err := machineAt(ctx, tx, d.machine); err != nil {
			return err
		} else if ok {
			return alreadyThere(old.Kind, old.Name)
		}
		if err := mayChangeTags(ctx, tx, p, now, nil, d.machine.Tags); err != nil {
			return err
		}
		if err := tx.InsertMachine(ctx, d.machine); err != nil {
			return err
		}
		e := p.Entry(now, ActionMachineCreate, machineObject(d.machine))
		e.Details = map[string]string{"target": d.machine.Target}
		if err := keepHostKey(ctx, tx, d.machine, e.Details); err != nil {
			return err
		}
		if err := tx.AddAudit(ctx, e); err != nil {
			return err
		}
		out, err = tx.Machine(ctx, d.machine.ID)
		return err
	})
	if err != nil {
		return Machine{}, err
	}
	return out, nil
}

// edit is a change of one machine, checked and ready to apply.
type edit struct {
	name, credential, notes *string
	tags                    *[]string // replaces the tags
	addTags, removeTags     []string
	enabled                 *bool
	importance              *Importance
	internet                *Reach
	owner                   *string
	address                 *string
	user                    *string
	port                    *int
}

// way returns the target of a machine with another address, account or port.
func (e edit) way(m Machine) (string, error) {
	if m.Kind == AccessWeb {
		return webTarget(*e.address)
	}
	u, err := url.Parse(m.Target)
	if err != nil {
		return "", err
	}
	in := NewMachine{Kind: AccessSSH, Address: u.Hostname(), User: u.User.Username(), Port: 22}
	if m.Windows() { // it stays one
		in.System = SystemWindows
	}
	if port := u.Port(); port != "" {
		if in.Port, err = strconv.Atoi(port); err != nil {
			return "", err
		}
	}
	if e.address != nil {
		in.Address = *e.address
	}
	if e.user != nil {
		in.User = *e.user
	}
	if e.port != nil {
		if in.Port = *e.port; in.Port == 0 {
			return "", Invalidf("port", "The port is a number from 1 to 65535.")
		}
	}
	return in.sshTarget()
}

// apply changes m and says what is different.
func (e edit) apply(m *Machine) (map[string]string, error) {
	details := map[string]string{}
	set := func(name string, to *string, from *string) {
		if from != nil && *to != *from {
			*to = *from
			details[name] = Visible(*from, 200)
		}
	}
	set("name", &m.Name, e.name)
	set("owner", &m.Owner, e.owner)
	set("importance", (*string)(&m.Importance), (*string)(e.importance))
	set("internet", (*string)(&m.Internet), (*string)(e.internet))
	set("credential", &m.CredentialID, e.credential)
	set("notes", &m.Notes, e.notes)
	if _, ok := details["notes"]; ok {
		details["notes"] = "changed" // the text can be long and is on the machine
	}
	if e.enabled != nil && *e.enabled != m.Enabled {
		m.Enabled = *e.enabled
		details["enabled"] = strconv.FormatBool(m.Enabled)
	}
	tags := m.Tags
	if e.tags != nil {
		tags = *e.tags
	}
	if len(e.addTags)+len(e.removeTags) > 0 {
		tags = slices.DeleteFunc(slices.Clone(tags), func(t string) bool {
			return slices.ContainsFunc(e.removeTags, func(r string) bool { return tagKey(r) == tagKey(t) })
		})
		var err error
		if tags, err = cleanTags(append(tags, e.addTags...)); err != nil {
			return nil, &Error{Code: CodeInvalid, Field: "tags", Message: m.Name + ": " + AsError(err).Message}
		}
	}
	if !slices.Equal(tags, m.Tags) {
		m.Tags = tags
		details["tags"] = Visible(strings.Join(tags, ", "), 200)
	}
	return details, nil
}

// change applies an edit in a transaction. It returns false when the machine
// has everything already.
func (s *MachineService) change(ctx context.Context, tx Tx, p Principal, id string, e edit, bulk bool, now time.Time) (bool, error) {
	m, err := live(ctx, tx, id)
	if err != nil {
		return false, err
	}
	if m.Kind != AccessSSH && e.credential != nil {
		if !bulk && *e.credential != "" {
			return false, Invalidf("credential_id", "Only a machine that is reached over SSH has a key.")
		}
		e.credential = nil
	}
	was, tags := m.Target, m.Tags
	if e.address != nil || e.user != nil || e.port != nil {
		switch {
		case m.Kind == AccessRootfs && e.address != nil:
			return false, Invalidf("address", "A mounted disk has no address.")
		case m.Kind != AccessSSH && (e.user != nil || e.port != nil):
			return false, Invalidf("port", "Only a machine that is reached over SSH has an account and a port.")
		}
		if m.Target, err = e.way(m); err != nil {
			return false, err
		}
		if place(m.Target) != place(was) {
			if old, ok, err := machineAt(ctx, tx, m); err != nil {
				return false, err
			} else if ok {
				field := "port"
				if e.address != nil {
					field = "address"
				}
				return false, &Error{Code: CodeConflict, Field: field, Message: "The machine " + old.Name + " has this address and this port already."}
			}
			if host := targetHost(m.Target); m.Name == targetHost(was) && (e.name == nil || *e.name == m.Name) { // it has the name of its address
				e.name = &host
			}
		}
	}
	details, err := e.apply(&m)
	if err != nil || len(details) == 0 && m.Target == was {
		return false, err
	}
	if m.Target != was {
		details["target"] = Visible(m.Target, 200)
	}
	if err := mayChangeTags(ctx, tx, p, now, tags, m.Tags); err != nil {
		return false, err
	}
	if id := details["credential"]; id != "" {
		c, err := tx.Credential(ctx, id)
		if errors.Is(err, ErrNotFound) {
			return false, Invalidf("credential_id", "The chosen key does not exist, or no longer.")
		} else if err != nil {
			return false, err
		}
		details["credential"] = c.Name
	}
	if err := tx.UpdateMachine(ctx, m, p.Actor(), now); err != nil {
		return false, err
	}
	if place(m.Target) != place(was) { // one without a confirmed key is compared with what was approved there, as a new one is
		keys, err := tx.HostKeysOf(ctx, m.ID)
		if err != nil {
			return false, err
		}
		if _, ok := trustedKey(keys); !ok {
			if err := keepHostKey(ctx, tx, m, details); err != nil {
				return false, err
			}
		}
	}
	entry := p.Entry(now, ActionMachineUpdate, machineObject(m))
	entry.Details = details
	return true, tx.AddAudit(ctx, entry)
}

func (s *MachineService) Update(ctx context.Context, p Principal, id string, in MachineChange) (Machine, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Machine{}, err
	}
	if err := checkID(id, "machine"); err != nil {
		return Machine{}, err
	}
	e := edit{credential: in.CredentialID, notes: in.Notes, enabled: in.Enabled, address: in.Address}
	var problems Problems
	if in.Address != nil {
		m, err := query(ctx, s.Store, func(ctx context.Context, r Reader) (Machine, error) { return live(ctx, r, id) })
		if err != nil {
			return Machine{}, err
		}
		if m.Kind != AccessRootfs {
			m.Target, err = edit{address: in.Address}.way(m)
			if problems.Add(err); err == nil {
				problems.Add(s.reachable(ctx, m))
			}
		}
	}
	if in.Name != nil {
		name, err := checkName("name", "The name of a machine", *in.Name)
		problems.Add(err)
		e.name = &name
	}
	if in.Tags != nil {
		tags, err := cleanTags(*in.Tags)
		problems.Add(err)
		e.tags = &tags
	}
	if in.Notes != nil {
		problems.Add(checkNotes(*in.Notes))
	}
	problems.Add(e.details(in.Importance, in.Internet, in.Owner))
	if in.User != nil {
		user := strings.TrimSpace(*in.User)
		if e.user = &user; user == "" {
			problems.Addf("user", "Name the account.")
		} else {
			problems.Add(checkAccount(user))
		}
	}
	if in.Port != nil {
		if e.port = in.Port; *in.Port < 1 || *in.Port > 65535 {
			problems.Addf("port", "The port is a number from 1 to 65535.")
		}
	}
	if err := problems.Err(); err != nil {
		return Machine{}, err
	}
	var out Machine
	err := s.Store.Update(ctx, func(tx Tx) error {
		if _, err := s.change(ctx, tx, p, id, e, false, s.now()); err != nil {
			return err
		}
		var err error
		out, err = tx.Machine(ctx, id)
		return err
	})
	if err != nil {
		return Machine{}, err
	}
	return out, nil
}

// details copies and checks what people know about a machine, so that the
// input of the caller stays as it is.
func (e *edit) details(importance *Importance, internet *Reach, owner *string) error {
	if importance != nil {
		v := *importance
		e.importance = &v
	}
	if internet != nil {
		v := *internet
		e.internet = &v
	}
	if owner != nil {
		v := *owner
		e.owner = &v
	}
	return CheckMachineDetails(e.importance, e.internet, e.owner)
}

// selected returns the ids of a selection.
func (s *MachineService) selected(ctx context.Context, sel MachineSelection) ([]string, error) {
	if err := sel.Check(); err != nil {
		return nil, err
	}
	for _, id := range sel.IDs {
		if err := checkID(id, "machine"); err != nil {
			return nil, err
		}
	}
	var machines []Machine
	if err := s.Store.View(ctx, func(r Reader) (err error) { machines, err = r.SelectedMachines(ctx, sel); return err }); err != nil {
		return nil, err
	}
	if len(machines) == 0 {
		if len(sel.IDs) > 0 {
			return nil, NotFoundf("This machine does not exist, or no longer.")
		}
		return nil, Invalidf("ids", "No machine matches the filter.")
	}
	ids := make([]string, len(machines))
	for i, m := range machines {
		ids[i] = m.ID
	}
	return ids, nil
}

// each runs f for every machine, size of them in one transaction. It returns
// for how many of them f was true. A machine that was deleted meanwhile is
// left out.
func (s *MachineService) each(ctx context.Context, ids []string, size int, f func(tx Tx, id string) (bool, error)) (int, error) {
	done := 0
	for part := range slices.Chunk(ids, size) {
		n := 0
		err := s.Store.Update(ctx, func(tx Tx) error {
			n = 0
			for _, id := range part {
				ok, err := f(tx, id)
				if err != nil && !errors.Is(err, ErrNotFound) {
					return err
				}
				if ok {
					n++
				}
			}
			return nil
		})
		if err != nil {
			return done, err
		}
		done += n
	}
	return done, nil
}

func (s *MachineService) ChangeMany(ctx context.Context, p Principal, sel MachineSelection, change MachineBulkChange) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	if change.Empty() {
		return 0, Invalidf("", "Nothing was chosen to change.")
	}
	e := edit{credential: change.CredentialID, enabled: change.Enabled}
	var problems Problems
	var err error
	e.addTags, err = cleanTags(change.AddTags)
	problems.Add(err)
	e.removeTags, err = cleanTags(change.RemoveTags)
	problems.Add(err)
	problems.Add(e.details(change.Importance, change.Internet, change.Owner))
	if err := problems.Err(); err != nil {
		return 0, err
	}
	ids, err := s.selected(ctx, sel)
	if err != nil {
		return 0, err
	}
	now := s.now()
	return s.each(ctx, ids, machinePart, func(tx Tx, id string) (bool, error) { return s.change(ctx, tx, p, id, e, true, now) })
}

func (s *MachineService) Delete(ctx context.Context, p Principal, sel MachineSelection, reason string) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	reason, err := checkReason(reason)
	if err != nil {
		return 0, err
	}
	ids, err := s.selected(ctx, sel)
	if err != nil {
		return 0, err
	}
	now := s.now()
	// One machine can have thousands of findings to end, so each has its own
	// transaction.
	return s.each(ctx, ids, 1, func(tx Tx, id string) (bool, error) {
		m, err := live(ctx, tx, id)
		if err != nil {
			return false, err
		}
		if err := tx.RemoveMachine(ctx, id, p.Actor(), now); err != nil {
			return false, err
		}
		e := p.Entry(now, ActionMachineDelete, machineObject(m))
		e.Details = map[string]string{"target": m.Target}
		if reason != "" {
			e.Details["reason"] = reason
		}
		return true, tx.AddAudit(ctx, e)
	})
}

// Health counts the machines of the inventory.
func (s *MachineService) Health(ctx context.Context, p Principal) (MachineHealth, error) {
	if err := p.Require(RoleViewer); err != nil {
		return MachineHealth{}, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) (MachineHealth, error) { return r.MachineHealth(ctx) })
}

// Preview counts a selection of machines.
func (s *MachineService) Preview(ctx context.Context, p Principal, sel MachineSelection) (MachinePreview, error) {
	if err := p.Require(RoleViewer); err != nil {
		return MachinePreview{}, err
	}
	if err := sel.Check(); err != nil {
		return MachinePreview{}, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) (MachinePreview, error) {
		list, err := r.SelectedMachines(ctx, sel)
		out := MachinePreview{Machines: len(list), Examples: list[:min(len(list), MaxPreviewRows)]}
		if err != nil || len(list) == 0 {
			out.Examples = []Machine{}
			return out, err
		}
		ids := make([]string, len(list))
		for i, m := range list {
			ids[i] = m.ID
			if m.Enabled {
				out.Enabled++
			}
			if m.Kind == AccessSSH {
				out.SSH++
			}
		}
		// The filter names machines one by one, and a query has a limit.
		for part := range slices.Chunk(ids, MaxSelection) {
			n, err := r.TotalFindings(ctx, FindingFilter{Machines: part, States: []FindingState{FindingOpen}}, MaxTotal)
			if err != nil {
				return out, err
			}
			out.OpenFindings.N += n.N
			out.OpenFindings.More = out.OpenFindings.More || n.More
		}
		return out, nil
	})
}

func (s *MachineService) CheckAccess(ctx context.Context, p Principal, id string) (AccessResult, error) {
	if err := p.Require(RoleOperator); err != nil {
		return AccessResult{}, err
	}
	m, err := s.Get(ctx, p, id)
	if err != nil {
		return AccessResult{}, err
	}
	switch m.NextStep() {
	case StepCredential:
		return AccessResult{}, Conflictf("%s has no SSH key yet. Choose one first.", m.Name)
	case StepHostKey:
		return AccessResult{}, Conflictf("The host key of %s is not approved. Nobody logs in before somebody has compared it.", m.Name)
	}
	result, err := s.Engine.CheckAccess(ctx, m)
	if err != nil {
		return AccessResult{}, err
	}
	if result.CheckedAt.IsZero() {
		result.CheckedAt = s.now()
	}
	err = s.Store.Update(ctx, func(tx Tx) error {
		// The check took a while, and the state may be another one now.
		m, err := live(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, _, err := RecordAccess(ctx, tx, m, result); err != nil {
			return err
		}
		e := p.Entry(s.now(), ActionMachineCheck, machineObject(m))
		if result.Error != "" {
			e.Outcome = OutcomeFailed
			e.Details = map[string]string{"error": Visible(result.Error, 300)}
		}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return AccessResult{}, err
	}
	return result, nil
}

func (s *MachineService) AccessResult(ctx context.Context, p Principal, id string) (AccessResult, error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return AccessResult{}, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) (AccessResult, error) { return r.AccessResult(ctx, id) })
}

func (s *MachineService) Services(ctx context.Context, p Principal, id string) (MachineServices, error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return MachineServices{}, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) (MachineServices, error) { return servicesOf(ctx, r, id) })
}

func (s *MachineService) WithoutData(ctx context.Context, p Principal) (PackageGaps, error) {
	if err := p.Require(RoleViewer); err != nil {
		return PackageGaps{}, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) (PackageGaps, error) { return r.PackagesWithoutData(ctx) })
}

func servicesOf(ctx context.Context, r Reader, id string) (MachineServices, error) {
	seen, err := r.ServicesOf(ctx, id)
	if err != nil || !seen.Measured {
		return seen, err
	}
	cells, err := r.GroupNumbers(ctx, FindingFilter{Machines: []string{id}, States: []FindingState{FindingOpen}}, ByFix)
	return seen.WithFindings(cells), err
}

func (s *MachineService) Access(ctx context.Context, p Principal) (AccessOverview, error) {
	if err := p.Require(RoleViewer); err != nil {
		return AccessOverview{}, err
	}
	o, err := query(ctx, s.Store, func(ctx context.Context, r Reader) (AccessOverview, error) { return r.AccessOverview(ctx) })
	if err != nil || s.Content == nil {
		return o, err
	}
	for _, groups := range [][]AccessGroup{o.Groups, o.Unreadable} {
		for i := range groups {
			if fact := groups[i].Fact; fact != "" {
				groups[i].Detections = s.Content.Asking(fact)
			}
		}
	}
	return o, nil
}

func (s *MachineService) CheckAccessMany(ctx context.Context, p Principal, sel MachineSelection) (Scan, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Scan{}, err
	}
	ids, err := s.selected(ctx, sel)
	if err != nil {
		return Scan{}, err
	}
	var scan Scan
	if err := s.Store.Update(ctx, func(tx Tx) (err error) {
		scan, err = QueueScan(ctx, tx, p, s.now(), NewScan{Kind: KindAccess, MachineIDs: ids})
		return err
	}); err != nil {
		return Scan{}, err
	}
	s.Engine.Wake()
	return scan, nil
}

func (s *MachineService) AcknowledgeAccess(ctx context.Context, p Principal, sel MachineSelection) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	ids, err := s.selected(ctx, sel)
	if err != nil {
		return 0, err
	}
	now := s.now()
	return s.each(ctx, ids, machinePart, func(tx Tx, id string) (bool, error) {
		m, err := live(ctx, tx, id)
		if err != nil || len(m.Access.Lost) == 0 {
			return false, err
		}
		if err := tx.AcknowledgeAccess(ctx, id, now); err != nil {
			return false, err
		}
		e := p.Entry(now, ActionMachineAcknowledge, machineObject(m))
		e.Details = map[string]string{"facts": Visible(strings.Join(m.Access.Lost, ", "), 500)}
		return true, tx.AddAudit(ctx, e)
	})
}
