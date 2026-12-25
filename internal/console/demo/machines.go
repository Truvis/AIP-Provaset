package demo

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

type machines struct {
	core.UnimplementedMachines
	services
}

func (w *World) machine(id string) (*machine, error) {
	if m := w.machineAt[id]; m != nil && !m.Removed() {
		return m, nil
	}
	return nil, core.NotFoundf("There is no such machine, or no longer.")
}

func (w *World) matchMachine(m *machine, q core.MachineFilter) bool {
	return !m.Removed() && !q.Removed &&
		(q.Query == "" || contains(m.Name, q.Query) || contains(m.Target, q.Query)) && (q.Kind == "" || q.Kind == m.Kind) && (q.Tag == "" || hasTag(m, q.Tag)) &&
		(q.CredentialID == "" || q.CredentialID == m.CredentialID) && (q.HostKey == "" || q.HostKey == m.HostKey) && (q.Enabled == nil || *q.Enabled == m.Enabled) &&
		(q.Importance == "" || q.Importance == m.Importance) && (q.Internet == "" || q.Internet == m.Internet) && (q.Owner == "" || strings.EqualFold(q.Owner, m.Owner)) &&
		(q.Access == "" || q.Access == m.Access.Level) && (q.ErrorKind == "" || q.ErrorKind == m.Access.ErrorKind) && (q.LostFact == "" || slices.Contains(m.Access.Lost, q.LostFact)) &&
		(!q.ReadLess || len(m.Access.Lost) > 0) &&
		(q.Problem == "" || q.Problem == core.ProblemNeverScanned && m.LastGoodScanAt.IsZero() || q.Problem == core.ProblemLastFailed && m.LastError != "")
}

func (s machines) List(ctx context.Context, p core.Principal, f core.MachineFilter, sort core.MachineSort, order core.Order, pg core.Page) (core.List[core.Machine], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Machine]{}, err
	}
	out := []core.Machine{}
	for _, m := range w.machines {
		if w.matchMachine(m, f) {
			out = append(out, m.Machine)
		}
	}
	slices.SortStableFunc(out, func(a, b core.Machine) int {
		d := fold(a.Name, b.Name)
		switch sort {
		case core.SortMachineLastScan:
			d = cmp.Or(a.LastScanAt.Compare(b.LastScanAt), d)
		case core.SortMachineCreated:
			d = cmp.Or(a.CreatedAt.Compare(b.CreatedAt), d)
		}
		if order == core.Descending {
			return -d
		}
		return d
	})
	return page("m"+string(sort), out, pg)
}

func (s machines) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.Machine{}, err
	}
	return m.Machine, nil
}

func (s machines) Tags(ctx context.Context, p core.Principal) ([]core.TagCount, error) {
	w, done := s.open(ctx)
	defer done()
	return w.tags(), p.Require(core.RoleViewer)
}

// target makes the canonical target of a new machine, or says what is wrong.
func (w *World) target(in *core.NewMachine) (string, error) {
	var p core.Problems
	if in.Name = strings.TrimSpace(in.Name); len([]rune(in.Name)) > core.MaxMachineName {
		p.Addf("name", "A name has at most %d characters.", core.MaxMachineName)
	}
	target := ""
	switch in.Kind {
	case core.AccessSSH, "":
		in.Kind = core.AccessSSH
		host := strings.TrimSpace(in.Address)
		if host == "" || strings.ContainsAny(host, " /@:") {
			p.Addf("address", "Give a name or an address, without a port and without a path.")
		}
		if in.Port == 0 {
			in.Port = 22
		}
		if in.Port < 1 || in.Port > 65535 {
			p.Addf("port", "A port is a number from 1 to 65535.")
		}
		target = "ssh://" + cmp.Or(in.User, core.DefaultSSHUser) + "@" + host + ":" + strconv.Itoa(in.Port)
		in.Name = cmp.Or(in.Name, host)
	case core.AccessWeb:
		u, err := url.Parse(in.URL)
		if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			p.Addf("url", "Give an address that starts with https:// or http://.")
		} else {
			target = u.Scheme + "://" + u.Host
			in.Name = cmp.Or(in.Name, u.Host)
		}
	default:
		p.Addf("mount", "The configuration names no mounted directory.")
	}
	p.Add(core.CheckMachineDetails(&in.Importance, &in.Internet, &in.Owner))
	if err := p.Err(); err != nil {
		return "", err
	}
	for _, m := range w.machines {
		if m.Target == target && !m.Removed() {
			field := "address"
			if in.Kind == core.AccessWeb {
				field = "url"
			}
			return "", core.Invalidf(field, "%s is in the list already, with this address.", m.Name)
		}
	}
	return target, nil
}

func (w *World) create(p core.Principal, in core.NewMachine) (*machine, error) {
	target, err := w.target(&in)
	if err != nil {
		return nil, err
	}
	m := &machine{address: in.Address}
	m.Machine = core.Machine{ID: core.NewID(), Name: in.Name, Kind: in.Kind, Target: target, CredentialID: in.CredentialID, Tags: append([]string{}, in.Tags...), Enabled: true, Notes: in.Notes,
		Importance: in.Importance, Internet: in.Internet, Owner: in.Owner, HostKey: core.HostKeyNone, CreatedBy: p.Actor(), CreatedAt: w.now()}
	if i := slices.IndexFunc(w.credentials, func(c core.Credential) bool { return c.ID == in.CredentialID }); i >= 0 {
		m.CredentialName = w.credentials[i].Name
	}
	w.machines = append(w.machines, m)
	slices.SortStableFunc(w.machines, func(a, b *machine) int { return fold(a.Name, b.Name) })
	w.machineAt[m.ID] = m
	return m, nil
}

func (s machines) Create(ctx context.Context, p core.Principal, in core.NewMachine) (core.Machine, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Machine{}, err
	}
	m, err := w.create(p, in)
	if err != nil {
		return core.Machine{}, err
	}
	w.record(p, "machine.create", "machine", m.ID, m.Name, nil)
	return m.Machine, nil
}

func (s machines) Update(ctx context.Context, p core.Principal, id string, in core.MachineChange) (core.Machine, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err, core.CheckMachineDetails(in.Importance, in.Internet, in.Owner)); err != nil {
		return core.Machine{}, err
	}
	if in.Name != nil {
		if n := len([]rune(strings.TrimSpace(*in.Name))); n == 0 || n > core.MaxMachineName {
			return core.Machine{}, core.Invalidf("name", "A name has 1 to %d characters.", core.MaxMachineName)
		}
		m.Name = strings.TrimSpace(*in.Name)
	}
	if in.Tags != nil {
		m.Tags = append([]string{}, *in.Tags...)
	}
	if in.Notes != nil {
		m.Notes = *in.Notes
	}
	w.changeMachine(m, core.MachineBulkChange{CredentialID: in.CredentialID, Enabled: in.Enabled, Importance: in.Importance, Internet: in.Internet, Owner: in.Owner})
	w.record(p, "machine.change", "machine", m.ID, m.Name, nil)
	return m.Machine, nil
}

func (w *World) changeMachine(m *machine, c core.MachineBulkChange) {
	for _, t := range c.AddTags {
		if !hasTag(m, t) {
			m.Tags = append(m.Tags, t)
		}
	}
	m.Tags = slices.DeleteFunc(m.Tags, func(t string) bool { return slices.Contains(c.RemoveTags, t) })
	if c.CredentialID != nil {
		m.CredentialID = *c.CredentialID
		if i := slices.IndexFunc(w.credentials, func(x core.Credential) bool { return x.ID == *c.CredentialID }); i >= 0 {
			m.CredentialName = w.credentials[i].Name
		}
	}
	if c.Enabled != nil && *c.Enabled != m.Enabled {
		m.Enabled, m.DisabledAt = *c.Enabled, time.Time{}
		if !m.Enabled {
			m.DisabledAt = w.now()
		}
	}
	m.Importance = deref(c.Importance, m.Importance)
	m.Internet = deref(c.Internet, m.Internet)
	m.Owner = deref(c.Owner, m.Owner)
}

func deref[T any](p *T, otherwise T) T {
	if p == nil {
		return otherwise
	}
	return *p
}

func (s machines) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	m.RemovedAt = w.now()
	for _, f := range w.findings {
		if f.machine == m {
			f.State = core.FindingRemoved
		}
	}
	w.machines = slices.DeleteFunc(w.machines, func(x *machine) bool { return x == m })
	w.record(p, "machine.delete", "machine", m.ID, m.Name, nil)
	return nil
}

// selection returns the machines that a selection names.
func (w *World) selection(sel core.MachineSelection) ([]*machine, error) {
	if err := sel.Check(); err != nil {
		return nil, err
	}
	var out []*machine
	for _, m := range w.machines {
		if sel.Filter != nil && w.matchMachine(m, *sel.Filter) || slices.Contains(sel.IDs, m.ID) {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s machines) ChangeMany(ctx context.Context, p core.Principal, sel core.MachineSelection, change core.MachineBulkChange) (int, error) {
	w, done := s.open(ctx)
	defer done()
	ms, err := w.selection(sel)
	if err = cmp.Or(p.Require(core.RoleOperator), err, core.CheckMachineDetails(change.Importance, change.Internet, change.Owner)); err != nil {
		return 0, err
	}
	if change.Empty() {
		return 0, core.Invalidf("", "Nothing was chosen to change.")
	}
	for _, m := range ms {
		w.changeMachine(m, change)
	}
	w.record(p, "machine.change", "machine", "", itoa(len(ms))+" machines", nil)
	return len(ms), nil
}

func (s machines) PreviewImport(ctx context.Context, p core.Principal, file io.Reader) (core.ImportPreview, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ImportPreview{}, err
	}
	return w.preview(file)
}

func (w *World) preview(file io.Reader) (core.ImportPreview, error) {
	r := csv.NewReader(file)
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil || len(rows) == 0 || len(rows[0]) < 2 || rows[0][0] != "name" || rows[0][1] != "address" {
		return core.ImportPreview{}, core.Invalidf("file", "The first line has to name the columns: name,address,port,user,credential,tags,owner.")
	}
	var out core.ImportPreview
	seen := map[string]int{}
	for i, row := range rows[1:] {
		cell := func(name string) string {
			if k := slices.Index(rows[0], name); k >= 0 && k < len(row) {
				return strings.TrimSpace(row[k])
			}
			return ""
		}
		l := core.ImportLine{Line: i + 2, Input: core.NewMachine{Kind: core.AccessSSH, Name: cell("name"), Address: cell("address"), User: cell("user"), Tags: strings.Fields(strings.ReplaceAll(cell("tags"), ";", " ")), Owner: cell("owner")}}
		port := cell("port")
		if port != "" {
			if l.Input.Port, err = strconv.Atoi(port); err != nil {
				l.Problem = "The port is no number."
			}
		}
		if c := cell("credential"); c != "" {
			if k := slices.IndexFunc(w.credentials, func(x core.Credential) bool { return x.Name == c }); k >= 0 {
				l.Input.CredentialID = w.credentials[k].ID
			} else {
				l.Problem = cmp.Or(l.Problem, fmt.Sprintf("There is no SSH key with the name %q.", core.Visible(c, 40)))
			}
		}
		target, err := w.target(&l.Input)
		if err != nil {
			l.Problem = cmp.Or(l.Problem, core.AsError(err).Message)
		}
		if l.Target = target; target != "" {
			if at := seen[target]; at > 0 {
				l.Problem = cmp.Or(l.Problem, fmt.Sprintf("Line %d has the same address.", at))
			}
			seen[target] = l.Line
		}
		if l.Problem == "" {
			out.Good++
		} else {
			out.Bad++
		}
		out.Lines = append(out.Lines, l)
	}
	return out, nil
}

func (s machines) Import(ctx context.Context, p core.Principal, file io.Reader) (int, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return 0, err
	}
	pre, err := w.preview(file)
	if err != nil {
		return 0, err
	}
	if pre.Bad > 0 {
		return 0, core.Invalidf("file", "%d lines have a problem. Nothing was added.", pre.Bad)
	}
	for _, l := range pre.Lines {
		if _, err := w.create(p, l.Input); err != nil {
			return 0, err
		}
	}
	w.record(p, "machine.import", "machine", "", itoa(pre.Good)+" machines", nil)
	return pre.Good, nil
}

// access is the result of an access check.
func (w *World) access(m *machine) core.AccessResult {
	r := core.AccessResult{CheckedAt: m.AccessCheckedAt, Error: m.raw, Unknown: m.unknown, Affected: []string{}, ContentVersion: 42}
	if r.Unknown == nil {
		r.Unknown = []model.UnknownFact{}
	}
	if r.Error != "" {
		return r
	}
	distro, release := platform(m.OS)
	r.FactsSummary = &model.FactsSummary{OS: &model.OSFact{ID: distro, VersionID: release, PrettyName: m.OS}, Packages: 412 + len(m.packages), Facts: m.Access.Facts, Unknown: len(m.unknown), CollectedAt: m.AccessCheckedAt}
	for _, u := range m.unknown {
		switch {
		case u.Path == "sshd":
			r.Affected = append(r.Affected, "CVE-2024-6387")
		case strings.Contains(u.Path, "cups"):
			r.Affected = append(r.Affected, "CVE-2024-47176")
		}
	}
	return r
}

func (s machines) CheckAccess(ctx context.Context, p core.Principal, id string) (core.AccessResult, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.AccessResult{}, err
	}
	switch {
	case m.Kind == core.AccessSSH && m.CredentialID == "":
		return core.AccessResult{}, core.Conflictf("Choose an SSH key for this machine first.")
	case m.Kind == core.AccessSSH && m.HostKey != core.HostKeyApproved:
		return core.AccessResult{}, core.Conflictf("The host key of this machine is not approved. Provaset does not log in before that.")
	}
	m.AccessCheckedAt = w.now()
	if m.LastError == "" && m.Access.Level == core.AccessUnknown {
		m.Access = core.AccessState{Level: core.AccessFull, Facts: []string{"os", "pkg", "unit", "proc", "sshd", "kv", "listeners"}, Since: w.now()}
		m.OS = cmp.Or(m.OS, "Debian 12")
	}
	return w.access(m), nil
}

func (s machines) AccessResult(ctx context.Context, p core.Principal, id string) (core.AccessResult, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.AccessResult{}, err
	}
	if m.AccessCheckedAt.IsZero() {
		return core.AccessResult{}, core.NotFoundf("The access to this machine was not checked yet.")
	}
	return w.access(m), nil
}

func (w *World) accessOverview() core.AccessOverview {
	var out core.AccessOverview
	add := func(kind core.ErrorKind, fact string, since time.Time) {
		i := slices.IndexFunc(out.Groups, func(g core.AccessGroup) bool { return g.ErrorKind == kind && g.Fact == fact })
		if i < 0 {
			i = len(out.Groups)
			out.Groups = append(out.Groups, core.AccessGroup{ErrorKind: kind, Fact: fact})
		}
		g := &out.Groups[i]
		if g.Machines++; since.After(g.Since) {
			g.Since = since
		}
	}
	for _, m := range w.machines {
		if !m.Enabled {
			continue
		}
		switch m.Access.Level {
		case core.AccessFull:
			out.Full++
		case core.AccessReduced:
			out.Reduced++
		case core.AccessNone:
			out.None++
			add(m.Access.ErrorKind, "", m.Access.Since)
			continue
		default:
			out.Never++
		}
		out.ReadLess += btoi(len(m.Access.Lost) > 0)
		for _, f := range m.Access.Lost {
			add("", f, m.Access.Since)
		}
	}
	return out
}

func (s machines) Access(ctx context.Context, p core.Principal) (core.AccessOverview, error) {
	w, done := s.open(ctx)
	defer done()
	return w.accessOverview(), p.Require(core.RoleViewer)
}

func (s machines) CheckAccessMany(ctx context.Context, p core.Principal, sel core.MachineSelection) (core.Scan, error) {
	w, done := s.open(ctx)
	defer done()
	ms, err := w.selection(sel)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Scan{}, err
	}
	if len(ms) == 0 {
		return core.Scan{}, core.Conflictf("No machine is left to check.")
	}
	return w.startScan(p, core.KindAccess, core.TriggerManual, "", false, ms), nil
}

func (s machines) AcknowledgeAccess(ctx context.Context, p core.Principal, sel core.MachineSelection) (int, error) {
	w, done := s.open(ctx)
	defer done()
	ms, err := w.selection(sel)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return 0, err
	}
	n := 0
	for _, m := range ms {
		if len(m.Access.Lost) > 0 {
			m.Access.Lost, m.Access.Since = nil, w.now()
			n++
		}
	}
	w.record(p, "machine.acknowledge_access", "machine", "", itoa(n)+" machines", nil)
	return n, nil
}

// ---------- host keys ----------

type hostKeys struct {
	core.UnimplementedHostKeys
	services
}

// publicKey is a key in the right format that belongs to no private key. The
// fingerprints are those of the design.
func publicKey(seed string) (blob []byte, fingerprint string) {
	raw := digest(seed)
	field := func(b []byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
	}
	blob = append(field([]byte("ssh-ed25519")), field(raw[:])...)
	sum := digest(string(blob))
	return blob, "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
}

func (w *World) hostKey(m *machine, n int, state core.HostKeyState, seen time.Time) core.HostKey {
	blob, fingerprint := publicKey(fmt.Sprintf("host/%s/%d", m.Name, n))
	k := core.HostKey{ID: ID("host key", m.Name+"/"+itoa(n)), Machine: m.Ref(), Type: "ssh-ed25519", Key: blob, Fingerprint: fingerprint, State: state, FirstSeenAt: seen, LastSeenAt: seen}
	if state == core.HostKeyTrusted {
		k.DecidedBy, k.DecidedAt = m.CreatedBy, m.CreatedAt.Add(5*time.Minute)
	}
	return k
}

// addWaitingKeys makes the host keys of machines whose key waits, and the
// trusted ones of all others.
func (w *World) addWaitingKeys() {
	for _, m := range w.machines {
		if m.Kind != core.AccessSSH {
			continue
		}
		switch m.HostKey {
		case core.HostKeyApproved:
			w.hostKeys = append(w.hostKeys, w.hostKey(m, 0, core.HostKeyTrusted, m.CreatedAt))
		case core.HostKeyChanged:
			w.hostKeys = append(w.hostKeys, w.hostKey(m, 0, core.HostKeyTrusted, m.CreatedAt), w.hostKey(m, 1, core.HostKeyPending, m.waiting))
		case core.HostKeyWaiting:
			w.hostKeys = append(w.hostKeys, w.hostKey(m, 0, core.HostKeyPending, m.waiting))
		}
	}
}

func (s hostKeys) List(ctx context.Context, p core.Principal, machineID string) ([]core.HostKey, error) {
	w, done := s.open(ctx)
	defer done()
	out := []core.HostKey{}
	for _, k := range w.hostKeys {
		if k.Machine.ID == machineID {
			out = append(out, k)
		}
	}
	return out, p.Require(core.RoleViewer)
}

func (s hostKeys) Waiting(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.HostKey], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.HostKey]{}, err
	}
	var out []core.HostKey
	for _, k := range w.hostKeys {
		if k.State == core.HostKeyPending {
			out = append(out, k)
		}
	}
	return page("keys", out, pg)
}

func (s hostKeys) Fetch(ctx context.Context, p core.Principal, machineID string) (core.HostKey, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(machineID)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.HostKey{}, err
	}
	for _, k := range w.hostKeys {
		if k.Machine.ID == machineID && k.State == core.HostKeyPending {
			return k, nil
		}
	}
	if m.HostKey == core.HostKeyApproved {
		return core.HostKey{}, core.Conflictf("The machine still shows the host key that is approved.")
	}
	if strings.Contains(m.Target, "unreachable") {
		return core.HostKey{}, &core.Error{Code: core.CodeUnavailable, Message: "Nothing answers at this address."}
	}
	k := w.hostKey(m, 0, core.HostKeyPending, w.now())
	w.hostKeys = append(w.hostKeys, k)
	m.HostKey, m.waiting = core.HostKeyWaiting, w.now()
	return k, nil
}

func (w *World) waitingKey(id string) (*core.HostKey, *machine, error) {
	i, err := find(w.hostKeys, "host key", func(k core.HostKey) bool { return k.ID == id })
	if err != nil {
		return nil, nil, err
	}
	k := &w.hostKeys[i]
	if k.State != core.HostKeyPending {
		return nil, nil, core.Conflictf("Somebody has decided about this host key already.")
	}
	m, err := w.machine(k.Machine.ID)
	return k, m, err
}

func (w *World) decide(p core.Principal, k *core.HostKey, state core.HostKeyState, reason string) {
	k.State, k.DecidedBy, k.DecidedAt, k.Reason = state, p.Actor(), w.now(), reason
}

func (s hostKeys) ApproveFirst(ctx context.Context, p core.Principal, keyID, fingerprint string) error {
	w, done := s.open(ctx)
	defer done()
	k, m, err := w.waitingKey(keyID)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	switch {
	case m.HostKey == core.HostKeyChanged:
		return core.Conflictf("This machine has an approved key already. An admin decides about the changed one.")
	case k.Fingerprint != fingerprint:
		return core.Conflictf("The machine shows another key by now. Look at it again.")
	}
	w.decide(p, k, core.HostKeyTrusted, "")
	m.HostKey, m.waiting = core.HostKeyApproved, time.Time{}
	w.record(p, "host_key.approve", "machine", m.ID, m.Name, nil)
	return nil
}

func (s hostKeys) ApproveChanged(ctx context.Context, p core.Principal, keyID string, in core.ChangedKey) (string, error) {
	w, done := s.open(ctx)
	defer done()
	k, m, err := w.waitingKey(keyID)
	if err = cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now()), err); err != nil {
		return "", err
	}
	var problems core.Problems
	if in.History != core.HistoryKeep && in.History != core.HistoryNew {
		problems.Addf("history", "Choose whether the history goes on.")
	}
	if (k.Compared == nil || !k.Compared.Match) && strings.TrimSpace(in.Reason) == "" {
		problems.Addf("reason", "Nobody has compared this key. Say why you trust it.")
	}
	if err := problems.Err(); err != nil {
		return "", err
	}
	if k.Fingerprint != in.Fingerprint {
		return "", core.Conflictf("The machine shows another key by now. Look at it again.")
	}
	for i := range w.hostKeys {
		if x := &w.hostKeys[i]; x.Machine.ID == m.ID && x.State == core.HostKeyTrusted {
			w.decide(p, x, core.HostKeyRejected, "replaced")
		}
	}
	w.decide(p, k, core.HostKeyTrusted, in.Reason)
	m.HostKey, m.waiting, m.LastError, m.raw = core.HostKeyApproved, time.Time{}, "", ""
	m.Access.Level, m.Access.ErrorKind = core.AccessFull, ""
	w.record(p, "host_key.approve_changed", "machine", m.ID, m.Name, map[string]string{"history": string(in.History)})
	if in.History == core.HistoryKeep {
		return m.ID, nil
	}
	next := *m
	next.ID, next.CreatedAt, next.CreatedBy, next.LastGoodScanAt, next.LastScanAt = core.NewID(), w.now(), p.Actor(), time.Time{}, time.Time{}
	m.RemovedAt = w.now()
	for _, f := range w.findings {
		if f.machine == m {
			f.State = core.FindingRemoved
		}
	}
	k.Machine = next.Ref()
	w.machines[slices.Index(w.machines, m)] = &next
	w.machineAt[next.ID] = &next
	return next.ID, nil
}

func (s hostKeys) Compare(ctx context.Context, p core.Principal, keyID, text string) ([]core.HostKey, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	var printed []string
	for _, word := range strings.Fields(text) {
		if strings.HasPrefix(word, "SHA256:") {
			printed = append(printed, word)
		}
	}
	if len(printed) == 0 {
		return nil, core.Invalidf("text", "There is no fingerprint in this text. One begins with SHA256: and is 50 characters long.")
	}
	out := []core.HostKey{}
	for i := range w.hostKeys {
		k := &w.hostKeys[i]
		if k.State != core.HostKeyPending || keyID != "" && k.ID != keyID {
			continue
		}
		match := slices.Contains(printed, k.Fingerprint)
		if match || keyID != "" || strings.Contains(text, k.Machine.Name) {
			k.Compared = &core.KeyComparison{Match: match, By: p.Actor(), At: w.now()}
			out = append(out, *k)
		}
	}
	w.record(p, "host_key.compare", "host_key", keyID, "", map[string]string{"compared": itoa(len(out))})
	return out, nil
}

func (s hostKeys) Reject(ctx context.Context, p core.Principal, keyID string) error {
	w, done := s.open(ctx)
	defer done()
	k, m, err := w.waitingKey(keyID)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	w.decide(p, k, core.HostKeyRejected, "")
	if m.HostKey == core.HostKeyWaiting {
		m.HostKey = core.HostKeyRefused
	}
	w.record(p, "host_key.reject", "machine", m.ID, m.Name, nil)
	return nil
}

// ---------- SSH keys ----------

type credentials struct {
	core.UnimplementedCredentials
	services
}

func (w *World) addKeys() {
	for _, k := range []struct {
		name, by  string
		made      time.Time
		last      time.Time
		generated bool
	}{
		{"fleet", "m.okafor", at(2026, 3, 2, 9, 10), lastNight, true}, {"office", "m.okafor", at(2026, 6, 11, 13, 4), lastNight, true}, {"database", "t.brandt", at(2026, 3, 9, 8, 31), lastNight, false},
		{"payments", "m.okafor", at(2026, 4, 20, 10, 2), lastNight, true}, {"fleet-2025", "m.okafor", at(2025, 1, 14, 15, 40), at(2026, 3, 4, 2, 9), false},
	} {
		blob, fingerprint := publicKey("cred/" + k.name)
		w.credentials = append(w.credentials, core.Credential{ID: ID("credential", k.name), Name: k.name, Kind: core.CredentialSSHKey, PublicKey: "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " provaset-" + k.name,
			Fingerprint: fingerprint, Generated: k.generated, HasPassphrase: k.name == "database", CreatedBy: w.person(k.by), CreatedAt: k.made, LastUsedAt: k.last})
	}
	if w.opts.Size == Empty || w.opts.Size == Small {
		w.credentials = w.credentials[:1]
		w.credentials[0].LastUsedAt = time.Time{}
	}
}

func (w *World) counted(c core.Credential) core.Credential {
	c.Machines = 0
	for _, m := range w.machines {
		c.Machines += btoi(m.CredentialID == c.ID)
	}
	return c
}

func (s credentials) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Credential], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.Credential]{}, err
	}
	var out []core.Credential
	for _, c := range w.credentials {
		out = append(out, w.counted(c))
	}
	return page("credentials", out, pg)
}

func (s credentials) Get(ctx context.Context, p core.Principal, id string) (core.Credential, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.credentials, "SSH key", func(c core.Credential) bool { return c.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Credential{}, err
	}
	return w.counted(w.credentials[i]), nil
}

func (w *World) addKey(p core.Principal, name string, generated, passphrase bool) (core.Credential, error) {
	if err := cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now())); err != nil {
		return core.Credential{}, err
	}
	name = strings.TrimSpace(name)
	switch {
	case name == "" || len([]rune(name)) > core.MaxMachineName:
		return core.Credential{}, core.Invalidf("name", "A key needs a name with at most %d characters.", core.MaxMachineName)
	case slices.ContainsFunc(w.credentials, func(c core.Credential) bool { return fold(c.Name, name) == 0 }):
		return core.Credential{}, core.Invalidf("name", "Another key has the name %s.", name)
	}
	blob, fingerprint := publicKey("cred/" + name)
	c := core.Credential{ID: core.NewID(), Name: name, Kind: core.CredentialSSHKey, PublicKey: "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " provaset-" + name,
		Fingerprint: fingerprint, Generated: generated, HasPassphrase: passphrase, CreatedBy: p.Actor(), CreatedAt: w.now()}
	w.credentials = append(w.credentials, c)
	w.record(p, "credential.create", "credential", c.ID, c.Name, nil)
	return c, nil
}

func (s credentials) Generate(ctx context.Context, p core.Principal, name string) (core.Credential, error) {
	w, done := s.open(ctx)
	defer done()
	return w.addKey(p, name, true, false)
}

func (s credentials) Import(ctx context.Context, p core.Principal, in core.ImportedKey) (core.Credential, error) {
	w, done := s.open(ctx)
	defer done()
	defer clear(in.PrivateKey)
	defer clear(in.Passphrase)
	if err := cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now())); err != nil {
		return core.Credential{}, err
	}
	if !strings.Contains(string(in.PrivateKey), "PRIVATE KEY-----") {
		return core.Credential{}, core.Invalidf("key", "This is no private key in the format of OpenSSH or PEM. A public key is of no use here.")
	}
	return w.addKey(p, in.Name, false, len(in.Passphrase) > 0)
}

func (s credentials) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.credentials, "SSH key", func(c core.Credential) bool { return c.ID == id })
	if err = cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now()), err); err != nil {
		return err
	}
	var used []string
	for _, m := range w.machines {
		if m.CredentialID == id {
			used = append(used, m.Name)
		}
	}
	if n := len(used); n > 0 {
		text := strings.Join(used[:min(n, 5)], ", ")
		if n > 5 {
			text += fmt.Sprintf(" and %d more", n-5)
		}
		return core.Conflictf("%d machines use this key: %s. Give them another key first.", n, text)
	}
	w.record(p, "credential.delete", "credential", id, w.credentials[i].Name, nil)
	w.credentials = slices.Delete(w.credentials, i, i+1)
	return nil
}
