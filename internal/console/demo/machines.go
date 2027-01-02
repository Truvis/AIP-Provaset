package demo

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
		(q.Query == "" || contains(m.Name, q.Query) || contains(m.Target, q.Query) || contains(m.Notes, q.Query)) && (q.Kind == "" || q.Kind == m.Kind) && (q.Tag == "" || hasTag(m, q.Tag)) &&
		(q.CredentialID == "" || q.CredentialID == m.CredentialID) && (q.HostKey == "" || q.HostKey == m.HostKey) && (q.Enabled == nil || *q.Enabled == m.Enabled) &&
		(q.Importance == "" || q.Importance == m.Importance) && (q.Internet == "" || q.Internet == m.Internet) && (q.Owner == "" || strings.EqualFold(q.Owner, m.Owner)) &&
		(q.Access == "" || q.Access == m.Access.Level) && (q.ErrorKind == "" || q.ErrorKind == m.Access.ErrorKind) && (q.LostFact == "" || slices.Contains(m.Access.Lost, q.LostFact)) &&
		(!q.ReadLess || len(m.Access.Lost) > 0) &&
		(!q.WaitsForRestart || len(m.OldPrograms) > 0) &&
		q.Containers.Match(m.Containers) && (q.Versions == "" || q.Versions == m.VersionState) && (q.Unsupported == nil || *q.Unsupported == (m.EndOfSupport != "")) &&
		(q.Problem == "" || q.Problem == core.ProblemNeverScanned && m.LastGoodScanAt.IsZero() || q.Problem == core.ProblemLastFailed && m.LastError != "") &&
		(q.Trouble == "" || q.Trouble == core.TroubleOf(m.Machine)) && (q.Checked == nil || m.Enabled && *q.Checked == (core.TroubleOf(m.Machine) == core.TroubleNone)) &&
		(!q.NoOwner || m.Owner == "") && (!q.NoTag || len(m.Tags) == 0) && (!q.NoOS || m.OS == "") && (q.OS == "" || q.OS == m.OS) &&
		(!q.NoUnit || len(unitsOf(m)) == 0) && (q.Unit == "" || slices.ContainsFunc(unitsOf(m), func(u string) bool { return strings.EqualFold(u, q.Unit) })) &&
		(q.AddedWithin == 0 || m.CreatedAt.After(w.now().AddDate(0, 0, -q.AddedWithin))) && (q.Findings == "" || q.Findings == w.worst(m))
}

func (s machines) List(ctx context.Context, p core.Principal, f core.MachineFilter, sort core.MachineSort, order core.Order, pg core.Page) (core.List[core.Machine], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Machine]{}, err
	}
	out, err := w.sorted(f, sort, order)
	if err != nil {
		return core.List[core.Machine]{}, err
	}
	return page("m"+string(sort), out, pg)
}

func (s machines) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.Machine{}, err
	}
	out := m.Machine
	out.SupportEnds = map[string]string{"debian 10": "2024-06-30", "debian 11": "2026-08-31", "debian 12": "2028-06-30", "debian 13": "2030-06-30", "ubuntu 20.04": "2025-05-31", "ubuntu 22.04": "2027-04-30", "ubuntu 24.04": "2029-04-30", "rhel 7": "2024-06-30", "rhel 8": "2029-05-31", "rhel 9": "2032-05-31"}[major(out.OS)]
	return out, nil
}

func (s machines) Tags(ctx context.Context, p core.Principal) ([]core.TagCount, error) {
	w, done := s.open(ctx)
	defer done()
	return w.tags(), p.Require(core.RoleViewer)
}

func (s machines) Health(ctx context.Context, p core.Principal) (core.MachineHealth, error) {
	w, done := s.open(ctx)
	defer done()
	return w.health(), p.Require(core.RoleViewer)
}

func (s machines) Preview(ctx context.Context, p core.Principal, sel core.MachineSelection) (core.MachinePreview, error) {
	w, done := s.open(ctx)
	defer done()
	ms, err := w.selection(sel)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.MachinePreview{}, err
	}
	out := core.MachinePreview{Machines: len(ms), Examples: []core.Machine{}}
	open, _ := w.some(w.openOnes(), "", core.Ascending)
	for _, m := range ms {
		out.Enabled += btoi(m.Enabled)
		out.SSH += btoi(m.Kind == core.AccessSSH)
		if len(out.Examples) < core.MaxPreviewRows {
			out.Examples = append(out.Examples, m.Machine)
		}
		for _, f := range open {
			out.OpenFindings.N += btoi(f.Machine.ID == m.ID)
		}
	}
	return out, nil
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
		last := host[strings.LastIndexByte(host, '.')+1:]
		_, notIP := netip.ParseAddr(host)
		switch {
		case host == "":
			p.Addf("address", "Enter a name or an IP address.")
		case strings.Contains(host, ":"):
			p.Addf("address", "The port belongs into its own field.")
		case strings.ContainsAny(host, " /@") || notIP != nil && strings.Trim(last, "0123456789") == "":
			p.Addf("address", "This is no IP address and no name.")
		case notIP == nil && !netip.MustParseAddr(host).IsPrivate():
			p.Addf("address", "This console may not connect to %s. It may only reach 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and fc00::/7.", host)
		}
		if in.Port == 0 {
			in.Port = 22
		}
		if in.Port < 1 || in.Port > 65535 {
			p.Addf("port", "A port is a number from 1 to 65535.")
		}
		if in.User = cmp.Or(in.User, core.DefaultSSHUser); strings.ContainsAny(in.User, " '\"$;<>") {
			p.Addf("user", "An account name has 1 to 32 letters, digits and . _ - without spaces, and starts with a letter or _.")
		}
		scheme := "ssh://"
		if in.System == core.SystemWindows {
			scheme = "ssh+windows://"
		}
		target = scheme + in.User + "@" + host + ":" + strconv.Itoa(in.Port)
		in.Name = cmp.Or(in.Name, host)
	case core.AccessWeb:
		u, err := url.Parse(in.URL)
		if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			p.Addf("url", "A web address starts with https:// or http://.")
		} else {
			target = u.Scheme + "://" + u.Host
			in.Name = cmp.Or(in.Name, u.Host)
		}
	default:
		if !slices.Contains([]string{"build-image", "golden-debian-12"}, in.Mount) {
			p.Addf("mount", "The configuration has no mounted file system with this name. An admin can add one there.")
		}
		target = "rootfs:/mnt/" + in.Mount
		in.Name = cmp.Or(in.Name, in.Mount)
	}
	for _, t := range in.Tags {
		if len([]rune(t)) > core.MaxTagLength {
			p.Addf("tags", "A tag has at most %d characters.", core.MaxTagLength)
		}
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
			return "", core.Invalidf(field, "This address is in the list already, as %s.", m.Name)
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
	if in.User != nil || in.Port != nil {
		to := core.NewMachine{Kind: core.AccessSSH, Address: m.address, User: m.Account(), Port: 22}
		if i := strings.LastIndexByte(m.Target, ':'); i > 0 {
			if port, err := strconv.Atoi(m.Target[i+1:]); err == nil {
				to.Port = port
			}
		}
		if m.Windows() {
			to.System = core.SystemWindows
		}
		if in.User != nil {
			if to.User = strings.TrimSpace(*in.User); to.User == "" {
				return core.Machine{}, core.Invalidf("user", "Name the account.")
			}
		}
		if in.Port != nil {
			to.Port = *in.Port
		}
		if to.Port < 1 || to.Port > 65535 {
			return core.Machine{}, core.Invalidf("port", "The port is a number from 1 to 65535.")
		}
		old := m.Target
		m.Target = "" // it is no other machine
		target, err := w.target(&to)
		if m.Target = target; err != nil {
			m.Target = old
			return core.Machine{}, err
		}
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

func (s machines) Delete(ctx context.Context, p core.Principal, sel core.MachineSelection, reason string) (int, error) {
	w, done := s.open(ctx)
	defer done()
	ms, err := w.selection(sel)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return 0, err
	}
	if len(ms) == 0 {
		return 0, core.NotFoundf("There is no such machine, or no longer.")
	}
	for _, m := range ms {
		m.RemovedAt = w.now()
		for _, f := range w.findings {
			if f.machine == m {
				f.State = core.FindingRemoved
			}
		}
		w.machines = slices.DeleteFunc(w.machines, func(x *machine) bool { return x == m })
		w.hostKeys = slices.DeleteFunc(w.hostKeys, func(k core.HostKey) bool { return k.Machine.ID == m.ID })
		w.record(p, "machine.delete", "machine", m.ID, m.Name, map[string]string{"reason": reason})
	}
	return len(ms), nil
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
	for _, t := range change.AddTags {
		if utf8.RuneCountInString(t) > core.MaxTagLength {
			return 0, core.Invalidf("tags", "A tag has at most %d visible characters and no comma or semicolon.", core.MaxTagLength)
		}
	}
	for _, m := range ms {
		w.changeMachine(m, change)
	}
	w.record(p, "machine.change", "machine", "", itoa(len(ms))+" machines", nil)
	return len(ms), nil
}

func (s machines) Mounts(_ context.Context, p core.Principal) ([]string, error) {
	return []string{"build-image", "golden-debian-12"}, p.Require(core.RoleOperator)
}

func (s machines) PreviewImport(ctx context.Context, p core.Principal, file io.Reader, opts core.ImportOptions) (core.ImportPreview, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ImportPreview{}, err
	}
	return w.preview(file, opts)
}

func (w *World) credentialNamed(name string) (core.Credential, bool) {
	i := slices.IndexFunc(w.credentials, func(c core.Credential) bool { return fold(c.Name, name) == 0 })
	if i < 0 {
		return core.Credential{}, false
	}
	return w.credentials[i], true
}

func (w *World) preview(file io.Reader, opts core.ImportOptions) (core.ImportPreview, error) {
	data, err := io.ReadAll(file)
	if err != nil {
		return core.ImportPreview{}, err
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return core.ImportPreview{}, core.Invalidf("csv", "The file is not written in UTF-8. Save it again as \"CSV UTF-8\".")
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	r.FieldsPerRecord, r.TrimLeadingSpace = -1, true
	rows, err := r.ReadAll()
	if err != nil || len(rows) == 0 || !slices.Contains(rows[0], "address") {
		first := ""
		if len(rows) > 0 {
			first = strings.Join(rows[0], ",")
		}
		return core.ImportPreview{}, core.Invalidf("csv", "This file cannot be read as a list. Its first line is %s. The first line has to name the columns, separated by commas, and a column address has to be there.", core.Visible(first, 100))
	}
	columns := core.ImportColumns()
	var out core.ImportPreview
	for _, c := range rows[0] {
		if !slices.Contains(columns, c) {
			out.Ignored = append(out.Ignored, core.Visible(c, 40))
		}
	}
	filled := core.Credential{}
	if opts.CredentialID != "" {
		i, err := find(w.credentials, "SSH key", func(c core.Credential) bool { return c.ID == opts.CredentialID })
		if err != nil {
			return out, core.Invalidf("credential", "The key for lines without one does not exist, or no longer.")
		}
		filled = w.credentials[i]
	}
	if n := len([]rune(opts.Tag)); n > core.MaxTagLength {
		return out, core.Invalidf("tag", "A tag has at most %d characters.", core.MaxTagLength)
	}
	seen := map[string]int{}
	for i, row := range rows[1:] {
		cell := func(name string) string {
			if k := slices.Index(rows[0], name); k >= 0 && k < len(row) {
				return strings.TrimSpace(row[k])
			}
			return ""
		}
		l := core.ImportLine{Line: i + 2, CredentialName: cell("credential"), Input: core.NewMachine{Kind: core.AccessSSH, Name: cell("name"), Address: cell("address"), User: cell("user"), Owner: cell("owner"), Importance: core.Importance(cell("importance")), Internet: core.Reach(cell("internet")),
			Tags: strings.FieldsFunc(cell("tags"), func(r rune) bool { return r == ';' || r == ' ' })}}
		problem := func(field, format string, args ...any) {
			l.Problems = append(l.Problems, core.FieldError{Field: field, Message: fmt.Sprintf(format, args...)})
		}
		if opts.Tag != "" && !slices.Contains(l.Input.Tags, opts.Tag) {
			l.Input.Tags = append(l.Input.Tags, opts.Tag)
		}
		if port := cell("port"); port != "" {
			if l.Input.Port, err = strconv.Atoi(port); err != nil {
				problem("port", "The port is a number from 1 to 65535.")
			}
		}
		switch c, ok := w.credentialNamed(l.CredentialName); {
		case l.CredentialName == "":
			l.CredentialName, l.Input.CredentialID = filled.Name, filled.ID
		case !ok:
			problem("credential", "There is no stored key named %s.", core.Visible(l.CredentialName, 40))
		default:
			l.CredentialName, l.Input.CredentialID = c.Name, c.ID
		}
		target, err := w.target(&l.Input)
		if err != nil {
			l.Problems = append(l.Problems, core.AsError(err).FieldErrors()...)
		}
		if l.Target = target; target != "" {
			if at := seen[target]; at > 0 {
				problem("address", "Line %d has the same address.", at)
			} else {
				seen[target] = l.Line
			}
		}
		if len(l.Problems) == 0 {
			out.Good++
		} else {
			out.Bad++
		}
		out.Lines = append(out.Lines, l)
	}
	if len(out.Lines) == 0 {
		return out, core.Invalidf("csv", "The file names the columns and no machine.")
	}
	return out, nil
}

func (s machines) CreateMany(ctx context.Context, p core.Principal, in []core.NewMachine) (int, error) {
	w, done := s.open(ctx)
	defer done()
	switch err := p.Require(core.RoleOperator); {
	case err != nil:
		return 0, err
	case len(in) == 0:
		return 0, core.Invalidf("machines", "Nothing is selected.")
	}
	var problems core.Problems
	for i := range in {
		x := in[i]
		if _, err := w.target(&x); err != nil {
			for _, f := range core.AsError(err).FieldErrors() {
				problems.Addf("", "%s: %s", core.Visible(in[i].Address, 100), f.Message)
			}
		}
	}
	if err := problems.Err(); err != nil {
		return 0, err
	}
	for _, x := range in {
		m, err := w.create(p, x)
		if err != nil {
			return 0, err
		}
		if m.address != Silent && m.CredentialID != "" {
			w.show(m)
		}
	}
	w.record(p, "machine.import", "machine", "", itoa(len(in))+" machines", nil)
	return len(in), nil
}

func (s machines) Import(ctx context.Context, p core.Principal, file io.Reader, opts core.ImportOptions) (int, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return 0, err
	}
	pre, err := w.preview(file, opts)
	switch {
	case err != nil:
		return 0, err
	case opts.Expect > 0 && opts.Expect != pre.Good:
		return 0, core.Conflictf("Something has changed since you saw the list: %d lines are ready now, and you have seen %d. Look at it again. Nothing was stored.", pre.Good, opts.Expect)
	case pre.Bad > 0 && !opts.SkipBad:
		return 0, core.Invalidf("csv", "%d lines have a problem. Correct the file, or leave these lines out. Nothing was stored.", pre.Bad)
	case pre.Good == 0:
		return 0, core.Invalidf("csv", "No line can be stored. Every one has a problem.")
	}
	for _, l := range pre.Lines {
		if len(l.Problems) > 0 {
			continue
		}
		m, err := w.create(p, l.Input)
		if err != nil {
			return 0, err
		}
		if m.address != Silent && m.CredentialID != "" { // the console asks for the host keys in the background
			w.show(m)
		}
	}
	w.record(p, "machine.import", "machine", "", itoa(pre.Good)+" machines", nil)
	return pre.Good, nil
}

// Silent is an address of the sample at which nothing answers.
const Silent = "10.10.0.72"

// show fetches the host key of a machine.
func (w *World) show(m *machine) core.HostKey {
	k := w.hostKey(m, 0, core.HostKeyPending, w.now())
	w.hostKeys = append(w.hostKeys, k)
	m.HostKey, m.waiting = core.HostKeyWaiting, w.now()
	return k
}

// access is the result of an access check.
func (w *World) access(m *machine) core.AccessResult {
	r := core.AccessResult{CheckedAt: m.AccessCheckedAt, Error: m.raw, ErrorKind: m.Access.ErrorKind, Unknown: append([]model.UnknownFact{}, m.unknown...), Affected: []string{}, ContentVersion: 42, Needed: []string{}}
	if m.HostKey == core.HostKeyApproved && m.LastError == "" && m.Access.ErrorKind != core.ErrorLogin {
		r.Error, r.ErrorKind = "", ""
	}
	if r.Error != "" && m.LastGoodScanAt.IsZero() {
		return r
	}
	r.Sources = w.sources(m)
	for _, x := range r.Sources {
		if !x.Read {
			r.Needed, r.Affected = append(r.Needed, x.Fact), append(r.Affected, x.Detections...)
		}
	}
	distro, release := platform(m.OS)
	r.FactsSummary = &model.FactsSummary{OS: &model.OSFact{ID: distro, VersionID: release, PrettyName: m.OS}, Packages: 412 + len(m.packages), Facts: m.Access.Facts, Unknown: len(m.unknown), CollectedAt: m.AccessCheckedAt}
	return r
}

// asking are the detections that ask for a fact, by a word in their
// expressions.
func asking(word string) []string {
	var out []string
	s := load()
	for _, id := range s.ids {
		d := s.detections[id]
		text := ""
		if d.Exposure != nil {
			text = d.Exposure.Expr
		}
		for _, m := range d.Mitigations {
			text += " " + m.Expr
		}
		if strings.Contains(text, word) {
			out = append(out, id)
		}
	}
	return out
}

// sources are the lines about what was read on a machine.
func (w *World) sources(m *machine) []core.AccessSource {
	if m.Kind == core.AccessWeb {
		return []core.AccessSource{{Fact: "http", Read: true, Value: "nginx/1.18.0", N: 1, Detections: []string{"CVE-2021-23017"}}}
	}
	n := len(m.packages)
	out := []core.AccessSource{{Fact: "os", Read: true, Value: m.OS, All: true}, {Fact: "pkg", Read: true, N: 412 + n, All: true}, {Fact: "unit", Read: true, N: 3 + n, Detections: asking("unit[")},
		{Fact: "proc", Read: true, Value: "sshd is running", N: 1, Detections: asking("proc[")}, {Fact: "listeners", Read: true, N: max(len(w.servicesOf(m).Ports), 1), Detections: asking("listening(")},
		{Fact: "sshd", Read: true, N: 4, Detections: asking("sshd[")}, {Fact: "kv./etc/ssh/ssh_config", Read: true, N: 3, Detections: asking("/etc/ssh/ssh_config")}}
	if _, ok := m.packages["cups-browsed"]; ok || strings.HasPrefix(m.Name, "print-gw") {
		out = append(out, core.AccessSource{Fact: "kv./etc/cups/cups-browsed.conf", Read: true, N: 6, Detections: asking("cups-browsed.conf")})
	}
	if _, ok := m.packages["nginx"]; ok {
		out = append(out, core.AccessSource{Fact: "nginx", Read: true, N: 38, Detections: asking("nginx_has(")})
	}
	for i := range out {
		for _, u := range m.unknown {
			if u.Path == out[i].Fact {
				out[i].Read, out[i].N, out[i].Value, out[i].Reason = false, 0, "", u.Reason
			}
		}
	}
	slices.SortStableFunc(out, func(a, b core.AccessSource) int { return btoi(a.Read) - btoi(b.Read) })
	return out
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
	if err := w.halted(); err != nil {
		return core.AccessResult{}, err
	}
	m.AccessCheckedAt = w.now()
	w.logIn(m)
	return w.access(m), nil
}

// logIn is the first login to a new machine: it takes the key and keeps the
// settings of its ssh server for root, or it refuses.
func (w *World) logIn(m *machine) (ok bool) {
	if m.address == Refusing {
		m.raw = "ssh: handshake failed: ssh: unable to authenticate, no supported methods remain"
		m.Access = core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorLogin, Since: w.now()}
		return false
	}
	if m.LastError == "" && m.Access.Level == core.AccessUnknown {
		m.Access = core.AccessState{Level: core.AccessReduced, Facts: []string{"os", "pkg", "unit", "proc", "sshd", "kv", "listeners"}, Unknown: []string{"sshd"}, Since: w.now()}
		m.OS = cmp.Or(m.OS, "RHEL 9.4")
		m.unknown = []model.UnknownFact{{Path: "sshd", Reason: "sshd -T failed: permission denied"}}
	}
	return true
}

// Refusing is an address of the sample that takes no key.
const Refusing = "10.30.0.99"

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

func (s machines) WithoutData(ctx context.Context, p core.Principal) (core.PackageGaps, error) {
	w, done := s.open(ctx)
	defer done()
	out := core.PackageGaps{Packages: []core.PackageGap{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	for _, m := range w.machines {
		v := m.Versions
		switch {
		case !m.Enabled || m.Kind == core.AccessWeb:
			continue
		case m.LastGoodScanAt.IsZero() || v != nil && (v.State == core.VersionNone || v.State == core.VersionUnread):
			out.NotAsked++
			continue
		case v == nil:
			continue
		}
		out.Machines += btoi(len(v.NotChecked) > 0)
		for _, n := range v.NotChecked {
			i := slices.IndexFunc(out.Packages, func(g core.PackageGap) bool { return g.Package == n.Package })
			if i < 0 {
				i, out.Packages = len(out.Packages), append(out.Packages, core.PackageGap{Package: n.Package, Reason: n.Reason})
			}
			g := &out.Packages[i]
			if g.Machines++; len(g.First) < 3 {
				g.First = append(g.First, m.Ref())
			}
		}
	}
	slices.SortStableFunc(out.Packages, func(a, b core.PackageGap) int { return b.Machines - a.Machines })
	return out, nil
}

func (s machines) Services(ctx context.Context, p core.Principal, id string) (core.MachineServices, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.MachineServices{}, err
	}
	var cells []core.GroupCell
	for _, f := range w.findings {
		if f.machine == m && f.State == core.FindingOpen && !f.Accepted(w.now()) {
			cells = append(cells, core.GroupCell{Key: f.Fix.Key(), Verdict: f.Shown(), KEV: f.KEV, N: 1})
		}
	}
	return w.servicesOf(m).WithFindings(cells), nil
}

func (w *World) accessOverview() core.AccessOverview {
	out := core.AccessOverview{Groups: []core.AccessGroup{}, Unreadable: []core.AccessGroup{}}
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
		if fact != "" {
			g.Detections = asking(wordOf(fact))
		}
	}
	never := func(fact string, m *machine) {
		i := slices.IndexFunc(out.Unreadable, func(g core.AccessGroup) bool { return g.Fact == fact })
		if i < 0 {
			i = len(out.Unreadable)
			out.Unreadable = append(out.Unreadable, core.AccessGroup{Fact: fact, Detections: asking(wordOf(fact))})
		}
		g := &out.Unreadable[i]
		g.Machines++
		k := slices.IndexFunc(g.Systems, func(c core.SystemCount) bool { return c.OS == m.OS })
		if k < 0 {
			k = len(g.Systems)
			g.Systems = append(g.Systems, core.SystemCount{OS: m.OS})
		}
		g.Systems[k].Machines++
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
		for _, f := range m.Access.Unknown {
			if !slices.Contains(m.Access.Lost, f) {
				never(f, m)
			}
		}
	}
	for i := range out.Unreadable {
		slices.SortStableFunc(out.Unreadable[i].Systems, func(a, b core.SystemCount) int { return cmp.Or(b.Machines-a.Machines, strings.Compare(b.OS, a.OS)) })
	}
	return out
}

// wordOf is how an expression names a fact.
func wordOf(fact string) string {
	if file, ok := strings.CutPrefix(fact, "kv."); ok {
		return file
	}
	return fact + "["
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
	if err := w.halted(); err != nil {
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
	k := core.HostKey{ID: ID("host key", m.ID+"/"+itoa(n)), Machine: m.Ref(), Address: m.Address(), Changed: m.HostKey == core.HostKeyChanged && state == core.HostKeyPending, Type: "ssh-ed25519", Key: blob, Fingerprint: fingerprint, State: state, FirstSeenAt: seen, LastSeenAt: seen}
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

func (s hostKeys) Get(ctx context.Context, p core.Principal, keyID string) (core.HostKey, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.hostKeys, "host key", func(k core.HostKey) bool { return k.ID == keyID })
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.HostKey{}, err
	}
	return w.hostKeys[i], nil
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
	slices.SortStableFunc(out, func(a, b core.HostKey) int { return btoi(b.Changed) - btoi(a.Changed) })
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
		if k.Machine.ID == machineID && (k.State == core.HostKeyPending || k.State == core.HostKeyRejected && m.HostKey == core.HostKeyRefused) {
			return k, nil // it still shows this one
		}
	}
	if m.HostKey == core.HostKeyApproved {
		return core.HostKey{}, core.Conflictf("The machine still shows the host key that is approved.")
	}
	if err := w.halted(); err != nil {
		return core.HostKey{}, err
	}
	if m.address == Silent {
		return core.HostKey{}, &core.Error{Code: core.CodeUnavailable, Message: "Nothing accepted a connection to " + m.Address() + " within 15 seconds."}
	}
	return w.show(m), nil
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

func (s hostKeys) ApproveFirst(ctx context.Context, p core.Principal, in core.FirstApproval) (int, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return 0, err
	}
	if len(in.Keys) == 0 {
		return 0, core.Invalidf("ids", "No host key is selected.")
	}
	type pair struct {
		k *core.HostKey
		m *machine
	}
	var todo []pair
	for _, seen := range in.Keys {
		k, m, err := w.waitingKey(seen.ID)
		switch {
		case err != nil:
			return 0, err
		case m.HostKey == core.HostKeyChanged:
			return 0, core.Conflictf("%s has an approved host key already, and this is another one. An admin decides about it, on the page of the machine.", m.Name)
		case k.Fingerprint != seen.Fingerprint:
			return 0, core.Conflictf("The host key of %s is not the one that you have seen. Open the page again.", m.Name)
		case k.Compared != nil && !k.Compared.Match:
			return 0, core.Conflictf("The comparison says that %s shows another key than the machine itself. Find out why, and compare again.", m.Name)
		case k.Compared == nil && !in.ByHand && strings.TrimSpace(in.Reason) == "":
			return 0, core.Invalidf("reason", "Nobody has compared the host key of %s. Compare it, or say why that is not needed.", m.Name)
		}
		todo = append(todo, pair{k, m})
	}
	for _, x := range todo {
		w.decide(p, x.k, core.HostKeyTrusted, in.Reason)
		x.m.HostKey, x.m.waiting = core.HostKeyApproved, time.Time{}
		w.record(p, "host_key.approve", "machine", x.m.ID, x.m.Name, nil)
	}
	return len(todo), nil
}

func (s hostKeys) ApproveChanged(ctx context.Context, p core.Principal, keyID string, in core.ChangedKey) (string, error) {
	w, done := s.open(ctx)
	defer done()
	k, m, err := w.waitingKey(keyID)
	if i := slices.IndexFunc(w.hostKeys, func(x core.HostKey) bool { return x.ID == keyID && x.State == core.HostKeyRejected }); i >= 0 { // an admin can take a refusal back
		k = &w.hostKeys[i]
		m, err = w.machine(k.Machine.ID)
	}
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
	k.Changed = false
	m.HostKey, m.waiting = core.HostKeyApproved, time.Time{}
	w.record(p, "host_key.approve_changed", "machine", m.ID, m.Name, map[string]string{"history": string(in.History)})
	if in.History == core.HistoryKeep {
		return m.ID, nil
	}
	next := *m
	next.ID, next.CreatedAt, next.CreatedBy, next.LastGoodScanAt, next.LastScanAt = core.NewID(), w.now(), p.Actor(), time.Time{}, time.Time{}
	next.LastError, next.raw, next.OS, next.AccessCheckedAt, next.Access = "", "", "", time.Time{}, core.AccessState{}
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
	if keyID != "" {
		if _, _, err := w.waitingKey(keyID); err != nil {
			return nil, err
		}
	}
	// One line for each machine: the fingerprint and, somewhere, its name.
	type printed struct{ fingerprint, line string }
	var list []printed
	for line := range strings.Lines(text) {
		for _, word := range strings.Fields(line) {
			if strings.HasPrefix(word, "SHA256:") && len(word) == 50 {
				list = append(list, printed{word, line})
			}
		}
	}
	if len(list) == 0 {
		return nil, core.Invalidf("text", "There is no fingerprint in this text. One begins with SHA256: and is 50 characters long.")
	}
	out := []core.HostKey{}
	for i := range w.hostKeys {
		k := &w.hostKeys[i]
		if k.State != core.HostKeyPending || keyID != "" && k.ID != keyID {
			continue
		}
		short, _, _ := strings.Cut(k.Machine.Name, ".")
		at := slices.IndexFunc(list, func(x printed) bool { return x.fingerprint == k.Fingerprint })
		if at < 0 {
			at = slices.IndexFunc(list, func(x printed) bool { return strings.Contains(x.line, short) || strings.Contains(x.line, k.Address) })
		}
		if at < 0 && keyID != "" {
			at = 0
		}
		if at >= 0 {
			k.Compared = &core.KeyComparison{Match: list[at].fingerprint == k.Fingerprint, Fingerprint: list[at].fingerprint, By: p.Actor(), At: w.now()}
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
	switch m.HostKey {
	case core.HostKeyWaiting:
		m.HostKey = core.HostKeyRefused
	case core.HostKeyChanged:
		m.HostKey = core.HostKeyApproved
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
	case name == "" || len([]rune(name)) > core.MaxMachineName || core.Visible(name, 0) != name:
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
		return core.Credential{}, core.Invalidf("private_key", "This is no private key in the format of OpenSSH or PEM. A public key is of no use here.")
	}
	if strings.Contains(string(in.Passphrase), "wrong") {
		return core.Credential{}, core.Invalidf("passphrase", "This passphrase does not open the key.")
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
