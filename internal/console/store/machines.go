package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

const credentialColumns = `c.id, c.name, c.kind, c.public_key, c.fingerprint, c.generated, c.passphrase_sealed IS NOT NULL,
	c.created_by, c.created_at, c.last_used_at, (SELECT count(*) FROM machines m WHERE m.credential_id = c.id)`

func scanCredential(row scanner) (core.Credential, error) {
	var c core.Credential
	return c, row.Scan(&c.ID, &c.Name, &c.Kind, &c.PublicKey, &c.Fingerprint, &c.Generated, &c.HasPassphrase,
		fromJSON{&c.CreatedBy}, at{&c.CreatedAt}, at{&c.LastUsedAt}, &c.Machines)
}

func (t *tx) Credential(ctx context.Context, id string) (core.Credential, error) {
	c, err := scanCredential(t.db.QueryRowContext(ctx, "SELECT "+credentialColumns+" FROM credentials c WHERE c.id = ?", id))
	return c, missing(err, "key")
}

func (t *tx) Credentials(ctx context.Context, page core.Page) (core.List[core.Credential], error) {
	return paged[core.Credential]{
		columns: credentialColumns, from: "credentials c", name: "name", keys: []string{"c.name", "c.id"}, scan: scanCredential,
	}.page(ctx, t, page)
}

func (t *tx) CredentialSecret(ctx context.Context, id string) (core.CredentialSecret, error) {
	var s core.CredentialSecret
	err := t.db.QueryRowContext(ctx, "SELECT private_key_sealed, passphrase_sealed FROM credentials WHERE id = ?", id).
		Scan((*[]byte)(&s.PrivateKey), (*[]byte)(&s.Passphrase))
	return s, missing(err, "key")
}

func scanRef(row scanner) (core.MachineRef, error) {
	var r core.MachineRef
	return r, row.Scan(&r.ID, &r.Name)
}

func (t *tx) MachinesUsing(ctx context.Context, id string, limit int) ([]core.MachineRef, error) {
	return all(ctx, t, scanRef, "SELECT id, name FROM machines WHERE credential_id = ? ORDER BY name, id LIMIT ?", id, limit)
}

func (t *tx) InsertCredential(ctx context.Context, c core.Credential, secret core.CredentialSecret) error {
	_, err := t.exec(ctx, `INSERT INTO credentials (id, name, kind, public_key, fingerprint, generated, private_key_sealed, passphrase_sealed, created_by, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Name, c.Kind, c.PublicKey, c.Fingerprint, c.Generated, sealed(secret.PrivateKey), sealed(secret.Passphrase),
		actor(c.CreatedBy), ms(c.CreatedAt), ms(c.LastUsedAt))
	return taken(err, "name", "There is a key named %s already.", c.Name)
}

func (t *tx) TouchCredential(ctx context.Context, id string, when time.Time) error {
	return t.change(ctx, "key", "UPDATE credentials SET last_used_at = max(last_used_at, ?) WHERE id = ?", ms(when), id)
}

func (t *tx) DeleteCredential(ctx context.Context, id string) error {
	err := t.change(ctx, "key", "DELETE FROM credentials WHERE id = ?", id)
	if foreign(err) {
		e := core.Conflictf("A machine still uses this key.")
		e.Err = err
		return e
	}
	return err
}

const machineFrom = "machines m LEFT JOIN credentials c ON c.id = m.credential_id"
const machineColumns = `m.id, m.name, m.kind, m.target, m.credential_id, c.name,
	(SELECT json_group_array(tag) FROM (SELECT tag FROM machine_tags WHERE machine = m.seq ORDER BY tag)),
	m.enabled, m.notes, m.importance, m.internet, m.owner, m.host_key, m.access_checked_at,
	m.access_level, m.error_kind, m.facts_json, m.unknown_json, m.lost_json, m.access_since,
	m.last_scan_at, m.last_good_scan_at, m.last_error, m.os, m.created_by, m.created_at, m.disabled_at, m.removed_at, m.version_state, m.end_of_support`

func scanMachine(row scanner) (core.Machine, error) {
	var m core.Machine
	err := row.Scan(&m.ID, &m.Name, &m.Kind, &m.Target, orEmpty{&m.CredentialID}, orEmpty{&m.CredentialName},
		fromJSON{&m.Tags}, &m.Enabled, &m.Notes, &m.Importance, &m.Internet, &m.Owner, &m.HostKey, at{&m.AccessCheckedAt},
		&m.Access.Level, &m.Access.ErrorKind, names{&m.Access.Facts}, names{&m.Access.Unknown}, names{&m.Access.Lost}, at{&m.Access.Since},
		at{&m.LastScanAt}, at{&m.LastGoodScanAt}, &m.LastError, &m.OS, fromJSON{&m.CreatedBy}, at{&m.CreatedAt}, at{&m.DisabledAt}, at{&m.RemovedAt}, &m.VersionState, &m.EndOfSupport)
	return m, err
}

// scanWholeMachine reads machineColumns and m.version_json.
func scanWholeMachine(row scanner) (core.Machine, error) {
	var v core.VersionCheck
	m, err := scanMachine(followed{row, []any{fromJSON{&v}}})
	if err == nil && v.State != core.VersionUnused {
		m.Versions = &v
	}
	return m, err
}

func (t *tx) Machine(ctx context.Context, id string) (core.Machine, error) {
	m, err := scanWholeMachine(t.db.QueryRowContext(ctx, "SELECT "+machineColumns+", m.version_json FROM "+machineFrom+" WHERE m.id = ?", id))
	return m, missing(err, "machine")
}

func (t *tx) MachineByTarget(ctx context.Context, target string) (core.Machine, error) {
	m, err := scanMachine(t.db.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM "+machineFrom+" WHERE m.target = ? AND m.removed_at = 0", target))
	return m, missing(err, "machine")
}

func (t *tx) Machines(ctx context.Context, f core.MachineFilter, sort core.MachineSort, order core.Order, page core.Page) (core.List[core.Machine], error) {
	keys := map[core.MachineSort][]string{
		"":                       {"m.name", "m.id"},
		core.SortMachineName:     {"m.name", "m.id"},
		core.SortMachineLastScan: {"m.last_scan_at", "m.id"},
		core.SortMachineCreated:  {"m.created_at", "m.id"},
	}[sort]
	if keys == nil {
		return core.List[core.Machine]{}, core.Invalidf("sort", "Machines cannot be sorted by %q.", core.Visible(string(sort), 40))
	}
	c, err := t.machineConds(f)
	if err != nil {
		return core.List[core.Machine]{}, err
	}
	return paged[core.Machine]{
		columns: machineColumns, from: machineFrom, where: c, name: "m" + string(sort), keys: keys, desc: bool(order), scan: scanMachine,
	}.page(ctx, t, page)
}

func (t *tx) machineConds(f core.MachineFilter) (conds, error) {
	var c conds
	if f.Removed {
		c.add("m.removed_at > 0")
	} else {
		c.add("m.removed_at = 0")
	}
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`(m.name LIKE ? ESCAPE '\' OR m.target LIKE ? ESCAPE '\')`, like, like)
	}
	if f.Kind != "" {
		c.add("m.kind = ?", string(f.Kind))
	}
	if f.Tag != "" {
		c.add("m.seq IN (SELECT machine FROM machine_tags WHERE tag = ?)", f.Tag)
	}
	if f.CredentialID != "" {
		c.add("m.credential_id = ?", f.CredentialID)
	}
	if f.HostKey != "" {
		c.add("m.host_key = ?", string(f.HostKey))
	}
	if f.Enabled != nil {
		c.add("m.enabled = ?", *f.Enabled)
	}
	for _, x := range []struct{ column, value string }{
		{"m.importance", string(f.Importance)}, {"m.internet", string(f.Internet)}, {"m.owner", f.Owner}, {"m.access_level", string(f.Access)}, {"m.error_kind", string(f.ErrorKind)},
	} {
		if x.value != "" {
			c.add(x.column+" = ?", x.value)
		}
	}
	if f.LostFact != "" {
		c.add("EXISTS (SELECT 1 FROM json_each(m.lost_json) WHERE value = ?)", f.LostFact)
	}
	if f.ReadLess {
		c.add("m.access_level = 'reduced' AND m.lost_json != '[]'")
	}
	if f.Versions != "" {
		c.add("m.version_state = ?", string(f.Versions))
	}
	if f.Unsupported != nil {
		c.add("(m.end_of_support != '') = ?", *f.Unsupported)
	}
	switch f.Problem {
	case "":
	case core.ProblemNeverScanned:
		c.add("m.last_good_scan_at = 0")
	case core.ProblemLastFailed:
		c.add("m.last_error != ''")
	default:
		return c, core.Invalidf("problem", "There is no machine filter %q.", core.Visible(string(f.Problem), 40))
	}
	return c, nil
}

func (t *tx) SelectedMachines(ctx context.Context, sel core.MachineSelection) ([]core.Machine, error) {
	if err := sel.Check(); err != nil {
		return nil, err
	}
	var c conds
	if sel.Filter != nil {
		var err error
		if c, err = t.machineConds(*sel.Filter); err != nil {
			return nil, err
		}
	} else {
		c.add("m.removed_at = 0")
		c.add("m.id IN (SELECT value FROM json_each(?))", asJSON{sel.IDs})
	}
	return all(ctx, t, scanMachine, "SELECT "+machineColumns+" FROM "+machineFrom+c.where()+" ORDER BY m.name, m.id", c.args...)
}

func (t *tx) SelectMachines(ctx context.Context, ids, tags []string) ([]core.Machine, error) {
	if len(ids) == 0 && len(tags) == 0 {
		return []core.Machine{}, nil
	}
	// json_each keeps the number of arguments constant, whatever the number
	// of machines.
	return all(ctx, t, scanMachine, "SELECT "+machineColumns+" FROM "+machineFrom+` WHERE m.enabled = 1 AND m.removed_at = 0 AND (
			m.id IN (SELECT value FROM json_each(?))
			OR m.seq IN (SELECT machine FROM machine_tags WHERE tag IN (SELECT value FROM json_each(?))))
		ORDER BY m.name, m.id`, asJSON{notNil(ids)}, asJSON{notNil(tags)})
}

func notNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (t *tx) MachineTags(ctx context.Context) ([]core.TagCount, error) {
	return all(ctx, t, func(row scanner) (c core.TagCount, err error) { return c, row.Scan(&c.Tag, &c.Machines) },
		"SELECT min(t.tag), count(*) FROM machine_tags t JOIN machines m ON m.seq = t.machine WHERE m.removed_at = 0 GROUP BY t.tag ORDER BY t.tag")
}

func (t *tx) MachineHealth(ctx context.Context) (core.MachineHealth, error) {
	var h core.MachineHealth
	err := t.db.QueryRowContext(ctx, `SELECT
			count(*) FILTER (WHERE enabled = 1),
			count(*) FILTER (WHERE enabled = 0),
			count(*) FILTER (WHERE enabled = 1 AND last_good_scan_at = 0),
			count(*) FILTER (WHERE enabled = 1 AND last_error != ''),
			count(*) FILTER (WHERE enabled = 1 AND host_key = ?),
			count(*) FILTER (WHERE enabled = 1 AND host_key = ?),
			count(*) FILTER (WHERE enabled = 1 AND access_level = 'reduced' AND lost_json != '[]'),
			count(*) FILTER (WHERE enabled = 1 AND version_state = 'none'),
			count(*) FILTER (WHERE enabled = 1 AND version_state = 'partial'),
			count(*) FILTER (WHERE enabled = 1 AND end_of_support != '')
		FROM machines WHERE removed_at = 0`, string(core.HostKeyWaiting), string(core.HostKeyChanged)).
		Scan(&h.Enabled, &h.Disabled, &h.NeverScanned, &h.LastFailed, &h.HostKeyPending, &h.HostKeyChanged, &h.ReadLess, &h.NoVersionData, &h.PartVersionData, &h.Unsupported)
	return h, err
}

func (t *tx) AccessResult(ctx context.Context, machineID string) (core.AccessResult, error) {
	var r core.AccessResult
	var checked time.Time
	err := t.db.QueryRowContext(ctx, "SELECT access_json, access_checked_at FROM machines WHERE id = ?", machineID).Scan(fromJSON{&r}, at{&checked})
	if err == nil && checked.IsZero() {
		return r, core.NotFoundf("The access to this machine was not checked yet.")
	}
	return r, missing(err, "machine")
}

func (t *tx) InsertMachine(ctx context.Context, m core.Machine) error {
	if m.HostKey == "" {
		m.HostKey = core.HostKeyNone
	}
	if err := core.CheckMachineDetails(&m.Importance, &m.Internet, &m.Owner); err != nil {
		return err
	}
	if !m.Enabled && m.DisabledAt.IsZero() {
		m.DisabledAt = m.CreatedAt
	}
	_, err := t.exec(ctx, `INSERT INTO machines (id, name, kind, target, credential_id, enabled, disabled_at, notes, importance, internet, owner, host_key,
			last_scan_at, last_good_scan_at, last_error, os, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.Name, string(m.Kind), m.Target, null(m.CredentialID), m.Enabled, ms(m.DisabledAt), m.Notes, string(m.Importance), string(m.Internet), m.Owner, string(m.HostKey),
		ms(m.LastScanAt), ms(m.LastGoodScanAt), m.LastError, m.OS, actor(m.CreatedBy), ms(m.CreatedAt))
	if err != nil {
		if foreign(err) {
			return core.Invalidf("credential", "The chosen key does not exist, or no longer.")
		}
		return taken(err, "address", "There is a machine with the address %s already.", m.Target)
	}
	return t.setTags(ctx, m.ID, m.Tags)
}

func (t *tx) setTags(ctx context.Context, id string, tags []string) error {
	machine, err := t.number(ctx, "machines", id, "machine")
	if err != nil {
		return err
	}
	if _, err := t.exec(ctx, "DELETE FROM machine_tags WHERE machine = ?", machine); err != nil {
		return err
	}
	for _, tag := range tags {
		if _, err := t.exec(ctx, "INSERT INTO machine_tags (machine, tag) VALUES (?, ?) ON CONFLICT DO NOTHING", machine, tag); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) UpdateMachine(ctx context.Context, m core.Machine, by core.Actor, when time.Time) error {
	was, err := t.Machine(ctx, m.ID)
	if err != nil {
		return err
	}
	if err := core.CheckMachineDetails(&m.Importance, &m.Internet, &m.Owner); err != nil {
		return err
	}
	err = t.change(ctx, "machine", `UPDATE machines SET name = ?, credential_id = ?, notes = ?, enabled = ?, importance = ?, internet = ?, owner = ?,
			disabled_at = CASE WHEN ? THEN 0 WHEN disabled_at = 0 THEN ? ELSE disabled_at END WHERE id = ? AND removed_at = 0`,
		m.Name, null(m.CredentialID), m.Notes, m.Enabled, string(m.Importance), string(m.Internet), m.Owner, m.Enabled, ms(when), m.ID)
	if err != nil {
		if foreign(err) {
			return core.Invalidf("credential", "The chosen key does not exist, or no longer.")
		}
		return err
	}
	if err := t.setTags(ctx, m.ID, m.Tags); err != nil {
		return err
	}
	if !slices.Equal(was.Tags, m.Tags) {
		if err := t.syncExceptions(ctx, m.ID, by, when); err != nil {
			return err
		}
	}
	if was.Importance != m.Importance || was.Internet != m.Internet {
		_, err = t.applyPolicy(ctx, m.ID, when)
	}
	return err
}

func (t *tx) RemoveMachine(ctx context.Context, id string, by core.Actor, when time.Time) error {
	machine, err := t.liveMachine(ctx, id)
	if err != nil {
		return err
	}
	fs, err := t.openOf(ctx, "f.machine = ?", machine)
	if err != nil {
		return err
	}
	var changes []core.FindingChange
	for _, f := range fs {
		c := core.FindingChange{Finding: f}
		if f.ExceptionID != "" {
			c = core.LeaveException(f, core.EndMachineRemoved, by, when)
		}
		before := c.Finding.Snapshot(when)
		c.Finding.State, c.Finding.ClosedAt = core.FindingRemoved, when
		c.Events = append(c.Events, core.FindingEvent{FindingID: f.ID, At: when, Kind: core.EventMachineRemoved, Cause: core.CausePerson, By: by, Before: &before, After: c.Finding.Snapshot(when)})
		changes = append(changes, c)
	}
	if err := t.writeAll(ctx, changes, by); err != nil {
		return err
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		// The closed findings go out of sight too. Their spans ended before.
		{"UPDATE findings SET state = 'removed' WHERE machine = ? AND state != 'removed'", []any{machine}},
		{"DELETE FROM schedule_machines WHERE machine_id = ?", []any{id}},
		{"UPDATE scan_targets SET state = 'cancelled', mark = 'n', error = 'The machine was deleted.', finished_at = ? WHERE machine_id = ? AND state = 'queued'", []any{ms(when), id}},
		{"DELETE FROM host_keys WHERE machine_id = ?", []any{id}},
		{"UPDATE machines SET removed_at = ?, enabled = 0, credential_id = NULL WHERE seq = ?", []any{ms(when), machine}},
	} {
		if _, err := t.exec(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) ReplaceMachine(ctx context.Context, oldID string, m core.Machine, by core.Actor, when time.Time) error {
	schedules, err := all(ctx, t, func(row scanner) (s string, err error) { return s, row.Scan(&s) }, "SELECT schedule_id FROM schedule_machines WHERE machine_id = ?", oldID)
	if err != nil {
		return err
	}
	if err := t.RemoveMachine(ctx, oldID, by, when); err != nil {
		return err
	}
	if err := t.InsertMachine(ctx, m); err != nil {
		return err
	}
	for _, s := range schedules {
		if _, err := t.exec(ctx, "INSERT INTO schedule_machines (schedule_id, machine_id) VALUES (?, ?)", s, m.ID); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) PurgeMachines(ctx context.Context, before time.Time) (int, error) {
	return t.exec(ctx, "DELETE FROM machines WHERE removed_at > 0 AND removed_at < ?", ms(before))
}

func (t *tx) SetAccessResult(ctx context.Context, machineID string, r core.AccessResult) error {
	return t.change(ctx, "machine", "UPDATE machines SET access_json = ?, access_checked_at = ? WHERE id = ? AND removed_at = 0", asJSON{r}, ms(r.CheckedAt), machineID)
}

func (t *tx) SetAccess(ctx context.Context, machineID string, s core.AccessState) error {
	return t.change(ctx, "machine", "UPDATE machines SET access_level = ?, error_kind = ?, facts_json = ?, unknown_json = ?, lost_json = ?, access_since = ? WHERE id = ? AND removed_at = 0",
		string(s.Level), string(s.ErrorKind), asJSON{notNil(s.Facts)}, asJSON{notNil(s.Unknown)}, asJSON{notNil(s.Lost)}, ms(s.Since), machineID)
}

func (t *tx) AcknowledgeAccess(ctx context.Context, machineID string, when time.Time) error {
	return t.change(ctx, "machine", "UPDATE machines SET lost_json = '[]', access_since = ? WHERE id = ? AND removed_at = 0", ms(when), machineID)
}

func (t *tx) AccessOverview(ctx context.Context) (core.AccessOverview, error) {
	o := core.AccessOverview{Groups: []core.AccessGroup{}, Unreadable: []core.AccessGroup{}}
	if err := t.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE access_level = 'full'), count(*) FILTER (WHERE access_level = 'reduced'),
			count(*) FILTER (WHERE access_level = 'none'), count(*) FILTER (WHERE access_level = ''), count(*) FILTER (WHERE access_level = 'reduced' AND lost_json != '[]')
		FROM machines WHERE enabled = 1 AND removed_at = 0`).Scan(&o.Full, &o.Reduced, &o.None, &o.Never, &o.ReadLess); err != nil {
		return o, err
	}
	groups, err := all(ctx, t, func(row scanner) (g core.AccessGroup, err error) {
		return g, row.Scan(&g.ErrorKind, &g.Fact, &g.Machines, at{&g.Since})
	}, `SELECT * FROM (
			SELECT error_kind AS kind, '' AS fact, count(*) AS n, max(access_since) FROM machines WHERE enabled = 1 AND removed_at = 0 AND access_level = 'none' GROUP BY error_kind
			UNION ALL
			SELECT '', l.value, count(*), max(access_since) FROM machines, json_each(lost_json) l WHERE enabled = 1 AND removed_at = 0 AND access_level = 'reduced' GROUP BY l.value)
		ORDER BY kind = '', n DESC, kind, fact`)
	if err != nil {
		return o, err
	}
	o.Groups = append(o.Groups, groups...)
	// Hundreds of machines with dozens of names each are counted here: SQLite
	// takes several times as long to take the lists apart.
	type lists struct {
		unknown, lost []string
		since         time.Time
	}
	rows, err := all(ctx, t, func(row scanner) (l lists, err error) {
		return l, row.Scan(names{&l.unknown}, names{&l.lost}, at{&l.since})
	},
		"SELECT unknown_json, lost_json, access_since FROM machines WHERE enabled = 1 AND removed_at = 0 AND access_level = 'reduced'")
	if err != nil {
		return o, err
	}
	never := map[string]*core.AccessGroup{}
	for _, l := range rows {
		for _, fact := range l.unknown {
			if slices.Contains(l.lost, fact) {
				continue
			}
			g := never[fact]
			if g == nil {
				g = &core.AccessGroup{Fact: fact}
				never[fact] = g
			}
			if g.Machines++; l.since.After(g.Since) {
				g.Since = l.since
			}
		}
	}
	for _, g := range never {
		o.Unreadable = append(o.Unreadable, *g)
	}
	slices.SortFunc(o.Unreadable, func(a, b core.AccessGroup) int {
		return cmp.Or(cmp.Compare(b.Machines, a.Machines), strings.Compare(a.Fact, b.Fact))
	})
	o.Unreadable = o.Unreadable[:min(len(o.Unreadable), core.MaxUnreadable)]
	return o, nil
}

func (t *tx) MarkScanned(ctx context.Context, machineID string, mark core.ScanMark) error {
	scan, err := t.scanNumber(ctx, mark.ScanID)
	if err != nil {
		return err
	}
	if mark.Error != "" {
		err = t.change(ctx, "machine", "UPDATE machines SET last_scan_at = ?, last_error = ? WHERE id = ? AND removed_at = 0", ms(mark.At), mark.Error, machineID)
	} else {
		err = t.change(ctx, "machine", "UPDATE machines SET last_scan_at = ?1, last_good_scan_at = ?1, last_error = '', os = ?2, version_state = ?4, end_of_support = ?5, version_json = ?6, last_good_scan = ?7 WHERE id = ?3 AND removed_at = 0",
			ms(mark.At), mark.OS, machineID, string(mark.Versions.State), mark.Versions.EndOfSupport, asJSON{mark.Versions}, scan)
	}
	if err != nil {
		return err
	}
	return t.SetAccess(ctx, machineID, mark.Access)
}

const hostKeyFrom = "host_keys k JOIN machines m ON m.id = k.machine_id"
const hostKeyColumns = "k.id, m.id, m.name, k.type, k.key, k.fingerprint, k.state, k.first_seen_at, k.last_seen_at, k.decided_by, k.decided_at, k.reason, k.compared_json"

func scanHostKey(row scanner) (core.HostKey, error) {
	var k core.HostKey
	var compared core.KeyComparison
	err := row.Scan(&k.ID, &k.Machine.ID, &k.Machine.Name, &k.Type, &k.Key, &k.Fingerprint, &k.State,
		at{&k.FirstSeenAt}, at{&k.LastSeenAt}, fromJSON{&k.DecidedBy}, at{&k.DecidedAt}, &k.Reason, fromJSON{&compared})
	if !compared.At.IsZero() {
		k.Compared = &compared
	}
	return k, err
}

func (t *tx) HostKey(ctx context.Context, id string) (core.HostKey, error) {
	k, err := scanHostKey(t.db.QueryRowContext(ctx, "SELECT "+hostKeyColumns+" FROM "+hostKeyFrom+" WHERE k.id = ?", id))
	return k, missing(err, "host key")
}

func (t *tx) HostKeysOf(ctx context.Context, machineID string) ([]core.HostKey, error) {
	return all(ctx, t, scanHostKey, "SELECT "+hostKeyColumns+" FROM "+hostKeyFrom+" WHERE k.machine_id = ? ORDER BY k.first_seen_at DESC, k.id", machineID)
}

func (t *tx) WaitingHostKeys(ctx context.Context, page core.Page) (core.List[core.HostKey], error) {
	p := paged[core.HostKey]{
		columns: hostKeyColumns, from: hostKeyFrom, name: "seen", keys: []string{"k.first_seen_at", "k.id"}, scan: scanHostKey,
	}
	p.where.add("k.state = 'pending'")
	return p.page(ctx, t, page)
}

func (t *tx) SeeHostKey(ctx context.Context, k core.HostKey) (core.HostKey, bool, error) {
	n, err := t.exec(ctx, "UPDATE host_keys SET last_seen_at = max(last_seen_at, ?) WHERE machine_id = ? AND fingerprint = ?",
		ms(k.LastSeenAt), k.Machine.ID, k.Fingerprint)
	if err != nil {
		return k, false, err
	}
	if n == 0 {
		if _, err := t.exec(ctx, `INSERT INTO host_keys (id, machine_id, type, key, fingerprint, state, first_seen_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)`,
			k.ID, k.Machine.ID, k.Type, k.Key, k.Fingerprint, ms(k.LastSeenAt), ms(k.LastSeenAt)); err != nil {
			if foreign(err) {
				return k, false, core.NotFoundf("This machine does not exist, or no longer.")
			}
			return k, false, err
		}
		if err := t.sumHostKeys(ctx, k.Machine.ID); err != nil {
			return k, false, err
		}
	}
	stored, err := scanHostKey(t.db.QueryRowContext(ctx, "SELECT "+hostKeyColumns+" FROM "+hostKeyFrom+" WHERE k.machine_id = ? AND k.fingerprint = ?",
		k.Machine.ID, k.Fingerprint))
	return stored, n == 0, err
}

func (t *tx) DecideHostKey(ctx context.Context, id string, state core.HostKeyState, reason string, by core.Actor, when time.Time) error {
	var machineID string
	if err := t.db.QueryRowContext(ctx, "SELECT machine_id FROM host_keys WHERE id = ?", id).Scan(&machineID); err != nil {
		return missing(err, "host key")
	}
	if err := t.change(ctx, "host key", "UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ?, reason = ? WHERE id = ?",
		string(state), actor(by), ms(when), reason, id); err != nil {
		return err
	}
	return t.sumHostKeys(ctx, machineID)
}

func (t *tx) CompareHostKey(ctx context.Context, id string, c core.KeyComparison) error {
	n, err := t.exec(ctx, "UPDATE host_keys SET compared_json = ? WHERE id = ? AND state = 'pending'", asJSON{c}, id)
	if err != nil || n > 0 {
		return err
	}
	if _, err := t.HostKey(ctx, id); err != nil {
		return err
	}
	return core.Conflictf("Somebody has decided about this host key already.")
}

// sumHostKeys derives machines.host_key from the keys of the machine.
func (t *tx) sumHostKeys(ctx context.Context, machineID string) error {
	return t.change(ctx, "machine", `UPDATE machines SET host_key = (
			SELECT CASE
				WHEN total(state = 'trusted') > 0 AND total(state = 'pending') > 0 THEN 'changed'
				WHEN total(state = 'trusted') > 0 THEN 'approved'
				WHEN total(state = 'pending') > 0 THEN 'pending'
				WHEN count(*) > 0 THEN 'rejected'
				ELSE 'none'
			END FROM host_keys WHERE machine_id = machines.id)
		WHERE id = ?`, machineID)
}

// MachinesNow reads the open findings of all machines from the index that has
// them in the order of the machines.
func (t *tx) MachinesNow(ctx context.Context, limit int) ([]core.MachineNow, error) {
	open, _, err := t.openNumbers(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, byMachine)
	if err != nil {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (m core.MachineNow, err error) {
		return m, row.Scan(&m.ID, &m.Name, &m.Failed, at{&m.LastGoodScanAt}, &m.Exposed, &m.ByVersion, &m.Other, &m.Uncovered)
	}, `SELECT m.id, m.name, m.last_error != '', m.last_good_scan_at, coalesce(n.exposed, 0), coalesce(n.version, 0), coalesce(n.found - n.exposed - n.version, 0), m.version_state IN ('partial', 'none') OR m.end_of_support != '' FROM machines m
		LEFT JOIN (SELECT f.machine, sum(f.n) AS found, coalesce(sum(f.n) FILTER (WHERE `+exposedFacet+`), 0) AS exposed, coalesce(sum(f.n) FILTER (WHERE `+versionFacet+`), 0) AS version FROM `+open.from+` GROUP BY f.machine) n ON n.machine = m.seq
		WHERE m.enabled AND m.removed_at = 0 ORDER BY m.name COLLATE NOCASE, m.seq LIMIT ?`, append(open.args, limit)...)
}
