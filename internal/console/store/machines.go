package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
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
	m.access_level, m.error_kind, m.facts_json, m.unknown_json, m.lost_json, m.access_since, m.read_until,
	m.last_scan_at, m.last_good_scan_at, m.last_error, m.os, m.created_by, m.created_at, m.disabled_at, m.removed_at, m.version_state, m.end_of_support, m.old_programs_json, m.containers_json`

func (t *tx) scanMachine(row scanner) (core.Machine, error) {
	var m core.Machine
	err := row.Scan(&m.ID, &m.Name, &m.Kind, &m.Target, orEmpty{&m.CredentialID}, orEmpty{&m.CredentialName},
		fromJSON{&m.Tags}, &m.Enabled, &m.Notes, &m.Importance, &m.Internet, &m.Owner, &m.HostKey, at{&m.AccessCheckedAt},
		&m.Access.Level, &m.Access.ErrorKind, names{&m.Access.Facts}, names{&m.Access.Unknown}, names{&m.Access.Lost}, at{&m.Access.Since}, at{&m.Access.ReadUntil},
		at{&m.LastScanAt}, at{&m.LastGoodScanAt}, &m.LastError, &m.OS, fromJSON{&m.CreatedBy}, at{&m.CreatedAt}, at{&m.DisabledAt}, at{&m.RemovedAt}, &m.VersionState, &m.EndOfSupport, fromJSON{&m.OldPrograms}, fromJSON{&m.Containers})
	m.Outdated = core.Outdated(m.LastGoodScanAt, t.now)
	return m, err
}

// scanWholeMachine reads machineColumns and m.version_json.
func (t *tx) scanWholeMachine(row scanner) (core.Machine, error) {
	var v core.VersionCheck
	m, err := t.scanMachine(followed{row, []any{fromJSON{&v}}})
	if err == nil && v.State != core.VersionUnused {
		m.Versions = &v
	}
	return m, err
}

func (t *tx) Machine(ctx context.Context, id string) (core.Machine, error) {
	m, err := t.scanWholeMachine(t.db.QueryRowContext(ctx, "SELECT "+machineColumns+", m.version_json FROM "+machineFrom+" WHERE m.id = ?", id))
	return m, missing(err, "machine")
}

func (t *tx) MachineByTarget(ctx context.Context, target string) (core.Machine, error) {
	m, err := t.scanMachine(t.db.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM "+machineFrom+" WHERE m.target = ? AND m.removed_at = 0", target))
	return m, missing(err, "machine")
}

func (t *tx) Machines(ctx context.Context, f core.MachineFilter, sort core.MachineSort, order core.Order, page core.Page) (core.List[core.Machine], error) {
	list, err := t.machineList(f, sort, order)
	if err != nil {
		return core.List[core.Machine]{}, err
	}
	return list.page(ctx, t, page)
}

func (t *tx) MachineNeighbours(ctx context.Context, id string, f core.MachineFilter, sort core.MachineSort, order core.Order) (core.Neighbours, error) {
	list, err := t.machineList(f, sort, order)
	if err != nil {
		return core.Neighbours{}, err
	}
	return list.neighbours(ctx, t, "m.id", id)
}

// CountMachines counts with one query. A machine that is switched off counts
// as not checked.
func (t *tx) CountMachines(ctx context.Context, f core.MachineFilter, by core.MachineGrouping) ([]core.MachineCount, error) {
	from, key := "machines m", ""
	switch by {
	case core.GroupNothing:
		key = "''"
	case core.GroupOwner:
		key = "m.owner"
	case core.GroupOS:
		key = "m.os"
	case core.GroupTrouble:
		key = t.trouble()
	case core.GroupTag:
		from, key = "machines m LEFT JOIN machine_tags g ON g.machine = m.seq", "coalesce(g.tag, '')"
	default:
		return nil, core.Invalidf("group", "Machines cannot be grouped by %q.", core.Visible(string(by), 40))
	}
	c, err := t.machineConds(f)
	if err != nil {
		return nil, err
	}
	out, err := all(ctx, t, func(row scanner) (n core.MachineCount, err error) {
		return n, row.Scan(&n.Key, &n.Machines, &n.NotChecked, &n.Exposed)
	}, `SELECT k, count(*), count(*) FILTER (WHERE bad), count(*) FILTER (WHERE exposed) FROM (SELECT `+key+` AS k, m.enabled = 0 OR `+t.trouble()+` != '' AS bad,
			EXISTS (SELECT 1 FROM findings f WHERE f.machine = m.seq AND f.state = 'open' AND f.accepted_until <= ? AND `+exposedFacet+`) AS exposed FROM `+from+c.where()+`)
		GROUP BY k COLLATE NOCASE ORDER BY k = '', k COLLATE NOCASE`, append([]any{t.now.UnixMilli()}, c.args...)...)
	if by == core.GroupNothing && len(out) == 0 && err == nil {
		out = append(out, core.MachineCount{})
	}
	return out, err
}

// machineList is the list of machines with a filter in an order.
func (t *tx) machineList(f core.MachineFilter, sort core.MachineSort, order core.Order) (paged[core.Machine], error) {
	keys := map[core.MachineSort][]string{
		"":                       {"m.name", "m.id"},
		core.SortMachineName:     {"m.name", "m.id"},
		core.SortMachineLastScan: {"m.last_scan_at", "m.id"},
		core.SortMachineCreated:  {"m.created_at", "m.id"},
		core.SortMachineAccess:   {accessRank, "m.name", "m.id"},
	}[sort]
	if sort == core.SortMachineFindings {
		// The time is part of the query, because it is a sort key. It is a
		// number that this program made.
		keys = []string{"coalesce((SELECT max(f.urgency) FROM findings f WHERE f.machine = m.seq AND f.state = 'open' AND f.accepted_until <= " + strconv.FormatInt(t.now.UnixMilli(), 10) + "), -1)", "m.name", "m.id"}
	}
	if keys == nil {
		return paged[core.Machine]{}, core.Invalidf("sort", "Machines cannot be sorted by %q.", core.Visible(string(sort), 40))
	}
	c, err := t.machineConds(f)
	return paged[core.Machine]{columns: machineColumns, from: machineFrom, where: c, name: "m" + string(sort), keys: keys, desc: bool(order), scan: t.scanMachine}, err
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
		c.add(`(m.name LIKE ? ESCAPE '\' OR m.target LIKE ? ESCAPE '\' OR m.notes LIKE ? ESCAPE '\')`, like, like, like)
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
		{t.trouble(), string(f.Trouble)}, {"m.os", f.OS},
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
	if f.WaitsForRestart {
		c.add("m.old_programs_json != ''")
	}
	switch f.Containers {
	case "":
	case core.ContainersRun:
		c.add(containersRun)
	case core.ContainersNotKnown:
		c.add(containersNotKnown)
	default:
		return c, core.Invalidf("containers", "There is no machine filter %q.", core.Visible(string(f.Containers), 40))
	}
	if f.Checked != nil {
		c.add("m.enabled = 1 AND ("+t.trouble()+" = '') = ?", *f.Checked)
	}
	if f.NoOwner {
		c.add("m.owner = ''")
	}
	if f.NoTag {
		c.add("m.seq NOT IN (SELECT machine FROM machine_tags)")
	}
	if f.NoOS {
		c.add("m.os = ''")
	}
	if f.Unit != "" {
		placeConds(&c, "m.seq", core.FindingFilter{Units: []string{f.Unit}})
	}
	if f.NoUnit {
		placeConds(&c, "m.seq", core.FindingFilter{Units: []string{""}})
	}
	if f.AddedWithin > 0 {
		c.add("m.created_at >= ?", ms(t.now.AddDate(0, 0, -f.AddedWithin)))
	}
	open := "EXISTS (SELECT 1 FROM findings f WHERE f.machine = m.seq AND f.state = 'open' AND f.accepted_until <= ?"
	now := t.now.UnixMilli()
	switch f.Findings {
	case "":
	case core.FindingsExposed:
		c.add(open+" AND "+exposedFacet+")", now)
	case core.FindingsByVersion:
		c.add(open+" AND "+versionFacet+") AND NOT "+open+" AND "+exposedFacet+")", now, now)
	case core.FindingsOther:
		c.add(open+") AND NOT "+open+" AND f.facet >= 288)", now, now)
	case core.FindingsNone:
		c.add("m.last_good_scan_at > 0 AND NOT "+open+")", now)
	default:
		return c, core.Invalidf("findings", "There is no machine filter %q.", core.Visible(string(f.Findings), 40))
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

// A machine with containers, or one of which nobody knows. The column is empty
// when a scan has found none.
const (
	containersRun = "CASE WHEN m.containers_json = '' THEN 0 ELSE json_extract(m.containers_json, '$.count') > 0 END"
	// uncovered is a machine of which a good scan could not check everything.
	uncovered          = "(m.version_state NOT IN ('', 'full') OR m.end_of_support != '' OR " + containersRun + " OR " + containersNotKnown + ")"
	containersNotKnown = "CASE WHEN m.containers_json = '' THEN 0 ELSE json_extract(m.containers_json, '$.count') = 0 AND coalesce(json_extract(m.containers_json, '$.unknown'), '') != '' END"
)

// trouble is core.TroubleOf in SQL. TestTroubleInTheStore compares the two. The
// time is part of the query, because the expression stands in many places. It is
// a number that this program made.
func (t *tx) trouble() string {
	return strings.NewReplacer("$fresh", strconv.FormatInt(t.now.Add(-core.FreshDays*24*time.Hour).UnixMilli(), 10),
		"$ahead", strconv.FormatInt(t.now.Add(core.ClockSlack).UnixMilli(), 10)).Replace(troubleOf)
}

const troubleOf = `CASE
	WHEN m.host_key = 'changed' THEN 'host_key_changed'
	WHEN m.last_good_scan_at = 0 AND m.kind = 'ssh' AND m.credential_id IS NULL THEN 'not_set_up'
	WHEN m.last_good_scan_at = 0 AND m.kind = 'ssh' AND m.host_key != 'approved' AND NOT (m.host_key = 'none' AND m.access_level = 'none' AND m.error_kind IN ('unreachable', 'timeout')) THEN 'host_key_waits'
	WHEN m.last_good_scan_at = 0 AND m.kind = 'ssh' AND m.access_checked_at = 0 AND m.last_error = '' AND m.access_level != 'none' THEN 'not_set_up'
	WHEN m.last_good_scan_at = 0 AND m.access_level != 'none' AND (m.last_error = '' OR m.access_level != '') THEN 'never_scanned'
	WHEN m.last_error = '' AND m.access_level != 'none' THEN CASE WHEN m.last_good_scan_at < $fresh OR m.last_good_scan_at > $ahead THEN 'outdated' ELSE '' END
	WHEN m.error_kind = '' AND m.access_level IN ('full', 'reduced') THEN 'repaired'
	WHEN m.error_kind = 'host_key' THEN 'host_key_waits'
	WHEN m.error_kind = 'unreachable' THEN CASE WHEN instr(m.last_error, 'refused') > 0 THEN 'refused' ELSE 'no_answer' END
	WHEN m.error_kind IN ('login', 'timeout', 'platform', 'no_facts') THEN m.error_kind
	ELSE 'other' END`

// accessRank sorts machines by how well they are read, the worst first.
const accessRank = `CASE WHEN m.access_level = 'none' THEN 0 WHEN m.last_good_scan_at = 0 THEN 1 WHEN m.lost_json != '[]' THEN 2 WHEN m.access_level = 'reduced' THEN 3 ELSE 4 END`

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
	return all(ctx, t, t.scanMachine, "SELECT "+machineColumns+" FROM "+machineFrom+c.where()+" ORDER BY m.name, m.id", c.args...)
}

func (t *tx) SelectMachines(ctx context.Context, ids, tags []string) ([]core.Machine, error) {
	if len(ids) == 0 && len(tags) == 0 {
		return []core.Machine{}, nil
	}
	// json_each keeps the number of arguments constant, whatever the number
	// of machines.
	return all(ctx, t, t.scanMachine, "SELECT "+machineColumns+" FROM "+machineFrom+` WHERE m.enabled = 1 AND m.removed_at = 0 AND (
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
			count(*) FILTER (WHERE enabled = 1 AND `+t.trouble()+` != ''),
			count(*) FILTER (WHERE enabled = 1 AND version_state IN ('none', 'unread', 'undecided') AND `+t.trouble()+` = ''),
			count(*) FILTER (WHERE enabled = 1 AND version_state = 'none'),
			count(*) FILTER (WHERE enabled = 1 AND version_state = 'partial' AND kind != 'web'),
			count(*) FILTER (WHERE enabled = 1 AND version_state = 'unread'),
			count(*) FILTER (WHERE enabled = 1 AND version_state != '' AND kind = 'web'),
			count(*) FILTER (WHERE enabled = 1 AND end_of_support != ''),
			count(*) FILTER (WHERE enabled = 1 AND old_programs_json != ''),
			count(*) FILTER (WHERE enabled = 1 AND `+containersRun+`),
			count(*) FILTER (WHERE enabled = 1 AND `+containersNotKnown+`),
			ifnull(max(last_scan_at) FILTER (WHERE enabled = 1), 0)
		FROM machines m WHERE removed_at = 0`, string(core.HostKeyWaiting), string(core.HostKeyChanged)).
		Scan(&h.Enabled, &h.Disabled, &h.NeverScanned, &h.LastFailed, &h.HostKeyPending, &h.HostKeyChanged, &h.ReadLess, &h.NotChecked, &h.NotCompared, &h.NoVersionData, &h.PartVersionData, &h.UnreadPackages, &h.UndecidedWeb, &h.Unsupported, &h.WaitForRestart, &h.WithContainers, &h.ContainersNotKnown, at{&h.NewestScanAt})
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
	err = t.change(ctx, "machine", `UPDATE machines SET name = ?, target = ?, credential_id = ?, notes = ?, enabled = ?, importance = ?, internet = ?, owner = ?,
			disabled_at = CASE WHEN ? THEN 0 WHEN disabled_at = 0 THEN ? ELSE disabled_at END WHERE id = ? AND removed_at = 0`,
		m.Name, m.Target, null(m.CredentialID), m.Notes, m.Enabled, string(m.Importance), string(m.Internet), m.Owner, m.Enabled, ms(when), m.ID)
	if err != nil {
		if foreign(err) {
			return core.Invalidf("credential", "The chosen key does not exist, or no longer.")
		}
		return err
	}
	if !core.SamePlace(was.Target, m.Target) {
		// A key that waits was shown at the address before, and nobody knows who answers now. One
		// that was confirmed stays: the machine is the same one as long as it has it.
		if _, err := t.exec(ctx, "DELETE FROM host_keys WHERE machine_id = ? AND state = 'pending'", m.ID); err != nil {
			return err
		}
		if err := t.sumHostKeys(ctx, m.ID); err != nil {
			return err
		}
		if _, address, ok := strings.Cut(was.Target, "@"); ok { // it stays known there: see ApprovedBefore
			if _, err := t.exec(ctx, `INSERT OR REPLACE INTO left_addresses (address, machine_name, type, key, fingerprint, last_seen_at, decided_by, decided_at, left_at)
					SELECT ?, ?, type, key, fingerprint, last_seen_at, decided_by, decided_at, ? FROM host_keys WHERE machine_id = ? AND state = 'trusted' ORDER BY decided_at DESC LIMIT 1`,
				address, was.Name, ms(when), m.ID); err != nil {
				return err
			}
		}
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
		// The approved key stays as long as the row of the machine: a new machine at the same
		// address is compared with it. See ApprovedBefore.
		{"DELETE FROM host_keys WHERE machine_id = ? AND state != 'trusted'", []any{id}},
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
	return t.change(ctx, "machine", "UPDATE machines SET access_level = ?, error_kind = ?, facts_json = ?, unknown_json = ?, lost_json = ?, access_since = ?, read_until = ? WHERE id = ? AND removed_at = 0",
		string(s.Level), string(s.ErrorKind), asJSON{notNil(s.Facts)}, asJSON{notNil(s.Unknown)}, asJSON{notNil(s.Lost)}, ms(s.Since), ms(s.ReadUntil), machineID)
}

func (t *tx) AcknowledgeAccess(ctx context.Context, machineID string, when time.Time) error {
	return t.change(ctx, "machine", "UPDATE machines SET lost_json = '[]', access_since = ?, read_until = 0 WHERE id = ? AND removed_at = 0", ms(when), machineID)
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
		os            string
	}
	rows, err := all(ctx, t, func(row scanner) (l lists, err error) {
		return l, row.Scan(names{&l.unknown}, names{&l.lost}, at{&l.since}, &l.os)
	},
		"SELECT unknown_json, lost_json, access_since, os FROM machines WHERE enabled = 1 AND removed_at = 0 AND access_level = 'reduced'")
	if err != nil {
		return o, err
	}
	never := map[string]*core.AccessGroup{}
	systems := func(g *core.AccessGroup, os string) {
		i := slices.IndexFunc(g.Systems, func(c core.SystemCount) bool { return c.OS == os })
		if i < 0 {
			i, g.Systems = len(g.Systems), append(g.Systems, core.SystemCount{OS: os})
		}
		g.Systems[i].Machines++
	}
	for _, l := range rows {
		for i := range o.Groups {
			if g := &o.Groups[i]; g.Fact != "" && slices.Contains(l.lost, g.Fact) {
				systems(g, l.os)
			}
		}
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
			systems(g, l.os)
		}
	}
	for _, g := range never {
		o.Unreadable = append(o.Unreadable, *g)
	}
	slices.SortFunc(o.Unreadable, func(a, b core.AccessGroup) int {
		return cmp.Or(cmp.Compare(b.Machines, a.Machines), strings.Compare(a.Fact, b.Fact))
	})
	for _, groups := range [][]core.AccessGroup{o.Groups, o.Unreadable} {
		for _, g := range groups {
			slices.SortFunc(g.Systems, func(a, b core.SystemCount) int { return cmp.Or(b.Machines-a.Machines, strings.Compare(a.OS, b.OS)) })
		}
	}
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
		var old, containers any = "", ""
		if len(mark.OldPrograms) > 0 {
			old = asJSON{mark.OldPrograms}
		}
		if mark.Containers != nil {
			containers = asJSON{mark.Containers}
		}
		err = t.change(ctx, "machine", "UPDATE machines SET last_scan_at = ?1, last_good_scan_at = ?1, last_error = '', os = ?2, version_state = ?4, end_of_support = ?5, version_json = ?6, last_good_scan = ?7, old_programs_json = ?8, containers_json = ?9 WHERE id = ?3 AND removed_at = 0",
			ms(mark.At), mark.OS, machineID, string(mark.Versions.State), mark.Versions.EndOfSupport, asJSON{mark.Versions}, scan, old, containers)
	}
	if err == nil && mark.Error == "" {
		err = t.saveServices(ctx, machineID, mark.Services)
	}
	if err != nil {
		return err
	}
	return t.SetAccess(ctx, machineID, mark.Access)
}

const hostKeyFrom = "host_keys k JOIN machines m ON m.id = k.machine_id"
const hostKeyColumns = "k.id, m.id, m.name, k.type, k.key, k.fingerprint, k.state, k.first_seen_at, k.last_seen_at, k.decided_by, k.decided_at, k.reason, k.compared_json, m.target, m.host_key = 'changed' AND k.state = 'pending'"

func scanHostKey(row scanner) (core.HostKey, error) {
	var k core.HostKey
	var compared core.KeyComparison
	var m core.Machine
	err := row.Scan(&k.ID, &k.Machine.ID, &k.Machine.Name, &k.Type, &k.Key, &k.Fingerprint, &k.State,
		at{&k.FirstSeenAt}, at{&k.LastSeenAt}, fromJSON{&k.DecidedBy}, at{&k.DecidedAt}, &k.Reason, fromJSON{&compared}, &m.Target, &k.Changed)
	k.Address = m.Address()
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

func (t *tx) ApprovedBefore(ctx context.Context, address string) (core.HostKey, error) {
	k, err := scanHostKey(t.db.QueryRowContext(ctx, "SELECT "+hostKeyColumns+" FROM "+hostKeyFrom+` WHERE k.state = 'trusted' AND m.removed_at > 0 AND m.kind = 'ssh'
			AND substr(m.target, instr(m.target, '@') + 1) = ?1 AND m.removed_at >= coalesce((SELECT left_at FROM left_addresses WHERE address = ?1), 0) ORDER BY m.removed_at DESC, m.seq DESC LIMIT 1`, address))
	if errors.Is(err, sql.ErrNoRows) { // no machine was deleted there, or another one has left it since then
		k = core.HostKey{State: core.HostKeyTrusted}
		err = t.db.QueryRowContext(ctx, "SELECT machine_name, type, key, fingerprint, last_seen_at, decided_by, decided_at FROM left_addresses WHERE address = ?", address).
			Scan(&k.Machine.Name, &k.Type, &k.Key, &k.Fingerprint, at{&k.LastSeenAt}, fromJSON{&k.DecidedBy}, at{&k.DecidedAt})
	}
	return k, missing(err, "host key")
}

func (t *tx) WaitingHostKeys(ctx context.Context, page core.Page) (core.List[core.HostKey], error) {
	p := paged[core.HostKey]{
		columns: hostKeyColumns, from: hostKeyFrom, name: "seen", keys: []string{"m.host_key != 'changed'", "k.first_seen_at", "k.id"}, scan: scanHostKey,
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

// MachineMarks reads the open findings of all machines once. Of the findings
// by version it takes the number alone, because there can be hundreds on each
// machine.
func (t *tx) MachineMarks(ctx context.Context) ([]core.MachineMark, error) {
	open := core.FindingFilter{States: []core.FindingState{core.FindingOpen}}
	out, err := all(ctx, t, func(row scanner) (m core.MachineMark, err error) {
		return m, row.Scan(&m.Machine.ID, &m.Machine.Name, &m.Owner, fromJSON{&m.Tags}, &m.Checked, at{&m.LastGoodScanAt}, &m.Versions, &m.Uncovered)
	}, `SELECT m.id, m.name, m.owner, (SELECT json_group_array(tag) FROM (SELECT tag FROM machine_tags WHERE machine = m.seq ORDER BY tag)), `+t.trouble()+` = '', m.last_good_scan_at, m.version_state, `+uncovered+`
		FROM machines m WHERE m.enabled = 1 AND m.removed_at = 0 ORDER BY m.name, m.id`)
	if err != nil || len(out) == 0 {
		return out, err
	}
	place := make(map[string]int, len(out))
	for i, m := range out {
		place[m.Machine.ID] = i
	}
	numbered := map[int64]int{} // the same by seq
	if _, err := all(ctx, t, func(row scanner) (seq int64, err error) {
		var id string
		err = row.Scan(&seq, &id)
		numbered[seq] = place[id]
		return seq, err
	}, "SELECT seq, id FROM machines WHERE enabled = 1 AND removed_at = 0"); err != nil {
		return nil, err
	}
	type count struct {
		machine string
		n       int
	}
	byMachineNow, _, err := t.openNumbers(ctx, open, byMachine)
	if err != nil {
		return nil, err
	}
	numbers, err := all(ctx, t, func(row scanner) (c count, err error) { return c, row.Scan(&c.machine, &c.n) },
		"SELECT m.id, n.found FROM (SELECT f.machine, sum(f.n) AS found FROM "+byMachineNow.from+" WHERE "+versionFacet+" GROUP BY f.machine) n JOIN machines m ON m.seq = n.machine", byMachineNow.args...)
	if err != nil {
		return nil, err
	}
	for _, c := range numbers {
		if i, ok := place[c.machine]; ok {
			out[i].ByVersion = c.n
		}
	}
	// The worst finding of each package. An update is for the source package,
	// so that one names the finding when it is known. The tables of numbers have
	// no package, so the findings are read for the few updates without one.
	type worst struct {
		machine, fix int64
		name         string
		verdict      int // its number in a facet, which says nothing about how urgent it is
	}
	names, unnamed := map[int64]string{}, []int64{}
	fixes, err := all(ctx, t, func(row scanner) (w worst, err error) { return w, row.Scan(&w.fix, &w.name) }, "SELECT seq, fix FROM fixes")
	if err != nil {
		return nil, err
	}
	for _, x := range fixes {
		if fix, ok := core.FixFromStored(x.name); ok && fix.Package != "" {
			names[x.fix] = fix.Package
		} else {
			unnamed = append(unnamed, x.fix)
		}
	}
	scan := func(row scanner) (w worst, err error) { return w, row.Scan(&w.machine, &w.fix, &w.name, &w.verdict) }
	byUpdate, _, err := t.openNumbers(ctx, open, byMachine, byFix)
	if err != nil {
		return nil, err
	}
	rows, err := all(ctx, t, scan, "SELECT DISTINCT f.machine, f.fix, '', f.facet / 72 FROM "+byUpdate.from+" WHERE NOT "+versionFacet, byUpdate.args...)
	if err != nil {
		return nil, err
	}
	rows = slices.DeleteFunc(rows, func(w worst) bool { return names[w.fix] == "" })
	if len(unnamed) > 0 {
		from, args, err := t.findingRows(ctx, open, "f.machine, f.fix, f.package, f.facet", " AND NOT "+versionFacet+" AND f.fix IN "+numberList(unnamed), "")
		if err != nil {
			return nil, err
		}
		others, err := all(ctx, t, scan, "SELECT DISTINCT f.machine, f.fix, coalesce(p.name, ''), f.facet / 72 FROM "+from+" LEFT JOIN packages p ON p.seq = f.package", args...)
		if err != nil {
			return nil, err
		}
		rows = append(rows, others...)
	}
	best := make([]map[string]int, len(out)) // the place in the order of urgency
	for _, w := range rows {
		i, ok := numbered[w.machine]
		if !ok {
			continue
		}
		if names[w.fix] != "" {
			w.name = names[w.fix]
		}
		if best[i] == nil {
			best[i] = map[string]int{}
		}
		place := urgency(facetVerdicts[w.verdict])
		if was, ok := best[i][w.name]; !ok || place < was {
			best[i][w.name] = place
		}
	}
	for i := range out {
		for name, x := range best[i] {
			out[i].Packages = append(out[i].Packages, core.PackageMark{Package: name, Verdict: shownVerdicts[x]})
		}
		slices.SortFunc(out[i].Packages, func(a, b core.PackageMark) int {
			return cmp.Or(urgency(a.Verdict)-urgency(b.Verdict), strings.Compare(a.Package, b.Package))
		})
	}
	return out, nil
}

// urgency is the place of a shown verdict, 0 for the most urgent one.
func urgency(v model.Verdict) int { return slices.Index(shownVerdicts, v) }

// shownVerdicts has what is not exposed at the end: when one word stands for a
// package, it must not hide that something about it is unknown.
var shownVerdicts = append(slices.DeleteFunc(core.ShownVerdicts(), func(v model.Verdict) bool { return v == model.VerdictAffectedNotExposed }), model.VerdictAffectedNotExposed)
