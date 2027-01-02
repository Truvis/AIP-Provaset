package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"provaset/internal/console/core"
)

const discoveryColumns = "id, network, ports_json, state, error, requested_by, total, done, found, new_hosts, created_at, started_at, finished_at, left_out, details_json"

func scanDiscovery(row scanner) (core.Discovery, error) {
	var d core.Discovery
	return d, row.Scan(&d.ID, &d.Network, fromJSON{&d.Ports}, &d.State, &d.Error, fromJSON{&d.RequestedBy}, &d.Total, &d.Done, &d.Found, &d.New,
		at{&d.CreatedAt}, at{&d.StartedAt}, at{&d.FinishedAt}, &d.LeftOutByPerson, fromJSON{&d.DiscoveryDetails})
}

func (t *tx) Discovery(ctx context.Context, id string) (core.Discovery, error) {
	d, err := scanDiscovery(t.db.QueryRowContext(ctx, "SELECT "+discoveryColumns+" FROM discoveries WHERE id = ?", id))
	return d, missing(err, "discovery run")
}

func (t *tx) Discoveries(ctx context.Context, page core.Page) (core.List[core.Discovery], error) {
	return paged[core.Discovery]{
		columns: discoveryColumns, from: "discoveries", name: "created", keys: []string{"created_at", "id"}, desc: true, scan: scanDiscovery,
	}.page(ctx, t, page)
}

func (t *tx) DiscoveredHosts(ctx context.Context, discoveryID string, page core.Page) (core.List[core.DiscoveredHost], error) {
	p := paged[core.DiscoveredHost]{
		columns: "h.discovery_id, h.address, h.name, h.ports_json, m.id, m.name, h.seen_at, h.address_key IN (SELECT address_key FROM discovery_left_out), h.device_json",
		from:    "discovered_hosts h LEFT JOIN machines m ON m.id = h.machine_id AND m.removed_at = 0",
		name:    "address", keys: []string{"h.address_key"},
		scan: func(row scanner) (core.DiscoveredHost, error) {
			var h core.DiscoveredHost
			var m core.MachineRef
			err := row.Scan(&h.DiscoveryID, &h.Address, &h.Name, fromJSON{&h.OpenPorts}, orEmpty{&m.ID}, orEmpty{&m.Name}, at{&h.SeenAt}, &h.LeftOut, fromJSON{&h.DeviceDetails})
			if m.ID != "" {
				h.Machine = &m
			}
			return h, err
		},
	}
	p.where.add("h.discovery_id = ?", discoveryID)
	return p.page(ctx, t, page)
}

func (t *tx) InsertDiscovery(ctx context.Context, d core.Discovery) error {
	_, err := t.exec(ctx, "INSERT INTO discoveries ("+discoveryColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		d.ID, d.Network, asJSON{ports(d.Ports)}, string(d.State), d.Error, actor(d.RequestedBy), d.Total, d.Done, d.Found, d.New,
		ms(d.CreatedAt), ms(d.StartedAt), ms(d.FinishedAt), d.LeftOutByPerson, asJSON{d.DiscoveryDetails})
	return err
}

func ports(p []int) []int {
	if p == nil {
		return []int{}
	}
	return p
}

func (t *tx) UpdateDiscovery(ctx context.Context, d core.Discovery) error {
	return t.change(ctx, "discovery run", "UPDATE discoveries SET state = ?, error = ?, total = ?, done = ?, found = ?, new_hosts = ?, started_at = ?, finished_at = ?, left_out = ?, details_json = ? WHERE id = ?",
		string(d.State), d.Error, d.Total, d.Done, d.Found, d.New, ms(d.StartedAt), ms(d.FinishedAt), d.LeftOutByPerson, asJSON{d.DiscoveryDetails}, d.ID)
}

// addressKey sorts addresses of both kinds. canonical is the address as it is shown.
func addressKey(address string) (key, canonical string, err error) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return "", "", core.Invalidf("address", "%q is not an IP address.", core.Visible(address, 60))
	}
	addr = addr.Unmap().WithZone("")
	raw := addr.As16()
	return hex.EncodeToString(raw[:]), addr.String(), nil
}

func (t *tx) LeftOutAddresses(ctx context.Context) ([]core.LeftOutAddress, error) {
	return all(ctx, t, func(row scanner) (x core.LeftOutAddress, err error) {
		return x, row.Scan(&x.Address, &x.Name, fromJSON{&x.By}, at{&x.At})
	}, "SELECT address, name, left_by, left_at FROM discovery_left_out ORDER BY address_key")
}

func (t *tx) LeaveOutAddresses(ctx context.Context, list []core.LeftOutAddress) (int, error) {
	n := 0
	for _, x := range list {
		key, address, err := addressKey(x.Address)
		if err != nil {
			return n, err
		}
		added, err := t.exec(ctx, "INSERT INTO discovery_left_out (address_key, address, name, left_by, left_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", key, address, x.Name, actor(x.By), ms(x.At))
		if err != nil {
			return n, err
		}
		n += added
	}
	return n, nil
}

func (t *tx) TakeBackAddress(ctx context.Context, address string) error {
	key, _, err := addressKey(address)
	if err != nil {
		return err
	}
	return t.change(ctx, "address that is left out", "DELETE FROM discovery_left_out WHERE address_key = ?", key)
}

func (t *tx) AddDiscoveredHosts(ctx context.Context, hosts []core.DiscoveredHost) error {
	for _, h := range hosts {
		key, address, err := addressKey(h.Address)
		if err != nil {
			return err
		}
		var machine any
		if h.Machine != nil {
			machine = null(h.Machine.ID)
		}
		if _, err := t.exec(ctx, `INSERT INTO discovered_hosts (discovery_id, address_key, address, name, ports_json, machine_id, seen_at, device_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (discovery_id, address_key) DO UPDATE SET name = excluded.name, ports_json = excluded.ports_json, machine_id = excluded.machine_id, seen_at = excluded.seen_at, device_json = excluded.device_json`,
			h.DiscoveryID, key, address, h.Name, asJSON{ports(h.OpenPorts)}, machine, ms(h.SeenAt), asJSON{h.DeviceDetails}); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) InterruptDiscoveries(ctx context.Context, when time.Time) (int, error) {
	return t.exec(ctx, "UPDATE discoveries SET state = 'interrupted', finished_at = ? WHERE state IN ('queued', 'running')", ms(when))
}

// destinationSettings are the fields of a destination that differ by kind.
type destinationSettings struct {
	Address     string   `json:"address"`
	From        string   `json:"from,omitempty"`
	Recipients  []string `json:"recipients,omitempty"`
	Username    string   `json:"username,omitempty"`
	ImplicitTLS bool     `json:"implicit_tls,omitempty"`

	DailyAt core.TimeOfDay `json:"daily_at"`
	Zone    string         `json:"zone,omitempty"`
}

const destinationColumns = "id, name, kind, settings_json, events_json, daily_json, secret_sealed IS NOT NULL, enabled, created_by, created_at"

func scanDestination(row scanner) (core.Destination, error) {
	var d core.Destination
	var s destinationSettings
	err := row.Scan(&d.ID, &d.Name, &d.Kind, fromJSON{&s}, fromJSON{&d.Events}, fromJSON{&d.Daily}, &d.HasSecret, &d.Enabled, fromJSON{&d.CreatedBy}, at{&d.CreatedAt})
	d.Address, d.From, d.Recipients, d.Username, d.ImplicitTLS = s.Address, s.From, s.Recipients, s.Username, s.ImplicitTLS
	d.DailyAt, d.Zone = s.DailyAt, s.Zone
	return d, err
}

func (t *tx) Destination(ctx context.Context, id string) (core.Destination, error) {
	d, err := scanDestination(t.db.QueryRowContext(ctx, "SELECT "+destinationColumns+" FROM destinations WHERE id = ?", id))
	return d, missing(err, "destination")
}

func (t *tx) Destinations(ctx context.Context, page core.Page) (core.List[core.Destination], error) {
	return paged[core.Destination]{
		columns: destinationColumns, from: "destinations", name: "name", keys: []string{"name", "id"}, scan: scanDestination,
	}.page(ctx, t, page)
}

func (t *tx) DestinationSecret(ctx context.Context, id string) (core.Sealed, error) {
	var s []byte
	err := t.db.QueryRowContext(ctx, "SELECT secret_sealed FROM destinations WHERE id = ?", id).Scan(&s)
	return s, missing(err, "destination")
}

func (t *tx) SubscribedDestinations(ctx context.Context, kind core.NoticeKind) ([]core.Destination, error) {
	return all(ctx, t, scanDestination, "SELECT "+destinationColumns+` FROM destinations
		WHERE enabled = 1 AND (EXISTS (SELECT 1 FROM json_each(events_json) WHERE value = ?1) OR EXISTS (SELECT 1 FROM json_each(daily_json) WHERE value = ?1))
		ORDER BY name, id`, string(kind))
}

func (t *tx) SaveDestination(ctx context.Context, d core.Destination, secret core.Sealed) error {
	if d.Events == nil {
		d.Events = []core.NoticeKind{}
	}
	if d.Daily == nil {
		d.Daily = []core.NoticeKind{}
	}
	settings := destinationSettings{d.Address, d.From, d.Recipients, d.Username, d.ImplicitTLS, d.DailyAt, d.Zone}
	_, err := t.exec(ctx, `INSERT INTO destinations (id, name, kind, settings_json, events_json, daily_json, secret_sealed, enabled, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, kind = excluded.kind, settings_json = excluded.settings_json, events_json = excluded.events_json, daily_json = excluded.daily_json,
			secret_sealed = coalesce(excluded.secret_sealed, secret_sealed), enabled = excluded.enabled`,
		d.ID, d.Name, string(d.Kind), asJSON{settings}, asJSON{d.Events}, asJSON{d.Daily}, sealed(secret), d.Enabled, actor(d.CreatedBy), ms(d.CreatedAt))
	return taken(err, "name", "There is a destination named %s already.", d.Name)
}

func (t *tx) DeleteDestination(ctx context.Context, id string) error {
	return t.change(ctx, "destination", "DELETE FROM destinations WHERE id = ?", id)
}

const deliveryFrom = "deliveries y JOIN destinations d ON d.id = y.destination_id"
const deliveryColumns = "y.id, y.destination_id, d.name, y.notice_json, y.digest, y.state, y.attempts, y.next_attempt_at, y.last_error, y.created_at, y.delivered_at"

func scanDelivery(row scanner) (core.Delivery, error) {
	var y core.Delivery
	return y, row.Scan(&y.ID, &y.DestinationID, &y.DestinationName, fromJSON{&y.Notice}, &y.Digest, &y.State, &y.Attempts, at{&y.NextAttemptAt},
		&y.LastError, at{&y.CreatedAt}, at{&y.DeliveredAt})
}

func (t *tx) Deliveries(ctx context.Context, destinationID string, page core.Page) (core.List[core.Delivery], error) {
	p := paged[core.Delivery]{
		columns: deliveryColumns, from: deliveryFrom, name: "created", keys: []string{"y.created_at", "y.id"}, desc: true, scan: scanDelivery,
	}
	if destinationID != "" {
		p.where.add("y.destination_id = ?", destinationID)
	}
	return p.page(ctx, t, page)
}

// DueDeliveries has the messages whose time has come. No message waits for more than a day
// or a night, so one with a time far ahead got it from a clock that ran ahead, and goes too.
func (t *tx) DueDeliveries(ctx context.Context, now time.Time, limit int) ([]core.Delivery, error) {
	return all(ctx, t, scanDelivery, "SELECT "+deliveryColumns+` FROM (SELECT *, row_number() OVER (PARTITION BY destination_id ORDER BY created_at, id) AS place
			FROM deliveries WHERE state = 'pending' AND (next_attempt_at <= ? OR next_attempt_at > ?)) y JOIN destinations d ON d.id = y.destination_id
		WHERE d.enabled = 1 AND y.place <= ? ORDER BY y.destination_id, y.place`, ms(now), ms(now.Add(48*time.Hour)), limit)
}

func (t *tx) Delivery(ctx context.Context, id string) (core.Delivery, error) {
	y, err := scanDelivery(t.db.QueryRowContext(ctx, "SELECT "+deliveryColumns+" FROM "+deliveryFrom+" WHERE y.id = ?", id))
	return y, missing(err, "delivery")
}

func (t *tx) InsertDelivery(ctx context.Context, y core.Delivery) error {
	_, err := t.exec(ctx, `INSERT INTO deliveries (id, destination_id, event, notice_json, digest, state, attempts, next_attempt_at, last_error, created_at, delivered_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		y.ID, y.DestinationID, string(y.Notice.Kind), asJSON{y.Notice}, y.Digest, string(y.State), y.Attempts, ms(y.NextAttemptAt), y.LastError, ms(y.CreatedAt), ms(y.DeliveredAt))
	return err
}

func (t *tx) UpdateDelivery(ctx context.Context, y core.Delivery) error {
	return t.change(ctx, "delivery", "UPDATE deliveries SET state = ?, attempts = ?, next_attempt_at = ?, last_error = ?, delivered_at = ? WHERE id = ?",
		string(y.State), y.Attempts, ms(y.NextAttemptAt), y.LastError, ms(y.DeliveredAt), y.ID)
}

func (t *tx) DeleteOldDeliveries(ctx context.Context, before time.Time) (int, error) {
	return t.exec(ctx, `DELETE FROM deliveries WHERE state != 'pending' AND created_at < ? AND id NOT IN (
			SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY destination_id ORDER BY created_at DESC, id DESC) AS place FROM deliveries WHERE state = 'delivered') WHERE place = 1
			UNION ALL
			SELECT id FROM (SELECT y.id, row_number() OVER (PARTITION BY y.destination_id ORDER BY y.created_at, y.id) AS place FROM deliveries y WHERE y.state = 'failed'
				AND NOT EXISTS (SELECT 1 FROM deliveries z WHERE z.destination_id = y.destination_id AND z.state = 'delivered' AND (z.created_at, z.id) > (y.created_at, y.id))) WHERE place = 1)`, ms(before))
}

func (t *tx) DestinationHealth(ctx context.Context, id string) (core.DestinationHealth, error) {
	var h core.DestinationHealth
	// What was not tried yet says nothing: a message waits for its first try, for the daily
	// summary, or behind another one.
	const tried = "destination_id = ? AND (state = 'failed' OR state = 'pending' AND attempts > 0)"
	var created int64
	var last string
	err := t.db.QueryRowContext(ctx, "SELECT id, created_at, delivered_at FROM deliveries WHERE destination_id = ? AND state = 'delivered' ORDER BY created_at DESC, id DESC LIMIT 1", id).Scan(&last, &created, at{&h.LastDelivered})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return h, err
	}
	if err = t.db.QueryRowContext(ctx, "SELECT coalesce(min(created_at), 0) FROM deliveries WHERE "+tried+" AND (created_at, id) > (?, ?)", id, created, last).Scan(at{&h.FailingSince}); err != nil {
		return h, err
	}
	if !h.FailingSince.IsZero() {
		err = t.db.QueryRowContext(ctx, "SELECT last_error FROM deliveries WHERE "+tried+" AND last_error != '' AND (created_at, id) > (?, ?) ORDER BY created_at DESC, id DESC LIMIT 1", id, created, last).Scan(&h.Error)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return h, err
		}
	}
	return h, t.db.QueryRowContext(ctx, `SELECT count(*) > 0, count(*) FILTER (WHERE state = 'pending' AND attempts > 0), coalesce(min(next_attempt_at) FILTER (WHERE state = 'pending' AND attempts > 0), 0)
		FROM deliveries WHERE destination_id = ?`, id).Scan(&h.Any, &h.Waiting, at{&h.NextTry})
}

func scanAudit(row scanner) (core.AuditEntry, error) {
	var e core.AuditEntry
	return e, row.Scan(at{&e.At}, &e.By.Kind, &e.By.ID, &e.By.Name, &e.Address, &e.Action, &e.Object.Kind, &e.Object.ID, &e.Object.Name,
		&e.Outcome, fromJSON{&e.Details})
}

const auditColumns = "at, actor_kind, actor_id, actor_name, address, action, object_kind, object_id, object_name, outcome, details_json"

func (t *tx) AuditEntries(ctx context.Context, f core.AuditFilter, page core.Page) (core.List[core.AuditEntry], error) {
	c, err := auditConds(f)
	if err != nil {
		return core.List[core.AuditEntry]{}, err
	}
	return paged[core.AuditEntry]{
		columns: auditColumns, from: "audit", where: c, name: "seq", keys: []string{"seq"}, desc: true, scan: scanAudit,
	}.page(ctx, t, page)
}

func (t *tx) CountAudit(ctx context.Context, f core.AuditFilter) (n int, err error) {
	c, err := auditConds(f)
	if err != nil {
		return 0, err
	}
	err = t.db.QueryRowContext(ctx, "SELECT count(*) FROM audit"+c.where(), c.args...).Scan(&n)
	return n, err
}

func auditConds(f core.AuditFilter) (conds, error) {
	var c conds
	// "/" follows "." in ASCII, so this is every action that starts with a.
	begins := func(a string) (string, []any) {
		return "action >= ? AND action < ?", []any{a, strings.TrimSuffix(a, ".") + "/"}
	}
	switch a := string(f.Action); {
	case a == "":
	case strings.HasSuffix(a, "."):
		cond, args := begins(a)
		c.add(cond, args...)
	default:
		c.add("action = ?", a)
	}
	if f.Area != "" {
		var parts []string
		var args []any
		for _, a := range f.Area.Prefixes() {
			cond, two := begins(a)
			parts, args = append(parts, cond), append(args, two...)
		}
		if len(parts) == 0 {
			return c, core.Invalidf("area", "The audit log has no area %q.", core.Visible(string(f.Area), 40))
		}
		c.add("("+strings.Join(parts, " OR ")+")", args...)
	}
	if f.ActorID != "" {
		c.add("actor_id = ?", f.ActorID)
	}
	switch f.Who {
	case "":
	case core.AuditByToken, core.AuditBySystem:
		c.add("actor_kind = ?", string(f.Who))
	case core.AuditByNobody:
		c.add("actor_id = ''")
	default:
		return c, core.Invalidf("who", "The audit log knows tokens, the console itself and nobody.")
	}
	if f.ObjectID != "" {
		c.add("object_id = ?", f.ObjectID)
	}
	if f.Query != "" {
		c.add(`object_name LIKE ? ESCAPE '\'`, contains(f.Query))
	}
	if f.Address != "" {
		c.add("address = ?", f.Address)
	}
	if f.Outcome != "" {
		c.add("outcome = ?", string(f.Outcome))
	}
	if !f.From.IsZero() {
		c.add("at >= ?", ms(f.From))
	}
	if !f.To.IsZero() {
		c.add("at < ?", ms(f.To))
	}
	return c, nil
}

func (t *tx) AddAudit(ctx context.Context, e core.AuditEntry) error {
	var details any = ""
	if len(e.Details) > 0 {
		details = asJSON{e.Details}
	}
	_, err := t.exec(ctx, "INSERT INTO audit ("+auditColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		ms(e.At), string(e.By.Kind), e.By.ID, e.By.Name, e.Address, string(e.Action), e.Object.Kind, e.Object.ID, e.Object.Name, string(e.Outcome), details)
	return err
}

func (t *tx) PurgeAudit(ctx context.Context, before time.Time) (int, error) {
	if _, err := t.exec(ctx, "UPDATE audit_purge SET before = ?", ms(before)); err != nil {
		return 0, err
	}
	n, err := t.exec(ctx, "DELETE FROM audit WHERE at < ?", ms(before))
	if err != nil {
		return 0, err
	}
	_, err = t.exec(ctx, "UPDATE audit_purge SET before = 0")
	return n, err
}

func (t *tx) Setting(ctx context.Context, key string) (core.Setting, error) {
	s := core.Setting{Key: key}
	var value string
	err := t.db.QueryRowContext(ctx, "SELECT value_json, value_sealed, updated_at, updated_by FROM settings WHERE key = ?", key).
		Scan(&value, (*[]byte)(&s.Sealed), at{&s.UpdatedAt}, fromJSON{&s.UpdatedBy})
	if value != "" {
		s.Value = []byte(value)
	}
	return s, missing(err, "setting")
}

func (t *tx) SetSetting(ctx context.Context, s core.Setting) error {
	if (len(s.Value) == 0) == (len(s.Sealed) == 0) {
		return core.Invalidf("value", "A setting has either a value or a sealed secret.")
	}
	if len(s.Value) > 0 && !json.Valid(s.Value) {
		return core.Invalidf("value", "The value of a setting must be JSON.")
	}
	_, err := t.exec(ctx, `INSERT INTO settings (key, value_json, value_sealed, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json, value_sealed = excluded.value_sealed, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		s.Key, string(s.Value), sealed(s.Sealed), ms(s.UpdatedAt), actor(s.UpdatedBy))
	return err
}

func (t *tx) DeleteSetting(ctx context.Context, key string) error {
	_, err := t.exec(ctx, "DELETE FROM settings WHERE key = ?", key)
	return err
}

// sealedColumn is a column that holds secrets of the vault. key is the
// column that names the row in core.SecretRef.
type sealedColumn struct{ table, key, column string }

// sealedColumns lists all of them. A test compares it with the schema: every
// column that ends in "_sealed" must be here, or a rotation of the master key
// would leave a secret behind that nobody can open.
var sealedColumns = []sealedColumn{
	{"credentials", "id", "private_key_sealed"},
	{"credentials", "id", "passphrase_sealed"},
	{"users", "id", "totp_secret_sealed"},
	{"destinations", "id", "secret_sealed"},
	{"settings", "key", "value_sealed"},
}

func (t *tx) WalkSecrets(ctx context.Context, f func(core.SecretRef, core.Sealed) (core.Sealed, error)) (int, error) {
	type secret struct {
		key    string
		sealed core.Sealed
	}
	total := 0
	for _, c := range sealedColumns {
		// The names come from the list above and never from input.
		rows, err := all(ctx, t, func(row scanner) (s secret, err error) { return s, row.Scan(&s.key, (*[]byte)(&s.sealed)) },
			"SELECT "+c.key+", "+c.column+" FROM "+c.table+" WHERE "+c.column+" IS NOT NULL ORDER BY "+c.key)
		if err != nil {
			return total, err
		}
		for _, s := range rows {
			next, err := f(core.SecretRef{Table: c.table, Row: s.key, Field: strings.TrimSuffix(c.column, "_sealed")}, s.sealed)
			if err != nil {
				return total, err
			}
			if len(next) == 0 {
				return total, core.Internal(errNoSecret)
			}
			if err := t.change(ctx, "secret", "UPDATE "+c.table+" SET "+c.column+" = ? WHERE "+c.key+" = ?", sealed(next), s.key); err != nil {
				return total, err
			}
			total++
		}
	}
	return total, nil
}
