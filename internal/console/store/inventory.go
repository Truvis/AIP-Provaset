package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"provaset/internal/console/core"
)

func (t *tx) Inventory(ctx context.Context, machineID string) (*core.Inventory, error) {
	var packed []byte
	err := t.db.QueryRowContext(ctx, "SELECT contents FROM machine_inventory WHERE machine = (SELECT seq FROM machines WHERE id = ?)", machineID).Scan(&packed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := unpack(packed)
	if err != nil {
		return nil, err
	}
	var inv core.Inventory
	return &inv, json.Unmarshal(data, &inv)
}

func (t *tx) SaveInventory(ctx context.Context, machineID string, inv *core.Inventory) error {
	machine, err := t.liveMachine(ctx, machineID)
	if err != nil {
		return err
	}
	if inv == nil {
		// The packages could not be read. What was installed before says
		// nothing about now, and an old command could name a package that is
		// gone.
		if _, err := t.exec(ctx, "DELETE FROM machine_inventory WHERE machine = ?", machine); err != nil {
			return err
		}
		if _, err := t.exec(ctx, "DELETE FROM installed WHERE machine = ?", machine); err != nil {
			return err
		}
		_, err = t.exec(ctx, "DELETE FROM fix_installed WHERE machine = ?", machine)
		return err
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	var known string
	var listed bool
	if err := t.db.QueryRowContext(ctx, "SELECT sha256, listed FROM machine_inventory WHERE machine = ?", machine).Scan(&known, &listed); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if known != digest {
		packed, err := pack(data)
		if err != nil {
			return err
		}
		if _, err := t.exec(ctx, "INSERT INTO machine_inventory (machine, sha256, contents) VALUES (?, ?, ?) ON CONFLICT (machine) DO UPDATE SET sha256 = excluded.sha256, contents = excluded.contents",
			machine, digest, packed); err != nil {
			return err
		}
	}
	if known != digest || !listed {
		if err := t.listInstalled(ctx, machine, inv); err != nil {
			return err
		}
	}
	return t.saveInstalled(ctx, machine, inv)
}

// listInstalled writes the packages of a machine by their source. Only what is
// different is written: an update changes a few of a thousand.
func (t *tx) listInstalled(ctx context.Context, machine int64, inv *core.Inventory) error {
	list := asJSON{inv.Packages}
	for _, name := range []string{"value ->> 'n'", "coalesce(value ->> 's', value ->> 'n')"} {
		if _, err := t.exec(ctx, "INSERT INTO installed_names (name) SELECT DISTINCT "+name+" AS name FROM json_each(?) WHERE name NOT IN (SELECT name FROM installed_names) ORDER BY 1", list); err != nil {
			return err
		}
	}
	const now = `SELECT s.seq, p.seq, value ->> 'v' FROM json_each(?2) JOIN installed_names p ON p.name = value ->> 'n' JOIN installed_names s ON s.name = coalesce(value ->> 's', value ->> 'n')`
	if _, err := t.exec(ctx, "DELETE FROM installed WHERE machine = ?1 AND (source, package, version) NOT IN ("+now+")", machine, list); err != nil {
		return err
	}
	if _, err := t.exec(ctx, "INSERT INTO installed (source, package, version, machine) SELECT x.*, ?1 FROM ("+now+") x WHERE 1 ON CONFLICT DO NOTHING", machine, list); err != nil {
		return err
	}
	_, err := t.exec(ctx, "UPDATE machine_inventory SET listed = 1 WHERE machine = ?", machine)
	return err
}

// installedOf returns the packages with one of the names, or that were built from
// a source with one of them, by the number of the machine.
func (t *tx) installedOf(ctx context.Context, names []string) (map[int64][]core.InstalledPackage, error) {
	type found struct {
		machine int64
		p       core.InstalledPackage
	}
	out := map[int64][]core.InstalledPackage{}
	rows, err := all(ctx, t, func(row scanner) (x found, err error) {
		return x, row.Scan(&x.machine, &x.p.Source, &x.p.Name, &x.p.Version)
	}, `SELECT i.machine, s.name, p.name, i.version FROM installed i JOIN installed_names s ON s.seq = i.source JOIN installed_names p ON p.seq = i.package
		WHERE i.source IN (SELECT seq FROM installed_names WHERE name IN (SELECT value FROM json_each(?1)))
		UNION SELECT i.machine, s.name, p.name, i.version FROM installed_names p CROSS JOIN installed i INDEXED BY installed_package ON i.package = p.seq JOIN installed_names s ON s.seq = i.source
		WHERE p.name IN (SELECT value FROM json_each(?1)) ORDER BY 1, 3, 4`, asJSON{notNil(names)})
	if err != nil {
		return nil, err
	}
	for _, x := range rows {
		out[x.machine] = append(out[x.machine], x.p)
	}
	// Machines of version 1 that no scan has read since the upgrade.
	type packed struct {
		machine  int64
		contents []byte
	}
	old, err := all(ctx, t, func(row scanner) (p packed, err error) { return p, row.Scan(&p.machine, &p.contents) }, "SELECT machine, contents FROM machine_inventory WHERE listed = 0")
	if err != nil {
		return nil, err
	}
	for _, o := range old {
		data, err := unpack(o.contents)
		if err != nil {
			return nil, err
		}
		var inv core.Inventory
		if err := json.Unmarshal(data, &inv); err != nil {
			return nil, err
		}
		for _, p := range inv.Packages {
			if p.Source == "" {
				p.Source = p.Name
			}
			if slices.Contains(names, p.Source) || slices.Contains(names, p.Name) {
				out[o.machine] = append(out[o.machine], p)
			}
		}
	}
	return out, nil
}

// saveInstalled writes the packages behind each update that the machine has
// open findings for. Only what is different is written.
func (t *tx) saveInstalled(ctx context.Context, machine int64, inv *core.Inventory) error {
	type fix struct {
		seq  int64
		text string
	}
	fixes, err := all(ctx, t, func(row scanner) (f fix, err error) { return f, row.Scan(&f.seq, &f.text) }, "SELECT seq, fix FROM fixes WHERE seq IN ("+openFixes+")", machine)
	if err != nil {
		return err
	}
	list := make([]core.Fix, len(fixes))
	for i, f := range fixes {
		list[i], _ = core.FixFromStored(f.text)
	}
	installed := inv.InstalledFor(list)
	type row struct {
		Fix      int64    `json:"fix"`
		Packages []string `json:"packages"`
	}
	rows := []row{}
	for _, f := range fixes {
		if names := installed[f.text]; len(names) > 0 {
			rows = append(rows, row{f.seq, names})
		}
	}
	if _, err := t.exec(ctx, "DELETE FROM fix_installed WHERE machine = ?1 AND fix NOT IN (SELECT value ->> 'fix' FROM json_each(?2))", machine, asJSON{rows}); err != nil {
		return err
	}
	_, err = t.exec(ctx, `INSERT INTO fix_installed (fix, machine, packages) SELECT value ->> 'fix', ?1, value ->> 'packages' FROM json_each(?2) WHERE 1
		ON CONFLICT (fix, machine) DO UPDATE SET packages = excluded.packages WHERE packages != excluded.packages`, machine, asJSON{rows})
	return err
}

// openFixes selects the updates of the open findings of a machine.
const openFixes = "SELECT DISTINCT fix FROM open_by_machine_fix WHERE machine = ?"

func (t *tx) InstalledPackages(ctx context.Context, fix core.Fix, machineID string) ([]string, error) {
	var c conds
	c.add("i.fix = (SELECT seq FROM fixes WHERE fix = ?)", core.StoredFix(fix))
	if machineID != "" {
		c.add("i.machine = (SELECT seq FROM machines WHERE id = ?)", machineID)
	}
	lists, err := all(ctx, t, func(row scanner) (names []string, err error) { return names, row.Scan(fromJSON{&names}) }, "SELECT DISTINCT i.packages FROM fix_installed i"+c.where(), c.args...)
	if err != nil {
		return nil, err
	}
	out := slices.Concat(lists...)
	slices.Sort(out)
	return slices.Compact(out), nil
}

func (t *tx) EarlierFindings(ctx context.Context, machineID string) ([]core.EarlierFinding, error) {
	return all(ctx, t, func(row scanner) (f core.EarlierFinding, err error) {
		var fix string
		err = row.Scan(&f.DetectionID, &f.Origin, &fix, &f.Closed, &f.Added, &f.TookOver, &f.Feed)
		f.Fix, _ = core.FixFromStored(fix)
		return f, err
	}, `SELECT id, origin, fix, closed, automatic AND NOT took_over, took_over,
			origin = 'feed' OR took_over AND EXISTS (SELECT 1 FROM finding_events e JOIN snapshots s ON s.seq = e.before
				WHERE e.finding = l.seq AND e.kind = 'changed' AND json_extract(s.snapshot, '$.origin') = 'feed' AND json_extract(s.snapshot, '$.state') = 'open')
		FROM (SELECT f.seq AS seq, d.id AS id, f.origin AS origin, x.fix AS fix, f.state != 'open' AS closed,
				r.result_json IS NOT NULL AND json_type(r.result_json, '$.automatic') IS NOT NULL AS automatic, r.result_json IS NOT NULL AND json_type(r.result_json, '$.automatic.took_over') IS NOT NULL AS took_over
			FROM findings f JOIN detections d ON d.seq = f.detection JOIN fixes x ON x.seq = f.fix LEFT JOIN finding_results r ON r.finding = f.seq AND f.origin = 'detection' AND f.reviewed = 0
			WHERE f.machine = (SELECT seq FROM machines WHERE id = ?) AND f.state != 'removed') l`, machineID)
}

func (t *tx) FindingsOn(ctx context.Context, machineID string, detectionIDs []string) (map[string]core.Finding, error) {
	rows, err := all(ctx, t, t.scanFinding, "SELECT "+findingColumns+" FROM "+findingFrom+
		" WHERE f.machine = (SELECT seq FROM machines WHERE id = ?) AND f.detection IN (SELECT seq FROM detections WHERE id IN (SELECT value FROM json_each(?)))", machineID, asJSON{notNil(detectionIDs)})
	out := make(map[string]core.Finding, len(rows))
	for _, f := range rows {
		out[f.DetectionID] = f
	}
	return out, err
}
