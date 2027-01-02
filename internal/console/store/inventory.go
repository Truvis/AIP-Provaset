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
	if err := t.db.QueryRowContext(ctx, "SELECT sha256 FROM machine_inventory WHERE machine = ?", machine).Scan(&known); err != nil && !errors.Is(err, sql.ErrNoRows) {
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
	return t.saveInstalled(ctx, machine, inv)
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
		err = row.Scan(&f.DetectionID, &f.Origin, &fix, &f.Added)
		f.Fix, _ = core.FixFromStored(fix)
		return f, err
	}, `SELECT d.id, f.origin, x.fix, CASE WHEN f.origin = 'detection' AND f.reviewed = 0 THEN coalesce((SELECT json_type(r.result_json, '$.automatic') IS NOT NULL AND json_type(r.result_json, '$.automatic.took_over') IS NULL
			FROM finding_results r WHERE r.finding = f.seq), 0) ELSE 0 END
		FROM findings f JOIN detections d ON d.seq = f.detection JOIN fixes x ON x.seq = f.fix WHERE f.machine = (SELECT seq FROM machines WHERE id = ?) AND f.state != 'removed'`, machineID)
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
