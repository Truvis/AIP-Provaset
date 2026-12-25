package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// learnShapes gives every result that can be split the number of its shape. It
// returns them in the order of the changes, 0 for a result that is kept whole
// or that is not there.
func (t *tx) learnShapes(ctx context.Context, changes []core.FindingChange) ([]int64, error) {
	numbers := make([]int64, len(changes))
	keys := map[core.ShapeKey]string{} // the digest of a shape
	shapes := map[string]string{}      // new ones by digest
	digests := map[string][]int{}      // the changes that have it
	for i := range changes {
		f := changes[i].Result
		if !core.Splits(f) {
			continue
		}
		key, quick := core.KeyOfShape(f)
		digest, known := keys[key]
		if !quick || !known {
			data, err := json.Marshal(core.ShapeOf(f))
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(data)
			digest = hex.EncodeToString(sum[:16])
			shapes[digest] = string(data)
			if quick {
				keys[key] = digest
			}
		}
		digests[digest] = append(digests[digest], i)
	}
	if len(shapes) == 0 {
		return numbers, nil
	}
	var w jsonRows
	for digest, shape := range shapes {
		if _, known := t.numbers["shape "+digest]; !known {
			w.add(digest, shape)
		}
	}
	if err := t.insertJSON(ctx, "finding_shapes (sha256, shape)", 2, &w, "ON CONFLICT DO NOTHING"); err != nil {
		return nil, err
	}
	list := make([]string, 0, len(digests))
	for digest := range digests {
		list = append(list, digest)
	}
	type known struct {
		seq    int64
		digest string
	}
	found, err := all(ctx, t, func(row scanner) (k known, err error) { return k, row.Scan(&k.seq, &k.digest) }, "SELECT seq, sha256 FROM finding_shapes WHERE sha256 IN (SELECT value FROM json_each(?))", asJSON{list})
	if err != nil {
		return nil, err
	}
	for _, k := range found {
		t.remember("shape", k.digest, k.seq)
		for _, i := range digests[k.digest] {
			numbers[i] = k.seq
		}
	}
	return numbers, nil
}

func (t *tx) FindingResult(ctx context.Context, id string) (*model.Finding, error) {
	var whole model.Finding
	var shape model.Finding
	var text core.ResultText
	var number int64
	var detection, title string
	var kev bool
	err := t.db.QueryRowContext(ctx, `SELECT f.shape, d.id, d.title, f.kev, coalesce(s.shape, ''), d.text, coalesce(r.result_json, '') FROM findings f JOIN detections d ON d.seq = f.detection
		LEFT JOIN finding_shapes s ON s.seq = f.shape LEFT JOIN finding_results r ON r.finding = f.seq
		WHERE f.id = ? AND f.state != 'removed'`, id).Scan(&number, &detection, &title, &kev, fromJSON{&shape}, fromJSON{&text}, fromJSON{&whole})
	switch {
	case err != nil:
		return nil, missing(err, "finding")
	case number > 0:
		return core.JoinResult(detection, title, kev, shape, text), nil
	case whole.ID == "":
		return nil, core.NotFoundf("This finding does not exist, or no longer.")
	}
	return &whole, nil
}

// SweepResults deletes shapes that no finding uses any more. A machine that is
// updated leaves the ones of its old packages behind.
func (t *tx) SweepResults(ctx context.Context) (int, error) {
	return t.exec(ctx, "DELETE FROM finding_shapes WHERE NOT EXISTS (SELECT 1 FROM findings INDEXED BY findings_shape WHERE shape = finding_shapes.seq AND shape > 0)")
}
