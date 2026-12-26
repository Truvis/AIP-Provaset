package content

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// Sets that are no longer in use can stay for a while: whoever has the facts of an old
// scan can then compute what that scan decided, with the content that it used.
//
// They have a list of their own next to state.json. A program that does not know the
// list reads the state directory as before, and its next pull deletes the sets.

const (
	olderFileName = "older.json"
	// MaxOlder and MaxOlderBytes bound the sets that are kept besides the active one
	// and the last good one.
	MaxOlder      = 30
	MaxOlderBytes = 500 << 20
)

// olderDoc is older.json: the newest set first.
type olderDoc struct {
	Format int         `json:"format"`
	Sets   []setRecord `json:"sets"`
}

// readOlder reads the list. A list that is not there, or that is damaged, is an empty
// one: these sets are a convenience, and nothing is trusted because of them that was
// not verified when it was stored.
func readOlder(dir string) []setRecord {
	path := filepath.Join(dir, olderFileName)
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxStateBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc olderDoc
	if model.DecodeStrict(data, &doc) != nil || doc.Format != 1 {
		return nil
	}
	return slices.DeleteFunc(doc.Sets, func(r setRecord) bool { return r.check(r.ContentVersion) != nil })
}

// retire writes the list of older sets after a new one became active: those that keep
// wants, at most MaxOlder and MaxOlderBytes, the newest first. It returns the names of
// their directories. An error keeps none.
func (sd *stateDir) retire(before, next *stateDoc, keep func(version int64) bool) map[string]bool {
	out := map[string]bool{}
	path := filepath.Join(sd.path, olderFileName)
	if keep == nil {
		_ = os.Remove(path)
		return out
	}
	used := map[string]bool{}
	for _, r := range []*setRecord{next.Active, next.LastKnownGood} {
		if r != nil {
			used[r.Dir] = true
		}
	}
	list := readOlder(sd.path)
	for _, r := range []*setRecord{before.Active, before.LastKnownGood} {
		if r != nil {
			list = append(list, *r)
		}
	}
	slices.SortStableFunc(list, func(a, b setRecord) int {
		switch {
		case a.ContentVersion != b.ContentVersion:
			return int(max(min(b.ContentVersion-a.ContentVersion, 1), -1))
		}
		return b.ActivatedAt.Compare(a.ActivatedAt)
	})
	var kept []setRecord
	var bytes int64
	versions := map[int64]bool{}
	if next.Active != nil {
		versions[next.Active.ContentVersion] = true
	}
	for _, r := range list {
		if used[r.Dir] || versions[r.ContentVersion] || !keep(r.ContentVersion) {
			continue
		}
		size, err := dirSize(filepath.Join(sd.setsPath(), r.Dir))
		if err != nil || len(kept) == MaxOlder || bytes+size > MaxOlderBytes {
			continue
		}
		bytes += size
		kept, versions[r.ContentVersion], out[r.Dir] = append(kept, r), true, true
	}
	data, err := json.MarshalIndent(olderDoc{Format: 1, Sets: kept}, "", "  ")
	if err == nil {
		err = replaceFile(sd.path, olderFileName, append(data, '\n'))
	}
	if err != nil {
		_ = os.Remove(path)
		return map[string]bool{}
	}
	return out
}

func dirSize(dir string) (n int64, err error) {
	err = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err == nil {
			n += fi.Size()
		}
		return err
	})
	return n, err
}

// LoadVersion loads the stored set of one content version, whether it is in use or an
// older one that was kept. It checks the files as LoadActiveChecked does. It returns
// ErrNoContent when that version is not there.
func LoadVersion(stateDir string, version int64, v Validator, name string) (*Set, error) {
	if v == nil {
		return nil, errors.New("content.LoadVersion: nil validator")
	}
	if strings.TrimSpace(stateDir) == "" {
		return nil, fmt.Errorf("%w: no state directory was given", ErrNoContent)
	}
	doc, _, err := readState(stateDir)
	if err != nil {
		return nil, err
	}
	list := readOlder(stateDir)
	for _, r := range []*setRecord{doc.LastKnownGood, doc.Active} {
		if r != nil {
			list = append([]setRecord{*r}, list...)
		}
	}
	for i := range list {
		if list[i].ContentVersion == version {
			return loadRecord(stateDir, &list[i], time.Now(), model.EngineVersion, true, checks{validate: v, name: name})
		}
	}
	return nil, fmt.Errorf("%w: version %d is not kept in %s", ErrNoContent, version, stateDir)
}
