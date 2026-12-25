package content

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"provaset/internal/model"
	"provaset/schema"
)

// Names of the catalogue in a release and in the state directory.
const (
	CatalogueFile          = "catalogue.json"
	CatalogueSignatureFile = "catalogue.json.sig"
	// MaxCatalogueBytes bounds the catalogue, as provaforge does.
	MaxCatalogueBytes = 64 << 20
)

// ErrNoCatalogue: the release has no catalogue. The scanner does not need one.
var ErrNoCatalogue = errors.New("the content has no catalogue")

// Catalogue is the searchable list of the detections of a release with the
// closed lists that they are sorted by (docs/CONTENT_LAYOUT.md section 6). No
// verdict depends on it.
type Catalogue struct {
	ContentVersion int64            `json:"content_version"`
	IndexSHA256    string           `json:"index_sha256"`
	Words          Words            `json:"words"`
	Entries        []CatalogueEntry `json:"entries"`
	// TakenBack says what was withdrawn and why.
	TakenBack []TakenBack `json:"taken_back"`
}

// Words are the closed lists. The keys are the words in the files, the labels
// are what people read.
type Words struct {
	Types map[string]struct {
		Label   string `json:"label"`
		Meaning string `json:"meaning"`
	} `json:"types"`
	Tags map[string]struct {
		Label string `json:"label"`
	} `json:"tags"`
	Platforms map[string]struct {
		Label  string `json:"label"`
		Family string `json:"family"`
	} `json:"platforms"`
	Groups   map[string]string  `json:"groups"`
	Products map[string]Product `json:"products"`
	Reasons  map[string]string  `json:"reasons"`
}

// Product is one program with the packages that hold it.
type Product struct {
	Label string `json:"label"`
	Group string `json:"group"`
	// Packages and Except are names of packages. One that ends in * stands
	// for every name that begins with the rest.
	Packages []string `json:"packages"`
	Except   []string `json:"except,omitempty"`
}

// CatalogueEntry is what the catalogue says about one detection beyond the
// detection itself.
type CatalogueEntry struct {
	ID       string   `json:"id"`
	State    string   `json:"state"` // released, proposed or withdrawn
	CVEs     []string `json:"cves"`
	Type     string   `json:"type"`
	Products []string `json:"products"`
	Tags     []string `json:"tags"`
}

// TakenBack is an entry of the list of withdrawals.
type TakenBack struct {
	ID         string `json:"id"`
	TakesBack  string `json:"takes_back"` // detection, id or row
	Row        string `json:"row,omitempty"`
	Date       string `json:"date"`
	Reason     string `json:"reason"`
	Note       string `json:"note"`
	ReplacedBy string `json:"replaced_by,omitempty"`
}

// ProductOf returns the product that a package belongs to, "" for none. An
// exact name goes before one with a *, and a longer beginning before a
// shorter one, as in provaforge.
func (w *Words) ProductOf(name string) string {
	best, length := "", -1
	for _, product := range sortedKeys(w.Products) {
		p := w.Products[product]
		if matchLength(p.Except, name) >= 0 {
			continue
		}
		if n := matchLength(p.Packages, name); n > length {
			best, length = product, n
		}
	}
	return best
}

// matchLength is how much of a name the best pattern fixes, -1 when none fits.
// An exact name counts more than any beginning.
func matchLength(patterns []string, name string) int {
	best := -1
	for _, p := range patterns {
		if beginning, open := strings.CutSuffix(p, "*"); open && strings.HasPrefix(name, beginning) {
			best = max(best, len(beginning))
		} else if p == name {
			best = max(best, 1<<20)
		}
	}
	return best
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// PullCatalogue fetches the catalogue that belongs to a set, checks it and
// keeps it in the state directory. The rules are those of the index: the
// signature is checked before anything looks inside, and the digest of the
// index in it has to be that of the set. An older catalogue, or one that was
// made for another release, is therefore refused.
//
// The error matches ErrNoCatalogue when the source has none. A set is as good
// without a catalogue as with one.
func PullCatalogue(ctx context.Context, opts PullOptions, set *Set) (*Catalogue, error) {
	if set == nil || set.IndexSHA256 == "" {
		return nil, fmt.Errorf("%w: it belongs to a signed index, and there is none", ErrNoCatalogue)
	}
	trusted, err := LoadTrust(opts.TrustDir)
	if err != nil {
		return nil, fmt.Errorf("catalogue: %w", err)
	}
	src, err := openSource(opts.Source, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	defer src.close()
	var files [2][]byte
	for i, f := range []struct {
		name string
		max  int64
	}{{CatalogueFile, MaxCatalogueBytes}, {CatalogueSignatureFile, model.MaxSignatureBytes}} {
		files[i], err = src.fetch(ctx, f.name, f.max)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s was not found", ErrNoCatalogue, f.name)
		}
		if err != nil {
			return nil, fmt.Errorf("catalogue: cannot fetch %s: %w", f.name, err)
		}
	}
	c, err := checkCatalogue(files[0], files[1], trusted, set)
	if err != nil {
		return nil, err
	}
	sd, err := openStateDir(ctx, opts.StateDir)
	if err != nil {
		return nil, fmt.Errorf("catalogue: %w", err)
	}
	defer sd.close()
	// Two files cannot be replaced at once. A pair that does not fit is
	// refused when it is read.
	for i, name := range []string{CatalogueFile, CatalogueSignatureFile} {
		if err := replaceFile(sd.path, name, files[i]); err != nil {
			return nil, fmt.Errorf("catalogue: %w", err)
		}
	}
	return c, nil
}

// LoadCatalogue reads the catalogue that PullCatalogue has kept, with the same
// checks. The error matches ErrNoCatalogue when there is none for the set.
func LoadCatalogue(stateDir, trustDir string, set *Set) (*Catalogue, error) {
	trusted, err := LoadTrust(trustDir)
	if err != nil {
		return nil, fmt.Errorf("catalogue: %w", err)
	}
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCatalogue, err)
	}
	defer root.Close()
	raw, err := readRootFile(root, CatalogueFile, MaxCatalogueBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCatalogue, err)
	}
	sig, err := readRootFile(root, CatalogueSignatureFile, model.MaxSignatureBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCatalogue, err)
	}
	return checkCatalogue(raw, sig, trusted, set)
}

func checkCatalogue(raw, sig []byte, trusted []model.PublicKey, set *Set) (*Catalogue, error) {
	if _, err := VerifyIndex(raw, sig, trusted); err != nil {
		return nil, fmt.Errorf("catalogue: %w", err)
	}
	// One key signs both kinds of file, so the form has to say which it is.
	if err := schema.Validate(schema.CatalogueID, raw); err != nil {
		return nil, fmt.Errorf("catalogue: %w: %s", ErrInvalidIndex, clip(err.Error(), 300))
	}
	var c Catalogue
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("catalogue: %w: %s", ErrInvalidIndex, clip(err.Error(), 300))
	}
	if set == nil || c.IndexSHA256 != set.IndexSHA256 {
		return nil, fmt.Errorf("%w: the one at hand belongs to another version of the content", ErrNoCatalogue)
	}
	return &c, nil
}

// replaceFile writes a file in one step.
func replaceFile(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, "."+name+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails after the rename, which is fine
	if err := errors.Join(tmp.Chmod(0o644), second(tmp.Write(data)), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

func second(_ int, err error) error { return err }

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
