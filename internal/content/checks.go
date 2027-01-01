package content

import (
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Linting a detection and running its embedded tests takes some milliseconds,
// and a scan would do it for every detection at every start. The result depends
// on two things only: the bytes of the file and the program that checks them. So
// the state directory remembers, by digest, which files passed.
//
// What this memory can do is small on purpose. It is asked about a file only
// after the signed index has named the file and its digest was compared. It can
// spare that file a second check. It cannot bring in a file, change one, or say
// that one failed. Whoever can write to the state directory gains no more than
// that a signed detection goes unchecked on this scanner, and could undo the
// protection against rollback anyway.
//
// Another program, also another build with the same version number, starts with
// an empty memory. So does a file that cannot be read, that has another form, or
// that is too large. Nothing about it is ever an error.
const (
	checksFileName = "checks.json"
	checksFormat   = 1
	maxChecksBytes = 16 << 20
)

type checksDoc struct {
	Format int `json:"format"`
	// Checks names the program and its checks (PullOptions.Checks).
	Checks string `json:"checks"`
	// Passed has the sha256 of every detection file that passed.
	Passed []string `json:"passed"`
}

// checkMemory is the memory of one load. A nil memory knows nothing and keeps
// nothing.
type checkMemory struct {
	dir, checks string
	passed      map[string]bool
	used        map[string]bool // what this load asked for and passed
	changed     bool
	saved       time.Time // when it was last written on the way
}

// saveEvery is how often a long load writes down what has passed so far.
const saveEvery = 10 * time.Second

func openChecks(dir, checks string) *checkMemory {
	if dir == "" || checks == "" {
		return nil
	}
	m := &checkMemory{dir: dir, checks: checks, passed: map[string]bool{}, used: map[string]bool{}, saved: time.Now()}
	f, err := os.Open(filepath.Join(dir, checksFileName))
	if err != nil {
		return m
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxChecksBytes+1))
	var doc checksDoc
	if err != nil || len(data) > maxChecksBytes || json.Unmarshal(data, &doc) != nil || doc.Format != checksFormat || doc.Checks != checks {
		return m
	}
	for _, sum := range doc.Passed {
		if sha256Pattern.MatchString(sum) {
			m.passed[sum] = true
		}
	}
	return m
}

// has reports whether a file with this digest passed before.
func (m *checkMemory) has(sum string) bool {
	if m == nil || !m.passed[sum] {
		return false
	}
	m.used[sum] = true
	return true
}

// pass notes that a file passed.
func (m *checkMemory) pass(sum string) {
	if m != nil && !m.used[sum] {
		m.used[sum], m.changed = true, true
		if time.Since(m.saved) > saveEvery {
			m.saveAll() // a program that is stopped in the middle does not begin again
		}
	}
}

// saveAll writes what this load has found so far and keeps all that was known before.
func (m *checkMemory) saveAll() {
	if m == nil || !m.changed {
		return
	}
	all := *m
	all.used = maps.Clone(m.passed)
	maps.Copy(all.used, m.used)
	all.save()
	m.saved = time.Now()
}

// save writes the digests of this load. Those of files that the set does not
// have any more are forgotten. A failure costs time at the next start and
// nothing else, so nobody is told: a scan may run on a state directory that it
// can only read.
func (m *checkMemory) save() {
	if m == nil || !m.changed && len(m.used) == len(m.passed) {
		return
	}
	doc := checksDoc{Format: checksFormat, Checks: m.checks, Passed: make([]string, 0, len(m.used))}
	for sum := range m.used {
		doc.Passed = append(doc.Passed, sum)
	}
	slices.Sort(doc.Passed)
	data, err := json.Marshal(doc)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(m.dir, ".state-*.tmp")
	if err != nil {
		return
	}
	_, werr := tmp.Write(append(data, '\n'))
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), filepath.Join(m.dir, checksFileName)) != nil {
		_ = os.Remove(tmp.Name())
	}
}
