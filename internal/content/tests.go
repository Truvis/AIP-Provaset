package content

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"provaset/internal/model"
	"provaset/internal/realtest"
)

// Names of the real tests in a release and in the state directory (docs/REAL_TESTS.md
// section 9).
const (
	RealTestsFile          = "real-tests.json"
	RealTestsSignatureFile = "real-tests.json.sig"
	testsDirName           = "tests"
	// takenBackFile keeps the names of the tests that the first part has taken back, in the state
	// directory. Without it a source that leaves the file with the tests out, or sends a
	// damaged one, would bring a test back that a person has ended.
	takenBackFile = "tests-taken-back.json"
)

// errNoTests: the release has no real tests, which is no fault.
var errNoTests = errors.New("the content has no real tests")

// useTests checks the file with the real tests against the keys of its part of the content,
// and adds them to the set. added is true for the part that came with a key that may only
// add: its tests count as read by nobody, whatever they say.
func (s *Set) useTests(raw, sig []byte, keys []model.PublicKey, engine string, added bool) error {
	// The signature comes first, before anything looks inside. One key signs several kinds
	// of file, and ParseSet takes only this one.
	if _, err := VerifyIndex(raw, sig, keys); err != nil {
		return err
	}
	return s.addTests(raw, engine, added)
}

// addTests reads the tests and takes those that belong to the index of the set.
func (s *Set) addTests(raw []byte, engine string, added bool) error {
	file, tests, skipped, err := realtest.ParseSet(raw, engine, added)
	if err != nil {
		return err
	}
	if s.IndexSHA256 == "" || file.IndexSHA256 != s.IndexSHA256 {
		return errors.New("the real tests at hand belong to another version of the content")
	}
	if added && len(file.TakenBack) > 0 {
		return errors.New("the real tests take one back, and their key may only add")
	}
	s.Tests, s.TestsInfo, s.testsTakenBack = tests, model.TestsInfo{Loaded: len(tests), Skipped: skipped}, file.TakenBack
	s.testsKnown, s.testsUnsure = true, false
	return nil
}

// takenBack is what the state directory knows about the tests that the first part takes back.
type takenBack struct {
	Names []string `json:"names"`
	// Unsure: the last pull found a file with real tests that it could not use, and nobody knows
	// whether it takes more of them back.
	Unsure bool `json:"unsure,omitempty"`
}

var errUnsure = errors.New("the last pull could not use the real tests of the part that persons have read")

// keepTakenBack writes the list down, and recallTakenBack reads it when the file with the tests
// is not at hand or not usable.
func (s *Set) keepTakenBack(stateDir string, unsure bool) error {
	list := takenBack{Names: s.testsTakenBack, Unsure: unsure}
	if list.Names == nil {
		list.Names = []string{}
	}
	data, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return replaceFile(stateDir, takenBackFile, append(data, '\n'))
}

func (s *Set) recallTakenBack(stateDir string) {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return
	}
	defer root.Close()
	raw, err := readRootFile(root, takenBackFile, realtest.MaxSetBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var list takenBack
	if err == nil {
		err = json.Unmarshal(raw, &list)
	}
	if err == nil && list.Unsure {
		err = errUnsure
	}
	s.testsTakenBack = list.Names
	s.noTests(err)
}

// noTests notes why the real tests are missing. That the content has none is no problem.
func (s *Set) noTests(err error) {
	if err != nil && !errors.Is(err, errNoTests) {
		s.testsUnsure = !s.testsKnown
		s.TestsInfo.Problems = append(s.TestsInfo.Problems, clip(err.Error(), 400))
	}
}

// testFiles reads the two files with one function for both.
func testFiles(read func(name string, limit int64) ([]byte, error)) (raw, sig []byte, err error) {
	raw, err = read(RealTestsFile, realtest.MaxSetBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, errNoTests
	}
	if err != nil {
		return nil, nil, err
	}
	sig, err = read(RealTestsSignatureFile, model.MaxSignatureBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: %s was not found", ErrMissingSignature, RealTestsSignatureFile)
	}
	return raw, sig, err
}

// pullTests fetches the real tests that belong to a set that was just pulled and keeps them
// in the state directory. Nothing that goes wrong here costs the set more than its tests.
func (s *Set) pullTests(ctx context.Context, src source, keys []model.PublicKey, statePath, engine string, added bool) {
	raw, sig, err := testFiles(func(name string, limit int64) ([]byte, error) { return src.fetch(ctx, name, limit) })
	if err == nil {
		err = s.useTests(raw, sig, keys, engine, added)
	}
	if errors.Is(err, errUnavailable) {
		// The source does not answer just now. Those of the last pull are as good as long as
		// they belong to this index, which loadTests looks at.
		s.loadTests(statePath, engine, added)
		s.noTests(err)
		return
	}
	if err != nil {
		_ = os.Remove(filepath.Join(statePath, RealTestsFile))
		_ = os.Remove(filepath.Join(statePath, RealTestsSignatureFile))
		if !added {
			s.recallTakenBack(statePath)
			if kerr := s.keepTakenBack(statePath, !errors.Is(err, errNoTests)); kerr != nil {
				s.noTests(kerr)
			}
			s.TestsInfo.Problems, s.testsUnsure = nil, false // the cause of this pull is the one to say
		}
		s.noTests(err)
		return
	}
	// Two files cannot be replaced at once. A pair that does not fit is refused when it is
	// read.
	err = errors.Join(replaceFile(statePath, RealTestsFile, raw), replaceFile(statePath, RealTestsSignatureFile, sig))
	if !added {
		err = errors.Join(err, s.keepTakenBack(statePath, false))
	}
	if err != nil {
		s.noTests(fmt.Errorf("the real tests are used now and could not be kept: %w", err))
	}
}

// loadTests reads the tests that a pull has kept. Like everything in the state directory
// they were checked against the keys when they came. What is checked again is that they
// belong to the index, and every rule for a test.
func (s *Set) loadTests(stateDir, engine string, added bool) {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return
	}
	defer root.Close()
	raw, err := readRootFile(root, RealTestsFile, realtest.MaxSetBytes)
	if err == nil {
		err = s.addTests(raw, engine, added)
	}
	if err != nil && !added {
		s.recallTakenBack(stateDir)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		s.noTests(err)
	}
}

// dirTests reads the tests of a content directory that is used without a state directory.
func (s *Set) dirTests(src *dirSource, keys []model.PublicKey, engine string, added bool) {
	raw, sig, err := testFiles(func(name string, limit int64) ([]byte, error) { return readRootFile(src.root, name, limit) })
	if err == nil {
		err = s.useTests(raw, sig, keys, engine, added)
	}
	s.noTests(err)
}

// unsignedTests reads tests/*.json of a directory without a signature, for development. All
// of them count as read by nobody.
func (s *Set) unsignedTests(src *dirSource) {
	entries, err := os.ReadDir(filepath.Join(src.path, testsDirName)) // sorted by name
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".proof.json") {
			continue
		}
		raw, err := readRootFile(src.root, testsDirName+"/"+name, realtest.MaxTestBytes)
		reason := ""
		if err != nil {
			reason = err.Error()
		} else {
			t, issues := realtest.Lint(raw)
			l := realtest.Loaded{Test: t}
			switch {
			case model.HasErrors(issues):
				reason = summarizeIssues(issues)
			case t.FileName() != name:
				reason = "the name of the file is not that of the test"
			default:
				reason = l.Refused()
			}
			if reason == "" {
				s.Tests = append(s.Tests, l)
				s.TestsInfo.Loaded++
				continue
			}
		}
		s.TestsInfo.Skipped = append(s.TestsInfo.Skipped, model.SkippedDetection{ID: clip(strings.TrimSuffix(name, ".json"), 60), Reason: clip(reason, maxReasonLength)})
	}
}

// AllTests are the real tests of both parts of the content, and what became of their files.
// The first part has the last word about the second one: of two tests with one name the one
// of the first part counts, also when this engine cannot use it, and a name that it takes back
// does not run. When the file of the first part is there and cannot be used, nobody knows what
// it takes back, and no test of the second part runs. Past the expiry of the added part none
// of its tests runs.
func (s *Set) AllTests() ([]realtest.Loaded, model.TestsInfo) {
	tests, info := slices.Clone(s.Tests), s.TestsInfo
	info.Skipped, info.Problems = slices.Clone(info.Skipped), slices.Clone(info.Problems)
	if s.Added == nil {
		return tests, info
	}
	own := map[string]bool{}
	for _, t := range s.Tests {
		own[t.ID] = true
	}
	for _, t := range s.TestsInfo.Skipped {
		own[t.ID] = true
	}
	for _, t := range s.Added.Tests {
		why := ""
		switch {
		case s.testsUnsure:
			why = "the real tests of the part that persons have read cannot be used, and nobody knows which ones they take back"
		case slices.Contains(s.testsTakenBack, t.ID):
			why = "the part that persons have read takes it back"
		case own[t.ID]:
			why = "the part that persons have read has a test with this name"
		case s.Added.Stale:
			why = "the part that only adds is past its expiry, and a question to a machine needs content that is still wanted"
		default:
			tests, info.Added = append(tests, t), info.Added+1
			continue
		}
		info.Skipped = append(info.Skipped, model.SkippedDetection{ID: t.ID, Reason: why})
	}
	info.Skipped = append(info.Skipped, s.Added.TestsInfo.Skipped...)
	for _, p := range s.Added.TestsInfo.Problems {
		info.Problems = append(info.Problems, clip("the part that only adds: "+p, 1000))
	}
	slices.SortStableFunc(tests, func(a, b realtest.Loaded) int { return strings.Compare(a.ID, b.ID) })
	return tests, info
}
