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
	s.Tests, s.TestsInfo = tests, model.TestsInfo{Loaded: len(tests), Skipped: skipped}
	if added {
		s.TestsInfo.Loaded, s.TestsInfo.Added = 0, len(tests)
	}
	return nil
}

// noTests notes why the real tests are missing. That the content has none is no problem.
func (s *Set) noTests(err error) {
	if err != nil && !errors.Is(err, errNoTests) {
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
		s.noTests(err)
		return
	}
	// Two files cannot be replaced at once. A pair that does not fit is refused when it is
	// read.
	if err := errors.Join(replaceFile(statePath, RealTestsFile, raw), replaceFile(statePath, RealTestsSignatureFile, sig)); err != nil {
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
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		err = s.addTests(raw, engine, added)
	}
	s.noTests(err)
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

// AllTests are the real tests of both parts of the content. Of two with one name the one
// that persons have read counts.
func (s *Set) AllTests() []realtest.Loaded { return slices.Clone(s.Tests) }

// PackTests makes the two files of a release. index has the bytes of the index that they
// belong to.
func PackTests(tests [][]byte, index []byte, key model.PrivateKey) (raw, sig []byte, err error) {
	file := realtest.Set{SchemaVersion: realtest.SchemaVersion, Holds: realtest.Holds, IndexSHA256: digestOf(index), MinEngine: realtest.MinEngine, Tests: []json.RawMessage{}}
	for _, t := range tests {
		one, err := realtest.Compact(t)
		if err != nil {
			return nil, nil, err
		}
		file.Tests = append(file.Tests, one)
	}
	if raw, err = json.Marshal(file); err != nil {
		return nil, nil, err
	}
	signature, err := SignIndex(raw, key)
	if err != nil {
		return nil, nil, err
	}
	if sig, err = json.Marshal(signature); err != nil {
		return nil, nil, err
	}
	return raw, append(sig, '\n'), nil
}
