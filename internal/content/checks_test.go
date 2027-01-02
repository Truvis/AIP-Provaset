package content

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// counting returns a validator that counts its calls and refuses the ids given.
func counting(calls *[]string, refuse ...string) Validator {
	return func(raw []byte) (*model.Detection, []model.Issue) {
		det, issues := fakeValidate(raw)
		if det != nil {
			*calls = append(*calls, det.ID)
			if slices.Contains(refuse, det.ID) {
				issues = append(issues, model.Issue{Code: "test", Severity: model.SeverityError, Message: "refused"})
			}
		}
		return det, issues
	}
}

func readChecks(t *testing.T, f *fixture) checksDoc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.state, checksFileName))
	if err != nil {
		t.Fatal(err)
	}
	var doc checksDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// A file that passed is not checked again by the same program, and by another
// one it is.
func TestPassedChecksAreRemembered(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	f.publish(1, dets)
	var calls []string
	opts := f.options()
	opts.Checks, opts.Validate = "engine one", counting(&calls, "PROVASET-TEST-0002")
	if _, err := Pull(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 {
		t.Fatalf("the first pull checked %v", calls)
	}
	if doc := readChecks(t, f); doc.Checks != "engine one" || len(doc.Passed) != 2 || slices.Contains(doc.Passed, sha256Hex(dets["PROVASET-TEST-0002"])) {
		t.Errorf("remembered %+v: a file that failed must not be in it", doc)
	}

	load := func(name string, refuse ...string) *Set {
		t.Helper()
		calls = nil
		set, err := LoadActiveChecked(f.state, "", counting(&calls, refuse...), name)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	// The refused one is not in the stored set at all.
	if set := load("engine one"); len(calls) != 0 || strings.Join(detectionIDs(set), " ") != "PROVASET-TEST-0001 PROVASET-TEST-0003" {
		t.Errorf("the same program checked %v and loaded %v", calls, detectionIDs(set))
	}
	// Nothing changed, so nothing is written.
	path := filepath.Join(f.state, checksFileName)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	load("engine one")
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
		t.Error("the file was written again without a reason")
	}
	// What no signed file has is forgotten, also when nothing new passed.
	doc := readChecks(t, f)
	doc.Passed = append(doc.Passed, strings.Repeat("a", 64))
	mustWrite(t, path, encodeJSON(t, doc))
	load("engine one")
	if len(calls) != 0 || len(readChecks(t, f).Passed) != 2 {
		t.Errorf("checked %v, remembered %+v", calls, readChecks(t, f))
	}
	if set := load("engine two", "PROVASET-TEST-0003"); len(calls) != 2 || strings.Join(detectionIDs(set), " ") != "PROVASET-TEST-0001" || skippedReason(set, "PROVASET-TEST-0003") == "" {
		t.Errorf("another program checked %v and loaded %v", calls, detectionIDs(set))
	}
	if doc := readChecks(t, f); doc.Checks != "engine two" || len(doc.Passed) != 1 {
		t.Errorf("remembered %+v", doc)
	}
	if load("engine two"); len(calls) != 1 || calls[0] != "PROVASET-TEST-0003" {
		t.Errorf("after one failure %v was checked", calls)
	}
	if load(""); len(calls) != 2 {
		t.Errorf("without a name only %v was checked", calls)
	}

	// A changed detection is another file, and the memory forgets the old one.
	next := threeDetections(t)
	next["PROVASET-TEST-0001"] = append(next["PROVASET-TEST-0001"], '\n')
	f.publish(2, next)
	calls = nil
	opts.Validate, opts.Checks = counting(&calls), "engine two"
	if _, err := Pull(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if slices.Sort(calls); strings.Join(calls, " ") != "PROVASET-TEST-0001 PROVASET-TEST-0002" {
		t.Errorf("the next pull checked %v", calls)
	}
	if doc := readChecks(t, f); len(doc.Passed) != 3 || slices.Contains(doc.Passed, sha256Hex(dets["PROVASET-TEST-0001"])) {
		t.Errorf("remembered %+v", doc)
	}
}

// The memory spares a check and decides nothing else.
func TestTheMemoryOfChecksIsNoTrust(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	f.publish(1, dets)
	opts := f.options()
	opts.Checks = "engine one"
	if _, err := Pull(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	var calls []string
	write := func(text string) {
		t.Helper()
		mustWrite(t, filepath.Join(f.state, checksFileName), []byte(text))
	}
	good, err := os.ReadFile(filepath.Join(f.state, checksFileName))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"no JSON": "{", "empty": "", "another format": strings.Replace(string(good), `"format":1`, `"format":2`, 1),
		"digests that are none": `{"format":1,"checks":"engine one","passed":["x","` + strings.Repeat("g", 64) + `"]}`,
		"a digest of no file":   `{"format":1,"checks":"engine one","passed":["` + strings.Repeat("a", 64) + `"]}`,
		"too large":             string(good) + strings.Repeat(" ", maxChecksBytes),
	} {
		write(text)
		calls = nil
		set, err := LoadActiveChecked(f.state, "", counting(&calls), "engine one")
		if err != nil || len(set.Detections) != 3 || len(calls) != 3 {
			t.Errorf("%s: %d detections after checking %v, %v", name, len(set.Detections), calls, err)
		}
	}

	// A file that was changed on disk is refused by its digest, whatever the
	// memory says about the new bytes.
	stored, err := filepath.Glob(filepath.Join(f.state, setsDirName, "*", detectionsDirName, "PROVASET-TEST-0001.json"))
	if err != nil || len(stored) != 1 {
		t.Fatal(stored, err)
	}
	changed := append(dets["PROVASET-TEST-0001"], ' ')
	mustWrite(t, stored[0], changed)
	write(`{"format":1,"checks":"engine one","passed":["` + sha256Hex(changed) + `"]}`)
	if set, err := LoadActiveChecked(f.state, "", counting(&calls), "engine one"); err == nil {
		t.Errorf("a changed file was loaded: %v", detectionIDs(set))
	}
	mustWrite(t, stored[0], dets["PROVASET-TEST-0001"])

	// Remembered bytes that are no detection still fail to load. Nothing can
	// get there in ordinary work.
	m := openChecks(f.state, "engine one")
	bad := []byte(`{"id":"PROVASET-TEST-0001","unknown":1}`)
	m.pass(sha256Hex(bad))
	if det, reason := checkDetection(bad, "PROVASET-TEST-0001", "", nil, nil, true); det != nil || !strings.HasPrefix(reason, "parse:") {
		t.Errorf("%v, %q", det, reason)
	}

	// A state directory that cannot be written is no error.
	if os.Getuid() != 0 {
		if err := os.Chmod(f.state, 0o555); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(f.state, 0o755)
	} else if err := os.Remove(filepath.Join(f.state, checksFileName)); err != nil {
		t.Fatal(err)
	} else if err := os.Mkdir(filepath.Join(f.state, checksFileName), 0o755); err != nil {
		t.Fatal(err) // root can write anywhere, but not over a directory
	}
	if set, err := LoadActiveChecked(f.state, "", counting(&calls), "engine one"); err != nil || len(set.Detections) != 3 {
		t.Errorf("%v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(f.state, ".state-*.tmp")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Withdrawn ids: neither a detection nor a row nor an alias keeps them.
func TestWithdrawnIDs(t *testing.T) {
	f := newFixture(t)
	dets := map[string][]byte{}
	for id, raw := range threeDetections(t) {
		dets[id] = raw
	}
	var doc map[string]any
	if err := json.Unmarshal(dets["PROVASET-TEST-0001"], &doc); err != nil {
		t.Fatal(err)
	}
	doc["aliases"] = []string{"CVE-2099-0001", "CVE-2099-0002", "nickname"}
	dets["PROVASET-TEST-0001"] = encodeJSON(t, doc)
	f.publish(1, dets, f.withBundles(rowsBundle(t, "12", feedTime, `{"package":"openssl","unfixed":["2099-0001","2099-0002"]}`)), func(idx *model.Index) {
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema12, model.IndexMinEngine12
		idx.Withdrawn = []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}, {ID: "PROVASET-TEST-0003", Reason: "wrong"}}
	})
	set := f.mustPull()
	for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
		if got := affected(set, "12"); got != "CVE-2099-0002" {
			t.Errorf("%s: affected %q", name, got)
		}
		if got := strings.Join(detectionIDs(set), " "); got != "PROVASET-TEST-0001 PROVASET-TEST-0002" {
			t.Errorf("%s: loaded %s", name, got)
		}
		if got := set.Detections[0].Aliases; !slices.Equal(got, []string{"CVE-2099-0002", "nickname"}) {
			t.Errorf("%s: aliases %v", name, got)
		}
		if why := skippedReason(set, "PROVASET-TEST-0003"); why != "withdrawn by the index: wrong" {
			t.Errorf("%s: %q", name, why)
		}
	}
	good := f.publish(2, dets, func(idx *model.Index) {
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema12, model.IndexMinEngine12
		idx.Withdrawn = []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}}
	})
	for name, change := range map[string][2]string{
		"an older format":           {`"schema_version": "1.2"`, `"schema_version": "1.1"`},
		"an engine that is too old": {`"min_engine": "0.3.0"`, `"min_engine": "0.2.0"`},
		"no reason":                 {`"reason": "rejected"`, `"why": "rejected"`},
		"a sentence as the reason":  {`"reason": "rejected"`, `"reason": "It was rejected."`},
		"an empty list":             {`"withdrawn": [`, `"withdrawn": [], "x": [`},
	} {
		text := strings.Replace(string(good), change[0], change[1], 1)
		if text == string(good) {
			t.Fatalf("%s: nothing was changed", name)
		}
		if _, err := parseIndex([]byte(text), model.EngineVersion); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	twice := &model.Index{SchemaVersion: model.IndexSchema12, MinEngine: model.IndexMinEngine12, Withdrawn: []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "a"}, {ID: "CVE-2099-0001", Reason: "b"}}}
	if err := checkBundles(twice); err == nil {
		t.Error("one id with two reasons was accepted")
	}
}
