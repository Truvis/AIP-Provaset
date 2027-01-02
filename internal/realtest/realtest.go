// Package realtest holds the real tests of the content: signed data that says which
// question is put to a machine to see whether a door is open (docs/REAL_TESTS.md).
//
// A test holds no bytes, no command, no script and no address. It picks steps from the
// closed list in steps.go, and for each value a word of a closed list. Lint refuses
// everything else, and the engine lints every test before it uses one, whoever has
// signed it.
//
// This package reads, checks and judges. It opens no connection and runs nothing. That is
// package ask.
package realtest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/model"
)

// SchemaVersion is the version of a test and of the packed file.
const SchemaVersion = "1.0"

// MinEngine is the first engine that reads the packed file.
const MinEngine = "0.5.0"

// Limits of the files.
const (
	MaxTestBytes = 64 << 10
	MaxSetBytes  = 4 << 20
	MaxTests     = 2000
)

// Test is one file content/tests/<id>.json.
type Test struct {
	SchemaVersion string          `json:"schema_version"`
	ID            string          `json:"id"`
	Version       int             `json:"version"`
	Title         string          `json:"title"`
	Door          string          `json:"door"`
	Class         model.TestClass `json:"class"`
	At            At              `json:"at"`
	Flaws         []Flaw          `json:"flaws"`
	Steps         []Step          `json:"steps"`
	OpenWhen      Rule            `json:"open_when"`
	// ShutWhen is missing in a test that can only find the door open. Where the door can have
	// another path, port or name, no answer shows that it is shut.
	ShutWhen   Rule       `json:"shut_when,omitzero"`
	Says       Says       `json:"says"`
	TimeS      int        `json:"time_s,omitempty"`
	Examples   []Example  `json:"examples"`
	Provenance Provenance `json:"provenance"`
}

// Provenance says who wrote the test, from what, and who has read it.
type Provenance struct {
	AuthoredBy string   `json:"authored_by"`
	ReviewedBy []string `json:"reviewed_by"`
	Sources    []Source `json:"sources"`
}

// Source is a page that the test was written from.
type Source struct {
	URL  string `json:"url"`
	Seen string `json:"seen,omitempty"` // YYYY-MM-DD
}

// Reviewed reports whether the file names a person who has read it.
func (p Provenance) Reviewed() bool {
	return slices.ContainsFunc(p.ReviewedBy, func(name string) bool { return strings.TrimSpace(name) != "" })
}

// Places that a test can ask.
const (
	PlaceMachine = "machine" // the kernel of the machine, through the login of the scan
	PlaceService = "service" // a server program, over the network
	PlaceWeb     = "web"     // a web server, over the network
)

// At says what is asked. Where that is, the engine decides.
type At struct {
	Place    string   `json:"place"`
	Programs []string `json:"programs,omitempty"`
	Ports    []int    `json:"ports,omitempty"`
}

// Flaw is a CVE for which an attacker needs the door.
type Flaw struct {
	ID string `json:"id"`
	// Alone: besides the version this door is all that an attacker needs.
	Alone  bool        `json:"alone"`
	Needs  string      `json:"needs"`
	Source model.Quote `json:"source"`
}

// Step is one question. Which values belong to which step stands in steps.go.
type Step struct {
	ID       string   `json:"id"`
	Step     string   `json:"step"`
	Versions []string `json:"versions,omitempty"`
	ALPN     []string `json:"alpn,omitempty"`
	Method   string   `json:"method,omitempty"`
	Path     string   `json:"path,omitempty"`
	Phrase   string   `json:"phrase,omitempty"`
	Question string   `json:"question,omitempty"`
	Family   string   `json:"family,omitempty"`
}

// Says are the sentences for people.
type Says struct {
	Open   string `json:"open"`
	Shut   string `json:"shut,omitempty"` // missing together with shut_when
	ShutBy string `json:"shut_by,omitempty"`
}

// Rule is a tree of all and any with leaves about one field of one answer.
type Rule struct {
	All     []Rule   `json:"all,omitempty"`
	Any     []Rule   `json:"any,omitempty"`
	Field   string   `json:"field,omitempty"` // "<step>.<field>"
	Has     []string `json:"has,omitempty"`
	HasNone []string `json:"has_none,omitempty"`
}

// Outcome says how a step ended.
type Outcome string

const (
	// Answered: the other side understood the question and said something that fits. No
	// other outcome can decide anything.
	Answered Outcome = "answered"
	Refused  Outcome = "refused"   // no connection
	Silent   Outcome = "silent"    // nothing came in time
	Unclear  Outcome = "unclear"   // what came is no answer to this question
	NotAsked Outcome = "not-asked" // a guard, a limit or a switch held the question back
)

// Answer is what one step brought.
type Answer struct {
	Outcome Outcome             `json:"outcome"`
	Fields  map[string][]string `json:"fields,omitempty"`
	Why     string              `json:"why,omitempty"`
}

// Example is a recorded set of answers with the result that has to follow.
type Example struct {
	Name    string            `json:"name"`
	Answers map[string]Answer `json:"answers"`
	Expect  model.TryResult   `json:"expect"`
}

// FileName is the name of the file of the test.
func (t *Test) FileName() string { return t.ID + ".json" }

// Flaw returns the entry of a CVE, nil when the test does not answer for it.
func (t *Test) Flaw(id string) *Flaw {
	if i := slices.IndexFunc(t.Flaws, func(f Flaw) bool { return f.ID == id }); i >= 0 {
		return &t.Flaws[i]
	}
	return nil
}

// OnlyOpen reports whether the test can say nothing but "open" and "not checked".
func (t *Test) OnlyOpen() bool { return t.ShutWhen.empty() }

func (r Rule) empty() bool { return r.All == nil && r.Any == nil && r.Field == "" }

// three is a value of the logic of SPEC section 4.
type three int

const (
	no three = iota
	unknown
	yes
)

// holds evaluates a rule over the answers. A leaf about an answer that did not come, or
// about a field that the answer does not have, is not known.
func (r Rule) holds(answers map[string]Answer) three {
	switch {
	case r.All != nil:
		out := yes
		for _, x := range r.All {
			out = min(out, x.holds(answers))
		}
		return out
	case r.Any != nil:
		out := no
		for _, x := range r.Any {
			out = max(out, x.holds(answers))
		}
		return out
	}
	step, field, _ := strings.Cut(r.Field, ".")
	a, ok := answers[step]
	if !ok || a.Outcome != Answered {
		return unknown
	}
	words, ok := a.Fields[field]
	if !ok {
		return unknown
	}
	list, want := r.Has, yes
	if len(r.HasNone) > 0 {
		list, want = r.HasNone, no
	}
	if slices.ContainsFunc(list, func(w string) bool { return slices.Contains(words, w) }) {
		return want
	}
	return yes - want
}

// Judge says what the answers mean for the door. Shut needs more than open: open_when has
// to be false, and not only unknown. A test without shut_when never says it. The reason is for
// a result that is not_checked.
func (t *Test) Judge(answers map[string]Answer) (model.TryResult, string) {
	open, shut := t.OpenWhen.holds(answers), t.ShutWhen.holds(answers)
	switch {
	case open == yes && shut != yes:
		return model.TryOpen, ""
	case shut == yes && open == no:
		return model.TryShut, ""
	case open == yes && shut == yes:
		return model.TryNotChecked, "the answer fits to an open door and to a shut one"
	}
	for _, s := range t.Steps {
		a, ok := answers[s.ID]
		switch {
		case !ok:
			return model.TryNotChecked, "the question was not put"
		case a.Outcome != Answered && a.Why != "":
			return model.TryNotChecked, a.Why
		case a.Outcome == Refused:
			return model.TryNotChecked, "no connection was made, which says nothing about the door"
		case a.Outcome == Silent:
			return model.TryNotChecked, "nothing was answered in time"
		case a.Outcome != Answered:
			return model.TryNotChecked, "what came back is no answer to the question"
		}
	}
	if t.OnlyOpen() {
		return model.TryNotChecked, "the door was not open where the scanner asked. It can be open on another path, port or name, so nobody knows whether it is shut"
	}
	return model.TryNotChecked, "the answer fits neither to an open door nor to a shut one"
}

// Set is real-tests.json of a release. It belongs to one index.
type Set struct {
	SchemaVersion string            `json:"schema_version"`
	Holds         string            `json:"holds"`
	IndexSHA256   string            `json:"index_sha256"`
	MinEngine     string            `json:"min_engine"`
	Tests         []json.RawMessage `json:"tests"`
	// TakenBack are names of tests that the part that only adds must not bring.
	TakenBack []string `json:"taken_back,omitempty"`
}

// Holds marks the file, because one key signs several kinds of it.
const Holds = "real-tests"

// Loaded is a test that passed every check, with what the scanner knows about its way.
type Loaded struct {
	*Test
	// Added is true for a test that came with a key that may only add.
	Added bool
	// Signed is false for the files of a directory without a signature.
	Signed bool
}

// Reviewed reports whether a person has read the test. What the file says counts only when
// it came with a key that may do everything.
func (l Loaded) Reviewed() bool { return l.Signed && !l.Added && l.Provenance.Reviewed() }

// Refused says why the engine never runs this test, "" when it may. It does not look at what
// the file says about its own class.
func (l Loaded) Refused() string {
	switch {
	case l.Reviewed():
	case ClassOf(l.Steps) != model.ClassAsks:
		return "no person has read it, and such a test may only ask: it has unusual input for the program with the flaw"
	case Unlisted(l.Steps) != "":
		return "no person has read it, and it asks a web server for " + Unlisted(l.Steps) + ", which is none of the pages that the engine knows as harmless"
	}
	return ""
}

// ErrEngine: the file needs a newer engine.
var ErrEngine = errors.New("the real tests need a newer engine")

// ParseSet reads real-tests.json after its signature was checked. A test that fails a check
// is left out and named, and the others count. added is true for the part of the content
// that only adds.
func ParseSet(raw []byte, engine string, added bool) (set *Set, tests []Loaded, skipped []model.SkippedDetection, err error) {
	if len(raw) > MaxSetBytes {
		return nil, nil, nil, fmt.Errorf("the real tests have %d bytes, the cap is %d", len(raw), MaxSetBytes)
	}
	// A newer file can have members that this engine does not know.
	var peek struct {
		Holds     string `json:"holds"`
		MinEngine string `json:"min_engine"`
	}
	if json.Unmarshal(raw, &peek) == nil && peek.Holds == Holds {
		if n, err := model.CompareEngineVersions(peek.MinEngine, engine); err == nil && n > 0 {
			return nil, nil, nil, fmt.Errorf("%w: %s, this is %s", ErrEngine, peek.MinEngine, engine)
		}
	}
	var s Set
	if err := model.DecodeStrict(raw, &s); err != nil {
		return nil, nil, nil, fmt.Errorf("the real tests cannot be read: %w", err)
	}
	switch {
	case s.Holds != Holds || s.SchemaVersion != SchemaVersion:
		return nil, nil, nil, errors.New("the file is none with real tests of a version that this engine reads")
	case len(s.Tests) > MaxTests:
		return nil, nil, nil, fmt.Errorf("%d real tests, the cap is %d", len(s.Tests), MaxTests)
	case len(s.TakenBack) > MaxTests:
		return nil, nil, nil, fmt.Errorf("%d real tests are taken back, the cap is %d", len(s.TakenBack), MaxTests)
	}
	if _, err := model.CompareEngineVersions(s.MinEngine, engine); err != nil {
		return nil, nil, nil, fmt.Errorf("min_engine of the real tests: %w", err)
	}
	seen := map[string]bool{}
	for i, r := range s.Tests {
		t, issues := Lint(r)
		name := fmt.Sprintf("test %d", i+1)
		if t != nil && nameRE.MatchString(t.ID) {
			name = t.ID
		}
		l := Loaded{Test: t, Added: added, Signed: true}
		why := ""
		switch {
		case model.HasErrors(issues):
			why = firstError(issues)
		case seen[t.ID]:
			why = "a test with this name stands in the file already"
		default:
			why = l.Refused()
		}
		if why != "" {
			skipped = append(skipped, model.SkippedDetection{ID: name, Reason: why})
			continue
		}
		seen[t.ID] = true
		tests = append(tests, l)
	}
	return &s, tests, skipped, nil
}

func firstError(issues []model.Issue) string {
	for _, i := range issues {
		if i.Severity == model.SeverityError {
			return clip(i.Path+": "+i.Message, 500)
		}
	}
	return ""
}

func clip(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xFFFD {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "..."
	}
	return s
}
