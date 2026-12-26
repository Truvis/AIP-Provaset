// Package docs holds the check of docs/situations.yaml. The table says what
// Provaset does in every situation that a scan can meet, and a row without an
// answer, a text for people, and a test or an open mark is a gap.
package docs

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type situation struct {
	ID     string `yaml:"id"`
	Name   string `yaml:"name"`
	SeenBy string `yaml:"seen_by"`
	Does   string `yaml:"does"`
	How    string `yaml:"how"`
	Says   string `yaml:"says"`
	Silent string `yaml:"silent"`
	YouCan string `yaml:"you_can"`
	Today  string `yaml:"today"`
	Note   string `yaml:"note"`
	Stage  string `yaml:"stage"`
	Fault  string `yaml:"fault"`
	Test   struct {
		At   string   `yaml:"at"`
		How  string   `yaml:"how"`
		Name []string `yaml:"name"`
		Open string   `yaml:"open"`
	} `yaml:"test"`
	From string `yaml:"from"`
}

type table struct {
	Version    int               `yaml:"version"`
	Does       map[string]string `yaml:"does"`
	Stages     map[string]string `yaml:"stages"`
	Situations []situation       `yaml:"situations"`
}

var (
	situationID = regexp.MustCompile(`^[a-z]+-[0-9]{2}$`)
	otherStage  = regexp.MustCompile(`^P[0-9]{1,2}$`) // a stage of docs/PLATFORMS.md
	faultName   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	countLine   = regexp.MustCompile(`([0-9]+) situations: ([0-9]+) built, ([0-9]+) in part, ([0-9]+) open, ([0-9]+) for platforms that are not built, ([0-9]+) that nobody can notice`)
)

// mayBeSilent are the answers that cost a person nothing.
var mayBeSilent = []string{"goes_on", "waits", "slower", "refuses", "cannot"}

func readTable(t *testing.T) table {
	t.Helper()
	raw, err := os.ReadFile("situations.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var out table
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSituations(t *testing.T) {
	x := readTable(t)
	for _, p := range problems(x, testExists(t)) {
		t.Error(p)
	}
}

// problems returns every fault of the table.
func problems(x table, exists func(string) bool) []string {
	var out []string
	add := func(s situation, format string, args ...any) {
		out = append(out, s.ID+": "+fmt.Sprintf(format, args...))
	}
	stage := func(name string) bool { return x.Stages[name] != "" || otherStage.MatchString(name) }
	seen := map[string]bool{}
	for _, s := range x.Situations {
		if !situationID.MatchString(s.ID) || seen[s.ID] {
			add(s, "the id is missing, has another form or is there twice")
		}
		seen[s.ID] = true
		if s.Name == "" || s.SeenBy == "" || s.From == "" {
			add(s, "needs name, seen_by and from")
		}
		if x.Does[s.Does] == "" || len(s.How) < 10 {
			add(s, "has no answer: does %q, how %q", s.Does, s.How)
		}
		switch {
		case (s.Says == "") == (s.Silent == ""):
			add(s, "needs a text for people, or the reason why there is none")
		case s.Silent != "" && !slices.Contains(mayBeSilent, s.Does):
			add(s, "a person has to be told when the answer is %q", s.Does)
		case len(s.Says) > 140:
			add(s, "the text for people has %d characters", len(s.Says))
		}
		if s.Fault != "" && !faultName.MatchString(s.Fault) {
			add(s, "fault %q has another form", s.Fault)
		}
		for _, name := range s.Test.Name {
			if !exists(name) {
				add(s, "there is no test %s", name)
			}
		}
		if s.Test.Open != "" && !stage(s.Test.Open) {
			add(s, "there is no stage %q", s.Test.Open)
		}
		switch s.Today {
		case "yes":
			if s.Stage != "" {
				add(s, "is built and waits for stage %s", s.Stage)
			}
		case "part", "no", "planned":
			if !stage(s.Stage) {
				add(s, "is not built and names no stage: %q", s.Stage)
			}
			if s.Test.Open == "" {
				add(s, "is not built, so its test must be open")
			}
		case "never":
			if s.Does != "cannot" {
				add(s, "never needs the answer cannot")
			}
			continue // nobody can test it
		default:
			add(s, "today is %q", s.Today)
		}
		if !slices.Contains([]string{"U", "C", "V", "D"}, s.Test.At) {
			add(s, "nobody says where it is tested")
		}
		if len(s.Test.Name) == 0 && s.Test.Open == "" {
			add(s, "has neither a test nor an open mark")
		}
	}
	return out
}

// testExists finds "internal/collect.TestSSHRun".
func testExists(t *testing.T) func(string) bool {
	read := map[string]string{}
	return func(name string) bool {
		dir, test, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		if _, known := read[dir]; !known {
			files, err := filepath.Glob(filepath.Join("..", filepath.FromSlash(dir), "*_test.go"))
			if err != nil {
				t.Fatal(err)
			}
			var all strings.Builder
			for _, f := range files {
				raw, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				all.WriteString("\n" + string(raw))
			}
			read[dir] = all.String()
		}
		return strings.Contains(read[dir], "\nfunc "+test+"(")
	}
}

// TestSituationsCheck breaks one row in each way, so that the check above can
// not go blind.
func TestSituationsCheck(t *testing.T) {
	good := readTable(t)
	yes := func(string) bool { return true }
	if p := problems(good, yes); len(p) > 0 {
		t.Skip("the table has faults of its own")
	}
	row := slices.IndexFunc(good.Situations, func(s situation) bool { return s.ID == "net-07" })
	if row < 0 {
		t.Fatal("net-07 is not there")
	}
	for name, change := range map[string]func(*situation){
		"no answer":       func(s *situation) { s.Does = "" },
		"unknown answer":  func(s *situation) { s.Does = "hopes" },
		"no sentence":     func(s *situation) { s.How = "" },
		"no text":         func(s *situation) { s.Says = "" },
		"silent loss":     func(s *situation) { s.Says, s.Silent = "", "only in the log" },
		"no test":         func(s *situation) { s.Today, s.Stage, s.Test.Name, s.Test.Open = "yes", "", nil, "" },
		"no open mark":    func(s *situation) { s.Today, s.Stage, s.Test.Name, s.Test.Open = "no", "2", nil, "" },
		"no stage":        func(s *situation) { s.Today, s.Stage = "no", "" },
		"unknown stage":   func(s *situation) { s.Today, s.Stage = "no", "77" },
		"the id of net-1": func(s *situation) { s.ID = "net-01" },
	} {
		bad := good
		bad.Situations = slices.Clone(good.Situations)
		change(&bad.Situations[row])
		if len(problems(bad, yes)) == 0 {
			t.Errorf("%s: nobody noticed", name)
		}
	}
	if len(problems(good, func(string) bool { return false })) == 0 {
		t.Error("a test that does not exist: nobody noticed")
	}
}

// TestScanControlCounts holds the numbers and the stages that a person reads in
// docs/SCAN_CONTROL.md against the table.
func TestScanControlCounts(t *testing.T) {
	x := readTable(t)
	raw, err := os.ReadFile("SCAN_CONTROL.md")
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, s := range x.Situations {
		n[s.Today]++
	}
	want := fmt.Sprintf("%d situations: %d built, %d in part, %d open, %d for platforms that are not built, %d that nobody can notice",
		len(x.Situations), n["yes"], n["part"], n["no"], n["planned"], n["never"])
	found := countLine.FindAllString(string(raw), -1)
	if len(found) == 0 {
		t.Errorf("docs/SCAN_CONTROL.md does not say: %s", want)
	}
	for _, line := range found {
		if line != want {
			t.Errorf("docs/SCAN_CONTROL.md says %q, the table %q", line, want)
		}
	}
	for number, name := range x.Stages {
		if !strings.Contains(string(raw), "| "+number+" | **"+name+"**") {
			t.Errorf("docs/SCAN_CONTROL.md has no stage %s, %s", number, name)
		}
	}
}
