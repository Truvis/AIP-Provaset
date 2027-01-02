package frozen

import (
	"slices"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Work is what the reports of design A have: things to fix, as the pages count them, and what
// a scan said about each machine of the scope. A report of an older type has none.
type Work struct {
	// The filter, when somebody chose one. Person is a name.
	Severities []model.Level `json:"severities,omitempty"`
	Answers    []core.Answer `json:"answers,omitempty"`
	Attacked   bool          `json:"used_in_attacks_only,omitempty"`
	Person     string        `json:"person,omitempty"`

	// Numbers are those of everything that the filter leaves, and ByAnswer counts what can be
	// fixed by the answer to "does it apply here".
	Numbers  core.VulnNumbers  `json:"numbers"`
	ByAnswer core.AnswerCounts `json:"by_answer"`
	// Rows are the things to fix in the order of the list, Total how many there are. Waits
	// wait for their maker, WaitsFor is set when it is one for all.
	Rows       []core.VulnRow   `json:"rows,omitempty"`
	Total      int              `json:"total"`
	Waits      []core.VulnRow   `json:"waits,omitempty"`
	WaitsTotal int              `json:"waits_total"`
	WaitsFor   string           `json:"waits_for,omitempty"`
	People     []core.VulnTally `json:"people,omitempty"`
	// Free are critical or high and nobody has them, Ended get no fixes any more.
	Free  int `json:"critical_or_high_without_person"`
	Ended int `json:"without_support"`
	// LatestTitle and LatestDue are the thing that is late the longest.
	LatestTitle string    `json:"latest_title,omitempty"`
	LatestDue   time.Time `json:"latest_due_at,omitzero"`

	Weeks []core.VulnWeek `json:"weeks,omitempty"`

	// Machines has every machine of the scope that is there now, by name. Scanned, NotScanned,
	// NotCompared and Paused add up to their number.
	Machines    []WorkMachine `json:"machines"`
	Scanned     int           `json:"scanned"`
	NotScanned  int           `json:"not_scanned"`
	NotCompared int           `json:"not_compared"`
	Paused      int           `json:"paused"`
	// LastScanAt is the newest scan among them, Containers on how many of them containers run.
	LastScanAt time.Time `json:"last_scan_at,omitzero"`
	Containers int       `json:"with_containers,omitempty"`

	Fixed []core.VulnProof `json:"fixed,omitempty"`
	Back  []WorkBack       `json:"open_again,omitempty"`
	// FirstScan is the first day of which the console knows anything, for a proof: before it
	// nobody looked, and "nothing was fixed" would be wrong.
	FirstScan core.Day `json:"first_scan_day,omitempty"`

	// Quarters says how many due dates were kept, the running quarter first. NoDates is true
	// when nobody has set any.
	Quarters []WorkQuarter `json:"quarters,omitempty"`
	NoDates  bool          `json:"no_due_dates,omitempty"`

	Decided []core.VulnDecided `json:"decided,omitempty"`
	// Asked are open questions whether a risk can be accepted.
	Asked []WorkAsked `json:"asked,omitempty"`

	CVEs []WorkCVE `json:"cves,omitempty"`

	Software *WorkSoftware `json:"software,omitempty"`
	Thing    *WorkThing    `json:"vulnerability,omitempty"`

	// Short is how many rows a preview left out. A finished report has all of them.
	Short bool `json:"-"`
	// Cut is how many machines a preview lists, 0 for all.
	Cut int `json:"-"`
}

// What a scan said about a machine.
const (
	WorkScanned     = "scanned"
	WorkNotScanned  = "not_scanned"
	WorkNotCompared = "not_compared"
	WorkPaused      = "paused"
)

// WorkMachine is a machine of the scope with what has to be fixed on it. The numbers of one
// that was not scanned are those of its last good scan.
type WorkMachine struct {
	Machine int `json:"machine"` // position in Document.MachineList
	core.MachineVulns
	State   string       `json:"state"`
	Trouble core.Trouble `json:"trouble,omitempty"`
}

// WorkBack is a thing that a scan had closed on a machine and that came back.
type WorkBack struct {
	Title   string    `json:"title"`
	Machine string    `json:"machine"`
	At      time.Time `json:"at"`
	CVEs    int       `json:"cves"`
	// Open is true while it is still there.
	Open bool `json:"open"`
}

// WorkQuarter counts the due dates of one quarter: kept, closed too late, and still open.
type WorkQuarter struct {
	Name   string    `json:"name"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to"` // exclusive
	Met    int       `json:"kept"`
	Missed int       `json:"closed_late"`
	Passed int       `json:"still_open"`
}

// Dates is how many dates the quarter had.
func (q WorkQuarter) Dates() int { return q.Met + q.Missed + q.Passed }

// WorkAsked is a question.
type WorkAsked struct {
	About string    `json:"about"`
	By    string    `json:"by"`
	At    time.Time `json:"at"`
	Until time.Time `json:"until,omitzero"`
	Text  string    `json:"text,omitempty"`
}

// WorkCVE is a CVE of a thing.
type WorkCVE struct {
	Thing string `json:"vulnerability"` // its title
	core.VulnFlaw
	// Waits is true when its maker has no repair yet.
	Waits bool `json:"waits,omitempty"`
}

// WorkSoftware is what was installed on a machine and what ran there at its last good scan.
type WorkSoftware struct {
	// Known is false when no scan has read what is installed.
	Known    bool                 `json:"known"`
	Packages []WorkPackage        `json:"packages"`
	Services core.MachineServices `json:"services"`
}

// WorkPackage is an installed package. Used is true when a program of its source runs.
type WorkPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source,omitempty"`
	Used    bool   `json:"program_runs"`
}

// WorkThing is the vulnerability that a report is about.
type WorkThing struct {
	Row     core.VulnRow          `json:"row"`
	Hosts   []core.VulnMachine    `json:"hosts"`
	Setting *core.VulnSettingHelp `json:"setting,omitempty"`
}

// Filtered reports whether the report leaves things out besides machines.
func (w *Work) Filtered() bool {
	return len(w.Severities)+len(w.Answers) > 0 || w.Attacked || w.Person != ""
}

// Of is the number of machines that are switched on.
func (w *Work) Of() int { return w.Scanned + w.NotScanned + w.NotCompared }

// VersionOf is the installed version of the package that brings a program, "" when several
// packages can be it and have different ones.
func (s *WorkSoftware) VersionOf(p core.MachineProgram) string {
	version := ""
	for _, x := range s.Packages {
		if x.Name != p.Package && !slices.Contains(p.Names, x.Name) && (x.Source == "" || x.Source != p.Package) {
			continue
		}
		if x.Name == p.Package {
			return x.Version
		}
		if version != "" && version != x.Version {
			return ""
		}
		version = x.Version
	}
	return version
}
