package frozen

import (
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Work is what the reports of design A have: things to fix, as the pages count them, and what
// a scan said about each machine of the scope. A report of an older type has none.
type Work struct {
	// The filter, when somebody chose one. Person is a name.
	Severities []model.Level   `json:"severities,omitempty"`
	Answers    []core.Answer   `json:"answers,omitempty"`
	Attacked   bool            `json:"used_in_attacks_only,omitempty"`
	Late       bool            `json:"late_only,omitempty"`
	Kinds      []core.VulnKind `json:"kinds,omitempty"`
	Person     string          `json:"person,omitempty"`

	// Numbers are those of everything that the filter leaves, and ByAnswer counts what can be
	// fixed by the answer to "does it apply here".
	Numbers  core.VulnNumbers  `json:"numbers"`
	ByAnswer core.AnswerCounts `json:"by_answer"`
	// ByAnswerUnread are those of ByAnswer whose answer only a check gives that no person has read.
	ByAnswerUnread core.AnswerCounts `json:"by_answer_unread,omitzero"`
	// Rows are the things to fix in the order of the list, Total how many there are. Waits
	// wait for their maker, WaitsFor is set when it is one for all.
	Rows       []core.VulnRow `json:"rows,omitempty"`
	Total      int            `json:"total"`
	Waits      []core.VulnRow `json:"waits,omitempty"`
	WaitsTotal int            `json:"waits_total"`
	WaitsFor   string         `json:"waits_for,omitempty"`
	// WaitsAttacked is how many of those that wait attackers use.
	WaitsAttacked int              `json:"waits_used_in_attacks,omitempty"`
	People        []core.VulnTally `json:"people,omitempty"`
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

	// Quarters says how many things to fix kept their due date, the running quarter first.
	// NoDates is true when nobody has set any.
	Quarters []WorkQuarter `json:"quarters,omitempty"`
	NoDates  bool          `json:"no_due_dates,omitempty"`

	Decided []core.VulnDecided `json:"decided,omitempty"`
	// Asked are open questions whether a risk can be accepted.
	Asked []WorkAsked `json:"asked,omitempty"`

	CVEs []WorkCVE `json:"cves,omitempty"`

	// Scans and Checks are those of the whole console, the scans of a part of its machines when
	// the report is about these.
	Scans  []WorkScan  `json:"scans,omitempty"`
	Checks []WorkCheck `json:"checks,omitempty"`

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

// WorkQuarter counts the things to fix by their due dates in one quarter: kept, closed too
// late, and still open.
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

// WorkScan is a scan. Opened and Closed count CVEs on machines.
type WorkScan struct {
	Start      time.Time      `json:"start,omitzero"`
	End        time.Time      `json:"end,omitzero"`
	State      core.ScanState `json:"state"`
	By         string         `json:"by"`
	Machines   int            `json:"machines"`
	NotScanned int            `json:"not_scanned"`
	Opened     int            `json:"opened"`
	Closed     int            `json:"closed"`
	Content    int64          `json:"content"`
}

// WorkCheck is a check of the content. What only the version data knows is none.
type WorkCheck struct {
	ID       string      `json:"id"`
	Title    string      `json:"title"`
	Severity model.Level `json:"severity"`
	Attacked bool        `json:"used_in_attacks"`
	Software []string    `json:"software"`
	Systems  []string    `json:"systems"`
	// Settings is true when it reads more than a version.
	Settings bool     `json:"settings"`
	Machines int      `json:"machines"` // that it hits now
	Approved []string `json:"approved_by"`
}

// WorkSoftware is what was installed on a machine and what ran there at its last good scan: the
// rows of the two tabs on its page.
type WorkSoftware struct {
	// Known is false when no scan has read it.
	Known    bool          `json:"known"`
	Packages []WorkPackage `json:"packages"`
	Programs []WorkProgram `json:"programs"`
	Ports    []WorkPort    `json:"ports"`
	// PortsRead is false when the list of the ports can have holes. Holes say what could not be
	// read.
	PortsRead bool     `json:"ports_read"`
	Holes     []string `json:"holes,omitempty"`
}

// WorkPackage is an installed package. Use says how it is used now, "" when nothing was seen to
// use it.
type WorkPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source,omitempty"`
	Use     string `json:"use,omitempty"`
}

// WorkProgram is a program that runs.
type WorkProgram struct {
	Name    string `json:"name"`
	Package string `json:"package,omitempty"`
	Version string `json:"version,omitempty"`
	Service string `json:"service,omitempty"`
	// Old is true while it runs from before an update. With OldFile Version is installed, and
	// what runs is older. Gone says that its file was deleted, and that there was no update.
	Old     bool `json:"old,omitempty"`
	OldFile bool `json:"old_file,omitempty"`
	Gone    bool `json:"gone,omitempty"`
	// ByName says that Package has a program of this name, and that nobody could look at the one
	// that runs. NoPackage says that none has brought it.
	ByName    bool `json:"by_name,omitempty"`
	NoPackage bool `json:"no_package,omitempty"`
}

// WorkPort is an open port. Program is "" when nobody could see it. Likely says that it follows
// from the port alone, and NoProgram that none of this machine has it.
type WorkPort struct {
	Port      int      `json:"port"`
	Proto     string   `json:"protocol"`
	Program   string   `json:"program,omitempty"`
	Package   string   `json:"package,omitempty"`
	Version   string   `json:"version,omitempty"`
	Likely    bool     `json:"likely,omitempty"`
	OldFile   bool     `json:"old_file,omitempty"`
	NoProgram bool     `json:"no_program,omitempty"`
	Addresses []string `json:"addresses"`
	// Reach says who gets there, in the words of the page, and Unless on which condition.
	Reach  string         `json:"reach"`
	Unless string         `json:"unless,omitempty"`
	Who    core.PortReach `json:"who"`
}

// WorkThing is the vulnerability that a report is about.
type WorkThing struct {
	Row     core.VulnRow          `json:"row"`
	Hosts   []core.VulnMachine    `json:"hosts"`
	Setting *core.VulnSettingHelp `json:"setting,omitempty"`
}

// Filtered reports whether the report leaves things out besides machines.
func (w *Work) Filtered() bool {
	return len(w.Severities)+len(w.Answers)+len(w.Kinds) > 0 || w.Attacked || w.Late || w.Person != ""
}

// Of is the number of machines that are switched on.
func (w *Work) Of() int { return w.Scanned + w.NotScanned + w.NotCompared }
