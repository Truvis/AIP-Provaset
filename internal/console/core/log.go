package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// The logs of scans (docs/CONSOLE_NEXT.md N8, docs/research/audiences.md section
// 3): what a scan did on a machine, line by line, and the ten answers to "why
// does this machine not have this CVE?". The lines are model.TraceEvent. They have
// names, sizes and results, and never the output of a command, the content of a
// file or a value.

// LogKind is what kind of run a log is about.
type LogKind string

const (
	LogSSH       LogKind = "ssh"
	LogWeb       LogKind = "web"
	LogRootfs    LogKind = "rootfs"
	LogAccess    LogKind = "access"
	LogDiscovery LogKind = "discovery"
	LogContent   LogKind = "content"
)

// LogKinds returns every kind in the order of the page.
func LogKinds() []LogKind {
	return []LogKind{LogSSH, LogWeb, LogAccess, LogRootfs, LogDiscovery, LogContent}
}

// LogKindOf is the kind of a run on a machine.
func LogKindOf(scan ScanKind, access AccessKind) LogKind {
	switch {
	case scan == KindAccess:
		return LogAccess
	case access == AccessWeb:
		return LogWeb
	case access == AccessRootfs:
		return LogRootfs
	}
	return LogSSH
}

// LogLevel says how much a log has.
type LogLevel string

const (
	// LogSteps is always written: the stages, what was not read and why, and the
	// verdicts that changed.
	LogSteps LogLevel = "steps"
	// LogNormal adds the commands, the files, the rows and the conditions. An
	// admin can lower the console to LogSteps.
	LogNormal LogLevel = "normal"
	// LogEverything is for one scan, or for one machine for at most a day. It has
	// more steps and never more secrets.
	LogEverything LogLevel = "everything"
)

// LogLevels returns every level, the shortest first.
func LogLevels() []LogLevel { return []LogLevel{LogSteps, LogNormal, LogEverything} }

// Trace is the level of the scanner.
func (l LogLevel) Trace() model.TraceLevel {
	t, ok := model.ParseTraceLevel(string(l))
	if !ok {
		return model.TraceNormal
	}
	return t
}

// Max is the higher one of two levels. "" counts as the lowest.
func (l LogLevel) Max(other LogLevel) LogLevel {
	if slices.Index(LogLevels(), other) > slices.Index(LogLevels(), l) {
		return other
	}
	return l
}

// LogResult is how a run came out.
type LogResult string

const (
	LogRead      LogResult = "read"      // everything that was asked for was read
	LogPart      LogResult = "part"      // the run ended well, and something was not read or did not run
	LogFailed    LogResult = "failed"    // the machine was not checked
	LogCancelled LogResult = "cancelled" // somebody ended it, or the console did
)

// LogResults returns every result.
func LogResults() []LogResult { return []LogResult{LogRead, LogPart, LogFailed, LogCancelled} }

// SettingLogLevel is the key of the level that an admin has set: a LogLevel.
const SettingLogLevel = "logs.level"

// Causes of a log besides those of ErrorKinds.
const (
	// CauseReadLess: something can no longer be read that was read before.
	CauseReadLess = "read_less"
	// CauseNotRead: something could not be read, as before.
	CauseNotRead = "not_read"
	// CauseDetection: a detection failed.
	CauseDetection = "detection"
)

// LogCauses returns every cause, the ones of a machine that was not checked first.
func LogCauses() []string {
	var out []string
	for _, k := range ErrorKinds() {
		out = append(out, string(k))
	}
	return append(out, CauseReadLess, CauseNotRead, CauseDetection)
}

// Retention and limits (audiences.md section 3.5). The last log of a machine, its
// last good one and its last failed one stay, whatever their age.
const (
	// KeepLogDetail is how long the lines of LogNormal are kept, KeepLogExtra those
	// of LogEverything, and KeepFacts the facts behind a scan. The steps are kept as
	// long as the reports of scans.
	KeepLogDetail = 30 * 24 * time.Hour
	KeepLogExtra  = 7 * 24 * time.Hour
	KeepFacts     = 90 * 24 * time.Hour
	// MaxLogLines and MaxLogBytes bound the lines of one run before compression. A
	// machine decides how many files its settings include. The steps have a place of
	// their own, MaxLogSteps, and are not cut by the others.
	MaxLogLines = 5000
	MaxLogBytes = 2 << 20
	MaxLogSteps = 2000
	// MaxLogStepBytes is where the steps lose their lists of names, and MaxFactsBytes
	// where a facts document is not kept, both before compression.
	MaxLogStepBytes = 256 << 10
	MaxFactsBytes   = 8 << 20
	// MaxMachineLogs is what the lines and the facts of one machine take at most in the
	// store. The oldest go first, and the steps and what the last run of each kind has
	// left stay.
	MaxMachineLogs = 64 << 20
	// MaxEverything is how long a machine can have LogEverything.
	MaxEverything = 24 * time.Hour
	// MaxLogPage is how many lines one answer has.
	MaxLogPage = 200
	// MaxConsoleLines is how many lines of its own log the console remembers.
	MaxConsoleLines = 2000
)

// LogStage is one of the steps of a run with its time.
type LogStage struct {
	// Stage is one of model.TraceStages, Title its name for people.
	Stage string `json:"stage"`
	Title string `json:"title"`
	// State is ok, problem, unknown (a detection has no clear answer), now or none:
	// the run did not get there.
	State    string `json:"state"`
	MS       int64  `json:"ms"`
	Problems int    `json:"problems"`
	// Parts is how many facts were read, or detections decided.
	Parts int `json:"parts"`
}

// States of a stage.
const (
	StageOK      = "ok"
	StageProblem = "problem"
	StageUnknown = "unknown"
	StageNow     = "now"
	StageNone    = "none"
)

// RunLog is one log without its lines.
type RunLog struct {
	ID   string  `json:"id"`
	Kind LogKind `json:"kind"`
	// ScanID and Position name the machine of a scan. A search and a look for
	// content have none.
	ScanID   string `json:"scan_id,omitempty"`
	Position int    `json:"position"`
	// Machine is the machine now, Name what it was called then: the network for a
	// search, the version for content. ObjectID is the id of the search.
	Machine  MachineRef `json:"machine,omitzero"`
	Name     string     `json:"name"`
	ObjectID string     `json:"object_id,omitempty"`
	Owner    string     `json:"owner,omitempty"`
	System   string     `json:"system,omitempty"`
	Level    LogLevel   `json:"level"`
	Result   LogResult  `json:"result"`
	// Cause is one of LogCauses, "" when there is nothing to look at. What says it
	// in a sentence.
	Cause string `json:"cause,omitempty"`
	What  string `json:"what"`
	// Problems counts the lines that somebody should look at, Unclear the
	// detections without a clear answer. Dropped is how many lines did not fit.
	Problems       int        `json:"problems"`
	Unclear        int        `json:"unclear"`
	Lines          int        `json:"lines"`
	Dropped        int        `json:"dropped,omitempty"`
	Stages         []LogStage `json:"stages"`
	Engine         string     `json:"engine"`
	ContentVersion int64      `json:"content_version"`
	StartedAt      time.Time  `json:"started_at"`
	TookMS         int64      `json:"took_ms"`
	// Detail is true while the lines beyond the steps are there. DetailUntil is
	// when they go, StepsUntil when the whole log goes, zero for one that stays.
	Detail      bool      `json:"detail"`
	DetailUntil time.Time `json:"detail_until,omitzero"`
	StepsUntil  time.Time `json:"steps_until,omitzero"`
	// Facts is true while the facts behind the run are there.
	Facts bool `json:"facts"`
	// Stays is true for a log that no time ends. The store fills it in.
	Stays bool `json:"-"`
	// Running is true for a run that has not ended. Its log is in memory only.
	Running bool `json:"running,omitempty"`
}

// LogProblem is a line that somebody should look at, once for each detection that
// suffers from it.
type LogProblem struct {
	N         int
	Detection string
	// Same is SameLine of the event.
	Same string
	// Unclear is true when nothing failed and the detection has no clear answer, Failed
	// when it has no result at all.
	Unclear, Failed bool
}

// RunLogRecord is a log on its way into the store.
type RunLogRecord struct {
	RunLog
	// Steps, More and Extra are the lines of the three levels.
	Steps, More, Extra []model.TraceEvent
	Found              []LogProblem
	// FactsJSON is what FactsDocument made, nil when nothing was read.
	FactsJSON []byte
}

// SameLine stands for what a line is about and why, without the machine: two
// machines on which the same thing goes wrong have the same one. "" for a line that is
// no problem. It stays in the console: a fact can have a path in its name that not
// every role may read, and whoever has the digest can try which path it is. An address
// has the place of the line in its stead: see LineRef.
func SameLine(e *model.TraceEvent) string {
	if !e.Problem() {
		return ""
	}
	about := e.Fact
	if about == "" {
		about = e.Detection
	}
	sum := sha256.Sum256([]byte(e.Event + "\x00" + about + "\x00" + e.Why))
	return hex.EncodeToString(sum[:8])
}

// LineRef names a line of a log in an address, for LogFilter.Same.
func LineRef(runID string, n int) string { return runID + "." + strconv.Itoa(n) }

// ParseLineRef reads it.
func ParseLineRef(s string) (runID string, n int, ok bool) {
	runID, number, _ := strings.Cut(s, ".")
	n, err := strconv.Atoi(number)
	return runID, n, err == nil && n > 0 && strconv.Itoa(n) == number && ValidID(runID)
}

// LogFilter selects logs. A zero field selects everything.
type LogFilter struct {
	Kinds     []LogKind
	Results   []LogResult
	Causes    []string
	Levels    []LogLevel
	MachineID string
	ScanID    string
	Owner     *string // "" means machines without one
	Tag       string
	// Detection selects runs in which this detection failed or has no clear answer.
	Detection string
	// NoResult selects of these the runs in which the detection has no result at all.
	// It is no part of an address.
	NoResult bool
	// Same selects runs with the same problem as a line: see LineRef. SameDigest does so
	// by SameLine and is no part of an address.
	Same       string
	SameDigest string
	// SlowerThan is in seconds. Days is the period, 0 for all. On is one day.
	SlowerThan int
	Days       int
	On         Day
	// Problems selects runs with something to look at, Last the last run of each
	// machine.
	Problems bool
	Last     bool
	// LastGood selects the last run of each machine that has read it. It is no part of an
	// address.
	LastGood bool
	// Query is a part of the name. For a person who may see commands it is also a
	// part of a path, a command, a package or a detection in the lines.
	Query string
}

// EncodeLogFilter and ParseLogFilter turn a filter into the query of a URL and
// back. Names: kind, result, cause, level (repeated), machine, scan, owner, tag,
// detection, same, slower, days, on, problems, last and q.
func EncodeLogFilter(f LogFilter) url.Values {
	q := url.Values{}
	addAll(q, "kind", f.Kinds)
	addAll(q, "result", f.Results)
	addAll(q, "cause", f.Causes)
	addAll(q, "level", f.Levels)
	for name, v := range map[string]string{"machine": f.MachineID, "scan": f.ScanID, "tag": f.Tag, "detection": f.Detection, "same": f.Same, "on": string(f.On), "q": f.Query} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if f.Owner != nil {
		q.Set("owner", *f.Owner)
	}
	for name, n := range map[string]int{"slower": f.SlowerThan, "days": f.Days} {
		if n != 0 {
			q.Set(name, strconv.Itoa(n))
		}
	}
	for name, on := range map[string]bool{"problems": f.Problems, "last": f.Last} {
		if on {
			q.Set(name, "true")
		}
	}
	return q
}

// ParseLogFilter reads a filter of logs.
func ParseLogFilter(q url.Values, ignore ...string) (LogFilter, error) {
	var f LogFilter
	p := filterParser{q: q}
	list(&p, "kind", &f.Kinds, LogKinds())
	list(&p, "result", &f.Results, LogResults())
	list(&p, "cause", &f.Causes, LogCauses())
	list(&p, "level", &f.Levels, LogLevels())
	p.text("machine", &f.MachineID)
	if p.text("scan", &f.ScanID); f.ScanID != "" && !ValidID(f.ScanID) {
		p.problem("scan", f.ScanID)
	}
	p.text("tag", &f.Tag)
	p.text("detection", &f.Detection)
	if p.text("same", &f.Same); f.Same != "" {
		if _, _, ok := ParseLineRef(f.Same); !ok {
			p.problem("same", f.Same)
		}
	}
	p.text("q", &f.Query)
	if q.Has("owner") {
		var owner string
		p.text("owner", &owner)
		f.Owner = &owner
	}
	p.days("slower", &f.SlowerThan)
	p.days("days", &f.Days)
	var on string
	if p.text("on", &on); on != "" {
		if f.On = Day(on); f.On.Time().IsZero() {
			p.problem("on", on)
		}
	}
	var problems, last *bool
	p.flag("problems", &problems)
	p.flag("last", &last)
	f.Problems, f.Last = problems != nil && *problems, last != nil && *last
	return f, p.done(ignore)
}

// LogPage is one page of logs with the numbers for the filters beside it. The
// numbers are those of the filter without its own field, so that another value can
// be chosen by them.
type LogPage struct {
	List[RunLog]
	Total    int               `json:"total"`
	Problems int               `json:"problems"` // runs with something to look at
	Kinds    map[LogKind]int   `json:"kinds"`
	Results  map[LogResult]int `json:"results"`
	Causes   map[string]int    `json:"causes"`
	// Detections are those with the most runs to look at, at most 10.
	Detections []LogDetection `json:"detections"`
	// Searched is how many logs were opened for the text of a search. The next page
	// goes on with the ones behind them.
	Searched int `json:"searched,omitempty"`
}

// LogDetection is a detection with the number of runs in which it failed or has no
// clear answer.
type LogDetection struct {
	ID    string `json:"id"`
	Title string `json:"title,omitempty"`
	Runs  int    `json:"runs"`
}

// LogGroupBy is a way to group logs.
type LogGroupBy string

const (
	LogsByKind      LogGroupBy = "kind"
	LogsByDetection LogGroupBy = "detection"
	LogsByCause     LogGroupBy = "cause"
	LogsByMachine   LogGroupBy = "machine"
	// LogsByScan has one group for each scan, the newest first.
	LogsByScan LogGroupBy = "scan"
)

// LogGroupBys returns every way.
func LogGroupBys() []LogGroupBy {
	return []LogGroupBy{LogsByKind, LogsByScan, LogsByDetection, LogsByCause, LogsByMachine}
}

// LogGroup is one group with its first runs, those with a problem first.
type LogGroup struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	// Next is what a person can do about it, "" when nothing is wrong.
	Next string `json:"next,omitempty"`
	Runs int    `json:"runs"`
	// Problems is how many of them have something to look at. SlowestMS is the
	// longest one, and left out for a group by detection.
	Problems  int   `json:"problems"`
	SlowestMS int64 `json:"slowest_ms,omitempty"`
	// Scans says which scans the runs of a group by kind belong to, those with the most
	// runs first. Scan is the scan of a group by scan, and Title then its name.
	Scans []LogScans `json:"scans,omitempty"`
	Scan  *LogScan   `json:"scan,omitempty"`
	First []RunLog   `json:"first"`
	// Query is the filter of the list with this group.
	Query string `json:"query"`
}

// LogScans are scans that belong together: those of one schedule, or those that
// somebody has started.
type LogScans struct {
	Kind LogKind `json:"-"`
	// Schedule is the name of the planned scan, "" for the others and for one that was
	// deleted since. Trigger says what started them.
	Schedule string      `json:"schedule,omitempty"`
	Trigger  ScanTrigger `json:"trigger"`
	Scans    int         `json:"scans"`
	Runs     int         `json:"runs"`
}

// Name is what people call these scans.
func (s LogScans) Name() string {
	switch {
	case s.Schedule != "":
		return Visible(s.Schedule, 80)
	case s.Trigger == TriggerSchedule:
		return Plural(s.Scans, "scan", "scans") + " of a deleted schedule"
	case s.Trigger == TriggerAPI:
		return Plural(s.Scans, "scan", "scans") + " started by a program"
	}
	return Plural(s.Scans, "scan", "scans") + " started by hand"
}

// LogScan names one scan.
type LogScan struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
	By Actor     `json:"by"`
}

// NameOfScan is what people call a scan: the name of its schedule, or what somebody
// asked for.
func NameOfScan(s Scan, schedule string) string {
	tags := make([]string, 0, len(s.Scope.Tags))
	for _, t := range s.Scope.Tags {
		tags = append(tags, Visible(t, 60))
	}
	switch {
	case schedule != "":
		return Visible(schedule, 80)
	case s.Scope.All:
		return "All machines"
	case len(tags) > 0:
		return "Machines with the tag " + strings.Join(tags, " or ")
	case s.Machines == 1 && s.Scope.Machine != "":
		return Visible(s.Scope.Machine, 100)
	}
	return Plural(s.Machines, "machine", "machines")
}

// LogGroups are the groups of a filter, the ones with the most to look at first.
type LogGroups struct {
	By       LogGroupBy `json:"by"`
	Groups   []LogGroup `json:"groups"`
	Total    int        `json:"total"`
	Problems int        `json:"problems"`
}

// LogQuery chooses lines of one log.
type LogQuery struct {
	// All asks for every line. Without it only the steps and what went wrong come.
	All bool
	// Detection, Part, Stage and Text narrow the lines. Part is the name of a fact
	// or its beginning: "sshd", "kv".
	Detection, Part, Stage, Text string
	// After is the number of the last line that the caller has. Limit is at most
	// MaxLogPage.
	After, Limit int
}

// LogLine is one line for people. The fields of the event that the role may not see
// are empty.
type LogLine struct {
	model.TraceEvent
	// Problem is true for what somebody should look at.
	Problem bool `json:"problem,omitempty"`
	// Part is the name of the fact in words, Text the line as a sentence, and Code
	// the command, the path or the comparison beside it. They are plain text with
	// names from the machine in them.
	Part string `json:"part,omitempty"`
	Text string `json:"text"`
	Code string `json:"code,omitempty"`
	// Under is the number of the line that a command or a condition belongs to: that
	// of the fact, or of the verdict. 0 for a line of its own.
	Under int      `json:"under,omitempty"`
	Cure  *LogCure `json:"cure,omitempty"`
}

// LogCure is what to do about a problem.
type LogCure struct {
	// Text says what suffers, How how to repair it, and Commands are what an admin of
	// the machine runs. They are empty when nobody knows one, and for a role that sees
	// no paths.
	Text     string    `json:"text,omitempty"`
	How      string    `json:"how,omitempty"`
	Commands []Command `json:"commands"`
	// Path is a page of the console that helps, "" for none.
	Path string `json:"path,omitempty"`
}

// LogFact is a fact in a log, for the filter above the lines.
type LogFact struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// MachineLog is the log of one machine in one scan.
type MachineLog struct {
	Run RunLog `json:"run"`
	// Answer is the first sentence: "Everything was read".
	Answer string    `json:"answer"`
	Lines  []LogLine `json:"lines"`
	// Last is the number to ask after, More whether there are more lines now, and
	// Running whether new ones can come.
	Last    int  `json:"last"`
	More    bool `json:"more"`
	Running bool `json:"running"`
	// Parts and Detections are what the lines can be narrowed to.
	Parts      []LogFact `json:"parts"`
	Detections []string  `json:"detections"`
	// Commands is true when the role may see commands and paths, Download when it
	// may take the log, the facts and a support bundle away.
	Commands bool `json:"commands"`
	Download bool `json:"download"`
	// Everything is until when the next scans of this machine write everything down.
	Everything time.Time `json:"everything,omitzero"`
}

// LogElsewhere answers "the same line elsewhere": the machines whose last run has
// the same problem.
type LogElsewhere struct {
	// Same names the line for the filter of the logs, Text is the sentence of it.
	Same     string   `json:"same"`
	Text     string   `json:"text"`
	Machines int      `json:"machines"` // others than the one that was asked from
	First    []RunLog `json:"first"`
	// Query is the filter of the logs with all of them.
	Query string `json:"query"`
}

// LogChangeKind says what is different from the run before.
type LogChangeKind string

const (
	LogLost    LogChangeKind = "lost"    // read then, and not now
	LogAgain   LogChangeKind = "again"   // not read then, and now
	LogVerdict LogChangeKind = "verdict" // another answer of a detection
	LogBroken  LogChangeKind = "broken"  // a detection fails that did not
	LogRepair  LogChangeKind = "repair"  // a detection works again
	LogSlower  LogChangeKind = "slower"  // a stage took more than twice as long, and a second at least
	LogGone    LogChangeKind = "gone"    // a part that nobody asks for any more
	LogNew     LogChangeKind = "new"     // a part that was not asked for then
)

// LogChange is one difference.
type LogChange struct {
	Kind LogChangeKind `json:"kind"`
	// Name is the fact, the detection or the stage, Text the sentence about it.
	Name string `json:"name"`
	Text string `json:"text"`
	Was  string `json:"was,omitempty"`
	Now  string `json:"now,omitempty"`
	// N is the line of the newer log, 0 when it has none.
	N int `json:"n,omitempty"`
}

// LogComparison is a run next to the last good one before it.
type LogComparison struct {
	Run RunLog `json:"run"`
	// Before is nil when there was no good run before.
	Before  *RunLog     `json:"before,omitempty"`
	Changes []LogChange `json:"changes"`
}

// FactGroup is one group of the facts of a run.
type FactGroup struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	N    int    `json:"n"`
}

// FactRow is one fact.
type FactRow struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RunFacts are the facts behind a run, one group after the other. Values that name
// a secret were taken out when they were read.
type RunFacts struct {
	SHA256 string      `json:"sha256"`
	Bytes  int         `json:"bytes"`
	Groups []FactGroup `json:"groups"`
	Group  string      `json:"group"`
	List[FactRow]
}

// BundleQuery says what a support bundle holds.
type BundleQuery struct {
	// CVEs are the ones to explain, at most MaxBundleCVEs.
	CVEs []string
	// Facts adds the facts document. RealNames leaves the names as they are and
	// needs an admin.
	Facts     bool
	RealNames bool
}

// MaxBundleCVEs bounds BundleQuery.CVEs.
const MaxBundleCVEs = 20

// BundleFile is one file of a bundle.
type BundleFile struct {
	Name   string `json:"name"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
	// Text is the whole file, so that a person can read it before it leaves.
	Text string `json:"text"`
}

// BundleName is a name that was replaced. The table never leaves the console.
type BundleName struct {
	Shown string `json:"shown"`
	Real  string `json:"real"`
}

// SupportBundle is a file for the support or for the author of a detection. A
// person makes it, looks at it and sends it. The console sends nothing.
type SupportBundle struct {
	Run   RunLog       `json:"run"`
	Files []BundleFile `json:"files"`
	Names []BundleName `json:"names"`
	// Bytes is the size of the ZIP file. Never says what is not in it.
	Bytes int      `json:"bytes"`
	Never []string `json:"never"`
}

// MachineWhy is the answer about one CVE on one machine.
type MachineWhy struct {
	model.Explanation
	Machine MachineRef `json:"machine"`
	Owner   string     `json:"owner,omitempty"`
	OS      string     `json:"os,omitempty"`
	// ScanID and Position are the run whose facts the answer rests on, ReadAt when
	// it was. They are empty when no facts are there.
	ScanID   string    `json:"scan_id,omitempty"`
	Position int       `json:"position"`
	ReadAt   time.Time `json:"read_at,omitzero"`
	// ContentVersion is the content that the answer was computed with, ScanContent
	// the one of the scan. When they differ, the page says so.
	ContentVersion int64 `json:"content_version"`
	ScanContent    int64 `json:"scan_content"`
	// FindingID is the finding on the list, Status what became of it, and ClosedAt
	// when it was closed.
	FindingID string       `json:"finding_id,omitempty"`
	Status    FindingState `json:"status,omitempty"`
	ClosedAt  time.Time    `json:"closed_at,omitzero"`
	// ExceptionID and ExceptionUntil are set when an exception covers it.
	ExceptionID    string    `json:"exception_id,omitempty"`
	ExceptionUntil time.Time `json:"exception_until,omitzero"`
	// Since is the time of the last good scan when a later one has failed. LastError
	// says why that one did.
	Since     time.Time `json:"since,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	ErrorKind ErrorKind `json:"error_kind,omitempty"`
	// Fault is true when the computation and the stored finding differ although both
	// had the same content. That is a fault of the product. The finding stays as it
	// is.
	Fault bool `json:"fault,omitempty"`
}

// WhyGroup counts the machines with one of the ten answers.
type WhyGroup struct {
	Answer   model.WhyAnswer `json:"answer"`
	Mark     model.WhyMark   `json:"mark"`
	Title    string          `json:"title"`
	Machines int             `json:"machines"`
}

// WhyOverview is the answer about one CVE, or one detection, for every enabled
// machine. The machines that have it come first, then those of which nobody knows.
type WhyOverview struct {
	ID    string `json:"id"`
	Title string `json:"title,omitempty"`
	// ContentVersion is the content that the answers were computed with, Scans the
	// versions of the scans when some used another one.
	ContentVersion int64                 `json:"content_version"`
	Machines       int                   `json:"machines"`
	Marks          map[model.WhyMark]int `json:"marks"`
	Groups         []WhyGroup            `json:"groups"`
	List[MachineWhy]
}

// WhyFilter chooses machines of a WhyOverview.
type WhyFilter struct {
	Answer model.WhyAnswer
	Mark   model.WhyMark
	Owner  *string
	Tag    string
	Query  string // a part of the name of the machine
}

// ParseWhyFilter reads answer, mark, owner, tag and q.
func ParseWhyFilter(q url.Values, ignore ...string) (WhyFilter, error) {
	var f WhyFilter
	p := filterParser{q: q}
	one(&p, "answer", &f.Answer, model.WhyAnswers())
	one(&p, "mark", &f.Mark, model.WhyMarks())
	p.text("tag", &f.Tag)
	p.text("q", &f.Query)
	if q.Has("owner") {
		var owner string
		p.text("owner", &owner)
		f.Owner = &owner
	}
	return f, p.done(ignore)
}

// LogSettings are the levels that hold for everybody.
type LogSettings struct {
	// Level is LogNormal or LogSteps. LogEverything is for one scan or one machine.
	Level LogLevel `json:"level"`
	// Machines have LogEverything now.
	Machines []LogWatch `json:"machines"`
	// The days that the lines, the lines of LogEverything, the steps and the facts
	// are kept.
	DetailDays     int `json:"detail_days"`
	EverythingDays int `json:"everything_days"`
	StepDays       int `json:"step_days"`
	FactDays       int `json:"fact_days"`
}

// LogWatch is a machine whose next scans write everything down.
type LogWatch struct {
	Machine MachineRef `json:"machine"`
	Until   time.Time  `json:"until"`
	By      Actor      `json:"by"`
}

// ConsoleLine is one line of the log of the console itself.
type ConsoleLine struct {
	N     int       `json:"n"`
	At    time.Time `json:"at"`
	Level string    `json:"level"` // info, warn or error
	Text  string    `json:"text"`
	// Values are the fields beside the text: "scan", "error".
	Values []FactRow `json:"values"`
}

// ConsoleLog are the last lines of the console, the newest last. They are in memory
// and end with the process.
type ConsoleLog struct {
	Lines []ConsoleLine `json:"lines"`
	Last  int           `json:"last"`
	// Since is when the process started, Left how many older lines were let go.
	Since time.Time `json:"since"`
	Left  int       `json:"left"`
}

// Logs shows what scans did, and explains why a machine does not have a CVE. A
// viewer gets the stages, the problems in words and the ten answers. An operator
// and an admin get the commands and the paths too, a reviewer what the detections
// decided. internal/console/logs implements it.
//
//console:service
type Logs interface {
	List(ctx context.Context, p Principal, f LogFilter, page Page) (LogPage, error)
	// Runs is List without the numbers beside it, for a file with all of them.
	Runs(ctx context.Context, p Principal, f LogFilter, page Page) (List[RunLog], error)
	// Groups counts the logs of a filter by kind, scan, detection, cause or machine.
	Groups(ctx context.Context, p Principal, f LogFilter, by LogGroupBy) (LogGroups, error)
	// Of returns the log of a machine in a scan, also while it runs. Get does so for
	// a log by its own id, which a search and a look for content have too.
	Of(ctx context.Context, p Principal, scanID string, position int, q LogQuery) (MachineLog, error)
	Get(ctx context.Context, p Principal, id string, q LogQuery) (MachineLog, error)
	// Elsewhere finds the machines whose last run has the same line. n is the number
	// of the line.
	Elsewhere(ctx context.Context, p Principal, scanID string, position, n int) (LogElsewhere, error)
	// Compare holds a run against the last good one before it.
	Compare(ctx context.Context, p Principal, scanID string, position int) (LogComparison, error)
	// Download writes the lines of a log, one JSON object in each, with a first line
	// that says what they are. It needs operator and is recorded in the audit log.
	Download(ctx context.Context, p Principal, scanID string, position int, w io.Writer) error
	// Facts shows what was read, one group at a time. It needs operator.
	// DownloadFacts writes the whole document, needs admin and is recorded.
	Facts(ctx context.Context, p Principal, scanID string, position int, group string, page Page) (RunFacts, error)
	DownloadFacts(ctx context.Context, p Principal, scanID string, position int, w io.Writer) error
	// Bundle makes a support bundle to look at, WriteBundle writes it as a ZIP file
	// and is recorded with its digest. Both need operator, and admin for the real
	// names.
	Bundle(ctx context.Context, p Principal, scanID string, position int, q BundleQuery) (SupportBundle, error)
	WriteBundle(ctx context.Context, p Principal, scanID string, position int, q BundleQuery, w io.Writer) error
	// Why says why a machine does not have a CVE, or that it has it. WhyAll does so
	// for every enabled machine. id can be that of a detection, which is the list of
	// its runs.
	Why(ctx context.Context, p Principal, machineID, id string) (MachineWhy, error)
	WhyAll(ctx context.Context, p Principal, id string, f WhyFilter, page Page) (WhyOverview, error)
	// Settings are the levels. SetLevel needs admin and takes LogNormal and LogSteps.
	Settings(ctx context.Context, p Principal) (LogSettings, error)
	SetLevel(ctx context.Context, p Principal, level LogLevel) (LogSettings, error)
	// Everything makes the scans of a machine write everything down for some hours, at
	// most 24. 0 ends it. It needs operator. All three changes are recorded.
	Everything(ctx context.Context, p Principal, machineID string, hours int) (LogWatch, error)
	// Console returns the lines of the console itself after a number. It needs admin.
	Console(ctx context.Context, p Principal, after int) (ConsoleLog, error)
}

// LiveLog is the log of a machine that is being scanned.
type LiveLog struct {
	Run   RunLog
	Lines []model.TraceEvent
	// Last is the number of the last line there is.
	Last int
}

// MachineFacts names the facts of the last good scan of a machine.
type MachineFacts struct {
	MachineID      string
	RunID          string
	ScanID         string
	Position       int
	At             time.Time
	ContentVersion int64
	Strict         bool
	SHA256         string
}

// LogReader reads logs and facts.
type LogReader interface {
	RunLogs(ctx context.Context, f LogFilter, page Page) (List[RunLog], error)
	// RunLogsWith is RunLogs for logs whose lines hold a text, or whose name does. It
	// opens at most most logs and returns how many it has opened. Next is then the
	// place behind the last of them.
	RunLogsWith(ctx context.Context, f LogFilter, page Page, most int) (List[RunLog], int, error)
	RunLog(ctx context.Context, id string) (RunLog, error)
	RunLogOf(ctx context.Context, scanID string, position int) (RunLog, error)
	// RunLogLines returns the lines of a log up to a level, by their number.
	RunLogLines(ctx context.Context, id string, level LogLevel) ([]model.TraceEvent, error)
	// LogNumbers counts the logs of a filter by the values of kind, result, cause,
	// detection or machine, the ones with the most problems first, or by scan, the
	// newest first. Without a value it counts all of them as one.
	LogNumbers(ctx context.Context, f LogFilter, by string, most int) ([]LogNumber, error)
	// LogScans says for each kind which scans the logs of a filter belong to.
	LogScans(ctx context.Context, f LogFilter) ([]LogScans, error)
	// LogFacets counts the logs of a filter by kind, result and cause at once, as if the
	// filter had none of the three.
	LogFacets(ctx context.Context, f LogFilter) ([]LogFacet, error)
	// GoodRunBefore returns the last run of a machine before a time that read it, of
	// the same kind. ok is false when there is none.
	GoodRunBefore(ctx context.Context, machineID string, kind LogKind, before time.Time) (r RunLog, ok bool, err error)
	// FactsOf names the facts of the last good scan of the machines, FactsDocument
	// returns a document by its digest, and FactsOfRun that of a run.
	FactsOf(ctx context.Context, machineIDs []string) (map[string]MachineFacts, error)
	FactsDocument(ctx context.Context, sha256 string) ([]byte, error)
	FactsOfRun(ctx context.Context, runID string) (sha256 string, err error)
	// ContentOfFacts returns the versions of the content that a stored facts
	// document was made with.
	ContentOfFacts(ctx context.Context) ([]int64, error)
	// LogWatches returns the machines with LogEverything at a time.
	LogWatches(ctx context.Context, at time.Time) ([]LogWatch, error)
}

// LogNumber is one value with its logs.
type LogNumber struct {
	Key       string
	Name      string // of a machine
	Runs      int
	Problems  int
	SlowestMS int64
}

// LogFacet is one combination of kind, result and cause with its logs.
type LogFacet struct {
	Kind     LogKind
	Result   LogResult
	Cause    string
	Runs     int
	Problems int
}

// LogKeep says how long the parts of the logs are kept.
type LogKeep struct {
	Steps, Detail, Extra, Facts time.Time // everything before is deleted
	// MachineBytes is how much the lines and the facts of one machine take at most, 0
	// for no bound: see MaxMachineLogs.
	MachineBytes int64
}

// LogWriter stores them.
type LogWriter interface {
	SaveRunLog(ctx context.Context, r RunLogRecord) error
	// SetLogWatch sets or, with a zero Until, ends LogEverything for a machine.
	SetLogWatch(ctx context.Context, w LogWatch) error
	// PurgeLogs deletes what is past its time and returns the number of logs that are
	// gone as a whole.
	PurgeLogs(ctx context.Context, k LogKeep) (int, error)
}
