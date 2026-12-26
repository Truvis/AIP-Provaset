package core

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"provaset/internal/model"
)

// The start pages (CONSOLE_NEXT.md N3, audiences.md 1.2 to 1.9): five ordered
// lists from one catalogue of blocks. A block is computed in one place, so the
// same number stands on every page. A view is no permission.

// StartView is one of the five start pages.
type StartView string

const (
	StartManagement StartView = "management"
	StartProgramme  StartView = "programme"
	StartSecurity   StartView = "security"
	StartWork       StartView = "work"
	StartAudit      StartView = "audit"
)

// StartViews returns every view in the order of the tabs.
func StartViews() []StartView {
	return []StartView{StartManagement, StartProgramme, StartSecurity, StartWork, StartAudit}
}

// BlockID names a block of the catalogue.
type BlockID string

const (
	BlockAnswer    BlockID = "answer"    // are we in danger, and what do we not know
	BlockFigures   BlockID = "figures"   // exposed, used by attackers, late, not checked
	BlockAttacks   BlockID = "attacks"   // each flaw that attackers use, once
	BlockInstall   BlockID = "install"   // updates by urgency
	BlockBlind     BlockID = "blind"     // machines without an answer, by cause
	BlockReadLess  BlockID = "read_less" // machines that are read less well than before
	BlockTrend     BlockID = "trend"
	BlockMovement  BlockID = "movement"  // why the number moved
	BlockGroups    BlockID = "groups"    // by owner or unit
	BlockOnTime    BlockID = "on_time"   // dates kept
	BlockDecisions BlockID = "decisions" // what waits for a person
	BlockTasks     BlockID = "tasks"
	BlockActivity  BlockID = "activity" // the last 24 hours
	BlockNews      BlockID = "news"     // since the last visit
	BlockContent   BlockID = "content"
	BlockCoverage  BlockID = "coverage" // population, and which months have gaps
	BlockBoard     BlockID = "board"    // all machines as a picture
	BlockReports   BlockID = "reports"
	// BlockAsk is the box "Are we affected by ...?". It has no data of its own.
	BlockAsk BlockID = "ask"
	// BlockClosed counts what a scan has proven to be repaired.
	BlockClosed BlockID = "closed"
)

// StartBlocks is the order of the blocks of a view.
func StartBlocks(v StartView) []BlockID {
	switch v {
	case StartManagement:
		return []BlockID{BlockAnswer, BlockFigures, BlockAttacks, BlockGroups, BlockOnTime, BlockTrend, BlockDecisions, BlockReports}
	case StartProgramme:
		return []BlockID{BlockFigures, BlockTasks, BlockAttacks, BlockMovement, BlockGroups, BlockOnTime, BlockDecisions, BlockBlind, BlockReadLess}
	case StartSecurity:
		return []BlockID{BlockFigures, BlockBoard, BlockNews, BlockAttacks, BlockAsk, BlockInstall, BlockTrend, BlockMovement, BlockBlind, BlockReadLess, BlockActivity, BlockContent}
	case StartWork:
		return []BlockID{BlockTasks, BlockInstall, BlockBlind, BlockClosed}
	case StartAudit:
		return []BlockID{BlockCoverage, BlockOnTime, BlockDecisions, BlockClosed, BlockActivity}
	}
	return nil
}

// Catalogue returns every block.
func Catalogue() []BlockID {
	var out []BlockID
	for _, v := range StartViews() {
		for _, b := range StartBlocks(v) {
			if !slices.Contains(out, b) {
				out = append(out, b)
			}
		}
	}
	return out
}

// Term is a word that every reader gets in the own language.
type Term string

const (
	TermKnownExploited Term = "known_exploited"
	TermExposed        Term = "exposed"
	TermByVersion      Term = "by_version"
	TermUnknown        Term = "unknown"
	TermNotChecked     Term = "not_checked"
	TermPastDue        Term = "past_due"
	TermAccepted       Term = "accepted"
	TermClosed         Term = "closed"
)

// Terms returns every term.
func Terms() []Term {
	return []Term{TermKnownExploited, TermExposed, TermByVersion, TermUnknown, TermNotChecked, TermPastDue, TermAccepted, TermClosed}
}

// words has audiences.md 1.9 in its order: management, security, my work,
// audit. Programme speaks like security.
var words = map[Term][4]string{
	TermKnownExploited: {"Attackers use this flaw", "Known exploited", "Attackers use this flaw. Install first", "On the CISA list"},
	TermExposed:        {"Open to attack", "Exposed", "Has to be repaired", "Exposed"},
	TermByVersion:      {"Old version, not proven open to attack", "Exposed by version", "Old version", "Judged by version alone"},
	TermUnknown:        {"Not known. Counts as open", "Affected, exposure unknown", "We could not look", "Not determined"},
	TermNotChecked:     {"Not checked, so the number may be higher", "Not checked", "The scanner does not get in", "In the population, not tested"},
	TermPastDue:        {"Later than we promised", "Past due", "Was due", "Outside of the target"},
	TermAccepted:       {"We carry this risk", "Exception, accepted risk", "Decided: leave it", "Accepted"},
	TermClosed:         {"Repaired and checked", "Resolved", "Gone, proven by a scan", "Closed by a scan"},
}

// Word is a term in the language of a view.
func Word(v StartView, t Term) string {
	i := map[StartView]int{StartManagement: 0, StartWork: 2, StartAudit: 3}[v]
	if v == StartProgramme || v == StartSecurity {
		i = 1
	}
	return words[t][i]
}

// StartQuery asks for a start page.
type StartQuery struct {
	// View is "" for the one that the person starts with.
	View StartView
	// Tag or Owner filter the whole page. TeamID does the same with the
	// machines of a team. The view "work" takes the first own team unless one of
	// the three is set.
	Tag, Owner, TeamID string
	// Group is what the board and the block "groups" are grouped by: owner,
	// unit, system or tag. "" means owner.
	Group GroupBy
	// Period is what the view "audit" is about: "" for the last 12 months, or a
	// quarter such as "2026-Q3".
	Period string
	// Blocks asks for some blocks only, in this order. Empty means those of the
	// view.
	Blocks []BlockID
}

// StartPage is a start page.
type StartPage struct {
	View  StartView   `json:"view"`
	Views []StartView `json:"views"`
	Tag   string      `json:"tag,omitempty"`
	Owner string      `json:"owner,omitempty"`
	// Team is the team whose machines the page is about, Teams those that the
	// person can choose first: the own ones.
	Team  *TeamRef  `json:"team,omitempty"`
	Teams []TeamRef `json:"teams"`
	// Query are the parameters that carry the filter of the page into a list of
	// findings or machines.
	Query string `json:"query,omitempty"`
	// State is the line at the top of every page.
	State  DataState `json:"state"`
	Blocks []Block   `json:"blocks"`
}

// Block is one block. Exactly one of the pointers is set, that of its ID, and
// none for BlockAsk.
type Block struct {
	ID BlockID `json:"id"`
	// More is the page behind "See all".
	More string `json:"more,omitempty"`

	Answer    *AnswerBlock    `json:"answer,omitempty"`
	Figures   *FiguresBlock   `json:"figures,omitempty"`
	Attacks   *AttacksBlock   `json:"attacks,omitempty"`
	Install   *InstallBlock   `json:"install,omitempty"`
	Blind     *BlindBlock     `json:"blind,omitempty"`
	ReadLess  *ReadLessBlock  `json:"read_less,omitempty"`
	Trend     *TrendBlock     `json:"trend,omitempty"`
	Movement  *Movement       `json:"movement,omitempty"`
	Groups    *GroupsBlock    `json:"groups,omitempty"`
	OnTime    *OnTimeBlock    `json:"on_time,omitempty"`
	Decisions *DecisionsBlock `json:"decisions,omitempty"`
	Tasks     *TasksBlock     `json:"tasks,omitempty"`
	Activity  *ActivityBlock  `json:"activity,omitempty"`
	News      *NewsBlock      `json:"news,omitempty"`
	Content   *ContentBlock   `json:"content,omitempty"`
	Coverage  *CoverageBlock  `json:"coverage,omitempty"`
	Board     *Board          `json:"board,omitempty"`
	Reports   *ReportsBlock   `json:"reports,omitempty"`
	Closed    *ClosedBlock    `json:"closed,omitempty"`
}

// AnswerCase is what the first sentence has to say. The page writes it.
type AnswerCase string

const (
	AnswerNoMachine  AnswerCase = "no_machine"  // nothing is known yet
	AnswerNotScanned AnswerCase = "not_scanned" // machines, and no good scan of any
	// AnswerNotCurrent: every machine was read once, and none of them now. Nothing is
	// open by what was read then, and nobody knows what is open today.
	AnswerNotCurrent AnswerCase = "not_current"
	AnswerAttacked   AnswerCase = "attacked" // attackers use a flaw that is open here
	AnswerExposed    AnswerCase = "exposed"
	AnswerByVersion  AnswerCase = "by_version"
	// AnswerEnded: no flaw is open, and something here gets no security fixes any more.
	AnswerEnded     AnswerCase = "ended"
	AnswerUndecided AnswerCase = "undecided"
	// AnswerGaps: nothing is open where we looked, and we did not look
	// everywhere. It is never green.
	AnswerGaps  AnswerCase = "gaps"
	AnswerClean AnswerCase = "clean"
)

// Extent is how much there is of something open. Findings counts every flaw on every
// machine, Flaws different flaws, and Machines each machine once, also a paused one. A
// sentence about flaws needs Flaws: 77 findings can be five flaws.
type Extent struct {
	Findings int `json:"findings"`
	Flaws    int `json:"flaws"`
	Machines int `json:"machines"`
}

// Extents are the parts of what is open, each counted in the three ways.
type Extents struct {
	// Proven is exposed: the conditions of the flaw were read. ProvenOthers are those of
	// it that no source calls used in attacks. "Nothing is proven" is true only when
	// Proven is empty.
	Proven       Extent `json:"proven"`
	ProvenOthers Extent `json:"proven_others"`
	Versions     Extent `json:"versions"` // exposed by version alone
	Overdue      Extent `json:"overdue"`
	// Ended is what gets no security fixes any more: a release, a program, a model. It is
	// no flaw with a number, and Proven does not have it. Flaws is how many different ones.
	Ended Extent `json:"ended"`
	// Missing is why the lists about attacks say nothing today, "" when they do. A zero of
	// "used in attacks" means "not known" then.
	Missing string `json:"attacks_missing,omitempty"`
}

// AnswerBlock is one sentence and how much was not checked.
type AnswerBlock struct {
	Case AnswerCase `json:"case"`
	Extents
	// UsedFlaws is how many different flaws attackers use, UsedMachines the
	// machines that have one of them: UsedProven of them proven to be exposed,
	// UsedVersion by version alone. UsedUndecided have one, and nobody can say
	// whether it can be reached.
	UsedFlaws     int `json:"used_flaws"`
	UsedMachines  int `json:"used_machines"`
	UsedProven    int `json:"used_proven"`
	UsedVersion   int `json:"used_version"`
	UsedUndecided int `json:"used_undecided"`
	Machines      int `json:"machines"`
	NotChecked    int `json:"not_checked"`
	// Paused are machines that nobody scans. They are not in Machines and not in
	// NotChecked. Every number about findings has theirs.
	Paused int `json:"paused"`
	// UsedNotChecked are those of NotChecked and Paused that UsedMachines has too,
	// and ExposedNotChecked those with a finding that was exposed at the last good
	// scan. A picture of all machines needs them, so that no machine is in it
	// twice.
	UsedNotChecked    int `json:"used_not_checked"`
	ExposedNotChecked int `json:"exposed_not_checked"`
	// Uncovered counts checked machines of which not everything could be checked: the
	// version data does not cover them, or containers run there. OldCode are those on
	// which something runs since before its update, and ReadLess those of which less was
	// read than before. ContentStale is true when the content is old, and ContentFiles
	// counts its files that are not in use as they were signed.
	Uncovered    int  `json:"uncovered"`
	OldCode      int  `json:"old_code"`
	ReadLess     int  `json:"read_less"`
	ContentStale bool `json:"content_stale"`
	ContentFiles int  `json:"content_files"`
}

// Figure is a number now and 30 days ago.
type Figure struct {
	Now int `json:"now"`
	// Before is the number at the end of BeforeDay. Known is false when there
	// was nothing to compare with.
	Before    int  `json:"before"`
	BeforeDay Day  `json:"before_day,omitempty"`
	Known     bool `json:"known"`
}

// FiguresBlock are the four figures. Exposed has what is without support too, as the
// scanner calls it: Extents tells the two apart.
type FiguresBlock struct {
	Extents
	Exposed         Figure `json:"exposed"`
	ExposedMachines int    `json:"exposed_machines"`
	ByVersion       int    `json:"by_version"`
	// Used counts findings, UsedMachines machines, UsedProven those of them that
	// are exposed.
	Used         Figure `json:"used"`
	UsedMachines int    `json:"used_machines"`
	UsedProven   int    `json:"used_proven"`
	// UsedUndecided are machines that UsedMachines does not have, because nobody
	// can say whether they have the flaw.
	UsedUndecided int `json:"used_undecided"`
	Late          int `json:"late"`
	LateExposed   int `json:"late_exposed"`
	// UsedThen compares UsedMachines, LateThen LateExposed. How many were late on a
	// day is written down on that day, so LateThen is known from the first full day
	// on, and BeforeDay can be later than that of the other figures.
	UsedThen   Figure `json:"used_machines_then"`
	LateThen   Figure `json:"late_exposed_then"`
	NotChecked Figure `json:"not_checked"`
	Machines   int    `json:"machines"`
	// Paused are machines that nobody scans. ExposedMachines, UsedMachines and
	// UsedProven count them, Machines and NotChecked do not. "Every machine was checked"
	// needs a machine, NotChecked 0 and Paused 0.
	Paused int `json:"paused"`
	// LastReadAt is the newest good scan of a machine of the page, OldestReadAt the
	// oldest one, zero when a machine was never read. Paused ones are in neither.
	LastReadAt   time.Time `json:"last_read_at,omitzero"`
	OldestReadAt time.Time `json:"oldest_read_at,omitzero"`
	// NoDates is true when nobody has set due dates. Late and LateExposed say nothing then.
	NoDates bool `json:"no_dates,omitempty"`
}

// AttackedFlaw is a flaw that attackers use and that is open here.
type AttackedFlaw struct {
	DetectionID string `json:"detection_id"`
	Title       string `json:"title"`
	Package     string `json:"package,omitempty"`
	Machines    int    `json:"machines"`
	Exposed     int    `json:"exposed"`
	ByVersion   int    `json:"by_version"`
	Undecided   int    `json:"undecided"`
	// Owners are the owners of the machines, NoOwner counts machines without
	// one.
	Owners  []OwnerCount `json:"owners"`
	NoOwner int          `json:"no_owner"`
	// Attacks says who states the use. Since is the first day of it that a source
	// names, or else the one on which it came on a list: YYYY-MM-DD, or YYYY-MM.
	// Ransomware is true when ransomware is known to use it.
	Attacks    AttackState `json:"attacks"`
	Since      string      `json:"since,omitempty"`
	Ransomware bool        `json:"ransomware,omitempty"`
	DueAt      time.Time   `json:"due_at,omitzero"`
	// FixKey is the update that ends it on the first machine. Task is an open
	// task for one of its findings, InTask on how many of Machines an open task takes
	// care of it. A task for 2 of 48 machines is not the task for all.
	FixKey string   `json:"fix,omitempty"`
	Task   *TaskRef `json:"task,omitempty"`
	InTask int      `json:"machines_in_task"`
	// Reports are the links of the organisation for the flaw and its product.
	Reports []Linked `json:"reports"`
}

// AttacksBlock lists them, those with exposed machines first.
type AttacksBlock struct {
	Flaws []AttackedFlaw `json:"flaws"`
	Total int            `json:"total"`
	// Findings and Machines are of all of them.
	Findings int `json:"findings"`
	Machines int `json:"machines"`
	// Unassigned counts flaws of Flaws that no task has on some machine.
	Unassigned int `json:"unassigned"`
	// Sentence says it for somebody who reads nothing else, by the fixed rules of
	// docs/research/intel.md 6.1. Ransomware counts the flaws that ransomware is
	// known to use, and Missing is why the lists say nothing today, "" when they do.
	Sentence   string `json:"sentence"`
	Ransomware int    `json:"ransomware"`
	Missing    string `json:"missing,omitempty"`
}

// InstallRow is an update with what a person types.
type InstallRow struct {
	FixGroup
	// Command is only there when the page is about one owner or team. CommandNote
	// is what a person has to know about it, or why there is none.
	Command     string  `json:"command,omitempty"`
	CommandNote string  `json:"command_note,omitempty"`
	Kernel      bool    `json:"kernel,omitempty"`
	Due         DueSpan `json:"due"`
	// Task is an open task for the update, the one with the most machines of the page.
	// InTask is how many of Machines an open task has, Waiting those of them that were
	// reported as installed and wait for a scan. The others have nobody.
	Task    *TaskRef `json:"task,omitempty"`
	InTask  int      `json:"machines_in_task"`
	Waiting int      `json:"machines_waiting"`
	// Whole is true when Task has every machine of the row and none beside the page. Only
	// then is a button for the task a button for the row.
	Whole bool `json:"whole_task"`
}

// InstallBlock are the updates by urgency. Rows has the first of them: a sentence about
// all updates needs the totals.
type InstallBlock struct {
	Rows  []InstallRow `json:"rows"`
	Total int          `json:"total"`
	// UsedTotal is how many updates end a flaw that attackers use, UsedAlone those of them
	// that no open task has on some machine. LateTotal have a finding past its date.
	UsedTotal int `json:"used_total"`
	UsedAlone int `json:"used_without_task"`
	LateTotal int `json:"late_total"`
	// Machines, NotChecked and Paused are those of the page. No row means nothing when
	// nobody has looked.
	Machines   int `json:"machines"`
	NotChecked int `json:"not_checked"`
	Paused     int `json:"paused"`
	// Missing is that of Extents: UsedTotal is then no zero.
	Missing string `json:"attacks_missing,omitempty"`
	// NoUpdate is how many findings no update ends.
	NoUpdate int `json:"no_update"`
}

// BlindBlock are the machines without an answer.
type BlindBlock struct {
	Total  int          `json:"total"`
	Groups []IssueGroup `json:"groups"`
	// Machines has all of them when there are at most MaxIssues.
	Machines []MachineIssue `json:"machines"`
}

// ReadLessBlock are the machines that are read less well than before.
type ReadLessBlock struct {
	Total    int          `json:"total"`
	Machines []MachineRef `json:"machines"`
}

// TrendBlock is the line of the exposed findings with the machines checked.
type TrendBlock struct {
	Days []TrendPoint `json:"days"`
	// Content are versions in the period that opened findings.
	Content []ContentVersion `json:"content"`
	// Apart is what the figure "exposed" has more than the end of the line. It
	// is 0 unless the page is about one owner or team and some findings were
	// given to another owner than their machine: the past is known by machine.
	Apart int `json:"apart,omitempty"`
}

// GroupsBlock are the groups that need help first.
type GroupsBlock struct {
	By     GroupBy `json:"by"`
	Groups []Group `json:"groups"`
	Total  int     `json:"total"`
}

// OnTimeCell counts findings of one importance and priority.
type OnTimeCell struct {
	// Importance is that of the machine. Both are missing in a sum.
	Importance Importance  `json:"importance,omitempty"`
	Priority   model.Level `json:"priority,omitempty"`
	// Open have a date and are open: Late of them past it, MonthLate for more
	// than 30 days.
	Open      int `json:"open"`
	Late      int `json:"late"`
	MonthLate int `json:"month_late"`
	// Met and Missed were closed in the period, before their date or after it. Passed are
	// open, and their date was in the period: these dates were not kept either.
	Met    int `json:"met"`
	Missed int `json:"missed"`
	Passed int `json:"passed"`
}

// Dates is how many dates the period had to keep: kept, closed too late, or still open.
func (c OnTimeCell) Dates() int { return c.Met + c.Missed + c.Passed }

// OnTimeBlock says whether the dates are kept.
type OnTimeBlock struct {
	// Off is true without a target policy: nothing has a date then.
	Off bool `json:"off"`
	// Policy is the version in force.
	Policy int64 `json:"policy,omitempty"`
	// Since is the first day of the period for Met and Missed.
	Since Day `json:"since"`
	// Until is its last day, "" for today.
	Until Day          `json:"until,omitempty"`
	Cells []OnTimeCell `json:"cells"`
	Sum   OnTimeCell   `json:"sum"`
	// Exposed is the same for exposed findings alone.
	Exposed OnTimeCell `json:"exposed"`
	// Share is the part of the dates of the period that were kept, in percent. A date that
	// is over and not kept counts, also when the finding is still open. -1 without any.
	Share int `json:"share"`
}

// DecisionsBlock is what waits for a person.
type DecisionsBlock struct {
	// Ending are accepted risks and false alarms that end within 30 days, the first ones
	// first and not all. EndingRisks and EndingAlarms count all of them. InForce is how
	// many accepted risks there are. All of it is about the machines of the page: a risk
	// that was accepted for a tag or for every machine is there too.
	Ending       []Exception `json:"ending"`
	EndingRisks  int         `json:"ending_risks"`
	EndingAlarms int         `json:"ending_false_alarms"`
	InForce      int         `json:"in_force"`
	// HostKeys, NotSetUp and NoOwner count machines, NoOwnerFindings the open
	// findings on those without an owner.
	HostKeys        int `json:"host_keys"`
	NotSetUp        int `json:"not_set_up"`
	NoOwner         int `json:"no_owner"`
	NoOwnerFindings int `json:"no_owner_findings"`
	// Asked are open questions about a date or an owner.
	Asked []Request `json:"asked"`
}

// TeamTasks are the open tasks of a team. Team is nil for those that nobody
// has.
type TeamTasks struct {
	Team       *TeamRef `json:"team,omitempty"`
	ToDo       int      `json:"todo"`
	InProgress int      `json:"in_progress"`
	Waiting    int      `json:"waiting"`
	Late       int      `json:"late"`
	// NoTask counts the exposed findings of the team that are in no open task.
	NoTask int `json:"exposed_without_task"`
}

// TasksBlock are the tasks. Mine are those of the person and of the own teams,
// Waiting those that wait for a check. Both are empty in the view of the
// programme, which has Teams.
type TasksBlock struct {
	Counts  TaskCounts  `json:"counts"`
	Teams   []TeamTasks `json:"teams"`
	Mine    []Task      `json:"mine"`
	Waiting []Task      `json:"waiting"`
	// Done is how many ended with a proof in TaskEndedDays.
	Done int `json:"done"`
	// NoTask counts the exposed findings that are in no open task, NoTaskNoTeam those
	// of them that belong to no team.
	NoTask       int `json:"exposed_without_task"`
	NoTaskNoTeam int `json:"exposed_without_task_or_team"`
	// NextScanAt is when the next schedule scans, zero for none.
	NextScanAt time.Time `json:"next_scan_at,omitzero"`
}

// ActivityBlock are the last entries of the time line.
type ActivityBlock struct {
	Entries []ActivityEntry `json:"entries"`
	Total   int             `json:"total"`
}

// NewsBlock is what changed since the last visit.
type NewsBlock struct {
	// Since is the end of the visit before. First is true for the first visit:
	// the block then has the last day.
	Since   time.Time       `json:"since"`
	First   bool            `json:"first"`
	Entries []ActivityEntry `json:"entries"`
	Total   int             `json:"total"`
	// Items are news for the person alone: mentions, answers, tasks.
	Items []InboxItem `json:"items"`
	// Opened and Closed count findings.
	Opened int `json:"opened"`
	Closed int `json:"closed"`
}

// FalseAlarms is a detection with the exceptions that call it a false alarm.
type FalseAlarms struct {
	DetectionID string `json:"detection_id"`
	N           int    `json:"n"`
}

// ContentBlock is the quality of the content in short.
type ContentBlock struct {
	Status ContentStatus `json:"status"`
	// FailedMachines and FailedDetections are of the last scan: detections that
	// ended with an error on some machines.
	ScanID           string `json:"scan_id,omitempty"`
	FailedMachines   int    `json:"failed_machines"`
	FailedDetections int    `json:"failed_detections"`
	// FalseAlarms were reported in the last 30 days, by detection.
	FalseAlarms []FalseAlarms `json:"false_alarms"`
}

// Population is the inventory over a period. Start + Added - Removed is End.
type Population struct {
	From    Day `json:"from"`
	To      Day `json:"to"`
	Start   int `json:"start"`
	Added   int `json:"added"`
	Removed int `json:"removed"`
	End     int `json:"end"`
}

// CoverageMonth is one month of scans.
type CoverageMonth struct {
	Month string `json:"month"` // "2026-12"
	// Scans ended in the month. Checked and NotChecked add up their machines,
	// LeftOver those for which the window was too short.
	Scans      int `json:"scans"`
	Checked    int `json:"checked"`
	NotChecked int `json:"not_checked"`
	LeftOver   int `json:"left_over"`
	// Gaps counts days on which a machine had no good scan for more than
	// FreshDays, WorstDay is the one with the most such machines.
	Gaps          int `json:"gaps"`
	WorstDay      Day `json:"worst_day,omitempty"`
	WorstMachines int `json:"worst_machines"`
	// Population counts the machines of the month, Exposed the findings that are
	// proven open to attack. Exposed is nil for a month before the first scan.
	Population Population    `json:"population"`
	Exposed    *ExposedMonth `json:"exposed"`
}

// ExposedMonth is how the number of exposed findings moved in a month: Start + New -
// Repaired + Other = End.
type ExposedMonth struct {
	// Since is set when no machine was checked before this day of the month. Start is
	// then the number of its evening.
	Since    Day `json:"since,omitempty"`
	Start    int `json:"start"`
	New      int `json:"new"` // also those that came back
	Repaired int `json:"repaired"`
	// Other is the rest: another answer, a risk that was accepted or whose acceptance
	// ended, a detection or a machine that is gone. It can be below zero.
	Other int `json:"other"`
	End   int `json:"end"`
}

// CoverageBlock is the proof of coverage of a period.
type CoverageBlock struct {
	// Period is that of the question, Periods those that can be asked for, the newest
	// quarter first.
	Period     string          `json:"period,omitempty"`
	Periods    []string        `json:"periods"`
	Population Population      `json:"population"`
	Months     []CoverageMonth `json:"months"`
}

// ReportsBlock are the last reports and the next planned one.
type ReportsBlock struct {
	Ready []Report `json:"ready"`
	// NextName and NextAt are the next planned report. They are empty without a
	// plan, and for somebody who may not see the plans.
	NextName string    `json:"next_name,omitempty"`
	NextAt   time.Time `json:"next_at,omitzero"`
}

// ClosedBlock counts what is gone, each proven by a scan.
type ClosedBlock struct {
	Days int `json:"days"`
	// From and To are the period of the view "audit" when a quarter was asked for.
	From   Day `json:"from,omitempty"`
	To     Day `json:"to,omitempty"`
	Closed int `json:"closed"`
	// First are some of them, with the scan that closed each.
	First []Finding `json:"first"`
	// Open and ByVersion are still there.
	Open      int `json:"open"`
	ByVersion int `json:"by_version"`
}

// Start computes the start pages. It needs viewer. Everybody can open every
// view. internal/console/core implements it.
//
//console:service
type Start interface {
	Page(ctx context.Context, p Principal, q StartQuery) (StartPage, error)
}

// StartWriter writes down what no question about the past can find out later.
type StartWriter interface {
	// MeasureLate writes down for today how many exposed findings are late on each
	// machine. The last call of a day counts. It forgets days that nothing shows.
	MeasureLate(ctx context.Context) error
}

// quarterForm is the name of a quarter: "2026-Q3".
var quarterForm = regexp.MustCompile(`^(20[0-9]{2})-Q([1-4])$`)

// QuarterName is the quarter of a day.
func QuarterName(t time.Time) string {
	t = t.UTC()
	return fmt.Sprintf("%d-Q%d", t.Year(), (int(t.Month())+2)/3)
}

// QuarterDays returns the first moment of a quarter and that of the next one. ok is
// false for something else.
func QuarterDays(name string) (from, end time.Time, ok bool) {
	m := quarterForm.FindStringSubmatch(name)
	if m == nil {
		return from, end, false
	}
	year, _ := strconv.Atoi(m[1])
	q, _ := strconv.Atoi(m[2])
	from = time.Date(year, time.Month(3*q-2), 1, 0, 0, 0, 0, time.UTC)
	return from, from.AddDate(0, 3, 0), true
}

// TaskPlace is a machine of an open task. Left is true when the update or the setting of
// the task is still missing there.
type TaskPlace struct {
	TaskID    string
	MachineID string
	Left      bool
}

// StartReader has the queries that only the start pages need.
type StartReader interface {
	// TaskPlaces lists the machines of some open tasks, or of all of them for nil.
	TaskPlaces(ctx context.Context, taskIDs []string) ([]TaskPlace, error)
	// FirstDue is the earliest date of the findings that a filter leaves, for each of
	// some detections. One without a date is missing.
	FirstDue(ctx context.Context, f FindingFilter, detectionIDs []string) (map[string]time.Time, error)
	// OnTime counts the findings with a date by importance and priority, and
	// those closed from then on and before the second time, zero for no end: all of
	// them, and the exposed ones among them. Passed are the open ones whose date was in
	// that time.
	OnTime(ctx context.Context, f FindingFilter, closedSince, closedBefore time.Time) (all, exposed []OnTimeCell, err error)
	// UsedAtEnd counts the machines that had something exposed that attackers used, as
	// it was known at the end of a day. A risk that was accepted then is not in it.
	UsedAtEnd(ctx context.Context, scope Scope, day Day) (int, error)
	// LateSince returns the first day from then on, and before today, for which it was
	// written down how many exposed findings were late, with their number. ok is false
	// without one.
	LateSince(ctx context.Context, scope Scope, from Day) (day Day, n int, ok bool, err error)
	// FailedIn counts the machines of a scan on which a detection failed.
	FailedIn(ctx context.Context, scanID string) (machines, detections int, err error)
	// Population counts machines, ScanMonths scans by month.
	Population(ctx context.Context, from, to time.Time) (Population, error)
	ScanMonths(ctx context.Context, from time.Time) ([]CoverageMonth, error)
}
