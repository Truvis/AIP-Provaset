package core

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// Findings in groups of one or two levels (audiences.md 2.3). Both levels
// stand in the address, every group has the same numbers in the same order, and
// the most urgent group comes first, not the largest.

// GroupBy is what findings are grouped by.
type GroupBy string

const (
	ByNothing GroupBy = ""
	ByOwner   GroupBy = "owner"
	// ByUnit is the part of a tag behind "unit:", BySystem that of a machine.
	ByUnit    GroupBy = "unit"
	ByTag     GroupBy = "tag"
	ByMachine GroupBy = "machine"
	BySystem  GroupBy = "system"
	// ByProduct is the source package on every system.
	ByProduct GroupBy = "product"
	// ByAttacks says what is known about attacks.
	ByAttacks   GroupBy = "attacks"
	ByDue       GroupBy = "due"
	ByScan      GroupBy = "scan" // the scan that opened it
	ByFix       GroupBy = "fix"
	ByDetection GroupBy = "detection"
)

// GroupBys returns every dimension. Each can be the first or the second level.
func GroupBys() []GroupBy {
	return []GroupBy{ByOwner, ByUnit, ByTag, ByMachine, BySystem, ByProduct, ByAttacks, ByDue, ByScan, ByFix, ByDetection}
}

// ofMachine reports whether the group is a set of machines. Such a group is
// there even when nothing is open in it, as long as a machine was not checked.
func (g GroupBy) ofMachine() bool {
	return slices.Contains([]GroupBy{ByOwner, ByUnit, ByTag, ByMachine, BySystem}, g)
}

// UnitTag is what a tag with the name of a business unit begins with.
const UnitTag = "unit:"

// DueSpan is a part of the time that is left until the target date.
type DueSpan string

const (
	DueLate  DueSpan = "late"
	DueWeek  DueSpan = "week"  // within 7 days
	DueMonth DueSpan = "month" // within 30 days, and not within 7
	DueLater DueSpan = "later"
	DueNever DueSpan = "none" // no date
)

// DueSpans returns every part, the most urgent first.
func DueSpans() []DueSpan { return []DueSpan{DueLate, DueWeek, DueMonth, DueLater, DueNever} }

// DueSpanOf finds the part of a date.
func DueSpanOf(due, now time.Time) DueSpan {
	switch {
	case due.IsZero():
		return DueNever
	case !due.After(now):
		return DueLate
	case !due.After(now.AddDate(0, 0, 7)):
		return DueWeek
	case !due.After(now.AddDate(0, 0, 30)):
		return DueMonth
	}
	return DueLater
}

const (
	AttackUsed       = model.AttackUsed
	AttackCodePublic = model.AttackCodePublic
	AttackNoReport   = model.AttackNoReport
	AttackNotKnown   = model.AttackNotKnown
)

// GroupNumbers are the numbers of a group, the same for every kind of group.
type GroupNumbers struct {
	// Findings are open and under no exception. Exposed and ByVersion count
	// parts of it, Used those that attackers use and the machine is not safe
	// from, Late those past their date.
	Findings  int `json:"findings"`
	Exposed   int `json:"exposed"`
	ByVersion int `json:"by_version"`
	Used      int `json:"used"`
	Late      int `json:"late"`
	// Machines counts the machines of the group. For a group that is a set of
	// machines these are all of them, for the others those with a finding.
	// NotChecked are those without a good last scan: the other numbers may be
	// higher.
	Machines   int `json:"machines"`
	NotChecked int `json:"not_checked"`
	// Paused are machines of the group that nobody scans now, for a group that is a set of
	// machines. Machines and NotChecked do not have them, and the findings have theirs.
	Paused int `json:"paused"`
	// Verdicts divide Findings, for the bar.
	Verdicts map[model.Verdict]int `json:"verdicts"`
	// Accepted and FalseAlarms are under an exception. They are here only when
	// the filter asks for them.
	Accepted    int `json:"accepted,omitempty"`
	FalseAlarms int `json:"false_alarms,omitempty"`

	urgency int
}

// Group is one group of findings.
type Group struct {
	// Key is the value of open= in the address. "" is the group of what has
	// none: no owner, no unit, no known system.
	Key  string `json:"key"`
	Name string `json:"name,omitempty"`
	// Query are the parameters that a list needs next to the filter to show the
	// findings of this group and no others.
	Query string `json:"query"`
	GroupNumbers
	// Machine, Fix, Scan and Title are set for groups of that kind.
	Machine *MachineRef `json:"machine,omitempty"`
	Fix     *FixGroup   `json:"fix,omitempty"`
	Scan    *Scan       `json:"scan,omitempty"`
	Title   string      `json:"title,omitempty"`
	// Open is true when the group shows what is in it: the groups of the second
	// level, fewer when more groups are open and at most MaxSubGroups. Without a
	// second level it has the first findings.
	Open     bool      `json:"open"`
	Groups   []Group   `json:"groups,omitempty"`
	MoreSubs int       `json:"more_groups,omitempty"`
	First    []Finding `json:"first,omitempty"`

	filter FindingFilter
}

// GroupQuery asks for groups.
type GroupQuery struct {
	Filter FindingFilter
	By     GroupBy
	Then   GroupBy
	// Open are the keys of the groups that are open. nil means the usual: all
	// of them when there are at most OpenGroups, and none otherwise.
	Open []string
	// OpenFirst is how many of the first groups are open in place of none, when
	// there are more than OpenGroups and Open is nil.
	OpenFirst int
	// First is how many findings each innermost open group brings along, 0 to
	// MaxFirst.
	First int
	// Numbers asks for the numbers of findings alone: every group of the first
	// level at once, without its machines, its name and what is in it. The filters
	// beside a list count that way.
	Numbers bool
}

// Limits of groups.
const (
	OpenGroups   = 10
	MaxSubGroups = 25
	MaxFirst     = 10
	// maxOpened bounds the groups that are open at once, and maxLeaves what is in
	// all of them together: with ten open groups each has its first 6. One that
	// is open alone has up to MaxSubGroups.
	maxOpened    = 50
	maxLeaves    = 60
	minSubGroups = 5
)

// GroupedFindings is one page of groups.
type GroupedFindings struct {
	By   GroupBy `json:"by"`
	Then GroupBy `json:"then,omitempty"`
	List[Group]
	// Total is the number of groups, All what they have together. A machine with
	// two tags is in two groups and counts once in All. There, Machines are
	// those with a finding, and NotChecked all of the filter without a good last
	// scan.
	Total int          `json:"total"`
	All   GroupNumbers `json:"all"`
}

// GroupCell is a number of findings that are alike, in one pair of groups. A
// store gives as many as it likes for the same pair.
type GroupCell struct {
	Key, Sub  string
	Verdict   model.Verdict // the shown one
	Priority  model.Level
	KEV       bool
	Exception ExceptionKind
	N         int
	// Late counts the findings that are past their date. A cell has N or Late.
	Late int
}

// GroupSize is the number of machines in one pair of groups.
type GroupSize struct {
	Key, Sub             string
	Name                 string // of the machine or the detection behind the innermost key
	Machines, NotChecked int
	Paused               int
}

// Groups shows findings in groups and machines as a board. It needs viewer.
// internal/console/core implements it.
//
//console:service
type Groups interface {
	// Findings groups the open findings of a filter. States of closed findings
	// are refused.
	Findings(ctx context.Context, p Principal, q GroupQuery, page Page) (GroupedFindings, error)
	// Board has every enabled machine with its worst state.
	Board(ctx context.Context, p Principal, q BoardQuery) (Board, error)
}

// GroupReader has the queries behind Groups.
type GroupReader interface {
	// GroupCells counts the open findings of a filter by one or two levels. A
	// key of a product is the package, of an update the key of the fix, of a
	// scan and a machine the id.
	GroupCells(ctx context.Context, f FindingFilter, by, then GroupBy) ([]GroupCell, error)
	// GroupNumbers is GroupCells for one level without what is late.
	GroupNumbers(ctx context.Context, f FindingFilter, by GroupBy) ([]GroupCell, error)
	// GroupSizes counts the machines. For one level that is a set of machines
	// these are the enabled machines that the filter leaves, whatever is open
	// there. Without a level it is one row: the machines with a finding of the
	// filter, and all machines of the filter without a good last scan.
	GroupSizes(ctx context.Context, f FindingFilter, by, then GroupBy) ([]GroupSize, error)
	// FirstOf returns the most urgent findings of each of some filters, with
	// one question to the database.
	FirstOf(ctx context.Context, filters []FindingFilter, each int) ([][]Finding, error)
	BoardMachines(ctx context.Context, tag, owner string, paused bool) ([]BoardMachine, error)
}

// within narrows a filter to one group of a level.
func (f FindingFilter) within(by GroupBy, keys ...string) FindingFilter {
	switch by {
	case ByOwner:
		f.Owners, f.NoOwner = nil, false
		for _, k := range keys {
			if k == "" {
				f.NoOwner = true
			} else {
				f.Owners = append(f.Owners, k)
			}
		}
	case ByUnit:
		f.Units = keys
	case ByTag:
		f.WithTags = keys
	case ByMachine:
		f.Machines = keys
	case BySystem:
		f.Systems = keys
	case ByProduct:
		f.Products = keys
	case ByAttacks:
		f.Attacks = nil
		for _, k := range keys {
			f.Attacks = append(f.Attacks, Attack(k))
		}
	case ByDue:
		f.Due = nil
		for _, k := range keys {
			f.Due = append(f.Due, DueSpan(k))
		}
	case ByScan:
		f.OpenedIn = keys
	case ByFix:
		if f.FixKey, f.Fixes = "", keys; len(keys) == 1 {
			f.FixKey, f.Fixes = keys[0], nil
		}
	case ByDetection:
		if f.DetectionID, f.Detections = "", keys; len(keys) == 1 {
			f.DetectionID, f.Detections = keys[0], nil
		}
	}
	return f
}

// groupQuery are the parameters of one group for an address.
func groupQuery(by GroupBy, key string) string {
	return EncodeFindingFilter(FindingFilter{}.within(by, key)).Encode()
}

// add puts a cell into the numbers.
func (g *GroupNumbers) add(c GroupCell) {
	g.Late += c.Late
	if c.N == 0 {
		return
	}
	switch c.Exception {
	case ExceptionAcceptedRisk:
		g.Accepted += c.N
		return
	case ExceptionFalseAlarm:
		g.FalseAlarms += c.N
		return
	}
	if g.Verdicts == nil {
		g.Verdicts = map[model.Verdict]int{}
	}
	g.Findings += c.N
	g.Verdicts[c.Verdict] += c.N
	switch c.Verdict {
	case model.VerdictExposed:
		g.Exposed += c.N
	case ExposedByVersion:
		g.ByVersion += c.N
	}
	if c.KEV && c.Verdict != model.VerdictAffectedNotExposed {
		g.Used += c.N
	}
	g.urgency = max(g.urgency, Urgency(c.Verdict, c.Priority, c.KEV, true)) // a cell does not say who has read the detections
}

// FoldKey is a key as groups are compared: owners, tags and units have no case.
func FoldKey(by GroupBy, key string) string {
	switch by {
	case ByOwner, ByUnit, ByTag:
		return tagKey(key)
	}
	return key
}

// groupsOf adds up cells and sizes to groups of one level, the most urgent
// first. sub names the level.
func groupsOf(by GroupBy, base FindingFilter, cells []GroupCell, sizes []GroupSize, key func(GroupCell) string, sizeKey func(GroupSize) string) []Group {
	place := map[string]int{}
	var out []Group
	// A machine can have several units and tags. When the filter names some of
	// them, these are the groups, and not the others that its machines have too.
	var only []string
	switch by {
	case ByUnit:
		only = base.Units
	case ByTag:
		only = base.WithTags
	}
	skip := func(k string) bool {
		return len(only) > 0 && !slices.ContainsFunc(only, func(o string) bool { return FoldKey(by, o) == FoldKey(by, k) })
	}
	at := func(k string) *Group {
		i, ok := place[FoldKey(by, k)]
		if !ok {
			i = len(out)
			place[FoldKey(by, k)] = i
			out = append(out, Group{Key: k, Name: k})
		}
		return &out[i]
	}
	for _, c := range cells {
		if k := key(c); !skip(k) {
			at(k).add(c)
		}
	}
	for _, s := range sizes { // a machine that was not checked, in a group without a finding
		if k := sizeKey(s); !skip(k) && s.NotChecked+s.Paused > 0 {
			at(k)
		}
	}
	addSizes(by, out, sizes, sizeKey)
	fixed := func(g *Group) int { // the order of what has one
		switch by {
		case ByDue:
			return slices.Index(DueSpans(), DueSpan(g.Key))
		case ByAttacks:
			return -Attack(g.Key).Weight()
		}
		return 0
	}
	// There can be thousands of flaws, and a group is large: what is moved while
	// they are put in order is their places.
	type placed struct {
		*Group
		fixed int
		name  string
	}
	order := make([]placed, len(out))
	for i := range out {
		order[i] = placed{&out[i], fixed(&out[i]), strings.ToLower(out[i].Name)}
	}
	slices.SortStableFunc(order, func(a, b placed) int {
		if d := cmp.Or(a.fixed-b.fixed, b.urgency-a.urgency, b.Used-a.Used, b.Exposed-a.Exposed, b.Late-a.Late, b.Findings-a.Findings, b.NotChecked-a.NotChecked); d != 0 {
			return d
		}
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.Key, b.Key))
	})
	sorted := make([]Group, len(out))
	for i, x := range order {
		sorted[i] = *x.Group
	}
	out = sorted
	for i := range out {
		if out[i].Verdicts == nil {
			out[i].Verdicts = map[model.Verdict]int{}
		}
	}
	return out
}

// address gives groups of one level the filter that shows them. outer is that of
// the group around them. It is for the groups of a page: there can be thousands.
func address(by GroupBy, groups []Group, outer FindingFilter, query string) {
	for i := range groups {
		g := &groups[i]
		g.filter, g.Query = outer.within(by, g.Key), strings.Trim(query+"&"+groupQuery(by, g.Key), "&")
	}
}

// addSizes writes the machines and the names into groups.
func addSizes(by GroupBy, groups []Group, sizes []GroupSize, key func(GroupSize) string) {
	place := map[string]int{}
	for i, g := range groups {
		place[FoldKey(by, g.Key)] = i
	}
	for _, s := range sizes {
		if i, known := place[FoldKey(by, key(s))]; known {
			g := &groups[i]
			g.Machines, g.NotChecked, g.Paused = g.Machines+s.Machines, g.NotChecked+s.NotChecked, g.Paused+s.Paused
			if s.Name != "" {
				g.Name = s.Name
			}
		}
	}
}

// Board is the picture of all machines (CONSOLE_NEXT.md N5). One mark is one
// machine, and a group with too many of them is a bar.
type Board struct {
	By     GroupBy      `json:"by"`
	Groups []BoardGroup `json:"groups"`
	// Counts are the machines of each state together. Machines are those that are scanned,
	// Paused the others: these have a mark of their own.
	Counts   map[BoardState]int `json:"counts"`
	Machines int                `json:"machines"`
	Paused   int                `json:"paused"`
	// ReadToday counts machines whose last good scan is of today, LastReadAt is the newest
	// good scan of any of them. NotCheckedWhy divides those that were not checked by the
	// reason: only some of them "could not be read".
	ReadToday     int             `json:"read_today"`
	LastReadAt    time.Time       `json:"last_read_at,omitzero"`
	NotCheckedWhy map[Trouble]int `json:"not_checked_why"`
	// Bars is true when there are more than MaxMarks machines: the groups then
	// have numbers and no marks.
	Bars bool `json:"bars"`
}

// MaxMarks is the most machines that are drawn one by one.
const MaxMarks = 1500

// BoardGroup is one group of the board.
type BoardGroup struct {
	Key  string `json:"key"`
	Name string `json:"name,omitempty"`
	// Query are the parameters of the list of machines for the group,
	// FindingQuery those of the list of findings.
	Query        string             `json:"query"`
	FindingQuery string             `json:"finding_query"`
	Machines     int                `json:"machines"`
	Counts       map[BoardState]int `json:"counts"`
	// Exposed, Used and NotChecked are the machines behind the line below the
	// group: with an exposed finding, with a flaw that attackers use, and
	// without a good last scan.
	Exposed    int `json:"exposed"`
	Used       int `json:"used"`
	NotChecked int `json:"not_checked"`
	// Undecided are checked machines with a flaw of which nobody can say whether it is
	// open to attack, Uncovered checked ones of which not everything could be checked, and
	// Paused those that nobody scans. "All checked" needs all four to be 0. Ended are
	// machines with something that gets no fixes any more.
	Undecided int         `json:"undecided"`
	Uncovered int         `json:"uncovered"`
	Paused    int         `json:"paused"`
	Ended     int         `json:"ended"`
	Marks     []BoardMark `json:"marks,omitempty"`
}

// BoardState is the worst state of a machine.
type BoardState string

const (
	BoardExposedUsed BoardState = "exposed_used" // exposed, and attackers use the flaw
	BoardExposed     BoardState = "exposed"
	BoardVersionUsed BoardState = "version_used" // by version alone, and attackers use the flaw
	BoardVersion     BoardState = "by_version"
	BoardEnded       BoardState = "ended"       // no flaw is proven, and something gets no fixes any more
	BoardUndecided   BoardState = "undecided"   // affected, and the exposure is not known
	BoardNotExposed  BoardState = "not_exposed" // the flaw is there, and a setting keeps it off
	BoardUncovered   BoardState = "uncovered"   // nothing is open, and not everything could be checked
	BoardNothing     BoardState = "nothing"
	BoardNotChecked  BoardState = "not_checked"
	BoardPaused      BoardState = "paused" // nobody scans it now
)

// BoardStates returns every state in the order of the marks.
func BoardStates() []BoardState {
	return []BoardState{BoardExposedUsed, BoardExposed, BoardVersionUsed, BoardVersion, BoardEnded, BoardUndecided, BoardNotExposed, BoardUncovered, BoardNothing, BoardNotChecked, BoardPaused}
}

// BoardMark is one machine.
type BoardMark struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	State BoardState `json:"state"`
	// Before is true for a machine that is not checked, or paused, and was exposed at
	// its last good scan.
	Before bool `json:"before,omitempty"`
}

// BoardMachine is a machine with what decides its mark. The numbers are open
// findings under no exception.
type BoardMachine struct {
	Machine   MachineRef
	Owner, OS string
	Tags      []string
	// Checked is true without a Trouble, which is why there is no answer for today.
	Checked bool
	Trouble Trouble
	// Paused is true when nobody scans it. ReadAt is its last good scan.
	Paused bool
	ReadAt time.Time
	// Uncovered is true when the version data does not cover all of the machine, when its
	// release gets no fixes any more, or when containers run there, or may run, into which
	// no scan has looked.
	Uncovered bool
	// OldCode is true when something runs there since before its update, and ReadLess when
	// the last good scan read less than one before.
	OldCode, ReadLess bool
	// Read is true when a scan has looked inside once, however long ago.
	Read bool

	// Exposed does not have what gets no fixes any more: that is Ended.
	ExposedUsed, Exposed, VersionUsed, Version, Undecided, NotExposed, Ended int
}

// State is the worst state of the machine.
func (m BoardMachine) State() BoardState {
	switch {
	case m.Paused:
		return BoardPaused
	case !m.Checked:
		return BoardNotChecked
	case m.ExposedUsed > 0:
		return BoardExposedUsed
	case m.Exposed > 0:
		return BoardExposed
	case m.VersionUsed > 0:
		return BoardVersionUsed
	case m.Version > 0:
		return BoardVersion
	case m.Ended > 0:
		return BoardEnded
	case m.Undecided > 0:
		return BoardUndecided
	case m.NotExposed > 0:
		return BoardNotExposed
	case m.Uncovered:
		return BoardUncovered
	}
	return BoardNothing
}

// BoardQuery asks for the board. By is owner, unit, system or tag.
type BoardQuery struct {
	By         GroupBy
	Tag, Owner string
}

// groups are the keys of the groups that a machine is in. One without a tag or
// a unit is in the group "", never left out.
func (m BoardMachine) groups(by GroupBy) []string {
	var out []string
	switch by {
	case ByOwner:
		return []string{m.Owner}
	case BySystem:
		return []string{m.OS}
	case ByTag:
		out = m.Tags
	case ByUnit:
		for _, t := range m.Tags {
			if len(t) > len(UnitTag) && strings.EqualFold(t[:len(UnitTag)], UnitTag) {
				out = append(out, t[len(UnitTag):])
			}
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// NewBoard makes the board of some machines. The paused ones among them have marks of
// their own, and a group of paused machines alone is there too.
func NewBoard(by GroupBy, machines []BoardMachine, now time.Time) Board {
	b := Board{By: by, Groups: []BoardGroup{}, Counts: map[BoardState]int{}, Bars: len(machines) > MaxMarks, NotCheckedWhy: map[Trouble]int{}}
	place := map[string]int{}
	for _, m := range machines {
		state := m.State()
		b.Counts[state]++
		switch {
		case m.Paused:
			b.Paused++
		default:
			if b.Machines++; m.Trouble != TroubleNone {
				b.NotCheckedWhy[m.Trouble]++
			}
			if !m.ReadAt.IsZero() && DayOf(m.ReadAt) == DayOf(now) {
				b.ReadToday++
			}
			if m.ReadAt.After(b.LastReadAt) {
				b.LastReadAt = m.ReadAt
			}
		}
		for _, k := range m.groups(by) {
			i, ok := place[FoldKey(by, k)]
			if !ok {
				i = len(b.Groups)
				place[FoldKey(by, k)] = i
				b.Groups = append(b.Groups, BoardGroup{Key: k, Name: k, Query: boardQuery(by, k), FindingQuery: groupQuery(by, k), Counts: map[BoardState]int{}})
			}
			g := &b.Groups[i]
			g.Counts[state]++
			switch {
			case m.Paused:
				g.Paused++
			case !m.Checked:
				g.Machines, g.NotChecked = g.Machines+1, g.NotChecked+1
			default:
				if g.Machines++; m.Uncovered {
					g.Uncovered++
				}
				if m.Undecided > 0 {
					g.Undecided++
				}
			}
			if m.Ended > 0 {
				g.Ended++
			}
			if m.ExposedUsed+m.Exposed > 0 {
				g.Exposed++
			}
			if m.ExposedUsed+m.VersionUsed > 0 {
				g.Used++
			}
			if !b.Bars {
				g.Marks = append(g.Marks, BoardMark{ID: m.Machine.ID, Name: m.Machine.Name, State: state, Before: (m.Paused || !m.Checked) && m.ExposedUsed+m.Exposed > 0})
			}
		}
	}
	states := BoardStates()
	for _, g := range b.Groups {
		slices.SortStableFunc(g.Marks, func(x, y BoardMark) int {
			before := 0
			if x.Before != y.Before {
				if before = 1; x.Before {
					before = -1
				}
			}
			return cmp.Or(slices.Index(states, x.State)-slices.Index(states, y.State), before, cmp.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)))
		})
	}
	// The largest group first: the board is a map and must not jump about with
	// every scan. What has no owner or no unit comes last.
	slices.SortStableFunc(b.Groups, func(x, y BoardGroup) int {
		if (x.Key == "") != (y.Key == "") {
			if x.Key == "" {
				return 1
			}
			return -1
		}
		return cmp.Or(y.Machines-x.Machines, cmp.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)))
	})
	return b
}

// boardQuery are the parameters of the list of machines for one group.
func boardQuery(by GroupBy, key string) string {
	name := string(by)
	if by == BySystem {
		name = "os"
	}
	return url.Values{name: {key}}.Encode()
}
