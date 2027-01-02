package core

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// One time line (audiences.md 2.5). An entry is an event that a person would
// tell somebody, not a row of a table: a scan that opens 1,200 findings is one
// entry. Everything is read from where it is kept anyway, so the time line
// cannot disagree with it. It does not claim to be complete. The audit log does.

// ActivityKind is a kind of entry.
type ActivityKind string

const (
	ActivityScan      ActivityKind = "scan"
	ActivityFinding   ActivityKind = "finding"   // found, came back, still there, proven
	ActivityAccess    ActivityKind = "access"    // access and host keys
	ActivityPerson    ActivityKind = "person"    // what somebody did or wrote
	ActivityAttackers ActivityKind = "attackers" // a flaw is on the list of used ones now
	ActivityContent   ActivityKind = "content"
	ActivityReport    ActivityKind = "report"
	ActivityDiscovery ActivityKind = "discovery" // operators
	ActivitySignIn    ActivityKind = "sign_in"   // admins and auditors
)

// ActivityKinds returns every kind in the order of the page.
func ActivityKinds() []ActivityKind {
	return []ActivityKind{ActivityScan, ActivityFinding, ActivityAccess, ActivityPerson, ActivityAttackers, ActivityContent, ActivityReport, ActivityDiscovery, ActivitySignIn}
}

// ActivityScanKind says how a scan looked at machines.
type ActivityScanKind string

const (
	ScanBySSH     ActivityScanKind = "ssh"
	ScanByWeb     ActivityScanKind = "web"
	ScanByRootfs  ActivityScanKind = "offline"
	ScanForAccess ActivityScanKind = "access"
)

// ActivityScanKinds returns every kind of scan.
func ActivityScanKinds() []ActivityScanKind {
	return []ActivityScanKind{ScanBySSH, ScanByWeb, ScanByRootfs, ScanForAccess}
}

// ActivityEntry is one event.
type ActivityEntry struct {
	// ID is stable: the same event has it in every answer.
	ID   string       `json:"id"`
	At   time.Time    `json:"at"`
	Kind ActivityKind `json:"kind"`
	// Title says in one sentence what happened, Detail what else there is to
	// know. Both are plain text with the names of machines and people in it.
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
	// Path is the page behind it.
	Path string `json:"path,omitempty"`
	By   Actor  `json:"by,omitzero"`
	// Problem is true for what somebody should look at.
	Problem bool `json:"problem,omitempty"`
	// ScanID and ScanKind are set for a scan and for what it found.
	ScanID   string           `json:"scan_id,omitempty"`
	ScanKind ActivityScanKind `json:"scan_kind,omitempty"`
	// Machines are the first machines, MachineCount is how many there are.
	Machines     []MachineRef `json:"machines,omitempty"`
	MachineCount int          `json:"machine_count,omitempty"`
	// The numbers belong to a scan or to findings.
	Opened     int `json:"opened,omitempty"`
	Closed     int `json:"closed,omitempty"`
	Exposed    int `json:"exposed,omitempty"`
	NotChecked int `json:"not_checked,omitempty"`
	// N is a number of findings, tasks or machines, whatever Title counts.
	N int `json:"n,omitempty"`

	machines []string // the ids of all of them, for filters
	about    On
}

// Limits of the time line.
const (
	ActivityDays    = 14 // the usual period
	MaxActivityDays = 92
	// maxFlawEntries is how many flaws one scan can name.
	maxFlawEntries = 5
	maxEntryNames  = 3
)

// ActivityFilter selects entries. A zero field selects everything.
type ActivityFilter struct {
	Kinds     []ActivityKind
	ScanKinds []ActivityScanKind
	// Problems and Mine are "only problems" and "what concerns me": done by me,
	// about what I watch, or on a machine of my teams.
	Problems bool
	Mine     bool
	// ActorID is the id of the person.
	ActorID   string
	MachineID string
	Tag       string
	Owner     string
	// Days is the length of the period that ends with To. 0 means ActivityDays,
	// and a zero To now.
	Days int
	To   time.Time
	// Query matches a part of the title, the detail or a name of a machine.
	Query string
	// bare is set by a caller that looks at the entries of Kinds and not at the
	// numbers of the other ones.
	bare bool
}

// Alone asks for the entries of Kinds and for no numbers of the other ones. The store then
// reads only what these entries are made of.
func (f ActivityFilter) Alone() ActivityFilter {
	f.bare = true
	return f
}

// EncodeActivityFilter and ParseActivityFilter turn it into the query of a URL
// and back. Names: kind and scan_kind (repeated), problems, mine, who, machine,
// tag, owner, days, to and q.
func EncodeActivityFilter(f ActivityFilter) url.Values {
	q := url.Values{}
	addAll(q, "kind", f.Kinds)
	addAll(q, "scan_kind", f.ScanKinds)
	for name, on := range map[string]bool{"problems": f.Problems, "mine": f.Mine} {
		if on {
			q.Set(name, "true")
		}
	}
	for name, v := range map[string]string{"who": f.ActorID, "machine": f.MachineID, "tag": f.Tag, "owner": f.Owner, "q": f.Query} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if f.Days != 0 {
		q.Set("days", strconv.Itoa(f.Days))
	}
	if !f.To.IsZero() {
		q.Set("to", formatFilterTime(f.To))
	}
	return q
}

// ParseActivityFilter reads a filter of the time line.
func ParseActivityFilter(q url.Values, ignore ...string) (ActivityFilter, error) {
	var f ActivityFilter
	p := filterParser{q: q}
	list(&p, "kind", &f.Kinds, ActivityKinds())
	list(&p, "scan_kind", &f.ScanKinds, ActivityScanKinds())
	var problems, mine *bool
	p.flag("problems", &problems)
	p.flag("mine", &mine)
	f.Problems, f.Mine = problems != nil && *problems, mine != nil && *mine
	p.text("who", &f.ActorID)
	p.text("machine", &f.MachineID)
	p.text("tag", &f.Tag)
	p.text("owner", &f.Owner)
	p.text("q", &f.Query)
	if p.days("days", &f.Days); f.Days > MaxActivityDays {
		p.problem("days", strconv.Itoa(f.Days))
	}
	p.time("to", &f.To)
	return f, p.done(ignore)
}

// ActivityPerson is somebody with the number of entries.
type ActivityActor struct {
	By Actor `json:"by"`
	N  int   `json:"n"`
}

// ActivityDay is one day of the picture above the list.
type ActivityDay struct {
	Day   Day                  `json:"day"`
	Kinds map[ActivityKind]int `json:"kinds"`
	// Problems are those of them that somebody should look at.
	Problems map[ActivityKind]int `json:"problems,omitempty"`
}

// ActivityPage is one page of the time line with the numbers beside it.
type ActivityPage struct {
	List[ActivityEntry]
	// From and To are the period. Total is the number of entries that the filter
	// leaves in it.
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Total int       `json:"total"`
	// Later counts the entries whose time is still to come. They were made while the clock
	// of the server ran ahead and are in no period that ends now, whatever the filter is.
	// It is 0 for a period with an end of its own.
	Later int `json:"later"`
	// The other numbers are those of the whole period, so that a filter can be
	// chosen by them. They count entries, not findings.
	Kinds     map[ActivityKind]int     `json:"kinds"`
	ScanKinds map[ActivityScanKind]int `json:"scan_kinds"`
	Problems  int                      `json:"problems"`
	Mine      int                      `json:"mine"`
	People    []ActivityActor          `json:"people"`
	Days      []ActivityDay            `json:"days"`
}

// Activity is the time line. It needs viewer. Sign-ins, users, tokens and
// refused requests are in it for admin and auditor, searches of networks for
// operator. internal/console/core implements it.
//
//console:service
type Activity interface {
	List(ctx context.Context, p Principal, f ActivityFilter, page Page) (ActivityPage, error)
	// Groups puts the same entries together by machine, scan, person or kind,
	// those with the most to look at first.
	Groups(ctx context.Context, p Principal, f ActivityFilter, by ActivityGrouping, page Page) (ActivityGroups, error)
	// Export writes every entry of the filter as CSV, XLSX or JSON and is
	// recorded in the audit log.
	Export(ctx context.Context, p Principal, f ActivityFilter, opts ExportOptions, w io.Writer) (int, error)
}

// ActivityQuery says which rows the time line needs.
type ActivityQuery struct {
	From, To time.Time // To is exclusive
	// Machines limits scans to those with one of the machines. nil means all.
	Machines []string
	// Discoveries and SignIns ask for these rows too.
	Discoveries, SignIns bool
	// Kinds are the only ones that the caller looks at, nil for all. The store
	// can leave out rows that make no entry of these kinds. Scans are always
	// there: they give the entries of their machines a kind.
	Kinds []ActivityKind
}

// Wants reports whether rows that make entries of one of some kinds are needed.
func (q ActivityQuery) Wants(kinds ...ActivityKind) bool {
	return q.Kinds == nil || slices.ContainsFunc(kinds, func(k ActivityKind) bool { return slices.Contains(q.Kinds, k) })
}

// ActivityRows are the rows behind the time line, in any order. No text in them
// was cut or cleaned.
type ActivityRows struct {
	Scans       []ActivityScanRow
	Alerts      []ActivityAlertRow
	Found       []ActivityFoundRow
	Changes     []ActivityChangeRow
	Content     []ContentVersion
	Reports     []Report
	Discoveries []Discovery
	Audit       []AuditEntry
	Tasks       []ActivityTaskRow
	Comments    []Comment
	Requests    []Request
	Attacks     []ActivityAttackRow
}

// ActivityAttackRow is a change of what is known about attacks on a flaw that
// machines here have. Where are those that have it now.
type ActivityAttackRow struct {
	AttackChange
	Package string
	Where   []MachineRef
}

// ActivityScanRow is a scan that ended.
type ActivityScanRow struct {
	Scan     Scan
	Schedule string // its name
	Kind     ActivityScanKind
}

// ActivityAlertRow is a machine of a scan that is worth a message.
type ActivityAlertRow struct {
	ScanID    string
	At        time.Time
	Machine   MachineRef
	Alert     NoticeKind
	Lost      []string
	ErrorKind ErrorKind
}

// ActivityFoundRow is one flaw on one machine that a scan saw: new and exposed
// (EventOpened), back (EventReopened), still there after somebody had reported
// it as fixed (EventNotFixed), or known to be used by attackers now
// (EventChanged).
type ActivityFoundRow struct {
	ScanID      string
	At          time.Time
	Kind        EventKind
	DetectionID string
	Package     string
	Machine     MachineRef
	Exposed     bool
}

// ActivityChangeRow is a change of one finding by a person.
type ActivityChangeRow struct {
	At          time.Time
	By          Actor
	Kind        EventKind
	Reason      string
	Before      *Work
	After       *Work
	FindingID   string
	DetectionID string
	Machine     MachineRef
	Fix         Fix
	Until       time.Time // the end of the exception that covers it now
}

// ActivityTaskRow is a change of a task.
type ActivityTaskRow struct {
	Event TaskEvent
	Title string
}

// ActivityReader reads the rows behind the time line.
type ActivityReader interface {
	ActivityRows(ctx context.Context, q ActivityQuery) (ActivityRows, error)
}

// ReasonTask is the Reason of an EventWork that a task wrote. The time line has
// the task and not its findings.
const ReasonTask = "task"

// machineNames writes machines for people: "db-shard-12, db-shard-13 and 2 more". One
// that took the place of another has the same name, and the name stands there once.
func machineNames(list []MachineRef) string {
	known := map[string]bool{}
	list = slices.DeleteFunc(slices.Clone(list), func(m MachineRef) bool {
		again := known[m.Name]
		known[m.Name] = true
		return again
	})
	var names []string
	for _, m := range list[:min(len(list), maxEntryNames)] {
		names = append(names, Visible(m.Name, MaxMachineName))
	}
	if more := len(list) - len(names); more > 0 {
		return strings.Join(names, ", ") + " and " + strconv.Itoa(more) + " more"
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// on writes where something is: the name of one machine, the number of more.
func onMachines(list []MachineRef) string {
	if len(list) == 1 {
		return Visible(list[0].Name, MaxMachineName)
	}
	return Plural(len(list), "machine", "machines")
}

// about puts machines into an entry, each once.
func (e *ActivityEntry) at(list []MachineRef) {
	var refs []MachineRef
	for _, m := range list {
		if !slices.Contains(e.machines, m.ID) || m.ID == "" {
			e.machines, refs = append(e.machines, m.ID), append(refs, m)
		}
	}
	e.Machines, e.MachineCount = refs[:min(len(refs), maxEntryNames)], len(refs)
}

// who names a person in a sentence.
func who(a Actor) string { return Visible(a.Public(), MaxDisplayName) }

// group collects rows that make one entry.
type entryGroup[T any] struct {
	keys []string
	rows map[string][]T
}

func (g *entryGroup[T]) add(key string, row T) {
	if g.rows == nil {
		g.rows = map[string][]T{}
	}
	if _, known := g.rows[key]; !known {
		g.keys = append(g.keys, key)
	}
	g.rows[key] = append(g.rows[key], row)
}

// minute is the part of a key that puts what somebody did in one go together.
func minute(t time.Time) string { return strconv.FormatInt(t.Unix()/60, 10) }

// NewActivity makes the entries of some rows, the last one first.
func NewActivity(rows ActivityRows) []ActivityEntry {
	var out []ActivityEntry
	kinds := map[string]ActivityScanKind{}
	for _, r := range rows.Scans {
		kinds[r.Scan.ID] = r.Kind
		out = append(out, scanEntry(r))
	}
	out = append(out, alertEntries(rows.Alerts)...)
	out = append(out, foundEntries(rows.Found)...)
	for i := range out {
		out[i].ScanKind = kinds[out[i].ScanID]
	}
	out = append(out, changeEntries(rows.Changes)...)
	out = append(out, taskEntries(rows.Tasks)...)
	for _, c := range rows.Content {
		e := ActivityEntry{ID: "content/" + strconv.FormatInt(c.Version, 10), At: c.ActivatedAt, Kind: ActivityContent, Path: "/settings/content", Opened: c.Opened, N: c.AddedN,
			Title: fmt.Sprintf("Content %d: %s new, %s opened by it", c.Version, Plural(c.AddedN, "detection", "detections"), Plural(c.Opened, "finding", "findings"))}
		var more []string
		for _, x := range []struct {
			n    int
			what string
		}{{c.ChangedN, "changed"}, {c.RemovedN, "taken out"}, {c.Retired, "findings retired"}, {c.Skipped, "skipped"}} {
			if x.n > 0 {
				more = append(more, strconv.Itoa(x.n)+" "+x.what)
			}
		}
		e.Detail = strings.Join(append(more, "signed on "+c.GeneratedAt.UTC().Format("2 January, 15:04 UTC")), ", ")
		e.Problem = c.Skipped > 0
		out = append(out, e)
	}
	for _, r := range rows.Reports {
		e := ActivityEntry{ID: "report/" + r.ID, At: r.FinishedAt, Kind: ActivityReport, Path: "/reports/" + r.ID, By: r.RequestedBy, Title: Visible(r.Definition.Title, MaxReportTitle) + " is ready"}
		if r.State == ReportFailed {
			e.Title, e.Detail, e.Problem = Visible(r.Definition.Title, MaxReportTitle)+" could not be made", Visible(r.Error, 300), true
		} else if r.PlanID != "" {
			e.Detail = "Planned"
		}
		if r.Owner != "" {
			e.Detail = strings.Trim(e.Detail+", for "+Visible(r.Owner, MaxOwner), ", ")
		}
		out = append(out, e)
	}
	for _, d := range rows.Discoveries {
		e := ActivityEntry{ID: "discovery/" + d.ID, At: d.FinishedAt, Kind: ActivityDiscovery, Path: "/discovery", By: d.RequestedBy, N: d.New, Detail: Visible(d.Network, 60),
			Title: fmt.Sprintf("%s found, %d of them new", Plural(d.Found, "host", "hosts"), d.New)}
		if d.State != DiscoveryCompleted {
			e.Title, e.Problem = "The search of a network ended early", true
		}
		out = append(out, e)
	}
	for _, c := range rows.Comments {
		if !c.RemovedAt.IsZero() {
			continue
		}
		e := ActivityEntry{ID: "comment/" + c.ID, At: c.At, Kind: ActivityPerson, By: c.By, Path: c.On.Path(), Title: who(c.By) + " wrote on " + Visible(c.Name, 200), Detail: Visible(c.Text, 300), about: c.On}
		if c.On.Kind == OnMachine {
			e.at([]MachineRef{{ID: c.On.ID, Name: c.Name}})
		}
		out = append(out, e)
	}
	for _, q := range rows.Requests {
		e := ActivityEntry{ID: "request/" + q.ID, At: q.At, Kind: ActivityPerson, By: q.By, Path: "/for-me", Detail: Visible(q.Text, 300)}
		asked := "the operators"
		if q.Team != nil {
			asked = Visible(q.Team.Name, MaxTeamName)
		} else if q.Owner != "" {
			asked = Visible(q.Owner, MaxOwner)
		}
		e.Title = who(q.By) + " asks " + asked + " for a date"
		if q.Kind == RequestOwner {
			e.Title = who(q.By) + " asks for an owner of the machines that have none"
		}
		if q.About != "" {
			e.Title += ": " + Visible(q.About, 200)
		}
		if q.TaskID != "" {
			e.about, e.Path = On{OnTask, q.TaskID}, "/tasks/"+q.TaskID
		}
		out = append(out, e)
	}
	out = append(out, attackEntries(rows.Attacks)...)
	out = append(out, auditEntries(rows.Audit)...)
	slices.SortStableFunc(out, func(a, b ActivityEntry) int { return cmp.Or(b.At.Compare(a.At), cmp.Compare(a.ID, b.ID)) })
	return out
}

func scanEntry(r ActivityScanRow) ActivityEntry {
	s := r.Scan
	e := ActivityEntry{ID: "scan/" + s.ID, At: s.FinishedAt, Kind: ActivityScan, Path: "/scans/" + s.ID, By: s.RequestedBy, ScanID: s.ID, Opened: s.Opened, Closed: s.Closed, Exposed: s.NewExposed, MachineCount: s.Machines,
		NotChecked: s.MachinesFailed + s.MachinesSkipped, about: On{Kind: "scan", ID: s.ID}}
	name := "Scan"
	switch {
	case r.Schedule != "":
		name = Visible(r.Schedule, 100)
	case s.Scope.All:
		name = "All machines"
	case s.Kind == KindAccess:
		name = "Access check"
	}
	good := s.Machines - e.NotChecked
	switch s.State {
	case ScanFailed:
		e.Title, e.Detail = name+": the scan failed", Visible(s.Error, 300)
	case ScanCancelled:
		e.Title, e.Detail = name+": cancelled", "Findings stay as they were"
		if !s.EndedBy.IsZero() {
			e.Title += " by " + who(s.EndedBy)
		}
	case ScanInterrupted:
		e.Title, e.Detail = name+": interrupted, the console stopped", "The rest is not scanned again on its own"
	default:
		e.Title = fmt.Sprintf("%s: %d checked, %d not", name, good, e.NotChecked)
		parts := []string{}
		if d := s.FinishedAt.Sub(s.StartedAt); !s.StartedAt.IsZero() && d >= time.Minute {
			parts = append(parts, Plural(int(d.Round(time.Minute)/time.Minute), "minute", "minutes"))
		}
		if s.Kind == KindScan {
			switch {
			case s.Opened > 0 && s.Closed > 0:
				parts = append(parts, fmt.Sprintf("%s opened, %d closed", Plural(s.Opened, "finding", "findings"), s.Closed))
			case s.Opened > 0:
				parts = append(parts, Plural(s.Opened, "finding", "findings")+" opened")
			case s.Closed > 0:
				parts = append(parts, Plural(s.Closed, "finding", "findings")+" closed")
			}
		}
		if s.ContentVersion > 0 {
			parts = append(parts, fmt.Sprintf("content %d", s.ContentVersion))
		}
		e.Detail = strings.Join(parts, ", ")
	}
	e.Problem = s.State != ScanCompleted
	return e
}

func alertEntries(rows []ActivityAlertRow) []ActivityEntry {
	var groups entryGroup[ActivityAlertRow]
	for _, r := range rows {
		if r.Alert != "" {
			groups.add(r.ScanID+"/"+string(r.Alert)+"/"+string(r.ErrorKind)+"/"+strings.Join(r.Lost, ","), r)
		}
	}
	var out []ActivityEntry
	for _, k := range groups.keys {
		list := groups.rows[k]
		first := list[0]
		var machines []MachineRef
		at := first.At
		for _, r := range list {
			machines = append(machines, r.Machine)
			at = latest(at, r.At)
		}
		e := ActivityEntry{ID: "access/" + k, At: at, Kind: ActivityAccess, Problem: true, ScanID: first.ScanID, Path: "/access"}
		e.at(machines)
		names, are := machineNames(machines), "is"
		if len(machines) > 1 {
			are = "are"
		}
		switch first.Alert {
		case NoticeAccessReduced:
			e.Title, e.Detail = names+" "+are+" read less well: "+Visible(strings.Join(first.Lost, ", "), 200), "Findings that need it stay as they were"
		case NoticeLoginFailed:
			e.Title, e.Detail = names+": the login failed", "Findings stay open"
		default:
			e.Title, e.Detail = names+": "+strings.ToLower(ErrorKindLabel(first.ErrorKind)), "Findings stay open"
		}
		out = append(out, e)
	}
	return out
}

func foundEntries(rows []ActivityFoundRow) []ActivityEntry {
	var groups entryGroup[ActivityFoundRow]
	for _, r := range rows {
		groups.add(r.ScanID+"/"+string(r.Kind)+"/"+r.DetectionID, r)
	}
	var out []ActivityEntry
	size := map[string]int{} // machines behind the entries of one scan and kind
	for _, k := range groups.keys {
		list := groups.rows[k]
		first := list[0]
		var machines []MachineRef
		exposed, at := 0, first.At
		for _, r := range list {
			machines = append(machines, r.Machine)
			at = latest(at, r.At)
			if r.Exposed {
				exposed++
			}
		}
		id := Visible(first.DetectionID, 100)
		e := ActivityEntry{ID: "finding/" + k, At: at, Kind: ActivityFinding, ScanID: first.ScanID, N: len(list), Exposed: exposed, Problem: true, Path: "/cve/" + url.PathEscape(first.DetectionID), about: On{OnCVE, first.DetectionID}}
		e.at(machines)
		what := id
		if first.Package != "" {
			what = id + " in " + Visible(first.Package, 100)
		}
		switch first.Kind {
		case EventReopened:
			e.Title, e.Opened = what+" came back on "+onMachines(e.refs(machines)), len(list)
		case EventNotFixed:
			e.Title = what + " was reported as fixed and is still there on " + onMachines(e.refs(machines))
		case EventChanged:
			e.Kind, e.Title = ActivityAttackers, "Attackers use "+what+". "+Plural(e.MachineCount, "machine has it", "machines have it")
		default:
			e.Title, e.Opened = what+" is new on "+onMachines(e.refs(machines)), len(list)
		}
		if e.MachineCount > 1 {
			e.Detail = machineNames(e.refs(machines))
		}
		out = append(out, e)
		size[e.ID] = e.MachineCount
	}
	// A new detection or a first scan can bring dozens of flaws at once. The
	// largest stand alone, and one entry has the rest.
	slices.SortStableFunc(out, func(a, b ActivityEntry) int { return b.MachineCount - a.MachineCount })
	var kept []ActivityEntry
	have, rest := map[string]int{}, map[string]int{}
	for _, e := range out {
		k := e.ScanID + "/" + string(e.Kind)
		if have[k]++; have[k] <= maxFlawEntries {
			kept = append(kept, e)
			continue
		}
		i, known := rest[k]
		if !known {
			i = len(kept)
			rest[k] = i
			kept = append(kept, ActivityEntry{ID: "finding/" + k + "/rest", At: e.At, Kind: e.Kind, ScanID: e.ScanID, Path: "/scans/" + e.ScanID, Problem: true})
		}
		r := &kept[i]
		r.N, r.Exposed, r.Opened, r.At = r.N+1, r.Exposed+e.Exposed, r.Opened+e.Opened, latest(r.At, e.At)
		for _, id := range e.machines {
			if !slices.Contains(r.machines, id) {
				r.machines = append(r.machines, id)
			}
		}
		r.MachineCount = len(r.machines)
		r.Title = Plural(r.N, "more flaw", "more flaws") + " in the same scan"
	}
	return kept
}

// attackEntries tells what new content says about attacks. A flaw that attackers
// use now has an entry of its own. What says less than before, and code that
// became public, is one entry for each content: there can be dozens.
func attackEntries(rows []ActivityAttackRow) []ActivityEntry {
	var groups entryGroup[ActivityAttackRow]
	alone := map[string]int{}
	slices.SortStableFunc(rows, func(a, b ActivityAttackRow) int { return cmp.Or(b.Exposed-a.Exposed, b.Machines-a.Machines) })
	for _, r := range rows {
		at := strconv.FormatInt(r.At.UnixMilli(), 10)
		if worse := !r.Better() && (r.After.Used() || r.Kind != AttackAnswerChanged); worse {
			if alone[at]++; alone[at] <= maxFlawEntries {
				groups.add(at+"/"+string(r.Kind)+"/"+r.DetectionID, r)
				continue
			}
		}
		groups.add(at+"/"+string(r.Kind)+"/"+string(r.After.Answer)+"/"+strconv.FormatBool(r.Better()), r)
	}
	var out []ActivityEntry
	for _, k := range groups.keys {
		list := groups.rows[k]
		first := list[0]
		e := ActivityEntry{ID: "attacks/" + k, At: first.At, Kind: ActivityAttackers, N: len(list), Problem: !first.Better()}
		var machines []MachineRef
		for _, r := range list {
			machines, e.Exposed = append(machines, r.Where...), e.Exposed+r.Exposed
		}
		e.at(machines)
		if len(list) == 1 {
			where := Visible(first.DetectionID, 100)
			if first.Package != "" {
				where += " in " + Visible(first.Package, 100)
			}
			e.Title, e.Detail = AttackChangeWords(first.AttackChange, where)
			e.Path, e.about = "/cve/"+url.PathEscape(first.DetectionID), On{OnCVE, first.DetectionID}
			out = append(out, e)
			continue
		}
		n := Plural(len(list), "flaw", "flaws") + " that you have"
		e.Path, e.Detail = "/findings?state=open&attacks="+string(first.After.Answer), fmt.Sprintf("Content %d", first.ContentVersion)
		switch {
		case first.Kind == AttackRansomware && !first.Better():
			e.Title, e.Path = "Ransomware uses "+n+" now", "/findings?state=open&ransomware=true"
		case first.Kind == AttackRansomware:
			e.Title = "Ransomware use of " + n + " is no longer stated"
		case first.Kind == AttackListed && !first.Better():
			e.Title = "CISA lists " + n + " now, which were known to be used"
		case first.Kind == AttackListed:
			e.Title = "CISA no longer lists " + n
		case first.After.Used():
			e.Title = "Attackers use " + n
		case first.After.Answer == AttackCodePublic && !first.Better():
			e.Title = "Exploit code is public for " + n
		case first.After.Answer == AttackCodePublic:
			e.Title = "No source says any more that attackers use " + n
		case first.After.Answer == AttackNoReport:
			e.Title = "The sources name no code and no attacks for " + n + " any more"
		default:
			e.Title = "Whether attackers use " + n + " is not known any more"
		}
		out = append(out, e)
	}
	return out
}

// refs are the machines of the entry, each once, for a sentence.
func (e *ActivityEntry) refs(list []MachineRef) []MachineRef {
	var out []MachineRef
	seen := map[string]bool{}
	for _, m := range list {
		if !seen[m.ID] {
			seen[m.ID] = true
			out = append(out, m)
		}
	}
	return out
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func changeEntries(rows []ActivityChangeRow) []ActivityEntry {
	var groups entryGroup[ActivityChangeRow]
	what := func(r ActivityChangeRow) (did, detail string) {
		switch r.Kind {
		case EventAccepted:
			if r.Until.IsZero() {
				return "accepted the risk of", Visible(r.Reason, 300)
			}
			return "accepted the risk of", "Until " + r.Until.UTC().Format("2 January 2006") + ": " + Visible(r.Reason, 300)
		case EventAcceptanceExtended:
			return "extended the exception for", Visible(r.Reason, 300)
		case EventAcceptanceEnded:
			return "ended the exception for", EndReasonLabel(EndReason(r.Reason))
		case EventWork:
			if r.Before == nil || r.After == nil {
				return "", ""
			}
			switch a, b := *r.Before, *r.After; {
			case a.Owner != b.Owner && b.Owner != "":
				return "set the owner to " + Visible(b.Owner, MaxOwner) + " for", ""
			case a.Owner != b.Owner:
				return "took the owner away from", ""
			case a.State != b.State && b.State == WorkReportedFixed:
				return "reported as fixed", "A scan has to prove it"
			case a.State != b.State && b.State == WorkInProgress:
				return "works on", ""
			case a.State != b.State:
				return "stopped work on", ""
			case !a.DueAt.Equal(b.DueAt) && b.DueAt.IsZero():
				return "went back to the date of the policy for", ""
			case !a.DueAt.Equal(b.DueAt):
				return "set " + b.DueAt.UTC().Format("2 January 2006") + " as the date of", ""
			case a.TicketURL != b.TicketURL:
				return "changed the ticket link of", ""
			case a.Note != b.Note:
				return "wrote a note on", Visible(b.Note, 300)
			}
		}
		return "", ""
	}
	for _, r := range rows {
		if did, detail := what(r); did != "" && r.Reason != ReasonTask {
			groups.add(minute(r.At)+"/"+string(r.By.Kind)+r.By.ID+"/"+did+"/"+detail, r)
		}
	}
	var out []ActivityEntry
	for _, k := range groups.keys {
		list := groups.rows[k]
		first := list[0]
		did, detail := what(first)
		e := ActivityEntry{ID: "change/" + first.FindingID + "/" + strconv.FormatInt(first.At.UnixMilli(), 10) + "/" + string(first.Kind), At: first.At, Kind: ActivityPerson, By: first.By, Detail: detail, N: len(list)}
		var machines []MachineRef
		for _, r := range list {
			machines = append(machines, r.Machine)
		}
		e.at(machines)
		object := Plural(len(list), "finding", "findings")
		if len(list) == 1 {
			object = Visible(first.DetectionID, 100) + " on " + Visible(first.Machine.Name, MaxMachineName)
			e.Path, e.about = "/findings/"+first.FindingID, On{OnFinding, first.FindingID}
		} else if thing := first.Fix.Thing(); thing.Kind == FixUpdate && !slices.ContainsFunc(list, func(r ActivityChangeRow) bool { return r.Fix.Thing() != thing }) {
			object = ProgramName(thing.Package) + " on " + Visible(first.Machine.Name, MaxMachineName)
			if n := len(e.refs(machines)); n > 1 {
				object = ProgramName(thing.Package) + " on " + Plural(n, "machine", "machines")
			}
			e.Path = vulnPage(thing)
		}
		e.Title = who(first.By) + " " + did + " " + object
		out = append(out, e)
	}
	return out
}

func taskEntries(rows []ActivityTaskRow) []ActivityEntry {
	var groups entryGroup[ActivityTaskRow]
	for _, r := range rows {
		e := r.Event
		switch e.Kind {
		case TaskCreated: // several tasks in one step
			groups.add("created/"+minute(e.At)+"/"+e.By.ID, r)
		case TaskMoved, TaskAssigned, TaskDated, TaskEnded, TaskGrew:
			groups.add(string(e.Kind)+"/"+e.TaskID+"/"+strconv.FormatInt(e.At.UnixMilli(), 10), r)
		case TaskNotFixed:
			groups.add(string(e.Kind)+"/"+e.TaskID+"/"+e.ScanID, r)
		}
	}
	var out []ActivityEntry
	for _, k := range groups.keys {
		list := groups.rows[k]
		first, title := list[0].Event, Visible(list[0].Title, 200)
		e := ActivityEntry{ID: "task/" + k, At: first.At, Kind: ActivityPerson, By: first.By, Path: "/tasks/" + first.TaskID, about: On{OnTask, first.TaskID}, ScanID: first.ScanID}
		name := who(first.By)
		var machines []MachineRef
		for _, r := range list {
			if r.Event.Machine != nil {
				machines = append(machines, *r.Event.Machine)
			}
			e.At = latest(e.At, r.Event.At)
		}
		e.at(machines)
		switch first.Kind {
		case TaskCreated:
			e.Title = name + " made a task: " + title
			if len(list) > 1 {
				e.Title, e.N, e.Path, e.about = name+" made "+strconv.Itoa(len(list))+" tasks", len(list), "/tasks", On{}
			}
		case TaskMoved:
			switch TaskState(first.To) {
			case TaskWaiting:
				e.Title, e.Detail = name+" reported as installed: "+title, "A scan has to prove it"
			case TaskInProgress:
				e.Title = name + " works on: " + title
			default:
				e.Title = name + " put back to do: " + title
			}
		case TaskAssigned:
			if e.Title = name + " gave to " + Visible(first.To, MaxDisplayName) + ": " + title; first.To == "" {
				e.Title = name + " took the assignee away: " + title
			}
		case TaskDated:
			if e.Title = name + " set the date " + Day(first.To).Time().Format("2 January 2006") + ": " + title; first.To == "" {
				e.Title = name + " went back to the date of the policy: " + title
			}
		case TaskGrew:
			e.Title = name + " took in " + Plural(first.N, "machine", "machines") + ": " + title
		case TaskNotFixed:
			e.Kind, e.Problem = ActivityFinding, true
			e.Title, e.Detail = "Still there on "+onMachines(machines)+": "+title, "It was reported as installed"
		case TaskEnded:
			switch TaskState(first.To) {
			case TaskDone:
				e.Kind, e.Title, e.N = ActivityFinding, "Proven by a scan: "+title, first.N
			case TaskCancelled:
				e.Title, e.Detail = name+" cancelled: "+title, Visible(first.Reason, 300)
			default:
				e.Kind, e.Title, e.Detail = ActivityFinding, "Ended without a proof: "+title, Visible(first.Reason, 300)
			}
		}
		out = append(out, e)
	}
	return out
}

// told are the actions of the audit log that the time line has too. What a scan
// or a table of its own tells is left out.
var told = map[Action]ActivityKind{
	ActionMachineCreate: ActivityPerson, ActionMachineImport: ActivityPerson, ActionMachineUpdate: ActivityPerson, ActionMachineDelete: ActivityPerson,
	ActionHostKeyApprove: ActivityAccess, ActionHostKeyApproveChange: ActivityAccess, ActionHostKeyReject: ActivityAccess, ActionHostKeyChanged: ActivityAccess, ActionMachineAcknowledge: ActivityAccess,
	ActionScheduleCreate: ActivityPerson, ActionScheduleUpdate: ActivityPerson, ActionScheduleDelete: ActivityPerson, ActionTargetPolicy: ActivityPerson, ActionTeamSave: ActivityPerson, ActionTeamDelete: ActivityPerson,
	ActionAppearance: ActivityPerson, ActionScanStopAll: ActivityPerson, ActionScanGoOn: ActivityPerson,
}

// ActivityActions are the actions that everybody can see in the time line.
func ActivityActions() []Action {
	out := make([]Action, 0, len(told))
	for a := range told {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// SignInAreas are the first parts of the actions that only an admin or an
// auditor sees.
func SignInAreas() []string { return []string{"auth.", "user.", "token.", "credential.", "request."} }

// changedWords says what a change of a machine has set, from the details of its entries.
func changedWords(details map[string]string) string {
	var out []string
	for _, x := range []struct{ key, label, without string }{{"enabled", "", ""}, {"name", "Name", ""}, {"target", "Address", ""}, {"owner", "Owner", "No owner"}, {"credential", "Login", "No login"}, {"tags", "Tags", "No tags"}, {"importance", "Importance", ""}, {"internet", "Reachable from the internet", ""}, {"notes", "Note", ""}} {
		v, changed := details[x.key]
		switch {
		case !changed:
		case x.key == "enabled":
			out = append(out, map[string]string{"true": "Scans go on", "false": "Paused"}[v])
		case x.key == "notes":
			out = append(out, x.label)
		case v == "":
			out = append(out, x.without)
		case x.key == "target":
			_, v, _ = strings.Cut(v, "://")
			fallthrough
		default:
			out = append(out, x.label+": "+Visible(v, 100))
		}
	}
	return strings.Join(slices.DeleteFunc(out, func(s string) bool { return s == "" }), ". ")
}

func auditEntries(rows []AuditEntry) []ActivityEntry {
	var groups entryGroup[AuditEntry]
	for _, r := range rows {
		groups.add(minute(r.At)+"/"+string(r.By.Kind)+r.By.ID+"/"+string(r.Action)+"/"+string(r.Outcome)+"/"+map[bool]string{true: r.Address}[told[r.Action] == ""], r)
	}
	var out []ActivityEntry
	for _, k := range groups.keys {
		list := groups.rows[k]
		first := list[0]
		kind, open := told[first.Action]
		e := ActivityEntry{ID: "audit/" + strconv.FormatInt(first.At.UnixMilli(), 10) + "/" + string(first.Action) + "/" + first.Object.ID, At: first.At, Kind: kind, By: first.By, N: len(list), Problem: first.Outcome != OutcomeOK}
		if !open {
			e.Kind = ActivitySignIn
		}
		did := ActionLabel(first.Action)
		did = strings.ToLower(did[:1]) + did[1:]
		by := who(first.By)
		if first.By.IsZero() || first.By.Kind == "" {
			by = "Somebody"
		}
		var machines []MachineRef
		for _, r := range list {
			if r.Object.Kind == "machine" && r.Object.ID != "" {
				machines = append(machines, MachineRef{ID: r.Object.ID, Name: r.Object.Name})
			}
		}
		e.at(machines)
		e.Title = by + " " + did
		switch {
		case first.Action == ActionHostKeyChanged:
			e.Title, e.Detail, e.Problem, e.Path = machineNames(machines)+": the host key changed", "The login was refused. Findings stay open", true, "/host-keys"
		case len(list) > 1:
			e.Title += ", " + strconv.Itoa(len(list)) + " times"
		case first.Action == ActionScanStopAll && !e.Problem:
			// The bar on every page has the reason, so everybody can read it here.
			e.Detail, e.Problem = strings.Trim("No machine was contacted from then on. "+Visible(first.Details["reason"], MaxStopReason), " "), true
		case first.Object.Name != "":
			e.Title += ": " + Visible(first.Object.Name, 200)
		}
		if len(machines) == 1 && e.Path == "" {
			e.Path = "/machines/" + machines[0].ID
		}
		if first.Action == ActionMachineUpdate && e.MachineCount == 1 {
			changed := map[string]string{} // the last word about each counts
			for _, r := range slices.Backward(list) {
				maps.Copy(changed, r.Details)
			}
			e.Detail = changedWords(changed)
		}
		if !open { // the address and the outcome are for admins
			e.Path = "/settings/audit"
			if first.Address != "" {
				e.Detail = "From " + Visible(first.Address, 60)
			}
			if first.Outcome != OutcomeOK {
				e.Detail = strings.Trim(OutcomeLabel(first.Outcome)+". "+e.Detail, ". ")
			}
		}
		out = append(out, e)
	}
	return out
}
