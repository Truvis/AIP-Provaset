package core

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// All filters live in the URL (CONSOLE.md section 9), so a filter can be sent
// to somebody, saved, and used by a report. These functions are the one place
// that knows the names. An unknown name or value is an error: a mistyped
// filter must not show everything.
//
// Names of the finding filter: state, verdict, priority, machine, tag, owner,
// work, detection, fix, fix_kind, use, exception, q, kev, reviewed, not_checked,
// overdue, due_before, seen_since, opened_since, closed_since, origin,
// internet, checked, no_due, platform, resolution, due_met, unit, with_tag,
// system, product, importance, due, opened_in, closed_in, task, in_task, attacks,
// ransomware, own_report, update_attacks, update_task, update_restart, and in days due_within, opened_within, opened_before, closed_within. Lists repeat the
// name. "owner=" selects findings without an owner. Times are days or
// RFC 3339.

// EncodeFindingFilter returns the query of a filter, in a fixed order.
func EncodeFindingFilter(f FindingFilter) url.Values {
	q := url.Values{}
	addAll(q, "state", f.States)
	addAll(q, "verdict", f.Verdicts)
	addAll(q, "priority", f.Priorities)
	addAll(q, "machine", f.Machines)
	addAll(q, "tag", f.Tags)
	addAll(q, "owner", f.Owners)
	if f.NoOwner {
		q.Add("owner", "")
	}
	addAll(q, "work", f.Work)
	addAll(q, "fix_kind", f.FixKinds)
	addAll(q, "exception", f.Exceptions)
	addAll(q, "use", f.Use)
	addAll(q, "ans", f.Answers)
	addAll(q, "platform", f.Platforms)
	addAll(q, "resolution", f.Resolutions)
	addAll(q, "unit", f.Units)
	addAll(q, "with_tag", f.WithTags)
	addAll(q, "system", f.Systems)
	addAll(q, "product", f.Products)
	addAll(q, "importance", f.Importances)
	addAll(q, "due", f.Due)
	addAll(q, "attacks", f.Attacks)
	addAll(q, "update_attacks", f.UpdateAttacks)
	addAll(q, "update_restart", f.UpdateRestart)
	addAll(q, "opened_in", f.OpenedIn)
	addAll(q, "closed_in", f.ClosedIn)
	for name, v := range map[string]string{"task": f.TaskID, "detection": f.DetectionID, "fix": f.FixKey, "q": f.Query, "origin": string(f.Origin), "internet": string(f.Internet)} {
		if v != "" {
			q.Set(name, v)
		}
	}
	for name, v := range map[string]*bool{"kev": f.KEV, "reviewed": f.Reviewed, "not_checked": f.NotChecked, "checked": f.Checked, "due_met": f.DueMet, "ransomware": f.Ransomware, "own_report": f.OwnReport, "in_task": f.InTask, "update_task": f.UpdateTask} {
		if v != nil {
			q.Set(name, strconv.FormatBool(*v))
		}
	}
	if f.Overdue {
		q.Set("overdue", "true")
	}
	if f.NoDue {
		q.Set("no_due", "true")
	}
	for name, v := range map[string]int{"due_within": f.DueWithin, "opened_within": f.OpenedWithin, "opened_before": f.OpenedBefore, "closed_within": f.ClosedWithin} {
		if v != 0 {
			q.Set(name, strconv.Itoa(v))
		}
	}
	for name, v := range map[string]time.Time{"due_before": f.DueBefore, "seen_since": f.SeenSince, "opened_since": f.OpenedSince, "closed_since": f.ClosedSince, "closed_before": f.ClosedBefore} {
		if !v.IsZero() {
			q.Set(name, formatFilterTime(v))
		}
	}
	return q
}

// ParseFindingFilter reads a filter. Names in ignore belong to the page, for
// example "sort" and "cursor".
func ParseFindingFilter(q url.Values, ignore ...string) (FindingFilter, error) {
	var f FindingFilter
	p := filterParser{q: q}
	list(&p, "state", &f.States, FindingStates())
	list(&p, "verdict", &f.Verdicts, ShownVerdicts())
	list(&p, "priority", &f.Priorities, model.Levels())
	list(&p, "work", &f.Work, WorkStates())
	list(&p, "fix_kind", &f.FixKinds, FixKinds())
	list(&p, "exception", &f.Exceptions, ExceptionKinds())
	list(&p, "use", &f.Use, model.UseStates())
	list(&p, "ans", &f.Answers, model.Answers())
	list(&p, "machine", &f.Machines, nil)
	list(&p, "tag", &f.Tags, nil)
	list(&p, "owner", &f.Owners, nil)
	list(&p, "platform", &f.Platforms, nil)
	list(&p, "resolution", &f.Resolutions, Resolutions())
	list(&p, "unit", &f.Units, nil)
	list(&p, "with_tag", &f.WithTags, nil)
	list(&p, "system", &f.Systems, nil)
	list(&p, "product", &f.Products, nil)
	list(&p, "importance", &f.Importances, Importances())
	list(&p, "due", &f.Due, DueSpans())
	list(&p, "attacks", &f.Attacks, model.Attacks())
	list(&p, "update_attacks", &f.UpdateAttacks, model.Attacks())
	list(&p, "update_restart", &f.UpdateRestart, RestartKinds())
	for name, dest := range map[string]*[]string{"opened_in": &f.OpenedIn, "closed_in": &f.ClosedIn} {
		list(&p, name, dest, nil)
		for _, id := range *dest {
			if !ValidID(id) {
				p.problem(name, id)
			}
		}
	}
	if p.text("task", &f.TaskID); f.TaskID != "" && !ValidID(f.TaskID) {
		p.problem("task", f.TaskID)
	}
	if i := slices.Index(f.Owners, ""); i >= 0 {
		f.NoOwner = true
		f.Owners = slices.DeleteFunc(f.Owners, func(s string) bool { return s == "" })
		if len(f.Owners) == 0 {
			f.Owners = nil
		}
	}
	p.text("detection", &f.DetectionID)
	p.text("fix", &f.FixKey)
	p.text("q", &f.Query)
	p.flag("kev", &f.KEV)
	p.flag("reviewed", &f.Reviewed)
	p.flag("not_checked", &f.NotChecked)
	p.flag("checked", &f.Checked)
	p.flag("due_met", &f.DueMet)
	p.flag("ransomware", &f.Ransomware)
	p.flag("own_report", &f.OwnReport)
	p.flag("in_task", &f.InTask)
	p.flag("update_task", &f.UpdateTask)
	one(&p, "origin", &f.Origin, []Origin{OriginDetection, OriginFeed})
	one(&p, "internet", &f.Internet, Reaches())
	var overdue, noDue *bool
	p.flag("overdue", &overdue)
	f.Overdue = overdue != nil && *overdue
	p.flag("no_due", &noDue)
	f.NoDue = noDue != nil && *noDue
	p.days("due_within", &f.DueWithin)
	p.days("opened_within", &f.OpenedWithin)
	p.days("opened_before", &f.OpenedBefore)
	p.days("closed_within", &f.ClosedWithin)
	p.time("due_before", &f.DueBefore)
	p.time("seen_since", &f.SeenSince)
	p.time("opened_since", &f.OpenedSince)
	p.time("closed_since", &f.ClosedSince)
	p.time("closed_before", &f.ClosedBefore)
	if f.FixKey != "" {
		if _, err := ParseFixKey(f.FixKey); err != nil {
			p.problem("fix", f.FixKey)
		}
	}
	return f, p.done(ignore)
}

// EncodeMachineFilter and ParseMachineFilter do the same for machines. Names:
// q, kind, tag, credential, host_key, enabled, problem, importance, internet,
// owner, access, error, lost, read_less, restart, containers, trouble, checked,
// os, unit, findings, versions, unsupported and in days added_within. "owner=",
// "tag=", "os=" and "unit=" select machines without one.
func EncodeMachineFilter(f MachineFilter) url.Values {
	q := url.Values{}
	for name, v := range map[string]string{
		"q": f.Query, "kind": string(f.Kind), "tag": f.Tag, "credential": f.CredentialID, "host_key": string(f.HostKey), "problem": string(f.Problem),
		"importance": string(f.Importance), "internet": string(f.Internet), "owner": f.Owner, "access": string(f.Access), "error": string(f.ErrorKind), "lost": f.LostFact,
		"trouble": string(f.Trouble), "os": f.OS, "unit": f.Unit, "findings": string(f.Findings), "versions": string(f.Versions), "containers": string(f.Containers),
	} {
		if v != "" {
			q.Set(name, v)
		}
	}
	for name, on := range map[string]bool{"owner": f.NoOwner, "tag": f.NoTag, "os": f.NoOS, "unit": f.NoUnit} {
		if on {
			q.Set(name, "")
		}
	}
	for name, v := range map[string]*bool{"enabled": f.Enabled, "checked": f.Checked} {
		if v != nil {
			q.Set(name, strconv.FormatBool(*v))
		}
	}
	if f.Unsupported != nil {
		q.Set("unsupported", strconv.FormatBool(*f.Unsupported))
	}
	if f.ReadLess {
		q.Set("read_less", "true")
	}
	if f.WaitsForRestart {
		q.Set("restart", "true")
	}
	if f.AddedWithin != 0 {
		q.Set("added_within", strconv.Itoa(f.AddedWithin))
	}
	return q
}

// ParseMachineFilter reads a machine filter.
func ParseMachineFilter(q url.Values, ignore ...string) (MachineFilter, error) {
	var f MachineFilter
	p := filterParser{q: q}
	p.text("q", &f.Query)
	p.text("tag", &f.Tag)
	p.text("credential", &f.CredentialID)
	p.text("owner", &f.Owner)
	p.text("lost", &f.LostFact)
	p.text("os", &f.OS)
	p.text("unit", &f.Unit)
	// A name with an empty value asks for machines without one.
	for name, on := range map[string]*bool{"owner": &f.NoOwner, "tag": &f.NoTag, "os": &f.NoOS, "unit": &f.NoUnit} {
		*on = len(q[name]) == 1 && strings.TrimSpace(q.Get(name)) == ""
	}
	one(&p, "kind", &f.Kind, []AccessKind{AccessSSH, AccessWeb, AccessRootfs})
	one(&p, "host_key", &f.HostKey, []HostKeyStatus{HostKeyNone, HostKeyWaiting, HostKeyApproved, HostKeyChanged, HostKeyRefused})
	one(&p, "problem", &f.Problem, []MachineProblem{ProblemNeverScanned, ProblemLastFailed})
	one(&p, "importance", &f.Importance, Importances())
	one(&p, "internet", &f.Internet, Reaches())
	one(&p, "access", &f.Access, []AccessLevel{AccessFull, AccessReduced, AccessNone})
	one(&p, "error", &f.ErrorKind, ErrorKinds())
	one(&p, "trouble", &f.Trouble, Troubles())
	one(&p, "findings", &f.Findings, MachineFindingsKinds())
	one(&p, "versions", &f.Versions, VersionStates())
	one(&p, "containers", &f.Containers, ContainerFilters())
	p.flag("enabled", &f.Enabled)
	p.flag("checked", &f.Checked)
	p.days("added_within", &f.AddedWithin)
	p.flag("unsupported", &f.Unsupported)
	var less, restart *bool
	p.flag("read_less", &less)
	p.flag("restart", &restart)
	f.ReadLess, f.WaitsForRestart = less != nil && *less, restart != nil && *restart
	return f, p.done(ignore)
}

// EncodeScanFilter and ParseScanFilter do the same for scans. Names: kind,
// state (repeated), trigger, machine, schedule, q, since and not_all.
func EncodeScanFilter(f ScanFilter) url.Values {
	q := url.Values{}
	states := f.States
	if f.State != "" {
		states = append([]ScanState{f.State}, states...)
	}
	addAll(q, "state", states)
	for name, v := range map[string]string{"kind": string(f.Kind), "trigger": string(f.Trigger), "machine": f.MachineID, "schedule": f.ScheduleID, "q": f.Query} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if !f.Since.IsZero() {
		q.Set("since", formatFilterTime(f.Since))
	}
	if f.NotAll {
		q.Set("not_all", "true")
	}
	return q
}

// ParseScanFilter reads a filter of scans.
func ParseScanFilter(q url.Values, ignore ...string) (ScanFilter, error) {
	var f ScanFilter
	p := filterParser{q: q}
	list(&p, "state", &f.States, ScanStates())
	one(&p, "kind", &f.Kind, []ScanKind{KindScan, KindAccess})
	one(&p, "trigger", &f.Trigger, []ScanTrigger{TriggerManual, TriggerSchedule, TriggerAPI})
	p.text("machine", &f.MachineID)
	p.text("schedule", &f.ScheduleID)
	p.text("q", &f.Query)
	p.time("since", &f.Since)
	var notAll *bool
	p.flag("not_all", &notAll)
	f.NotAll = notAll != nil && *notAll
	return f, p.done(ignore)
}

// EncodeExceptionFilter and ParseExceptionFilter do the same for exceptions.
// Names: state (in_force or ended), kind, scope, detection, q, covers, and in
// days ends_within and ended_within.
func EncodeExceptionFilter(f ExceptionFilter) url.Values {
	q := url.Values{}
	for name, v := range map[string]string{"kind": string(f.Kind), "scope": string(f.Scope), "detection": f.DetectionID, "q": f.Query} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if f.InForce != nil {
		q.Set("state", map[bool]string{true: "in_force", false: "ended"}[*f.InForce])
	}
	if f.Covers != nil {
		q.Set("covers", strconv.FormatBool(*f.Covers))
	}
	for name, v := range map[string]int{"ends_within": f.EndsWithin, "ended_within": f.EndedWithin} {
		if v != 0 {
			q.Set(name, strconv.Itoa(v))
		}
	}
	return q
}

// ParseExceptionFilter reads a filter of exceptions.
func ParseExceptionFilter(q url.Values, ignore ...string) (ExceptionFilter, error) {
	var f ExceptionFilter
	p := filterParser{q: q}
	var state string
	one(&p, "state", &state, []string{"in_force", "ended"})
	if state != "" {
		in := state == "in_force"
		f.InForce = &in
	}
	one(&p, "kind", &f.Kind, ExceptionKinds())
	one(&p, "scope", &f.Scope, ExceptionScopes())
	p.text("detection", &f.DetectionID)
	p.text("q", &f.Query)
	p.flag("covers", &f.Covers)
	p.days("ends_within", &f.EndsWithin)
	p.days("ended_within", &f.EndedWithin)
	return f, p.done(ignore)
}

// EncodeDetectionFilter and ParseDetectionFilter do the same for detections.
// Names: q, severity, tier, platform, origin, kev, reviewed, probe, conditions
// and found.
func EncodeDetectionFilter(f DetectionFilter) url.Values {
	q := url.Values{}
	for name, v := range map[string]string{"q": f.Query, "severity": string(f.Severity), "tier": string(f.Tier), "platform": f.Platform, "origin": string(f.Origin),
		"group": f.Group, "product": f.Product, "type": f.Type, "tag": f.Tag, "attacks": string(f.Attacks)} {
		if v != "" {
			q.Set(name, v)
		}
	}
	for name, v := range map[string]*bool{"kev": f.KEV, "reviewed": f.Reviewed, "automatic": f.Automatic, "probe": f.Probe, "conditions": f.Conditions, "found": f.Found} {
		if v != nil {
			q.Set(name, strconv.FormatBool(*v))
		}
	}
	return q
}

// ParseDetectionFilter reads a filter of detections.
func ParseDetectionFilter(q url.Values, ignore ...string) (DetectionFilter, error) {
	var f DetectionFilter
	p := filterParser{q: q}
	p.text("q", &f.Query)
	p.text("platform", &f.Platform)
	p.text("group", &f.Group)
	p.text("product", &f.Product)
	p.text("type", &f.Type)
	p.text("tag", &f.Tag)
	one(&p, "severity", &f.Severity, model.Levels())
	one(&p, "tier", &f.Tier, []model.Tier{model.TierT1, model.TierT2, model.TierT3})
	one(&p, "origin", &f.Origin, []Origin{OriginDetection, OriginFeed})
	one(&p, "attacks", &f.Attacks, model.Attacks())
	p.flag("kev", &f.KEV)
	p.flag("reviewed", &f.Reviewed)
	p.flag("automatic", &f.Automatic)
	p.flag("probe", &f.Probe)
	p.flag("conditions", &f.Conditions)
	p.flag("found", &f.Found)
	return f, p.done(ignore)
}

func addAll[T ~string](q url.Values, name string, values []T) {
	for _, v := range values {
		q.Add(name, string(v))
	}
}

// Limits of a filter in a URL.
const (
	maxFilterText   = 200
	maxFilterValues = 100
)

type filterParser struct {
	q    url.Values
	used []string
	err  error
}

func (p *filterParser) problem(name, value string) {
	if p.err == nil {
		p.err = Invalidf(name, "The filter %s has no value %q.", name, Visible(value, 60))
	}
}

func (p *filterParser) values(name string) []string {
	p.used = append(p.used, name)
	v := p.q[name]
	if len(v) > maxFilterValues {
		p.problem(name, fmt.Sprintf("%d values", len(v)))
		return nil
	}
	for _, s := range v {
		if len(s) > maxFilterText*4 {
			p.problem(name, s)
			return nil
		}
	}
	return v
}

// list reads a repeated value. allowed is nil for free text.
func list[T ~string](p *filterParser, name string, dest *[]T, allowed []T) {
	for _, s := range p.values(name) {
		if allowed != nil && !slices.Contains(allowed, T(s)) {
			p.problem(name, s)
			return
		}
		if !slices.Contains(*dest, T(s)) {
			*dest = append(*dest, T(s))
		}
	}
}

func one[T ~string](p *filterParser, name string, dest *T, allowed []T) {
	var s string
	p.text(name, &s)
	if s != "" && !slices.Contains(allowed, T(s)) {
		p.problem(name, s)
		return
	}
	*dest = T(s)
}

func (p *filterParser) text(name string, dest *string) {
	switch v := p.values(name); len(v) {
	case 0:
	case 1:
		*dest = strings.TrimSpace(v[0])
	default:
		p.problem(name, strings.Join(v, ", "))
	}
}

func (p *filterParser) flag(name string, dest **bool) {
	var s string
	p.text(name, &s)
	switch s {
	case "":
	case "true", "false":
		b := s == "true"
		*dest = &b
	default:
		p.problem(name, s)
	}
}

// days reads a number of days, from 1 to 3650.
func (p *filterParser) days(name string, dest *int) {
	var s string
	p.text(name, &s)
	if s == "" {
		return
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > MaxTargetDays || strconv.Itoa(n) != s {
		p.problem(name, s)
		return
	}
	*dest = n
}

func (p *filterParser) time(name string, dest *time.Time) {
	var s string
	p.text(name, &s)
	if s == "" {
		return
	}
	for _, layout := range []string{time.DateOnly, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			*dest = t.UTC()
			return
		}
	}
	p.problem(name, s)
}

func formatFilterTime(t time.Time) string {
	if t = t.UTC(); t.Equal(t.Truncate(24 * time.Hour)) {
		return t.Format(time.DateOnly)
	}
	return t.Format(time.RFC3339)
}

func (p *filterParser) done(ignore []string) error {
	if p.err != nil {
		return p.err
	}
	for name := range p.q {
		if !slices.Contains(p.used, name) && !slices.Contains(ignore, name) {
			return Invalidf(name, "There is no filter %q.", Visible(name, 60))
		}
	}
	return nil
}

// FilterPage is the list that a saved filter belongs to.
type FilterPage string

const (
	FilterFindings FilterPage = "findings"
	FilterFixes    FilterPage = "fixes"
	FilterMachines FilterPage = "machines"
	FilterActivity FilterPage = "activity"
	FilterScans    FilterPage = "scans"
	FilterLogs     FilterPage = "logs"
	FilterTasks    FilterPage = "tasks"
)

// FilterPages returns every page whose filter can be saved.
func FilterPages() []FilterPage {
	return []FilterPage{FilterFindings, FilterFixes, FilterMachines, FilterActivity, FilterScans, FilterLogs, FilterTasks}
}

// SavedFilter is a filter with a name. It belongs to a user. A shared one is
// offered to everybody.
type SavedFilter struct {
	ID   string     `json:"id"`
	Name string     `json:"name"`
	Page FilterPage `json:"page"`
	// Query is the query of the URL, with the order and the columns of the
	// list.
	Query     string    `json:"query"`
	UserID    string    `json:"-"`
	CreatedBy Actor     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Shared    bool      `json:"shared"`
	// Dashboard shows it as a counter on the start page.
	Dashboard bool `json:"dashboard"`
}

// MaxSavedFilters is the most filters of one user, MaxFilterQuery the longest
// query.
const (
	MaxSavedFilters = 100
	MaxFilterQuery  = 4000
)

// PageParameters are the names in the query of a list that are no filter.
func PageParameters() []string {
	return []string{"sort", "order", "group", "then", "columns", "cursor", "limit", "open", "panel", "from"}
}

// StandardFilters are the filters of a page that every user has, without an
// id. A list shows them before the saved ones.
func StandardFilters(page FilterPage) []SavedFilter {
	switch page {
	case FilterFindings:
	case FilterMachines:
		return []SavedFilter{
			{Name: "exposed", Page: page, Query: "findings=exposed"},
			{Name: "not checked", Page: page, Query: "checked=false"},
			{Name: "read less well", Page: page, Query: "read_less=true"},
			{Name: "with unchecked containers", Page: page, Query: "containers=" + string(ContainersRun)},
			{Name: "where containers may run", Page: page, Query: "containers=" + string(ContainersNotKnown)},
			{Name: "to be restarted", Page: page, Query: "restart=true"},
			{Name: "without an owner", Page: page, Query: "owner="},
		}
	default:
		return nil
	}
	return []SavedFilter{
		{Name: "known exploited", Page: page, Query: "state=open&kev=true&verdict=exposed&verdict=exposed_by_version", Dashboard: true},
		{Name: "past the due date", Page: page, Query: "overdue=true", Dashboard: true},
		{Name: "without an owner", Page: page, Query: "state=open&owner=", Dashboard: true},
		{Name: "reported fixed", Page: page, Query: "state=open&work=reported_fixed", Dashboard: true},
	}
}

// Check reports the first problem of the filter.
func (s SavedFilter) Check() error {
	if n := len([]rune(strings.TrimSpace(s.Name))); n == 0 || n > MaxMachineName || Visible(s.Name, 0) != s.Name {
		return Invalidf("name", "A filter needs a name with at most %d visible characters.", MaxMachineName)
	}
	q, err := url.ParseQuery(s.Query)
	if err != nil || len(s.Query) > MaxFilterQuery {
		return Invalidf("query", "The filter cannot be read.")
	}
	switch s.Page {
	case FilterFindings, FilterFixes:
		_, err = ParseFindingFilter(q, PageParameters()...)
	case FilterMachines:
		_, err = ParseMachineFilter(q, PageParameters()...)
	case FilterActivity:
		_, err = ParseActivityFilter(q, PageParameters()...)
	case FilterScans:
		_, err = ParseScanFilter(q, PageParameters()...)
	case FilterTasks:
		_, err = ParseTaskFilter(q, append(PageParameters(), "as")...)
	case FilterLogs:
		// The page of the logs knows its own names. An unknown one is refused
		// there, when the view is opened.
	default:
		err = Invalidf("page", "A filter belongs to %s.", join(FilterPages()))
	}
	return err
}

// FilterCount is a saved filter with the number of its matches.
type FilterCount struct {
	Filter SavedFilter  `json:"filter"`
	Total  FindingTotal `json:"total"`
}

// SavedFilters manages them. It needs viewer. Sharing one needs operator, and
// only its owner or an admin changes one. internal/console/core implements it.
//
//console:service
type SavedFilters interface {
	// List returns the user's own filters and the shared ones, by name. "" as
	// page means every page.
	List(ctx context.Context, p Principal, page FilterPage) ([]SavedFilter, error)
	// Counts returns the standard filters of the page and then those of List,
	// each with the number of its matches now. A filter of the fixes counts the
	// open findings that match, as the page of the fixes does.
	Counts(ctx context.Context, p Principal, page FilterPage) ([]FilterCount, error)
	// Save makes a filter when in.ID is empty and changes it otherwise.
	Save(ctx context.Context, p Principal, in SavedFilter) (SavedFilter, error)
	Delete(ctx context.Context, p Principal, id string) error
	// Pins are the views that the user has pinned to the navigation, each with
	// the number of its matches. Every page asks for them, so the answer is
	// kept until something was written, and for a minute at most.
	Pins(ctx context.Context, p Principal) ([]PinnedView, error)
	// SetPins replaces them. There are at most MaxPins.
	SetPins(ctx context.Context, p Principal, pins []PinRef) ([]PinnedView, error)
}

// MaxPins is the most views that one user can pin.
const MaxPins = 8

// PinRef names a view: a saved filter by its id, or one of StandardViews.
type PinRef struct {
	FilterID string `json:"filter_id,omitempty"`
	Standard string `json:"standard,omitempty"`
}

// PinnedView is a view in the navigation.
type PinnedView struct {
	PinRef
	Name string     `json:"name"`
	Page FilterPage `json:"page"`
	// Path is the address of the view.
	Path string `json:"path"`
	// Total is nil for a page whose rows are not counted.
	Total *FindingTotal `json:"total,omitempty"`
}

// StandardView is a view that everybody has from the start.
type StandardView struct {
	Key   string     `json:"key"`
	Name  string     `json:"name"`
	Page  FilterPage `json:"page"`
	Query string     `json:"query"`
}

// StandardViews returns them in the order of the page (audiences.md 2.6).
func StandardViews() []StandardView {
	return []StandardView{
		{"new", "New since yesterday", FilterFindings, "opened_within=1&state=open"},
		{"used-no-owner", "Attackers use it, no owner", FilterFindings, "kev=true&owner=&state=open&verdict=exposed&verdict=exposed_by_version"},
		{"internet-exposed", "On the internet, exposed", FilterFindings, "internet=yes&state=open&verdict=exposed"},
		{"still-there", "Reported as fixed, still there", FilterTasks, "not_fixed=true"},
		{"late-by-owner", "Late by owner", FilterFindings, "group=owner&overdue=true&then=fix"},
		{"nothing-to-install", "Nothing to install yet", FilterFindings, "fix_kind=no_fix&fix_kind=unknown&state=open"},
		{"end-of-support", "Machines without support", FilterMachines, "unsupported=true"},
	}
}

// SavedFilterReader reads saved filters.
type SavedFilterReader interface {
	SavedFilter(ctx context.Context, id string) (SavedFilter, error)
	SavedFilters(ctx context.Context, userID string, page FilterPage) ([]SavedFilter, error)
	// PinsOf are the pins of a user in their order.
	PinsOf(ctx context.Context, userID string) ([]PinRef, error)
}

// SavedFilterWriter changes them.
type SavedFilterWriter interface {
	// SaveFilter inserts or replaces by id. A user has one filter of a name
	// per page, another one is a conflict.
	SaveFilter(ctx context.Context, f SavedFilter) error
	DeleteFilter(ctx context.Context, id string) error
	SetPinsOf(ctx context.Context, userID string, pins []PinRef) error
}
