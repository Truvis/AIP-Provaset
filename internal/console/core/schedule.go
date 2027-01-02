package core

import (
	"context"
	"slices"
	"time"
	_ "time/tzdata" // the image has no zone database
)

// CadenceKind is how often something repeats.
type CadenceKind string

const (
	CadenceHours   CadenceKind = "every_hours"
	CadenceDaily   CadenceKind = "daily"
	CadenceWeekly  CadenceKind = "weekly"
	CadenceMonthly CadenceKind = "monthly"
	// CadenceMonthlyWeekday is a weekday of the month, "the first Sunday".
	CadenceMonthlyWeekday CadenceKind = "monthly_weekday"
	CadenceQuarterly      CadenceKind = "quarterly" // January, April, July and October
	// CadenceOnce is one time, on Cadence.On. It is for scans, and a report has no such plan.
	CadenceOnce CadenceKind = "once"
)

// CadenceKinds returns every kind that repeats.
func CadenceKinds() []CadenceKind {
	return []CadenceKind{CadenceHours, CadenceDaily, CadenceWeekly, CadenceMonthly, CadenceMonthlyWeekday, CadenceQuarterly}
}

// LastDay is the Cadence.Day that means the last day of the month, and the
// Cadence.Week that means the last such weekday.
const LastDay = -1

// TimeOfDay is a local time, "07:30".
type TimeOfDay struct {
	Hour   int `json:"hour"`
	Minute int `json:"minute"`
}

// Valid reports whether there is such a time.
func (t TimeOfDay) Valid() bool {
	return t.Hour >= 0 && t.Hour <= 23 && t.Minute >= 0 && t.Minute <= 59
}

// NextAfter returns the first moment after t at which the clocks in the zone
// show the time of day. On a day without that time, because the clocks went
// forward over it, it is the moment of the change.
func (d TimeOfDay) NextAfter(t time.Time, zone string) (time.Time, error) {
	loc, err := time.LoadLocation(zone)
	if err != nil || zone == "" || zone == "Local" {
		return time.Time{}, Invalidf("zone", "Name a time zone, for example Europe/Berlin or UTC.")
	}
	y, m, day := t.In(loc).Date()
	for ; ; day++ {
		if at := d.on(time.Date(y, m, day, 0, 0, 0, 0, time.UTC), loc); at.After(t) {
			return at, nil
		}
	}
}

// on returns the moment at which the clocks in the zone show the time of day
// on a date, the first one when there are two. On a day without that time it
// is the moment at which the clocks went forward.
func (d TimeOfDay) on(date time.Time, loc *time.Location) time.Time {
	y, m, day := date.Date()
	at := time.Date(y, m, day, d.Hour, d.Minute, 0, 0, loc)
	if h, min, _ := at.Clock(); h != d.Hour || min != d.Minute {
		// time.Date used one of the two offsets around the gap. The start of
		// the gap is where the offset changes.
		_, at = at.Add(-3 * time.Hour).ZoneBounds()
		return at
	}
	// time.Date does not promise which of two equal times it returns. The
	// clocks go back by at most a few hours.
	if start, _ := at.ZoneBounds(); !start.IsZero() && at.Sub(start) < 3*time.Hour {
		_, now := at.Zone()
		_, before := start.Add(-time.Second).Zone()
		if first := at.Add(-time.Duration(before-now) * time.Second); before > now && first.Before(start) {
			return first
		}
	}
	return at
}

// Cadence says when a schedule is due. Next computes the times from it, across
// changes of daylight saving time.
type Cadence struct {
	Kind CadenceKind `json:"kind"`
	// Hours is for every_hours: 1 to 23. The hours count from midnight in
	// Zone, so that "every 6 hours" is 0, 6, 12 and 18 o'clock.
	Hours int `json:"hours,omitempty"`
	// Weekdays are for weekly, at least one, and for monthly_weekday exactly
	// one.
	Weekdays []time.Weekday `json:"weekdays,omitempty"`
	// Week is for monthly_weekday: 1 for the first such weekday of the month to
	// 4 for the fourth, or LastDay. A fifth one does not exist in every month.
	Week int `json:"week,omitempty"`
	// Day is the day of the month for monthly and quarterly: 1 to 28, or
	// LastDay.
	Day int `json:"day,omitempty"`
	// Hour and Minute are the local time of day. For every_hours only Minute
	// counts.
	Hour   int `json:"hour,omitempty"`
	Minute int `json:"minute,omitempty"`
	// On is the day for once, in the calendar of Zone.
	On Day `json:"on,omitempty"`
	// Zone is an IANA time zone, for example "Europe/Berlin".
	Zone string `json:"zone,omitempty"`
}

// Check reports every problem of the cadence.
func (c Cadence) Check() error {
	var p Problems
	if c.Kind != CadenceOnce && !slices.Contains(CadenceKinds(), c.Kind) {
		return Invalidf("cadence", "Pick every few hours, daily, weekly, monthly or quarterly.")
	}
	switch c.Kind {
	case CadenceOnce:
		if _, err := time.Parse(time.DateOnly, string(c.On)); err != nil {
			p.Addf("on", "Choose a day.")
		}
	case CadenceHours:
		if c.Hours < 1 || c.Hours > 23 {
			p.Addf("hours", "The number of hours must be from 1 to 23.")
		}
	case CadenceWeekly, CadenceMonthlyWeekday:
		seen := map[time.Weekday]bool{}
		for _, d := range c.Weekdays {
			if d < time.Sunday || d > time.Saturday || seen[d] {
				p.Addf("weekdays", "Pick days of the week, each once.")
			}
			seen[d] = true
		}
		if len(seen) == 0 {
			p.Addf("weekdays", "Pick at least one day of the week.")
		}
		if c.Kind == CadenceMonthlyWeekday {
			if len(seen) > 1 {
				p.Addf("weekdays", "Pick one day of the week.")
			}
			if c.Week != LastDay && (c.Week < 1 || c.Week > 4) {
				p.Addf("week", "Pick the first, second, third, fourth or last one of the month.")
			}
		}
	case CadenceMonthly, CadenceQuarterly:
		if c.Day != LastDay && (c.Day < 1 || c.Day > 28) {
			p.Addf("day", "Pick a day from 1 to 28, or the last day of the month.")
		}
	}
	if !(TimeOfDay{c.Hour, c.Minute}).Valid() {
		p.Addf("time", "The time must be from 00:00 to 23:59.")
	}
	if c.Zone == "" || c.Zone == "Local" {
		p.Addf("zone", "Name a time zone, for example Europe/Berlin or UTC.")
	}
	if _, err := time.LoadLocation(c.Zone); err != nil {
		p.Addf("zone", "There is no time zone %q.", Visible(c.Zone, 60))
	}
	return p.Err()
}

// Actions of schedules, of the content and of the retention in the audit log.
// internal/console/engine writes them.
const (
	ActionScheduleCreate Action = "schedule.create"
	ActionScheduleUpdate Action = "schedule.update"
	ActionScheduleDelete Action = "schedule.delete"
	// ActionScheduleSkip: a run was due and did not start.
	ActionScheduleSkip Action = "schedule.skip"
	// ActionScheduleClock: the next run was planned by a clock that ran ahead.
	ActionScheduleClock Action = "schedule.clock"
	ActionContentPull   Action = "content.pull"
	ActionPurge         Action = "console.purge"
)

// Schedule starts scans again and again.
type Schedule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// All means every machine, also those that are added later. Otherwise
	// Machines and Tags say what is scanned. A tag means the machines that
	// have it when the scan starts.
	All      bool         `json:"all"`
	Machines []MachineRef `json:"machines"`
	Tags     []string     `json:"tags"`
	Cadence  Cadence      `json:"cadence"`
	// LatestStart is the time of day, in the zone of the cadence, after which
	// a run starts no further machine. Nil means no limit. Machines that are
	// being scanned then are finished.
	LatestStart *TimeOfDay `json:"latest_start,omitempty"`
	Strict      bool       `json:"strict"`
	// Care is how much its scans ask of a machine, "" for normal.
	Care      CareProfile `json:"care,omitempty"`
	Enabled   bool        `json:"enabled"`
	NextRunAt time.Time   `json:"next_run_at,omitzero"`
	LastRunAt time.Time   `json:"last_run_at,omitzero"`
	// LastScanID is the scan of the last run, when it still exists.
	LastScanID string `json:"last_scan_id,omitempty"`
	// SkippedAt is set when the last run that was due did not start, and
	// SkipReason says why, in the past. A run that starts clears both.
	SkippedAt  time.Time `json:"skipped_at,omitzero"`
	SkipReason string    `json:"skip_reason,omitempty"`
	CreatedBy  Actor     `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	// ChangedBy and ChangedAt are about the last change by a person.
	ChangedBy Actor     `json:"changed_by,omitzero"`
	ChangedAt time.Time `json:"changed_at,omitzero"`
}

// ScheduleInput is the form of a schedule, new or edited.
type ScheduleInput struct {
	Name string `json:"name,omitempty"`
	// All leaves no room for MachineIDs and Tags.
	All        bool     `json:"all,omitempty"`
	MachineIDs []string `json:"machine_ids,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Cadence    Cadence  `json:"cadence,omitempty"`
	// LatestStart is nil for no limit.
	LatestStart *TimeOfDay  `json:"latest_start,omitempty"`
	Strict      bool        `json:"strict,omitempty"`
	Care        CareProfile `json:"care,omitempty"`
	Enabled     bool        `json:"enabled,omitempty"`
	// Once is for a form that can be sent twice: see NewScan.Once. The name does not count,
	// because the form makes one that is free.
	Once bool `json:"-"`
}

// SkippedByStop is the reason of a run that was due while everything was stopped. It is read
// later, also after the stop, so it says what was and not what is.
const SkippedByStop = "All scans were stopped."

// Over reports whether the one time of a schedule has come and a scan has started.
func (s Schedule) Over() bool {
	return s.Cadence.Kind == CadenceOnce && !s.Enabled && !s.LastRunAt.IsZero()
}

// Schedules manages scan schedules. All methods need operator.
// internal/console/engine implements it, because it owns the time rules.
//
//console:service
type Schedules interface {
	List(ctx context.Context, p Principal, page Page) (List[Schedule], error)
	Get(ctx context.Context, p Principal, id string) (Schedule, error)
	Create(ctx context.Context, p Principal, in ScheduleInput) (Schedule, error)
	Update(ctx context.Context, p Principal, id string, in ScheduleInput) (Schedule, error)
	Delete(ctx context.Context, p Principal, id string) error
	// RunNow starts a scan of the schedule's machines and leaves the next
	// planned run as it is.
	RunNow(ctx context.Context, p Principal, id string) (Scan, error)
}

// ScheduleReader reads schedules.
type ScheduleReader interface {
	Schedule(ctx context.Context, id string) (Schedule, error)
	Schedules(ctx context.Context, page Page) (List[Schedule], error)
	// DueSchedules returns enabled schedules whose next run is at or before
	// now.
	DueSchedules(ctx context.Context, now time.Time) ([]Schedule, error)
	// ScheduleBusy reports whether a scan of the schedule has not ended.
	ScheduleBusy(ctx context.Context, id string) (bool, error)
}

// ScheduleWriter changes schedules.
type ScheduleWriter interface {
	// InsertSchedule and UpdateSchedule store the machines by id. A taken
	// name is a conflict, an unknown machine is not found.
	InsertSchedule(ctx context.Context, s Schedule) error
	UpdateSchedule(ctx context.Context, s Schedule) error
	// SetScheduleRun records a run, SkipScheduleRun one that was due and did
	// not start.
	SetScheduleRun(ctx context.Context, id string, ranAt, next time.Time, scanID string) error
	SkipScheduleRun(ctx context.Context, id string, at, next time.Time, reason string) error
	DeleteSchedule(ctx context.Context, id string) error
}
