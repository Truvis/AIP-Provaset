package core

import (
	"context"
	"time"
	_ "time/tzdata" // the image has no zone database
)

// CadenceKind is how often something repeats.
type CadenceKind string

const (
	CadenceHourly CadenceKind = "hourly"
	CadenceHours  CadenceKind = "every_hours"
	CadenceDaily  CadenceKind = "daily"
	CadenceWeekly CadenceKind = "weekly"
)

// Cadence says when a schedule is due. internal/console/engine computes the
// next time from it, across changes of daylight saving time.
type Cadence struct {
	Kind CadenceKind `json:"kind"`
	// Hours is for every_hours: 2 to 23.
	Hours int `json:"hours,omitempty"`
	// Weekday is for weekly.
	Weekday time.Weekday `json:"weekday,omitempty"`
	// Hour and Minute are the local time of day for daily and weekly. For
	// hourly only Minute counts.
	Hour   int `json:"hour,omitempty"`
	Minute int `json:"minute,omitempty"`
	// Zone is an IANA time zone, for example "Europe/Berlin".
	Zone string `json:"zone,omitempty"`
}

// Check reports the first problem of the cadence.
func (c Cadence) Check() error {
	switch c.Kind {
	case CadenceHourly:
	case CadenceHours:
		if c.Hours < 2 || c.Hours > 23 {
			return Invalidf("hours", "The number of hours must be from 2 to 23.")
		}
	case CadenceDaily, CadenceWeekly:
		if c.Hour < 0 || c.Hour > 23 {
			return Invalidf("time", "The hour must be from 0 to 23.")
		}
		if c.Kind == CadenceWeekly && (c.Weekday < time.Sunday || c.Weekday > time.Saturday) {
			return Invalidf("weekday", "Pick a day of the week.")
		}
		if c.Zone == "" || c.Zone == "Local" {
			return Invalidf("zone", "Name a time zone, for example Europe/Berlin or UTC.")
		}
		if _, err := time.LoadLocation(c.Zone); err != nil {
			return Invalidf("zone", "There is no time zone %q.", Visible(c.Zone, 60))
		}
	default:
		return Invalidf("cadence", "Pick hourly, every few hours, daily or weekly.")
	}
	if c.Minute < 0 || c.Minute > 59 {
		return Invalidf("time", "The minute must be from 0 to 59.")
	}
	return nil
}

// Schedule starts scans again and again.
type Schedule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Machines and Tags say what is scanned. A tag means the machines that
	// have it when the scan starts.
	Machines  []MachineRef `json:"machines"`
	Tags      []string     `json:"tags"`
	Cadence   Cadence      `json:"cadence"`
	Strict    bool         `json:"strict"`
	Enabled   bool         `json:"enabled"`
	NextRunAt time.Time    `json:"next_run_at,omitzero"`
	LastRunAt time.Time    `json:"last_run_at,omitzero"`
	// LastScanID is the scan of the last run, when it still exists.
	LastScanID string    `json:"last_scan_id,omitempty"`
	CreatedBy  Actor     `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
}

// ScheduleInput is the form of a schedule, new or edited.
type ScheduleInput struct {
	Name       string
	MachineIDs []string
	Tags       []string
	Cadence    Cadence
	Strict     bool
	Enabled    bool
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
	// SetScheduleRun records a run. scanID may be empty when the run was
	// skipped.
	SetScheduleRun(ctx context.Context, id string, ranAt, next time.Time, scanID string) error
	DeleteSchedule(ctx context.Context, id string) error
}
