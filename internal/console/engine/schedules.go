package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/console/core"
)

// ScheduleOptions are the parts of Schedules.
type ScheduleOptions struct {
	Store   core.Store
	Engine  core.Engine
	Content interface { // nil: nothing waits for it
		Ready(now time.Time) (ok bool, problem string)
	}
	Notifier core.Notifier // may be nil
	Log      *slog.Logger  // nil drops the lines
	Now      func() time.Time
}

// Schedules implements core.Schedules, and is the worker that starts the
// scans.
type Schedules struct {
	core.UnimplementedSchedules
	opts ScheduleOptions
	log  *slog.Logger
	now  func() time.Time
	// looked is when the worker looked at the schedules last, by the clock.
	looked time.Time
	// held has the schedules that are due and wait for content.
	held map[string]bool
}

var (
	_ core.Schedules = (*Schedules)(nil)
	_ core.Worker    = (*Schedules)(nil)
)

// NewSchedules makes the service.
func NewSchedules(opts ScheduleOptions) *Schedules {
	s := &Schedules{opts: opts, log: logger(opts.Log), now: opts.Now, held: map[string]bool{}}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// Name implements core.Worker.
func (s *Schedules) Name() string { return "schedules" }

// scheduleEvery is how often the schedules are looked at. A run starts at most
// so much later than its time.
const scheduleEvery = 5 * time.Second

// Run implements core.Worker.
func (s *Schedules) Run(ctx context.Context) error {
	for {
		if err := s.look(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("the schedules could not be looked at", "error", err)
		}
		if !sleep(ctx, scheduleEvery) {
			return nil
		}
	}
}

// look starts what is due. One schedule that fails does not hold up the
// others.
func (s *Schedules) look(ctx context.Context) error {
	// Round takes the monotonic reading out. With it two times of one process compare by
	// what has passed between them, and a clock that was put back does not show.
	now := s.now().Round(0)
	if s.looked.IsZero() || now.Before(s.looked) { // a start, or the clock was put back
		if err := s.planAgain(ctx, now); err != nil {
			return err
		}
	}
	s.looked = now
	var due []core.Schedule
	if err := s.opts.Store.View(ctx, func(r core.Reader) (err error) { due, err = r.DueSchedules(ctx, now); return err }); err != nil {
		return err
	}
	var problems []error
	if s.opts.Content != nil && len(due) > 0 {
		// Nothing starts by itself without content: the scan would fail, and its run would be over.
		if ready, problem := s.opts.Content.Ready(now); !ready {
			for _, x := range due {
				s.held[x.ID] = true
				if problem == "" {
					continue
				}
				if err := s.opts.Store.Update(ctx, func(tx core.Tx) error { return s.tellHeld(ctx, tx, x, now, problem) }); err != nil {
					problems = append(problems, fmt.Errorf("schedule %s: %w", x.ID, err))
				}
			}
			return errors.Join(problems...)
		}
	}
	for _, x := range due {
		if err := s.opts.Store.Update(ctx, func(tx core.Tx) error { return s.start(ctx, tx, x.ID, now) }); err != nil {
			problems = append(problems, fmt.Errorf("schedule %s: %w", x.ID, err))
			continue
		}
		delete(s.held, x.ID)
	}
	if len(due) > 0 {
		s.opts.Engine.Wake()
	}
	return errors.Join(problems...)
}

// settingHeld has the run of each schedule about which somebody was told that it waits for
// content. It is kept, so that a console that starts again and again tells it once.
const settingHeld = "schedules.held"

// tellHeld says once for a run that it waits for content.
func (s *Schedules) tellHeld(ctx context.Context, tx core.Tx, x core.Schedule, now time.Time, problem string) error {
	told := map[string]time.Time{}
	switch old, err := tx.Setting(ctx, settingHeld); {
	case err == nil:
		if err := json.Unmarshal(old.Value, &told); err != nil {
			told = map[string]time.Time{}
		}
	case !errors.Is(err, core.ErrNotFound):
		return err
	}
	if told[x.ID].Equal(x.NextRunAt) {
		return nil
	}
	maps.DeleteFunc(told, func(_ string, at time.Time) bool { return now.Sub(at) > 60*24*time.Hour })
	told[x.ID] = x.NextRunAt
	value, err := json.Marshal(told)
	if err != nil {
		return err
	}
	s.log.Warn("a run of a schedule waits for content", "schedule", x.Name, "due", x.NextRunAt)
	return errors.Join(
		tx.SetSetting(ctx, core.Setting{Key: settingHeld, Value: value, UpdatedAt: now, UpdatedBy: scheduler.Actor()}),
		// The kind is the one of a scan that failed: whoever wants to hear of that wants to hear that none runs.
		core.Tell(ctx, s.opts.Notifier, tx, core.Notice{Kind: core.NoticeScanFailed, At: now, Path: "/settings/content",
			Subject: core.Visible(x.Name, core.MaxMachineName) + ": the scan waits for detection content", Lines: []string{problem, "It starts by itself when the content is there."}}))
}

// planAgain gives a new time to every schedule whose next run was planned by a clock
// that ran ahead.
func (s *Schedules) planAgain(ctx context.Context, now time.Time) error {
	return s.opts.Store.Update(ctx, func(tx core.Tx) error {
		for page := (core.Page{}); ; {
			list, err := tx.Schedules(ctx, page)
			if err != nil {
				return err
			}
			for _, x := range list.Items {
				if !x.Enabled {
					continue
				}
				next, too, err := x.Cadence.TooFar(x.NextRunAt, now)
				if err != nil || !too {
					if err != nil {
						s.log.Error("the next run of a schedule is not known", "schedule", x.Name, "error", err)
					}
					continue
				}
				s.log.Warn("the clock of the server ran ahead, and a schedule gets a new time", "schedule", x.Name, "planned", x.NextRunAt, "next", next)
				e := scheduler.Entry(now, core.ActionScheduleClock, core.Object{Kind: "schedule", ID: x.ID, Name: x.Name})
				e.Details = map[string]string{"planned": x.NextRunAt.UTC().Format(time.RFC3339), "next": next.UTC().Format(time.RFC3339)}
				x.NextRunAt = next
				if err := errors.Join(tx.UpdateSchedule(ctx, x), tx.AddAudit(ctx, e)); err != nil {
					return err
				}
			}
			if list.Next == "" {
				return nil
			}
			page.Cursor = list.Next
		}
	})
}

var scheduler = core.System("scheduler")

// start runs a schedule that is due, once, however many times it was missed.
// A run whose window is over does not start: the hours that somebody set for
// it count more than the run. A run also does not start while the one before
// it is still going.
func (s *Schedules) start(ctx context.Context, tx core.Tx, id string, now time.Time) error {
	x, err := tx.Schedule(ctx, id)
	if err != nil {
		return err
	}
	if !x.Enabled || x.NextRunAt.IsZero() || x.NextRunAt.After(now) {
		return nil // somebody changed it
	}
	at, err := x.Cadence.Latest(x.NextRunAt, now)
	if err != nil {
		return err
	}
	next, err := x.Cadence.Next(now)
	if err != nil {
		return err
	}
	skip := func(reason string) error {
		s.log.Warn("a run of a schedule was left out", "schedule", x.Name, "reason", reason)
		e := scheduler.Entry(now, core.ActionScheduleSkip, core.Object{Kind: "schedule", ID: x.ID, Name: x.Name})
		e.Outcome, e.Details = core.OutcomeFailed, map[string]string{"due": at.UTC().Format(time.RFC3339), "reason": reason}
		return errors.Join(tx.SkipScheduleRun(ctx, x.ID, now, next, reason), tx.AddAudit(ctx, e))
	}
	busy, err := tx.ScheduleBusy(ctx, x.ID)
	if err != nil {
		return err
	}
	if busy {
		return skip("The scan of the run before it had not ended.")
	}
	in := scanOf(x)
	in.Trigger = core.TriggerSchedule
	if x.LatestStart != nil {
		if in.StartBefore, err = x.LatestStart.NextAfter(at, x.Cadence.Zone); err != nil {
			return err
		}
		if !in.StartBefore.After(now) {
			reason := "The console was not running at the time, and the window was over when it came back."
			if s.held[x.ID] {
				reason = "There was no detection content at the time, and the window was over when it came."
			}
			if err := core.Tell(ctx, s.opts.Notifier, tx, core.Notice{Kind: core.NoticeScheduleCut, At: now, Path: "/scans/plans/" + x.ID,
				Subject: core.Visible(x.Name, core.MaxMachineName) + ": no machine was scanned", Lines: []string{reason}}); err != nil {
				return err
			}
			return skip(reason)
		}
	}
	scan, err := core.QueueScan(ctx, tx, scheduler, now, in)
	if errors.Is(err, core.ErrStopped) {
		return skip(core.SkippedByStop)
	}
	if e := (*core.Error)(nil); errors.As(err, &e) && (e.Code == core.CodeConflict || e.Code == core.CodeNotFound || e.Code == core.CodeInvalid) {
		s.log.Info("a schedule has no machine", "schedule", x.Name, "error", e.Message)
		return skip("There was no machine to scan. Paused ones are left out.")
	}
	if err != nil {
		return err
	}
	s.log.Info("a schedule started a scan", "schedule", x.Name, "scan", scan.ID, "machines", scan.Machines)
	if x.Cadence.Kind == core.CadenceOnce { // it is over, and says so
		x.Enabled, x.NextRunAt = false, time.Time{}
		if err := tx.UpdateSchedule(ctx, x); err != nil {
			return err
		}
	}
	return tx.SetScheduleRun(ctx, x.ID, now, next, scan.ID)
}

func scanOf(x core.Schedule) core.NewScan {
	in := core.NewScan{All: x.All, Tags: x.Tags, Strict: x.Strict, Care: x.Care, ScheduleID: x.ID}
	for _, m := range x.Machines {
		in.MachineIDs = append(in.MachineIDs, m.ID)
	}
	return in
}

// List implements core.Schedules.
func (s *Schedules) List(ctx context.Context, p core.Principal, page core.Page) (out core.List[core.Schedule], err error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	err = s.opts.Store.View(ctx, func(r core.Reader) (err error) { out, err = r.Schedules(ctx, page); return err })
	return out, err
}

// Get implements core.Schedules.
func (s *Schedules) Get(ctx context.Context, p core.Principal, id string) (out core.Schedule, err error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	err = s.opts.Store.View(ctx, func(r core.Reader) (err error) { out, err = r.Schedule(ctx, id); return err })
	return out, err
}

// fill checks the input and puts it into a schedule.
func fill(x *core.Schedule, in core.ScheduleInput) error {
	var p core.Problems
	x.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(x.Name); n == 0 || n > core.MaxMachineName || core.Visible(x.Name, 0) != x.Name {
		p.Addf("name", "A schedule needs a name with at most %d visible characters.", core.MaxMachineName)
	}
	x.All, x.Machines, x.Tags = in.All, []core.MachineRef{}, []string{}
	for _, id := range in.MachineIDs {
		if !slices.ContainsFunc(x.Machines, func(m core.MachineRef) bool { return m.ID == id }) {
			x.Machines = append(x.Machines, core.MachineRef{ID: id})
		}
	}
	for _, t := range in.Tags {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(x.Tags, t) {
			x.Tags = append(x.Tags, t)
		}
	}
	switch named := len(x.Machines)+len(x.Tags) > 0; {
	case x.All && named:
		p.Addf("machine_ids", "Name machines and tags, or choose all machines, not both.")
	case !x.All && !named:
		p.Addf("machine_ids", "Choose all machines, a tag or at least one machine.")
	case len(x.Machines) > core.MaxSelection:
		p.Addf("machine_ids", "At most %d machines can be named. Use a tag for more.", core.MaxSelection)
	}
	if in.Cadence.Kind == core.CadenceQuarterly {
		p.Addf("cadence", "Four scans a year say little. Pick a day of every month at least.")
	} else {
		p.Add(in.Cadence.Check())
	}
	if in.LatestStart != nil && !in.LatestStart.Valid() {
		p.Addf("latest_start", "The latest start must be from 00:00 to 23:59.")
	}
	p.Add(core.CheckPlanCare(in.Care, in.Cadence.Kind))
	x.Cadence, x.LatestStart, x.Strict, x.Care, x.Enabled = in.Cadence, in.LatestStart, in.Strict, in.Care, in.Enabled
	return p.Err()
}

// Create implements core.Schedules.
func (s *Schedules) Create(ctx context.Context, p core.Principal, in core.ScheduleInput) (core.Schedule, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Schedule{}, err
	}
	now := s.now()
	x := core.Schedule{ID: core.NewID(), CreatedBy: p.Actor(), CreatedAt: now}
	if err := fill(&x, in); err != nil {
		return core.Schedule{}, err
	}
	if x.Enabled {
		var err error
		if x.NextRunAt, err = nextRun(x.Cadence, now); err != nil {
			return core.Schedule{}, err
		}
	}
	var before *core.Schedule
	out, err := s.save(ctx, p, core.ActionScheduleCreate, x, now, func(tx core.Tx) (err error) {
		if in.Once {
			if before, err = sentTwice(ctx, tx, p, x, now); err != nil || before != nil {
				return cmp.Or(err, errSentTwice)
			}
		}
		return tx.InsertSchedule(ctx, x)
	})
	if before != nil {
		return *before, nil
	}
	return out, err
}

var errSentTwice = errors.New("the same form was sent twice")

// sentTwice finds the schedule that the same form has made a moment ago, nil without one.
func sentTwice(ctx context.Context, r core.Reader, p core.Principal, x core.Schedule, now time.Time) (*core.Schedule, error) {
	for page := (core.Page{Limit: core.MaxPageSize}); ; {
		list, err := r.Schedules(ctx, page)
		if err != nil {
			return nil, err
		}
		for i, y := range list.Items {
			if y.CreatedBy.ID == p.Actor().ID && !y.CreatedAt.Before(now.Add(-core.TwiceWithin)) && sameRun(x, y) {
				return &list.Items[i], nil
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			return nil, nil
		}
	}
}

// sameRun reports whether two schedules scan the same machines at the same times.
func sameRun(a, b core.Schedule) bool {
	parts := func(x core.Schedule) any {
		ids, tags := []string{}, slices.Sorted(slices.Values(x.Tags))
		for _, m := range x.Machines {
			ids = append(ids, m.ID)
		}
		slices.Sort(ids)
		x.Cadence.Weekdays = slices.Sorted(slices.Values(x.Cadence.Weekdays))
		return []any{x.All, ids, len(tags), strings.Join(tags, "\n"), x.Cadence, x.LatestStart, x.Strict, x.Care, x.Enabled}
	}
	return reflect.DeepEqual(parts(a), parts(b))
}

// save stores a schedule with its entry in the audit log and reads it back.
func (s *Schedules) save(ctx context.Context, p core.Principal, action core.Action, x core.Schedule, now time.Time, write func(core.Tx) error) (core.Schedule, error) {
	err := s.opts.Store.Update(ctx, func(tx core.Tx) (err error) {
		if err := write(tx); err != nil {
			return err
		}
		if x, err = tx.Schedule(ctx, x.ID); err != nil {
			return err
		}
		e := p.Entry(now, action, core.Object{Kind: "schedule", ID: x.ID, Name: x.Name})
		e.Details = map[string]string{"cadence": string(x.Cadence.Kind), "zone": x.Cadence.Zone, "enabled": fmt.Sprint(x.Enabled), "all": fmt.Sprint(x.All)}
		if !x.All {
			e.Details["machines"], e.Details["tags"] = fmt.Sprint(len(x.Machines)), strings.Join(x.Tags, ", ")
		}
		if !x.NextRunAt.IsZero() {
			e.Details["next"] = x.NextRunAt.UTC().Format(time.RFC3339)
		}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return core.Schedule{}, err
	}
	return x, nil
}

// Update implements core.Schedules.
func (s *Schedules) Update(ctx context.Context, p core.Principal, id string, in core.ScheduleInput) (core.Schedule, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Schedule{}, err
	}
	now := s.now()
	x := core.Schedule{ID: id}
	if err := fill(&x, in); err != nil {
		return core.Schedule{}, err
	}
	return s.save(ctx, p, core.ActionScheduleUpdate, x, now, func(tx core.Tx) error {
		old, err := tx.Schedule(ctx, id)
		if err != nil {
			return err
		}
		switch {
		case !x.Enabled:
			x.NextRunAt = time.Time{}
		case old.Enabled && !old.NextRunAt.IsZero() && reflect.DeepEqual(old.Cadence, x.Cadence):
			x.NextRunAt = old.NextRunAt // a new name moves nothing
		default:
			if x.NextRunAt, err = nextRun(x.Cadence, now); err != nil {
				return err
			}
		}
		return tx.UpdateSchedule(ctx, x)
	})
}

// nextRun is the next time of a schedule that somebody saves. One time that has passed would
// never come.
func nextRun(c core.Cadence, now time.Time) (time.Time, error) {
	at, err := c.Next(now)
	if err == nil && at.IsZero() {
		err = core.Invalidf("on", "This time has passed. Choose a later one.")
	}
	return at, err
}

// Delete implements core.Schedules. Its scans and all findings stay.
func (s *Schedules) Delete(ctx context.Context, p core.Principal, id string) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	now := s.now()
	return s.opts.Store.Update(ctx, func(tx core.Tx) error {
		x, err := tx.Schedule(ctx, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteSchedule(ctx, id); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, core.ActionScheduleDelete, core.Object{Kind: "schedule", ID: id, Name: x.Name}))
	})
}

// RunNow implements core.Schedules. A person who starts it does not wait for
// the hours of the schedule.
func (s *Schedules) RunNow(ctx context.Context, p core.Principal, id string) (core.Scan, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Scan{}, err
	}
	var scan core.Scan
	err := s.opts.Store.Update(ctx, func(tx core.Tx) error {
		x, err := tx.Schedule(ctx, id)
		if err != nil {
			return err
		}
		busy, err := tx.ScheduleBusy(ctx, id)
		if err != nil {
			return err
		}
		if busy {
			return core.Conflictf("A scan of %s is still running.", x.Name)
		}
		scan, err = core.QueueScan(ctx, tx, p, s.now(), scanOf(x))
		return err
	})
	if err != nil {
		return core.Scan{}, err
	}
	s.opts.Engine.Wake()
	return scan, nil
}
