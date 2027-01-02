package core

import (
	"slices"
	"time"
)

// Next returns the first time after t at which the cadence is due. The engine
// uses it for scans and the reports for their plans. It is the zero time when
// the only one has passed (CadenceOnce).
//
// The clocks of the zone decide. When they go forward over the time of a run,
// it starts at the moment of the change. When a time comes twice, the run
// starts at the first one. So a daily run is neither skipped nor doubled. A
// run of every hour follows the hours that pass: it starts in both of the
// hours that have one name, and there is none in an hour that is left out.
func (c Cadence) Next(t time.Time) (time.Time, error) {
	if err := c.Check(); err != nil {
		return time.Time{}, err
	}
	loc, err := time.LoadLocation(c.Zone)
	if err != nil {
		return time.Time{}, err // Check has loaded it
	}
	if c.Kind == CadenceOnce {
		if at := (TimeOfDay{c.Hour, c.Minute}).on(c.On.Time(), loc); at.After(t) {
			return at, nil
		}
		return time.Time{}, nil
	}
	if c.Kind == CadenceHours && c.Hours == 1 {
		return nextHourly(t, c.Minute, loc), nil
	}
	times := []TimeOfDay{{c.Hour, c.Minute}}
	if c.Kind == CadenceHours {
		times = nil
		for h := 0; h < 24; h += c.Hours {
			times = append(times, TimeOfDay{h, c.Minute})
		}
	}
	// The longest wait is a quarter of a year and the days before the first.
	y, m, d := t.In(loc).Date()
	for day := range 100 {
		date := time.Date(y, m, d+day, 0, 0, 0, 0, time.UTC)
		if !c.on(date) {
			continue
		}
		for _, x := range times {
			if at := x.on(date, loc); at.After(t) {
				return at, nil
			}
		}
	}
	return time.Time{}, Invalidf("cadence", "This cadence is never due.")
}

// Latest returns the last time from due to now at which the cadence was due.
// due is such a time itself. A console that was down runs once for it, and
// not once for every time it missed.
func (c Cadence) Latest(due, now time.Time) (time.Time, error) {
	if c.Kind == CadenceOnce {
		return due, nil
	}
	if early := now.AddDate(0, 0, -100); due.Before(early) {
		// The first time in the last 100 days. There is one: no cadence waits
		// longer.
		next, err := c.Next(early)
		if err != nil {
			return time.Time{}, err
		}
		if !next.After(now) {
			due = next
		}
	}
	for {
		next, err := c.Next(due)
		if err != nil {
			return time.Time{}, err
		}
		if next.After(now) {
			return due, nil
		}
		due = next
	}
}

// on reports whether a day has a run. date is midnight UTC of the day that the
// calendar of the zone shows.
func (c Cadence) on(date time.Time) bool {
	y, m, d := date.Date()
	last := time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
	switch c.Kind {
	case CadenceWeekly:
		return slices.Contains(c.Weekdays, date.Weekday())
	case CadenceMonthlyWeekday:
		if date.Weekday() != c.Weekdays[0] {
			return false
		}
		if c.Week == LastDay {
			return d+7 > last
		}
		return (d-1)/7+1 == c.Week
	case CadenceQuarterly:
		if (m-1)%3 != 0 {
			return false
		}
		fallthrough
	case CadenceMonthly:
		return d == c.Day || c.Day == LastDay && d == last
	}
	return true
}

// nextHourly is the next moment at which the clocks show the minute.
func nextHourly(t time.Time, minute int, loc *time.Location) time.Time {
	// Offsets are not always whole hours, so the minutes are looked at one by
	// one. There are at most two hours of them.
	at := t.Truncate(time.Minute)
	for {
		at = at.Add(time.Minute)
		if at.In(loc).Minute() == minute {
			return at
		}
	}
}
