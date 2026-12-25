package core

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// runs lists the first runs after a moment, in the zone of the cadence.
func runs(t *testing.T, c Cadence, after string, n int) []string {
	t.Helper()
	if err := c.Check(); err != nil {
		t.Fatalf("%+v: %v", c, err)
	}
	loc, err := time.LoadLocation(c.Zone)
	if err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(time.RFC3339, after)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for range n {
		next, err := c.Next(at)
		if err != nil {
			t.Fatal(err)
		}
		if !next.After(at) {
			t.Fatalf("%+v: the run after %s is %s", c, at, next)
		}
		out = append(out, next.In(loc).Format("Mon 2006-01-02 15:04 -0700"))
		at = next
	}
	return out
}

// TestCadenceNext covers every kind, and the days on which the clocks change:
// a daily run is neither skipped nor doubled. In Berlin they went forward on
// 29 March 2026 at 02:00 and back on 25 October 2026 at 03:00.
func TestCadenceNext(t *testing.T) {
	const berlin = "Europe/Berlin"
	for name, tt := range map[string]struct {
		c     Cadence
		after string
		want  []string
	}{
		"every 6 hours counts from midnight": {
			Cadence{Kind: CadenceHours, Hours: 6, Minute: 15, Zone: berlin}, "2026-12-25T04:00:00Z",
			[]string{"Fri 2026-12-25 06:15 +0100", "Fri 2026-12-25 12:15 +0100", "Fri 2026-12-25 18:15 +0100", "Sat 2026-12-26 00:15 +0100"},
		},
		"every 5 hours starts again at midnight": {
			Cadence{Kind: CadenceHours, Hours: 5, Zone: "UTC"}, "2026-12-25T14:00:00Z",
			[]string{"Fri 2026-12-25 15:00 +0000", "Fri 2026-12-25 20:00 +0000", "Sat 2026-12-26 00:00 +0000"},
		},
		"every hour when the clocks go forward": {
			Cadence{Kind: CadenceHours, Hours: 1, Minute: 30, Zone: berlin}, "2026-03-29T00:00:00Z",
			[]string{"Sun 2026-03-29 01:30 +0100", "Sun 2026-03-29 03:30 +0200", "Sun 2026-03-29 04:30 +0200"},
		},
		"every hour when the clocks go back": {
			Cadence{Kind: CadenceHours, Hours: 1, Minute: 30, Zone: berlin}, "2026-10-24T23:00:00Z",
			[]string{"Sun 2026-10-25 01:30 +0200", "Sun 2026-10-25 02:30 +0200", "Sun 2026-10-25 02:30 +0100", "Sun 2026-10-25 03:30 +0100"},
		},
		"every 2 hours when the clocks go forward": {
			Cadence{Kind: CadenceHours, Hours: 2, Minute: 30, Zone: berlin}, "2026-03-29T00:00:00Z",
			[]string{"Sun 2026-03-29 03:00 +0200", "Sun 2026-03-29 04:30 +0200"},
		},
		"every 2 hours when the clocks go back": {
			Cadence{Kind: CadenceHours, Hours: 2, Minute: 30, Zone: berlin}, "2026-10-24T23:00:00Z",
			[]string{"Sun 2026-10-25 02:30 +0200", "Sun 2026-10-25 04:30 +0100"},
		},
		"daily in the hour that is left out": {
			Cadence{Kind: CadenceDaily, Hour: 2, Minute: 30, Zone: berlin}, "2026-03-27T12:00:00Z",
			[]string{"Sat 2026-03-28 02:30 +0100", "Sun 2026-03-29 03:00 +0200", "Mon 2026-03-30 02:30 +0200"},
		},
		"daily in the hour that comes twice": {
			Cadence{Kind: CadenceDaily, Hour: 2, Minute: 30, Zone: berlin}, "2026-10-23T12:00:00Z",
			[]string{"Sat 2026-10-24 02:30 +0200", "Sun 2026-10-25 02:30 +0200", "Mon 2026-10-26 02:30 +0100"},
		},
		"daily where the clocks go forward at midnight": {
			Cadence{Kind: CadenceDaily, Hour: 0, Minute: 10, Zone: "Asia/Beirut"}, "2026-03-27T12:00:00Z",
			[]string{"Sat 2026-03-28 00:10 +0200", "Sun 2026-03-29 01:00 +0300", "Mon 2026-03-30 00:10 +0300"},
		},
		"daily where the clocks move by half an hour": {
			Cadence{Kind: CadenceDaily, Hour: 2, Minute: 15, Zone: "Australia/Lord_Howe"}, "2026-10-02T20:00:00Z",
			[]string{"Sun 2026-10-04 02:30 +1100", "Mon 2026-10-05 02:15 +1100"},
		},
		"exactly at the time of a run": {
			Cadence{Kind: CadenceDaily, Hour: 7, Zone: "UTC"}, "2026-12-25T07:00:00Z",
			[]string{"Sat 2026-12-26 07:00 +0000"},
		},
		"several weekdays": {
			Cadence{Kind: CadenceWeekly, Weekdays: []time.Weekday{time.Friday, time.Monday}, Hour: 22, Zone: berlin}, "2026-12-25T21:30:00Z",
			[]string{"Mon 2026-12-28 22:00 +0100", "Fri 2027-01-01 22:00 +0100", "Mon 2027-01-04 22:00 +0100"},
		},
		"a weekly run in the hour that is left out": {
			Cadence{Kind: CadenceWeekly, Weekdays: []time.Weekday{time.Sunday}, Hour: 2, Zone: berlin}, "2026-03-23T00:00:00Z",
			[]string{"Sun 2026-03-29 03:00 +0200", "Sun 2026-04-05 02:00 +0200"},
		},
		"monthly on a day": {
			Cadence{Kind: CadenceMonthly, Day: 28, Hour: 3, Zone: "UTC"}, "2026-12-28T03:00:00Z",
			[]string{"Thu 2027-01-28 03:00 +0000", "Sun 2027-02-28 03:00 +0000"},
		},
		"the last day of the month": {
			Cadence{Kind: CadenceMonthly, Day: LastDay, Hour: 3, Zone: "UTC"}, "2027-12-31T04:00:00Z",
			[]string{"Mon 2028-01-31 03:00 +0000", "Tue 2028-02-29 03:00 +0000", "Fri 2028-03-31 03:00 +0000", "Sun 2028-04-30 03:00 +0000"},
		},
		"the first Sunday": {
			Cadence{Kind: CadenceMonthlyWeekday, Week: 1, Weekdays: []time.Weekday{time.Sunday}, Hour: 1, Zone: "UTC"}, "2026-10-04T01:00:00Z",
			[]string{"Sun 2026-11-01 01:00 +0000", "Sun 2026-12-06 01:00 +0000", "Sun 2027-01-03 01:00 +0000", "Sun 2027-02-07 01:00 +0000"},
		},
		"the last Friday": {
			Cadence{Kind: CadenceMonthlyWeekday, Week: LastDay, Weekdays: []time.Weekday{time.Friday}, Hour: 1, Zone: "UTC"}, "2026-10-01T00:00:00Z",
			[]string{"Fri 2026-10-30 01:00 +0000", "Fri 2026-11-27 01:00 +0000", "Fri 2026-12-25 01:00 +0000"},
		},
		"the fourth Tuesday": {
			Cadence{Kind: CadenceMonthlyWeekday, Week: 4, Weekdays: []time.Weekday{time.Tuesday}, Hour: 1, Zone: "UTC"}, "2026-12-01T00:00:00Z",
			[]string{"Tue 2026-12-22 01:00 +0000", "Tue 2027-01-26 01:00 +0000"},
		},
		"quarterly": {
			Cadence{Kind: CadenceQuarterly, Day: 1, Hour: 6, Zone: "UTC"}, "2026-12-25T00:00:00Z",
			[]string{"Fri 2027-01-01 06:00 +0000", "Thu 2027-04-01 06:00 +0000", "Thu 2027-07-01 06:00 +0000", "Fri 2027-10-01 06:00 +0000", "Sat 2028-01-01 06:00 +0000"},
		},
		"the day of the zone and not of UTC": {
			Cadence{Kind: CadenceMonthly, Day: 1, Hour: 0, Minute: 30, Zone: "Pacific/Auckland"}, "2026-12-25T00:00:00Z",
			[]string{"Fri 2027-01-01 00:30 +1300"},
		},
	} {
		if got := runs(t, tt.c, tt.after, len(tt.want)); !slices.Equal(got, tt.want) {
			t.Errorf("%s:\ngot  %s\nwant %s", name, strings.Join(got, ", "), strings.Join(tt.want, ", "))
		}
	}
	for _, bad := range []Cadence{{}, {Kind: CadenceDaily, Zone: "Mars/Olympus"}, {Kind: CadenceWeekly, Zone: "UTC"}} {
		if _, err := bad.Next(time.Now()); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

// TestDailyRunsOnceADay counts the runs of three years in zones with different
// rules: one for each day, none left out and none twice.
func TestDailyRunsOnceADay(t *testing.T) {
	for _, zone := range []string{"UTC", "Europe/Berlin", "America/New_York", "America/Santiago", "Asia/Beirut", "Australia/Lord_Howe", "Africa/Casablanca", "America/Havana"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range []TimeOfDay{{0, 0}, {0, 30}, {1, 30}, {2, 0}, {2, 30}, {3, 0}, {23, 59}} {
			c := Cadence{Kind: CadenceDaily, Hour: at.Hour, Minute: at.Minute, Zone: zone}
			when, end := time.Date(2025, 1, 1, 0, 0, 0, 0, loc).Add(-time.Millisecond), time.Date(2028, 1, 1, 0, 0, 0, 0, loc)
			seen := map[string]bool{}
			for {
				if when, err = c.Next(when); err != nil {
					t.Fatal(err)
				}
				if !when.Before(end) {
					break
				}
				day := when.In(loc).Format(time.DateOnly)
				if seen[day] {
					t.Errorf("%s %02d:%02d: two runs on %s", zone, at.Hour, at.Minute, day)
				}
				seen[day] = true
			}
			if len(seen) != 1095 {
				t.Errorf("%s %02d:%02d: runs on %d days of 1095", zone, at.Hour, at.Minute, len(seen))
			}
		}
	}
}

// TestCadenceLatest: a console that was down catches up on the last run it
// missed and not on each one.
func TestCadenceLatest(t *testing.T) {
	c := Cadence{Kind: CadenceDaily, Hour: 22, Zone: "Europe/Berlin"}
	at := func(s string) time.Time {
		x, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, tt := range []struct{ due, now, want string }{
		{"2026-12-20T21:00:00Z", "2026-12-20T21:00:00Z", "2026-12-20T21:00:00Z"},
		{"2026-12-20T21:00:00Z", "2026-12-21T20:59:59Z", "2026-12-20T21:00:00Z"},
		{"2026-12-20T21:00:00Z", "2026-12-25T08:00:00Z", "2026-12-24T21:00:00Z"},
		{"2016-12-20T21:00:00Z", "2026-12-25T08:00:00Z", "2026-12-24T21:00:00Z"},
	} {
		got, err := c.Latest(at(tt.due), at(tt.now))
		if err != nil || !got.Equal(at(tt.want)) {
			t.Errorf("due %s, now %s: %s, %v, want %s", tt.due, tt.now, got.UTC().Format(time.RFC3339), err, tt.want)
		}
	}
	quarterly := Cadence{Kind: CadenceQuarterly, Day: 1, Zone: "UTC"}
	if got, err := quarterly.Latest(at("2015-01-01T00:00:00Z"), at("2026-12-25T08:00:00Z")); err != nil || !got.Equal(at("2026-10-01T00:00:00Z")) {
		t.Errorf("quarterly: %s, %v", got, err)
	}
}
