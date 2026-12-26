package store

import (
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestFiguresOfThen: on how many machines something was open that attackers used, and
// how many exposed findings were late, each as it was on that day.
func TestFiguresOfThen(t *testing.T) {
	s, c := newStore(t)
	used := func(id string) map[string]*model.Finding {
		f := answer(id, model.VerdictExposed, model.LevelHigh, "1.0")
		f.KEV = true
		return map[string]*model.Finding{id: f}
	}
	clear := func(id string) map[string]*model.Finding {
		return map[string]*model.Finding{id: answer(id, model.VerdictNotAffected, model.LevelHigh, "1.0")}
	}
	at := func(n int) time.Time { return now.Add(time.Duration(n) * day) }
	web, db, quiet := addMachine(t, s, "web-01", "web"), addMachine(t, s, "db-01"), addMachine(t, s, "quiet-01")
	webs, dbs, quiets := newEngine(t, s, c, web, "CVE-1"), newEngine(t, s, c, db, "CVE-1"), newEngine(t, s, c, quiet, "CVE-1")
	webs.scan(at(0), used("CVE-1"))
	quiets.scan(at(0), map[string]*model.Finding{"CVE-1": answer("CVE-1", model.VerdictExposed, model.LevelHigh, "1.0")}) // nobody uses it
	dbs.scan(at(2), used("CVE-1"))
	webs.scan(at(5), clear("CVE-1"))
	c.t = at(8)
	then := func(scope core.Scope, n int) int {
		t.Helper()
		return get(t, s, func(r core.Reader) (int, error) { return r.UsedAtEnd(ctx, scope, core.DayOf(at(n))) })
	}
	for n, want := range map[int]int{-1: 0, 0: 1, 1: 1, 2: 2, 4: 2, 5: 1, 8: 1} {
		if got := then(core.Scope{}, n); got != want {
			t.Errorf("day %d: %d machines, want %d", n, got, want)
		}
	}
	if n := then(core.Scope{Tags: []string{"web"}}, 4); n != 1 {
		t.Errorf("with a tag: %d", n)
	}

	// How many were late is written down day by day. Before the first time nobody knows.
	late := func(scope core.Scope, from int) (day core.Day, n int, ok bool) {
		t.Helper()
		view(t, s, func(r core.Reader) (err error) {
			day, n, ok, err = r.LateSince(ctx, scope, core.DayOf(at(from)))
			return err
		})
		return day, n, ok
	}
	if _, _, ok := late(core.Scope{}, 0); ok {
		t.Error("something is known that nobody has measured")
	}
	measure := func(n int, hour time.Duration) {
		t.Helper()
		c.t = core.DayOf(at(n)).Time().Add(hour)
		update(t, s, func(tx core.Tx) error { return tx.MeasureLate(ctx) })
	}
	measure(9, 0)
	if _, err := s.write.Exec("UPDATE findings SET due_at = ? WHERE state = 'open'", ms(at(9).Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	measure(10, 0)
	measure(10, 5*time.Hour) // the last one of a day counts, and nothing stands there twice
	if _, _, ok := late(core.Scope{}, 10); ok {
		t.Error("today is no day to compare with")
	}
	c.t = at(12)
	if day, n, ok := late(core.Scope{}, 1); !ok || n != 0 || day != core.DayOf(at(9)) {
		t.Errorf("the first day: %s %d %v", day, n, ok)
	}
	if day, n, ok := late(core.Scope{}, 10); !ok || n != 2 || day != core.DayOf(at(10)) {
		t.Errorf("the next day: %s %d %v", day, n, ok)
	}
	if _, n, ok := late(core.Scope{Machines: []string{db.ID}}, 10); !ok || n != 1 {
		t.Errorf("of one machine: %d %v", n, ok)
	}
	measure(10+lateKept, time.Hour)
	c.t = at(20 + lateKept)
	if day, _, _ := late(core.Scope{}, 0); day != core.DayOf(at(10)) {
		t.Errorf("the oldest day that is kept is %s", day)
	}
}
