package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/scan"
)

// TestShortWindow: ten machines and a window that has time for four. After
// three nights each one was tried, and none twice before all of them once. Two
// never answer, and they do not come first again because of that.
func TestShortWindow(t *testing.T) {
	b := newBench(t, func(_ *bench, o *Options) { o.MachinesAtOnce = 1 })
	b.tries = -1 // nobody has tried one of them
	plans := NewSchedules(ScheduleOptions{Store: b.store, Engine: b.engine, Notifier: b.notices, Log: testLog(t), Now: b.time})
	b.goTo(at(t, "2026-12-20T12:00:00Z"))
	in := nightly()
	in.All, in.LatestStart = true, &core.TimeOfDay{Hour: 3, Minute: 30}
	var names []string
	for i := range 10 {
		m := b.machine(fmt.Sprintf("web-%02d", i+1))
		names = append(names, m.Target)
		b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
			b.wait(15 * time.Minute)
			if i < 2 {
				return answer{err: "connection refused"}
			}
			return clean(ctx, set, o)
		})
	}
	x, err := plans.Create(bg, operator, in)
	no(t, err)
	b.start()
	var tried []string
	for night, day := range []string{"2026-12-21", "2026-12-22", "2026-12-23"} {
		b.goTo(at(t, day+"T01:30:00Z"))
		no(t, plans.look(bg))
		s := b.done(b.queued(x.ID)[0].ID)
		if s.Machines != 10 || s.MachinesSkipped != 6 {
			t.Fatalf("night %d: %+v", night+1, s)
		}
		b.mu.Lock()
		tried, b.scanned = append(tried, b.scanned...), nil
		b.mu.Unlock()
		// The page and the report keep the order of the names.
		for i, target := range b.targets(s.ID) {
			if target.Position != i || target.Target != names[i] {
				t.Errorf("night %d: place %d of the page has %s", night+1, i, target.Target)
			}
		}
		if n := b.notices.take(); !slices.ContainsFunc(n, func(l string) bool {
			return strings.HasPrefix(l, "schedule.cut_short: Nightly: 6 of 10 machines were left over") && strings.HasSuffix(l, "The next run begins with them.")
		}) {
			t.Errorf("night %d, the notices: %q", night+1, n)
		}
	}
	if len(tried) != 12 {
		t.Fatalf("%d tries in three nights: %v", len(tried), tried)
	}
	if first := slices.Compact(slices.Sorted(slices.Values(tried[:10]))); !slices.Equal(first, names) {
		t.Errorf("the first ten tries were %v", tried[:10])
	}
}
