package engine

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestContainersOnAMachine: a scan that notices containers opens, closes and
// changes the findings that it would without them. The machine, its place in the
// scan, the lists and the numbers say that nobody looked into them, until a good
// scan has found none.
func TestContainersOnAMachine(t *testing.T) {
	b := newBench(t)
	b.start()
	with, without := b.machine("with"), b.machine("without")
	docker := &model.Containers{Count: 12, Engines: []model.ContainerEngine{{Name: model.EngineDocker, Count: 12}}}
	unknown := &model.Containers{Engines: []model.ContainerEngine{}, Unknown: "the processes cannot be listed: permission denied"}
	also := func(c *model.Containers, f func(context.Context, *content.Set, scan.Options) answer) func(context.Context, *content.Set, scan.Options) answer {
		return func(ctx context.Context, set *content.Set, o scan.Options) answer {
			a := f(ctx, set, o)
			a.containers, a.rows = c, &model.RowData{Files: []string{"rows/debian-12.jsonl.gz"}} // compared in full
			return a
		}
	}
	list := func(f core.ContainerFilter) []string {
		var names []string
		for _, m := range ask(b, func(r core.Reader) (core.List[core.Machine], error) {
			return r.Machines(bg, core.MachineFilter{Containers: f}, "", core.Ascending, core.Page{})
		}).Items {
			names = append(names, m.Name)
		}
		return names
	}
	exposed := finds(result("CVE-1", model.VerdictExposed))
	for _, step := range []struct {
		name string
		c    *model.Containers // what the scan finds
		host func(context.Context, *content.Set, scan.Options) answer
		want *model.Containers // on the machine
		mark core.MarkKind
	}{
		{"none", nil, exposed, nil, core.MachineExposed},
		{"twelve", docker, exposed, docker, core.MachineExposed},
		{"twelve, and the flaw is fixed", docker, finds(), docker, core.MachineUncovered},
		{"a failed scan", unknown, fails("ssh: connection refused"), docker, core.MachineNotChecked},
		{"not known", unknown, finds(), unknown, core.MachineUncovered},
		{"looked, and none", &model.Containers{}, finds(), &model.Containers{Engines: []model.ContainerEngine{}}, core.MachineNothing},
	} {
		b.wait(time.Hour)
		b.host(with, also(step.c, step.host))
		b.host(without, also(nil, step.host))
		s := b.scan(with, without)
		if got := b.read(with).Containers; !reflect.DeepEqual(got, step.want) {
			t.Errorf("%s: %+v, want %+v", step.name, got, step.want)
		}
		if got := b.read(without).Containers; got != nil {
			t.Errorf("%s: the other machine: %+v", step.name, got)
		}
		for _, x := range ask(b, func(r core.Reader) (core.List[core.ScanTarget], error) {
			return r.ScanTargets(bg, s.ID, nil, core.Page{})
		}).Items {
			want := step.want
			if x.Machine.ID != with.ID || x.State != core.TargetCompleted {
				want = nil
			}
			if !reflect.DeepEqual(x.Containers, want) {
				t.Errorf("%s: %s in the scan: %+v, want %+v", step.name, x.Machine.Name, x.Containers, want)
			}
		}
		running, notKnown := []string(nil), []string(nil)
		if step.want != nil && step.want.Count > 0 {
			running = []string{"with"}
		} else if step.want.Open() {
			notKnown = []string{"with"}
		}
		health := ask(b, func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(bg) })
		for _, f := range core.ContainerFilters() {
			if m := b.read(with); slices.Contains(list(f), m.Name) != f.Match(m.Containers) {
				t.Errorf("%s: the store and Match differ about %q", step.name, f)
			}
		}
		if !slices.Equal(list(core.ContainersRun), running) || !slices.Equal(list(core.ContainersNotKnown), notKnown) || health.WithContainers != len(running) || health.ContainersNotKnown != len(notKnown) {
			t.Errorf("%s: %q, %q, %+v", step.name, list(core.ContainersRun), list(core.ContainersNotKnown), health)
		}
		for _, m := range ask(b, func(r core.Reader) ([]core.MachineMark, error) { return r.MachineMarks(bg) }) {
			if m.Machine.ID == with.ID && m.Kind() != step.mark {
				t.Errorf("%s: the machine is marked %s, want %s", step.name, m.Kind(), step.mark)
			}
		}
		// The findings are those of the machine without containers.
		x, y := b.findings(with)["CVE-1"], b.findings(without)["CVE-1"]
		if b.history(x) != b.history(y) || x.Status != y.Status || x.Verdict != y.Verdict || x.Priority != y.Priority || x.NotChecked != y.NotChecked {
			t.Errorf("%s: %s, %s, and without containers %s, %s", step.name, x.Status, b.history(x), y.Status, b.history(y))
		}
	}
}
