package store

import (
	"slices"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestUpdatesAsAWhole: what the list of the updates says about an update, and the
// filters for it. The label of a row and the filter never contradict each other, in
// the tables of numbers and in a look at the findings alike.
func TestUpdatesAsAWhole(t *testing.T) {
	s, _ := newStore(t)
	a, b, c := addMachine(t, s, "a", "web"), addMachine(t, s, "b", "web"), addMachine(t, s, "c")
	fix := func(pkg string) core.Fix {
		return core.Fix{Kind: core.FixUpdate, Ecosystem: "deb", Distro: "debian", Release: "12", Package: pkg}
	}
	add := func(m core.Machine, id, pkg string, used bool) core.Finding {
		f := newFinding(m, id, model.VerdictExposed, model.LevelHigh)
		f.Fix, f.KEV = fix(pkg), used
		return f
	}
	// openssh: used on c alone, code is public on a. nginx: a flaw without a report, and
	// one that nobody has looked up. zlib: no report for all. linux: code is public.
	save(t, s, add(a, "CVE-1", "openssh", false), add(c, "CVE-2", "openssh", true), add(a, "CVE-3", "nginx-common", false), add(b, "CVE-4", "nginx-common", false),
		add(b, "CVE-3", "zlib", false), add(c, "CVE-1", "linux", false))
	yes := true
	seen := func(program, unit string, running bool, names ...string) core.MachineProgram {
		return core.MachineProgram{Name: program, Unit: unit, Running: &running, Package: names[0], Names: names}
	}
	mark := func(m core.Machine, programs ...core.MachineProgram) {
		update(t, s, func(tx core.Tx) error {
			return tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now, OS: "Debian 12", Services: &core.MachineServices{Measured: true, State: core.PortsRead, Ports: []core.ListeningPort{}, Programs: programs}})
		})
	}
	mark(a, seen("sshd", "ssh.service", true, "openssh", "openssh-server"), seen("nginx", "nginx.service", true, "nginx", "nginx-common"))
	mark(b, seen("sshd", "ssh.service", true, "openssh", "openssh-server"), seen("nginx", "", false, "nginx", "nginx-common"))
	update(t, s, func(tx core.Tx) error {
		state := func(a core.Attack) core.AttackState { return core.AttackState{Answer: a} }
		if err := tx.SaveAttackStates(ctx, map[string]core.AttackState{"CVE-1": state(core.AttackCodePublic), "CVE-2": state(core.AttackUsed), "CVE-3": state(core.AttackNoReport)}); err != nil {
			return err
		}
		task := core.Task{ID: core.NewID(), Title: "Install nginx", Kind: core.TaskUpdate, Fix: fix("nginx-common"), Column: core.TaskToDo, StateAt: now, CreatedBy: anna, CreatedAt: now}
		if err := tx.InsertTask(ctx, task, []string{a.ID}); err != nil {
			return err
		}
		task.ID, task.Fix = core.NewID(), fix("openssh")
		return tx.InsertTask(ctx, task, []string{a.ID, b.ID})
	})

	list := func(f core.FindingFilter) []string {
		t.Helper()
		f.States = []core.FindingState{core.FindingOpen}
		out := []string{}
		groups := get(t, s, func(r core.Reader) (core.List[core.FixGroup], error) { return r.FindingsByFix(ctx, f, core.Page{}) }).Items
		for _, g := range groups {
			out = append(out, g.Package+" "+string(g.Attacks)+" "+string(g.Restart.Kind))
		}
		slices.Sort(out)
		if n := get(t, s, func(r core.Reader) (core.FixCounts, error) { return r.CountFixes(ctx, f) }); n.Groups != len(groups) {
			t.Errorf("%d groups in the list, %d are counted", len(groups), n.Groups)
		}
		return out
	}
	all := []string{"linux exploit_public machine", "nginx-common not_looked service", "openssh exploited service", "zlib none_stated not_known"}
	same(t, "all updates", list(core.FindingFilter{}), all)
	of := func(a ...core.Attack) core.FindingFilter { return core.FindingFilter{UpdateAttacks: a} }
	same(t, "used", list(of(core.AttackUsed)), all[2:3])
	same(t, "code public", list(of(core.AttackCodePublic)), all[:1])
	same(t, "two answers", list(of(core.AttackNoReport, core.AttackNotKnown)), []string{all[1], all[3]})
	// Of the machines with the tag nobody has the flaw that is used.
	tagged := of(core.AttackCodePublic)
	tagged.Tags = []string{"web"}
	same(t, "code public on machines with a tag", list(tagged), []string{"openssh exploit_public service"})
	tagged.UpdateAttacks = []core.Attack{core.AttackUsed}
	same(t, "used on machines with a tag", list(tagged), []string{})
	same(t, "with a task", list(core.FindingFilter{UpdateTask: &yes}), all[1:3])
	same(t, "without a task", list(core.FindingFilter{UpdateTask: new(bool)}), []string{all[0], all[3]})
	same(t, "a service", list(core.FindingFilter{UpdateRestart: []core.RestartKind{core.RestartService}}), all[1:3])
	same(t, "the machine, or nobody knows", list(core.FindingFilter{UpdateRestart: []core.RestartKind{core.RestartMachine, core.RestartUnknown}}), []string{all[0], all[3]})
	same(t, "all three", list(core.FindingFilter{UpdateAttacks: []core.Attack{core.AttackNotKnown}, UpdateTask: &yes, UpdateRestart: []core.RestartKind{core.RestartService}}), all[1:2])

	count := func(f core.FindingFilter) int {
		return get(t, s, func(r core.Reader) (core.FindingTotal, error) { return r.TotalFindings(ctx, f, core.MaxTotal) }).N
	}
	// The task about openssh has machine b too, where nothing is open, and not c.
	if in, out := count(core.FindingFilter{InTask: &yes}), count(core.FindingFilter{InTask: new(bool)}); in != 2 || out != 4 {
		t.Errorf("%d findings in a task and %d in none, want 2 and 4", in, out)
	}
	if n := count(core.FindingFilter{UpdateTask: &yes}); n != 4 {
		t.Errorf("%d findings whose update has a task, want 4", n)
	}

	programs := func(keys, machines []string) map[string][]core.RunningProgram {
		return get(t, s, func(r core.Reader) (map[string][]core.RunningProgram, error) {
			return r.ProgramsOf(ctx, keys, machines)
		})
	}
	ssh, web := fix("openssh").Key(), fix("nginx-common").Key()
	same(t, "what runs where the update is needed", programs([]string{ssh, web}, nil), map[string][]core.RunningProgram{
		ssh: {{Name: "sshd", Unit: "ssh.service", Machines: 1}}, web: {{Name: "nginx", Unit: "nginx.service", Machines: 1}}})
	same(t, "what runs on two machines", programs([]string{ssh}, []string{a.ID, b.ID}), map[string][]core.RunningProgram{ssh: {{Name: "sshd", Unit: "ssh.service", Machines: 2}}})

	for _, x := range get(t, s, func(r core.Reader) ([]core.Task, error) { return r.OpenTasks(ctx, "") }) {
		want := map[string]core.Attack{"openssh": core.AttackCodePublic, "nginx-common": core.AttackNoReport}[x.Package]
		if x.Attacks != want {
			t.Errorf("the task about %s says %q, want %q: that of its own machines", x.Package, x.Attacks, want)
		}
	}

	// A machine that nobody has measured is not one where nothing runs.
	if x := get(t, s, func(r core.Reader) (core.MachineServices, error) { return r.ServicesOf(ctx, c.ID) }); x.Measured || x.Ports == nil || x.Programs == nil {
		t.Errorf("%+v", x)
	}
	if x := get(t, s, func(r core.Reader) (core.MachineServices, error) { return r.ServicesOf(ctx, a.ID) }); !x.Measured || len(x.Programs) != 2 {
		t.Errorf("%+v", x)
	}
	update(t, s, func(tx core.Tx) error { return tx.MarkScanned(ctx, a.ID, core.ScanMark{At: now, Error: "no answer"}) })
	if x := get(t, s, func(r core.Reader) (core.MachineServices, error) { return r.ServicesOf(ctx, a.ID) }); len(x.Programs) != 2 {
		t.Errorf("a failed scan has changed what the last good one saw: %+v", x)
	}
	mark(a)
	if got := programs([]string{ssh}, []string{a.ID}); len(got) != 0 {
		t.Errorf("what ran before is still there: %+v", got)
	}
}
