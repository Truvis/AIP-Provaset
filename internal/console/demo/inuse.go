package demo

import (
	"cmp"
	"context"
	"hash/fnv"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/kernels"
	"provaset/internal/model"
)

// What the machines of the sample run. Nobody measured it: it follows from the packages that
// each one has, and from the name of a flaw for the parts of the kernel.

// sampleProgram is what a package of the sample runs.
type sampleProgram struct {
	name, account, unit string
	ports               []model.OpenPort
}

func every(port int) []model.OpenPort {
	return []model.OpenPort{{Proto: "tcp", Address: "0.0.0.0", Port: port}, {Proto: "tcp", Address: "::", Port: port}}
}

func local(port int) []model.OpenPort {
	return []model.OpenPort{{Proto: "tcp", Address: "127.0.0.1", Port: port}}
}

var samplePrograms = map[string]sampleProgram{
	"openssh-server": {"sshd", "root", "ssh.service", every(22)},
	"nginx":          {"nginx", "www-data", "nginx.service", every(443)},
	"apache2":        {"apache2", "www-data", "apache2.service", every(443)},
	"httpd":          {"httpd", "apache", "httpd.service", every(443)},
	"postgresql-15":  {"postgres", "postgres", "postgresql@15-main.service", local(5432)},
	"redis-server":   {"redis-server", "redis", "redis-server.service", local(6379)},
	"exim4":          {"exim4", "Debian-exim", "exim4.service", local(25)},
	"cups-browsed":   {"cups-browsed", "root", "cups-browsed.service", nil},
}

// sampleParts are parts of the kernel. The first half of them is loaded.
var sampleParts = []string{"ext4", "nf_tables", "nf_conntrack", "overlay", "bridge", "vsock", "amdgpu", "btusb", "ntfs3", "ath11k", "sctp", "cifs"}

func numberOf(s string) int {
	h := fnv.New32a()
	h.Write([]byte(s))
	return int(h.Sum32() % 1000)
}

// sampleUse is what a machine does with the thing that a flaw is in.
func sampleUse(r model.Finding) *model.Use {
	source := r.Package
	if r.MatchedRow != nil {
		source = r.MatchedRow.Package
	}
	if strings.HasPrefix(source, "linux") || r.MatchedRow != nil && kernels.IsSource(r.MatchedRow.Ecosystem, source) {
		n := numberOf(r.ID)
		part := sampleParts[n%len(sampleParts)]
		switch {
		case n%50 == 0:
			return &model.Use{State: model.UseNotKnown, How: model.HowNoData}
		case n%5 == 0:
			return &model.Use{State: model.UseNow, How: model.HowBuiltIn}
		case n%7 == 0:
			return &model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: part}
		case n%11 == 0:
			return &model.Use{State: model.UseCanStart, How: model.HowLoadable, Part: part}
		case n%len(sampleParts) < len(sampleParts)/2:
			return &model.Use{State: model.UseNow, How: model.HowLoaded, Part: part}
		}
		return &model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: part}
	}
	switch r.Verdict {
	case model.VerdictExposed:
		if p, ok := samplePrograms[r.Package]; ok {
			return &model.Use{State: model.UseNow, How: model.HowRuns, Part: p.name}
		}
		return &model.Use{State: model.UseNow, How: model.HowRuns, Part: "sshd"}
	case model.VerdictAffectedNotExposed:
		return &model.Use{State: model.UseOnDisk, How: model.HowNotRunning}
	}
	return &model.Use{State: model.UseNotKnown, How: model.HowNotTold}
}

// sampleConditions are some of those that flaws of the sample take, with what the machines say.
var sampleConditions = []model.ConditionRead{
	{ID: "account-here", Shape: "accounts", Asks: "Somebody here is not root", Read: "3 accounts", State: model.ConditionThere, Means: "An account or a program without root is enough."},
	{ID: "bpf-for-accounts", Shape: "kernel-setting", Asks: "Accounts may load BPF programs", Read: "`kernel.unprivileged_bpf_disabled 2`", State: model.ConditionNotThere, Means: "Only root can load BPF programs.", Proven: true, Keep: "Keep `kernel.unprivileged_bpf_disabled 2`."},
	{ID: "own-networks-for-accounts", Shape: "kernel-setting", Asks: "Accounts may make a network of their own", Read: "`kernel.unprivileged_userns_clone 1`", State: model.ConditionThere, Means: "Every account can be administrator of a network of its own.", ShutBy: "kernel.unprivileged_userns_clone=0"},
	{ID: "part-built", Shape: "kernel-part", Asks: "This kernel has the part", Read: "it is not in this build of the kernel", State: model.ConditionNotThere, Means: "The part is not in this kernel.", Proven: true},
	{ID: "not-read-yet", Shape: model.ShapeNotSorted, Asks: "What else this flaw takes", Read: "Nobody has read this flaw yet", State: model.ConditionNotRead},
	{ID: "strange-file", Shape: model.ShapePerson, Asks: "Somebody opens a strange file with it", Read: "The machine cannot show it", State: model.ConditionPerson},
	{ID: "service-runs", Shape: "service-used", Asks: "The server with the flaw runs", Read: "It runs", State: model.ConditionThere, ShutBy: "stop the server"},
}

// sampleApplies is whether a flaw of the sample applies, by what the machine does with it.
func sampleApplies(r model.Finding, u *model.Use) *model.Applies {
	a := func(answer model.Answer, why string, takes ...string) *model.Applies {
		out := &model.Applies{Answer: answer, Why: why}
		for _, id := range takes {
			out.Takes = append(out.Takes, []string{id})
		}
		return out
	}
	switch n := numberOf(r.ID); {
	case u.State == model.UseNotBuilt:
		return a(model.AnswerNotInUse, "Not built into this kernel", "part-built")
	case r.Verdict == model.VerdictAffectedNotExposed && n%2 == 0:
		return a(model.AnswerOnlyIf, "somebody opens a strange file with it", "strange-file")
	case u.How == model.HowBuiltIn && n%2 == 0:
		return a(model.AnswerProtected, "unprivileged_bpf_disabled 2", "account-here", "bpf-for-accounts")
	case u.How == model.HowBuiltIn, u.How == model.HowLoadable:
		return a(model.AnswerYes, "unprivileged_userns_clone 1", "account-here", "own-networks-for-accounts")
	case u.State == model.UseNow && r.Verdict == model.VerdictExposed && n%3 != 0:
		return a(model.AnswerYes, "The server with the flaw runs", "service-runs")
	}
	return a(model.AnswerNotChecked, "Nobody has read this flaw yet", "not-read-yet")
}

// conditionsOf are those that the open findings of a machine take.
func (w *World) conditionsOf(m *machine) (out []model.ConditionRead) {
	flaws := map[string]int{}
	for _, f := range w.findings {
		if f.machine == m && f.Applies != nil && f.State == core.FindingOpen {
			for _, names := range f.Applies.Takes {
				flaws[names[0]]++
			}
		}
	}
	for _, c := range sampleConditions {
		if c.Flaws = flaws[c.ID]; c.Flaws > 0 {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b model.ConditionRead) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// contentsOf is what a machine of the sample has. A web address has nothing.
func (w *World) contentsOf(m *machine) core.MachineContents {
	if m.LastGoodScanAt.IsZero() || len(m.packages) == 0 {
		return core.MachineContents{}
	}
	inv := &model.Inventory{Complete: true, Programs: []model.RunningProgram{}, Packages: []model.InventoryPackage{}}
	start := m.LastGoodScanAt.Add(-9*24*time.Hour - 13*time.Minute).Truncate(time.Minute)
	maker := ""
	if strings.HasPrefix(m.platform, "rhel") {
		maker = "Red Hat, Inc."
	}
	c := core.MachineContents{Measured: true, At: m.LastGoodScanAt, Inventory: inv, Conditions: w.conditionsOf(m)}
	for name, p := range m.packages {
		x := model.InventoryPackage{Name: name, Version: p[0], Arch: "amd64", Maker: maker}
		if p[1] != name {
			x.Source = p[1]
		}
		if run, ok := samplePrograms[name]; ok {
			x.InUse = model.HowRuns
			inv.Programs = append(inv.Programs, model.RunningProgram{Name: run.name, Package: name, Version: p[0], Account: run.account, Processes: 1 + numberOf(name)%4, Since: start, Unit: run.unit, Ports: run.ports})
			c.Users = append(c.Users, core.PackageUsers{Package: p[1], How: model.HowRuns, Part: run.name, Programs: []string{run.name}, Reach: model.ReachOf(run.ports), Restart: model.StartPrograms})
		} else if strings.HasPrefix(name, "lib") {
			x.InUse = model.HowRuns
		}
		if strings.HasPrefix(name, "linux-image-") || name == "kernel-core" {
			inv.Kernel = &model.KernelPartsFact{Release: strings.TrimPrefix(name, "linux-image-"), Loaded: slices.Sorted(slices.Values(sampleParts[:len(sampleParts)/2])), BuiltIn: 190, OnDisk: 4213, Tree: "6.1", Proven: true}
			x.InUse = model.HowLoaded
			c.Users = append(c.Users, core.PackageUsers{Package: p[1], Restart: model.StartMachine})
		}
		inv.Packages = append(inv.Packages, x)
	}
	slices.SortFunc(inv.Packages, func(a, b model.InventoryPackage) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(inv.Programs, func(a, b model.RunningProgram) int { return cmp.Compare(a.Name, b.Name) })
	return c
}

type inUse struct {
	core.UnimplementedInUse
	services
}

func (s inUse) ToFix(ctx context.Context, p core.Principal, f core.FindingFilter, pg core.Page) (core.List[core.FixGroup], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.FixGroup]{}, err
	}
	list, _, err := w.toFix(f)
	if err != nil {
		return core.List[core.FixGroup]{}, err
	}
	out, err := page("to_fix", list, pg)
	if err == nil && len(f.Machines) == 1 {
		if m := w.machineAt[f.Machines[0]]; m != nil {
			for _, u := range w.contentsOf(m).Users {
				for i := range out.Items {
					if out.Items[i].Package == u.Package {
						out.Items[i].InUse.Programs, out.Items[i].InUse.Reach, out.Items[i].InUse.Restart = u.Programs, u.Reach, u.Restart
					}
				}
			}
		}
	}
	return out, err
}

// toFix are the groups in their order, and the findings in them.
func (w *World) toFix(f core.FindingFilter) ([]core.FixGroup, []core.Finding, error) {
	f = core.ToDoFilter(f)
	list, err := w.fixes(f)
	if err != nil {
		return nil, nil, err
	}
	found, err := w.some(f, "", core.Ascending)
	if err != nil {
		return nil, nil, err
	}
	of := map[string][]core.Finding{}
	for _, x := range found {
		of[x.Fix.Key()] = append(of[x.Fix.Key()], x)
	}
	for i := range list {
		list[i].InUse = core.UseOfFindings(of[list[i].Key])
	}
	core.SortToDo(list)
	return list, found, nil
}

func (s inUse) CountToFix(ctx context.Context, p core.Principal, f core.FindingFilter) (core.ToFixCounts, error) {
	w, done := s.open(ctx)
	defer done()
	var out core.ToFixCounts
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	list, found, err := w.toFix(f)
	if err != nil {
		return out, err
	}
	for _, g := range list {
		out.Things++
		out.Now += btoi(g.InUse.Now)
		out.NoUpdate += btoi(g.Kind == core.FixNone)
	}
	for _, x := range found {
		out.Findings.Add(x.InUse)
		out.Applies.Add(x.Applies)
		if x.KEV {
			out.Attacked.Add(x.InUse)
			out.AttackedApplies.Add(x.Applies)
		}
	}
	if len(f.Verdicts) == 0 {
		f.Verdicts = []model.Verdict{model.VerdictVersionUnknown}
		if len(f.States) == 0 {
			f.States = []core.FindingState{core.FindingOpen}
		}
		n, err := w.total(f)
		out.Undecided = n.N
		return out, err
	}
	return out, nil
}

func (s inUse) machine(ctx context.Context, p core.Principal, id string) (*World, *machine, func(), error) {
	w, done := s.open(ctx)
	if err := p.Require(core.RoleViewer); err != nil {
		return w, nil, done, err
	}
	m := w.machineAt[id]
	if m == nil {
		return w, nil, done, core.NotFoundf("There is no such machine, or no longer.")
	}
	return w, m, done, nil
}

func (s inUse) Contents(ctx context.Context, p core.Principal, id string) (core.MachineContents, error) {
	w, m, done, err := s.machine(ctx, p, id)
	defer done()
	if err != nil {
		return core.MachineContents{}, err
	}
	return w.contentsOf(m), nil
}

func (s inUse) Changes(ctx context.Context, p core.Principal, id string, pg core.Page) (core.List[core.ContentsChanges], error) {
	w, m, done, err := s.machine(ctx, p, id)
	defer done()
	if err != nil {
		return core.List[core.ContentsChanges]{}, err
	}
	list := []core.ContentsChanges{}
	now := w.contentsOf(m)
	if now.Measured && len(now.Inventory.Packages) > 1 {
		// Two weeks ago the first package had another version, and a program came later.
		before := now
		inv := *now.Inventory
		inv.Packages = slices.Clone(inv.Packages)
		inv.Packages[0].Version += "~old"
		if len(inv.Programs) > 1 {
			inv.Programs = inv.Programs[1:]
		}
		before.At, before.Inventory = now.At.AddDate(0, 0, -14), &inv
		if c := core.CompareContents(&before, &now); c != nil {
			list = append(list, *c)
		}
	}
	return page("changes", list, pg)
}

func (s inUse) ExportContents(ctx context.Context, p core.Principal, id string, list core.ContentsKind, out io.Writer) (int, error) {
	w, m, done, err := s.machine(ctx, p, id)
	defer done()
	if err != nil {
		return 0, err
	}
	n, err := core.WriteContents(out, w.contentsOf(m).Inventory, list)
	if err == nil {
		w.record(p, core.ActionContentsExport, "machine", m.ID, m.Name, map[string]string{"list": string(list)})
	}
	return n, err
}
