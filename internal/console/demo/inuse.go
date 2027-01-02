package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/applies"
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

// What some flaws of the sample take, in the form of the content (internal/applies). Nobody has
// read these flaws: which of them takes what follows from its number. The judge is the one of
// the scanner, so a page of the sample says what a page about a real machine would.
const (
	sampleHead = `{"kind":"applies","schema_version":"1.0","distro":"debian","release":"13","architectures":["amd64"],"feed":"sample","feed_time":"2026-12-26T00:00:00Z","url":"https://example.com/","licence":"LicenseRef-Sample","conditions":%d,"builds":[{"package":"linux","version":%q,"settings":{"amd64":%q}}]}`
	sampleBy   = `"sources":[{"url":"https://example.com/","says":"a sample"}],"read_by":["reader"],"checked_by":["checker"],"approved_by":null`
	sampleLab  = `"proven":{"how":"lab","where":"a virtual machine","on":"2026-12-26","states":["open: an account gets in","shut: refused"]}`
)

// sampleSettings stands for the settings of the kernel of the sample.
var sampleSettings = strings.Repeat("1", 64)

var sampleConditions = map[string]string{
	"account-here": `{"condition":"account-here","shape":"accounts","fact":{"fact":"accounts"},"open":["some"],"shut":["none"],"asks":"Somebody here is not root","shown":"{value}","true":"An account or a program without root is enough.","false":"Only root is here.","unread":"The accounts could not be read.","word":"only_if","proven":null,` + sampleBy + `}`,
	"bpf-for-accounts": `{"condition":"bpf-for-accounts","shape":"kernel-setting","fact":{"fact":"sysctl","key":"kernel.unprivileged_bpf_disabled"},"open":["0"],"shut":["1","2"],"asks":"Accounts may load BPF programs","shown":"` + "`kernel.unprivileged_bpf_disabled {value}`" +
		`","true":"Every account can load BPF programs.","false":"Only root can load BPF programs.","unread":"The setting could not be read.","word":"protected","keep":"Keep ` + "`kernel.unprivileged_bpf_disabled {value}`" + `.",` + sampleLab + "," + sampleBy + `}`,
	"own-networks-for-accounts": `{"condition":"own-networks-for-accounts","shape":"kernel-setting","fact":{"fact":"sysctl","key":"kernel.unprivileged_userns_clone"},"open":["1"],"shut":["0"],"asks":"Accounts may make a network of their own","shown":"` + "`kernel.unprivileged_userns_clone {value}`" +
		`","true":"Every account can be administrator of a network of its own.","false":"Only root can make one.","unread":"The setting could not be read.","word":"protected","shut_by":"kernel.unprivileged_userns_clone=0",` + sampleLab + "," + sampleBy + `}`,
	"strange-file": `{"condition":"strange-file","shape":"person","asks":"Somebody opens a strange file","true":"Somebody does.","false":"Nobody can know.","unread":"The machine cannot show it.","word":"only_if","proven":null,` + sampleBy + `}`,
}

// sampleLine has the line about a flaw of the kernel, nil for most of them.
func sampleLine(id, version string, u *model.Use) *applies.File {
	if u.State != model.UseNow {
		return nil
	}
	var takes []string
	switch numberOf(id) % 40 {
	case 10, 30:
		takes = []string{"account-here", "bpf-for-accounts"}
	case 5:
		takes = []string{"account-here", "own-networks-for-accounts"}
	case 15:
		takes = []string{"strange-file"}
	default:
		return nil
	}
	lines := []string{fmt.Sprintf(sampleHead, len(takes), version, sampleSettings)}
	for _, name := range takes {
		lines = append(lines, sampleConditions[name])
	}
	all, _ := json.Marshal(takes)
	lines = append(lines, fmt.Sprintf(`{"package":"linux","versions":[%q],"ids":[%q],"all":%s,"read_by":["reader"],"checked_by":["checker"]}`, version, strings.TrimPrefix(id, "CVE-"), all))
	entry := model.Bundle{Kind: model.BundleApplies, Distro: "debian", Release: "13", Feed: "sample", FeedTime: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), URL: "https://example.com/", Licence: "LicenseRef-Sample", Records: len(lines) - 1}
	f, err := applies.Parse(entry, []byte(strings.Join(lines, "\n")+"\n"))
	if err != nil {
		panic(err) // the sample is part of the program, and a test reads it
	}
	return f
}

// answer asks the judge of the scanner whether a flaw applies, and keeps the conditions.
func (m *machine) answer(r model.Finding) *model.Applies {
	facts := &model.Facts{Pkg: map[string]model.PkgFact{}, KernelParts: &model.KernelPartsFact{Proven: true, Settings: sampleSettings},
		Readings: map[string]model.Reading{"accounts": model.ReadValue(model.ReadSome, "3 accounts"), "sysctl:kernel.unprivileged_bpf_disabled": model.ReadValue("2", ""), "sysctl:kernel.unprivileged_userns_clone": model.ReadValue("1", "")}}
	var file *applies.File
	if row := r.MatchedRow; row != nil && kernels.IsSource(row.Ecosystem, row.Package) {
		file = sampleLine(r.ID, r.InstalledVersion, r.InUse)
		r.Affected = []model.AffectedPackage{{Ecosystem: row.Ecosystem, Source: "linux", Package: r.Package, InstalledVersion: r.InstalledVersion}}
		facts.Pkg[r.Package] = model.PkgFact{Version: r.InstalledVersion, Arch: "amd64", Source: "linux"}
		facts.Kernel = &model.KernelFact{Release: strings.TrimPrefix(r.Package, "linux-image-"), Package: r.Package, PackageVersion: r.InstalledVersion}
	}
	list := []model.Finding{r}
	judge := applies.New(file, facts, nil)
	judge.Open(applies.Opened{Door: sampleNetwork.Door, Seen: sampleNetwork.Text, Reviewed: sampleNetwork.Reviewed})
	for _, c := range judge.Mark(list) {
		if m.conditions == nil {
			m.conditions = map[string]model.ConditionRead{}
		}
		m.conditions[c.ID] = c
	}
	return list[0].Applies
}

// conditionsOf are those that the open findings of a machine take.
func (w *World) conditionsOf(m *machine) (out []model.ConditionRead) {
	flaws := map[string]int{}
	for _, f := range w.findings {
		if f.machine == m && f.Applies != nil && f.State == core.FindingOpen {
			for _, names := range f.Applies.Takes {
				for _, name := range names {
					flaws[name]++
				}
			}
		}
	}
	for id, c := range m.conditions {
		if c.Flaws = flaws[id]; c.Flaws > 0 {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b model.ConditionRead) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// The real tests of the sample. Their words are those of content/tests.
var (
	sampleNetwork = model.Tried{Test: "kernel-user-network", Version: 1, Title: "Does the kernel let an ordinary account be administrator of a network of its own?", Door: "own-networks-for-accounts", Class: model.ClassAsks, Result: model.TryOpen,
		Text: "The kernel gave the account of the scan a network of its own, in which it is administrator.", ShutBy: "kernel.unprivileged_userns_clone=0", As: "the account of the scan (no rights of root)", From: "the machine itself", To: "the kernel of this machine",
		Exchange: []model.Exchange{{Step: "kernel-ask", Sent: "unshare(CLONE_NEWUSER|CLONE_NEWNET)", Outcome: "answer"}}, Repeat: "unshare -Urn true && echo open", Reviewed: true}
	sampleHTTP2 = model.Tried{Test: "web-http2", Version: 1, Title: "Does the web server offer HTTP/2?", Door: "http2-offered", Class: model.ClassAsks, Result: model.TryShut,
		Text: "The server did not agree to HTTP/2 when the scanner offered it. Another name or port of it can have it.", ShutBy: "no http2 in the listen lines", As: "nobody (without a login)", From: "the scanner", To: "port 443",
		Exchange: []model.Exchange{{Step: "tls-hello", Sent: "h2, http/1.1", Outcome: "answer"}}}
	sampleRing = model.Tried{Test: "kernel-io-uring", Version: 1, Title: "Does the kernel let an ordinary account use io_uring?", Door: "io-uring-for-accounts", Class: model.ClassAsks, Result: model.TryNotChecked,
		Reason: "the machine has neither perl nor python", Exchange: []model.Exchange{}}
)

// triedOn are the real tests that the last scan of a machine has made.
func (w *World) triedOn(m *machine) (out []model.Tried) {
	if m.LastGoodScanAt.IsZero() {
		return nil
	}
	network, web, ring := sampleNetwork, sampleHTTP2, sampleRing
	for _, f := range w.findings {
		if f.machine != m || f.State != core.FindingOpen {
			continue
		}
		switch {
		case f.Applies != nil && slices.ContainsFunc(f.Applies.Takes, func(names []string) bool { return slices.Contains(names, network.Door) }):
			network.Flaws = append(network.Flaws, f.DetectionID)
		case f.Fix.Package == "nginx":
			web.Flaws = append(web.Flaws, f.DetectionID)
		case strings.HasPrefix(f.Fix.Package, "linux") && numberOf(f.DetectionID)%40 == 15:
			ring.Flaws = append(ring.Flaws, f.DetectionID)
		}
	}
	for _, t := range []model.Tried{network, web, ring} {
		if len(t.Flaws) > 0 {
			slices.Sort(t.Flaws)
			t.Flaws = slices.Compact(t.Flaws)
			out = append(out, t)
		}
	}
	return out
}

// seesLittle reports whether the account on a machine may not look into the programs of others.
// On a real machine no account but root may. In the sample two machines show what that looks like.
func seesLittle(m *machine) bool { return strings.HasPrefix(m.Name, "media-") }

// hideFromAccount leaves what an ordinary account is told: the names of the programs, the ports,
// and not which program has which port.
func hideFromAccount(inv *model.Inventory) {
	start := inv.Programs[0].Since
	inv.Programs = append(inv.Programs, model.RunningProgram{Name: "cron", Account: "root", Processes: 1, Since: start, Unit: "cron.service"}, model.RunningProgram{Name: "systemd", Account: "root", Processes: 1, Since: start},
		model.RunningProgram{Name: "media-indexer", Account: "media", Processes: 1, Since: start, Unit: "media-indexer.service"})
	for i := range inv.Programs {
		p := &inv.Programs[i]
		inv.Ports, p.Ports = append(inv.Ports, p.Ports...), nil
		p.PortsHidden, p.ByName = true, p.Package != "" && p.Name != "sshd"
	}
	for i := range inv.Packages { // which libraries a program uses, its owner and root see
		if strings.HasPrefix(inv.Packages[i].Name, "lib") {
			inv.Packages[i].InUse = ""
		}
	}
	inv.Ports = append(inv.Ports, model.OpenPort{Proto: "tcp", Address: "0.0.0.0", Port: 8096})
	n := itoa(len(inv.Programs))
	inv.Complete, inv.NotKnown = false, []string{"this account may not look into " + n + " of " + n + " programs that run, so it is not known what they use"}
}

// contentsOf is what a machine of the sample has. A web address has nothing.
func (w *World) contentsOf(m *machine) core.MachineContents {
	if m.LastGoodScanAt.IsZero() || len(m.packages) == 0 {
		return core.MachineContents{}
	}
	inv := &model.Inventory{Complete: true, Programs: []model.RunningProgram{}, Packages: []model.InventoryPackage{}}
	old := func(name string) bool {
		return slices.ContainsFunc(m.OldPrograms, func(p core.OldProgram) bool { return p.Name == name && !p.Removed })
	}
	start := m.LastGoodScanAt.Add(-9*24*time.Hour - 13*time.Minute).Truncate(time.Minute)
	maker := ""
	if strings.HasPrefix(m.platform, "rhel") {
		maker = "Red Hat, Inc."
	}
	c := core.MachineContents{Measured: true, At: m.LastGoodScanAt, Inventory: inv, Conditions: w.conditionsOf(m), Tried: w.triedOn(m)}
	for name, p := range m.packages {
		x := model.InventoryPackage{Name: name, Version: p[0], Arch: "amd64", Maker: maker}
		if p[1] != name {
			x.Source = p[1]
		}
		if run, ok := samplePrograms[name]; ok {
			x.InUse = model.HowRuns
			inv.Programs = append(inv.Programs, model.RunningProgram{Name: run.name, Package: name, Version: p[0], Account: run.account, Processes: 1 + numberOf(name)%4, Since: start, Unit: run.unit, Ports: run.ports, Old: old(run.name), OldFile: old(run.name)})
			x.Old = old(run.name)
			c.Users = append(c.Users, core.PackageUsers{Package: p[1], How: model.HowRuns, Part: run.name, Programs: []string{run.name}, Reach: model.ReachOf(run.ports), Restart: model.StartPrograms})
		} else if strings.HasPrefix(name, "lib") {
			x.InUse = model.HowRuns
		}
		if name != "linux-image-amd64" && strings.HasPrefix(name, "linux-image-") || name == "kernel-core" { // the one without a number only names the newest
			inv.Kernel = &model.KernelPartsFact{Release: strings.TrimPrefix(name, "linux-image-"), Loaded: slices.Sorted(slices.Values(sampleParts[:len(sampleParts)/2])), BuiltIn: 190, OnDisk: 4213, Tree: "6.1", Proven: true}
			x.InUse = model.HowLoaded
			u := core.PackageUsers{Package: p[1], Restart: model.StartMachine}
			for _, x := range c.Conditions {
				if x.ShutBy != "" && x.State == model.ConditionThere {
					u.ShutBy = append(u.ShutBy, model.ShutBy{Do: x.ShutBy, Condition: x.ID, Flaws: x.Flaws})
				}
			}
			c.Users = append(c.Users, u)
		}
		inv.Packages = append(inv.Packages, x)
	}
	if seesLittle(m) {
		hideFromAccount(inv)
	}
	slices.SortFunc(inv.Packages, func(a, b model.InventoryPackage) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(inv.Programs, func(a, b model.RunningProgram) int { return cmp.Compare(a.Name, b.Name) })
	return c
}

// hiddenPorts is how many open ports of a machine have a program that its account may not see.
func (w *World) hiddenPorts(m *machine) int {
	c := w.contentsOf(m)
	if c.Inventory == nil {
		return 0
	}
	return len(c.Inventory.Ports)
}

// ContentsOfMachine is the same for the services that read the store.
func (t *deskTx) ContentsOfMachine(ctx context.Context, id string) (*core.MachineContents, error) {
	w, done := t.open(ctx)
	defer done()
	m := w.machineAt[id]
	if m == nil {
		return nil, gone("machine")
	}
	c := w.contentsOf(m)
	if !c.Measured {
		return nil, nil
	}
	return &c, nil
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
		out.Applies.Add(x.Applies.AnswerOf(), 1)
		if x.KEV {
			out.Attacked.Add(x.InUse)
			out.AttackedApplies.Add(x.Applies.AnswerOf(), 1)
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
	return w.contentsOf(m).For(p), nil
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
	n, err := core.WriteContents(out, w.contentsOf(m).For(p).Inventory, list)
	if err == nil {
		w.record(p, core.ActionContentsExport, "machine", m.ID, m.Name, map[string]string{"list": string(list)})
	}
	return n, err
}
