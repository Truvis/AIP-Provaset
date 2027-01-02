package core

import (
	"cmp"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// What a machine runs and what is installed there, what changed since the scan before, and
// the list of things to fix (docs/SPEC.md sections 5.4 and 5.5). The rules are those of the
// scanner, so a page, the API and a report of the scanner say the same about one machine.
//
// "Not in use" is an order and a word. It closes no finding, and no number of findings gets
// smaller by it.

// FixUse is what a thing to fix says about use. Findings.ToFix fills it.
type FixUse struct {
	// Now is true when something in it counts now: a flaw in something that is in use, in
	// something that every account can start, one of which nobody knows, or an attacked one on
	// the disk.
	Now bool `json:"now"`
	// Severity is the highest one among the flaws that count now, and among all of them when
	// none does. Highest is the highest one of all.
	Severity model.Level `json:"severity"`
	Highest  model.Level `json:"highest"`
	// Flaws counts the different flaws. A flaw on several machines counts in its most urgent
	// state, so the sum is the number of flaws and not of findings.
	Flaws model.UseCounts `json:"flaws"`
	// Machines is on how many machines something of it counts now.
	Machines int `json:"machines"`
	// Attacked is how many of the flaws are used in attacks, AttackedUse their states and
	// AttackedIDs their names, at most model.MaxNamedFlaws, those that count first.
	Attacked    int             `json:"attacked"`
	AttackedUse model.UseCounts `json:"attacked_use"`
	AttackedIDs []string        `json:"attacked_ids,omitempty"`
	// Since is when the first of its open findings was found.
	Since time.Time `json:"since,omitzero"`
	// How and Part say how the machine uses it, or why nobody knows, as model.Use.Words writes
	// it. Places are where something lies that no package brought: each has to be updated.
	// Programs use it now, and Reach is from where the widest of them can be reached. Restart
	// is what has to start again after the update. They are set for one machine only.
	How      model.UseHow     `json:"how,omitempty"`
	Part     string           `json:"part,omitempty"`
	Places   []string         `json:"places,omitempty"`
	Programs []string         `json:"programs,omitempty"`
	Reach    model.Reach      `json:"reach,omitempty"`
	Restart  model.ToFixStart `json:"restart,omitempty"`
}

// ToFixCounts are the numbers above the list.
type ToFixCounts struct {
	// Things is how many there are to fix, Now how many of them have something that counts
	// now, and NoUpdate how many of them have no update yet.
	Things   int `json:"things"`
	Now      int `json:"now"`
	NoUpdate int `json:"no_update"`
	// Findings are the open findings behind them by state, and Attacked those of them that
	// are used in attacks.
	Findings model.UseCounts `json:"findings"`
	Attacked model.UseCounts `json:"attacked"`
	// Undecided is how many open findings are in no thing to fix, because nobody can say
	// whether the machine has the flaw. There is nothing to install for them.
	Undecided int `json:"undecided"`
}

// MachineContents is what the last good scan saw of a machine.
type MachineContents struct {
	// Measured is false for a machine that no scan has read since the console keeps this, and
	// for a web address. The rest is then empty and says nothing.
	Measured bool      `json:"measured"`
	At       time.Time `json:"at,omitzero"`
	ScanID   string    `json:"scan_id,omitempty"`
	// Inventory is the list of the report: programs, ports, kernel and packages.
	Inventory *model.Inventory `json:"inventory,omitempty"`
	// Users are the programs behind each source package with findings.
	Users []PackageUsers `json:"users,omitempty"`
}

// PackageUsers says how what is built from a source package is used, and by which programs.
type PackageUsers struct {
	Package  string           `json:"package"`
	How      model.UseHow     `json:"how,omitempty"`
	Part     string           `json:"part,omitempty"`
	Places   []string         `json:"places,omitempty"`
	Programs []string         `json:"programs,omitempty"`
	Reach    model.Reach      `json:"reach,omitempty"`
	Restart  model.ToFixStart `json:"restart,omitempty"`
}

// ContentsOf takes them from the entry of a machine in the report of a scan.
func ContentsOf(tr *model.TargetReport, scanID string, at time.Time) *MachineContents {
	if tr == nil || tr.Inventory == nil {
		return nil
	}
	c := &MachineContents{Measured: true, At: at, ScanID: scanID, Inventory: tr.Inventory}
	for _, t := range tr.ToFix {
		u := PackageUsers{t.Package, t.How, t.Part, t.Places, t.Programs, t.Reach, t.Restart}
		if t.Package != "" && (u.How != "" || len(u.Places) > 0 || len(u.Programs) > 0 || u.Reach != "" || u.Restart != "") && !slices.ContainsFunc(c.Users, func(o PackageUsers) bool { return o.Package == u.Package }) {
			c.Users = append(c.Users, u)
		}
	}
	return c
}

// For leaves out what a person may not see. The place of a file can name a project or a customer:
// it is for operators and admins, as in the logs.
func (c MachineContents) For(p Principal) MachineContents {
	if p.Roles.Has(RoleOperator) || c.Inventory == nil {
		return c
	}
	inv := *c.Inventory
	inv.Programs = slices.Clone(inv.Programs)
	for i := range inv.Programs {
		inv.Programs[i].Place = ""
	}
	c.Inventory, c.Users = &inv, slices.Clone(c.Users)
	for i := range c.Users {
		c.Users[i].Places = nil
	}
	return c
}

// ContentsKind is a kind of thing that a machine can have.
type ContentsKind string

const (
	ContentsKernel  ContentsKind = "kernel"
	ContentsPackage ContentsKind = "package"
	ContentsProgram ContentsKind = "program"
	ContentsPort    ContentsKind = "port"
	// ContentsPart is a loaded part of the kernel.
	ContentsPart ContentsKind = "kernel_part"
)

// ContentsKinds returns every kind in the order of a page.
func ContentsKinds() []ContentsKind {
	return []ContentsKind{ContentsKernel, ContentsPort, ContentsProgram, ContentsPackage, ContentsPart}
}

// ContentsStep says what became of a thing.
type ContentsStep string

const (
	ContentsCame    ContentsStep = "added"
	ContentsWent    ContentsStep = "removed"
	ContentsVersion ContentsStep = "changed"
	// ContentsWaits is a program that runs since before an update: To is installed, and From
	// runs. ContentsAgain is one that did, and that has been started again since.
	ContentsWaits ContentsStep = "waits_for_restart"
	ContentsAgain ContentsStep = "restarted"
)

// ContentsSteps returns every step.
func ContentsSteps() []ContentsStep {
	return []ContentsStep{ContentsCame, ContentsWent, ContentsVersion, ContentsWaits, ContentsAgain}
}

// ContentsChange is one thing that a scan saw otherwise than the one before.
type ContentsChange struct {
	Kind ContentsKind `json:"kind"`
	Step ContentsStep `json:"step"`
	Name string       `json:"name"`
	// From and To are the versions. A port has the program there, and a program has the
	// account in Account.
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Account string `json:"account,omitempty"`
}

// ContentsChanges are the changes that one scan saw.
type ContentsChanges struct {
	At     time.Time `json:"at"`
	ScanID string    `json:"scan_id,omitempty"`
	// Before is when the scan before it looked.
	Before time.Time `json:"before"`
	// N is how many there are, and Changes the first of them, at most MaxContentsChanges.
	N       int              `json:"n"`
	Changes []ContentsChange `json:"changes"`
}

// Limits of what is kept about the changes of one machine.
const (
	MaxContentsChanges = 500 // in one scan
	MaxContentsScans   = 50  // scans that saw a change
)

// CompareContents says what changed between two scans. What one of them could not see is no
// change: the programs of two scans are compared only when both saw equally much of them.
func CompareContents(before, now *MachineContents) *ContentsChanges {
	if before == nil || now == nil || before.Inventory == nil || now.Inventory == nil {
		return nil
	}
	a, b := before.Inventory, now.Inventory
	out := &ContentsChanges{At: now.At, ScanID: now.ScanID, Before: before.At, Changes: []ContentsChange{}}
	add := func(c ContentsChange) { out.Changes = append(out.Changes, c) }

	if a.Kernel != nil && b.Kernel != nil {
		if a.Kernel.Release != b.Kernel.Release {
			add(ContentsChange{Kind: ContentsKernel, Step: ContentsVersion, Name: "kernel", From: a.Kernel.Release, To: b.Kernel.Release})
		} else if len(a.Kernel.Loaded) > 0 && len(b.Kernel.Loaded) > 0 {
			compareSets(a.Kernel.Loaded, b.Kernel.Loaded, true, true, func(name string, step ContentsStep) { add(ContentsChange{Kind: ContentsPart, Step: step, Name: name}) })
		}
	}

	if len(a.Packages) > 0 && len(b.Packages) > 0 {
		was := map[string]string{}
		for _, p := range a.Packages {
			was[p.Name] = p.Version
		}
		for _, p := range b.Packages {
			switch old, known := was[p.Name]; {
			case !known:
				add(ContentsChange{Kind: ContentsPackage, Step: ContentsCame, Name: p.Name, To: p.Version})
			case old != p.Version:
				add(ContentsChange{Kind: ContentsPackage, Step: ContentsVersion, Name: p.Name, From: old, To: p.Version})
			}
			delete(was, p.Name)
		}
		for name, version := range was {
			add(ContentsChange{Kind: ContentsPackage, Step: ContentsWent, Name: name, From: version})
		}
	}

	// A program that waits to be started is not one that runs. Where systemd starts the
	// services, what has no service is a person at work, or something that ends in a moment: it
	// is left out, unless no package has brought it. Elsewhere the session of a login is left
	// out, which every scan over SSH has.
	type program struct{ name, account string }
	units := slices.ContainsFunc(slices.Concat(a.Programs, b.Programs), func(p model.RunningProgram) bool { return p.Unit != "" })
	runs := func(i *model.Inventory) map[program]model.RunningProgram {
		m := map[program]model.RunningProgram{}
		for _, p := range i.Programs {
			if p.Processes > 0 && (p.Unit != "" || p.NoPackage || !units && p.Name != "sshd-session") {
				if was, twice := m[program{p.Name, p.Account}]; twice { // one of two that are called the same
					p.Old, p.OldFile = p.Old || was.Old, p.OldFile || was.OldFile
				}
				m[program{p.Name, p.Account}] = p
			}
		}
		return m
	}
	old, new := runs(a), runs(b)
	alike := a.Complete && b.Complete || !a.Complete && !b.Complete && len(a.Programs) > 0 && len(b.Programs) > 0
	for p, now := range new {
		change := ContentsChange{Kind: ContentsProgram, Name: p.name, To: now.Version, Account: p.account}
		was, known := old[p]
		switch {
		case !known:
			if change.Step = ContentsCame; !alike {
				continue
			}
		case now.Old && !now.Gone && (!was.Old || now.OldFile && !was.OldFile): // what is installed is not what runs
			if change.Step = ContentsWaits; now.OldFile {
				change.From = was.Version
			}
		case was.Old && !now.Old:
			change.Step = ContentsAgain
		case !now.OldFile && was.Version != now.Version && was.Version != "" && now.Version != "":
			change.Step, change.From = ContentsVersion, was.Version
		default:
			continue
		}
		add(change)
	}
	for p, was := range old {
		if _, known := new[p]; !known && alike {
			add(ContentsChange{Kind: ContentsProgram, Step: ContentsWent, Name: p.name, From: was.Version, Account: p.account})
		}
	}

	was, is := portsOf(a), portsOf(b)
	if !a.PortsRead() || !b.PortsRead() {
		was, is = nil, nil
	}
	for name, who := range is {
		if _, known := was[name]; !known {
			add(ContentsChange{Kind: ContentsPort, Step: ContentsCame, Name: name, To: who})
		}
	}
	for name, who := range was {
		if _, known := is[name]; !known {
			add(ContentsChange{Kind: ContentsPort, Step: ContentsWent, Name: name, From: who})
		}
	}

	if out.N = len(out.Changes); out.N == 0 {
		return nil
	}
	kinds := ContentsKinds()
	slices.SortFunc(out.Changes, func(x, y ContentsChange) int {
		return cmp.Or(cmp.Compare(slices.Index(kinds, x.Kind), slices.Index(kinds, y.Kind)), strings.Compare(x.Name, y.Name), strings.Compare(string(x.Step), string(y.Step)), strings.Compare(x.Account, y.Account))
	})
	out.Changes = out.Changes[:min(out.N, MaxContentsChanges)]
	return out
}

func compareSets(before, now []string, came, went bool, say func(string, ContentsStep)) {
	old := map[string]bool{}
	for _, x := range before {
		old[x] = true
	}
	for _, x := range now {
		if !old[x] && came {
			say(x, ContentsCame)
		}
		delete(old, x)
	}
	for x := range old {
		if went {
			say(x, ContentsWent)
		}
	}
}

// portsOf are the open ports, "tcp/443 on 10.0.0.1", and who listens there.
func portsOf(i *model.Inventory) map[string]string {
	out := map[string]string{}
	add := func(who string, ports []model.OpenPort) {
		for _, p := range ports {
			out[p.String()] = cmp.Or(out[p.String()], who)
		}
	}
	for _, p := range i.Programs {
		add(p.Name, p.Ports)
	}
	add("", i.Ports)
	return out
}

// InUse shows what machines run and what to fix first. Everything needs viewer.
//
//console:service
type InUse interface {
	// ToFix lists the things to fix, one for each update, setting, or package without an
	// update, for one machine or for all, what somebody should do first at the top. The filter
	// is that of the findings. Without states it means open ones, and without verdicts it
	// leaves out what nobody can decide. InUse is set on every group.
	ToFix(ctx context.Context, p Principal, f FindingFilter, page Page) (List[FixGroup], error)
	// CountToFix returns the numbers above that list.
	CountToFix(ctx context.Context, p Principal, f FindingFilter) (ToFixCounts, error)
	// Contents is what runs on a machine and what is installed there.
	Contents(ctx context.Context, p Principal, machineID string) (MachineContents, error)
	// Changes lists what scans saw otherwise than the ones before, the newest first.
	Changes(ctx context.Context, p Principal, machineID string, page Page) (List[ContentsChanges], error)
	// ExportContents writes one list of the contents as CSV: packages, programs or ports. It
	// returns the number of rows, and the export is recorded.
	ExportContents(ctx context.Context, p Principal, machineID string, list ContentsKind, w io.Writer) (int, error)
}

// InUseReader reads what InUse shows.
type InUseReader interface {
	// FixesToDo is FindingsByFix in the order of the things to fix, with InUse.
	FixesToDo(ctx context.Context, f FindingFilter, page Page) (List[FixGroup], error)
	CountToDo(ctx context.Context, f FindingFilter) (ToFixCounts, error)
	// ContentsOfMachine returns nil when nothing was read yet.
	ContentsOfMachine(ctx context.Context, machineID string) (*MachineContents, error)
	ContentsChanges(ctx context.Context, machineID string, page Page) (List[ContentsChanges], error)
}

// InUseWriter keeps what a scan saw.
type InUseWriter interface {
	// SaveUse keeps what the scan said about each open finding of a machine, by detection. One
	// that is not named was not looked at in this scan, and counts as not known. It comes after
	// SaveFindings.
	SaveUse(ctx context.Context, machineID string, uses map[string]model.Use) error
	// SaveContents replaces what is known about a machine and keeps the changes. Nil says that
	// nobody could read it.
	SaveContents(ctx context.Context, machineID string, c *MachineContents) error
}

// UseOfFindings is what the open findings of one group say about use. The store counts in SQL
// and gives the same answer.
func UseOfFindings(list []Finding) *FixUse {
	out := &FixUse{Severity: model.LevelUnknown, Highest: model.LevelUnknown}
	type flaw struct {
		id       string
		state    model.UseState
		attacked bool
		level    int
	}
	flaws, machines := map[string]*flaw{}, map[string]bool{}
	rest := model.LevelUnknown
	for _, f := range list {
		level := f.Priority
		if f.KEV && level.Rank() <= 0 {
			level = model.LevelCritical // attacked, and nobody has rated it
		}
		if model.CountsNow(f.InUse, f.KEV) {
			out.Now, out.Severity, machines[f.Machine.ID] = true, worseLevel(out.Severity, level), true
		} else {
			rest = worseLevel(rest, level)
		}
		if out.Highest = worseLevel(out.Highest, level); out.Since.IsZero() || f.OpenedAt.Before(out.Since) {
			out.Since = f.OpenedAt
		}
		x := flaws[f.DetectionID]
		if x == nil {
			x = &flaw{id: f.DetectionID, state: f.InUse.StateOf()}
			flaws[f.DetectionID] = x
		}
		if s := f.InUse.StateOf(); s.Rank() > x.state.Rank() {
			x.state = s
		}
		x.attacked, x.level = x.attacked || f.KEV, max(x.level, f.Priority.Rank())
	}
	if !out.Now {
		out.Severity = rest
	}
	out.Machines = len(machines)
	var attacked []*flaw
	for _, x := range flaws {
		u := &model.Use{State: x.state}
		out.Flaws.Add(u)
		if x.attacked {
			out.Attacked++
			out.AttackedUse.Add(u)
			attacked = append(attacked, x)
		}
	}
	slices.SortFunc(attacked, func(a, b *flaw) int {
		return cmp.Or(b.state.Rank()-a.state.Rank(), b.level-a.level, strings.Compare(a.id, b.id))
	})
	for _, x := range attacked[:min(len(attacked), model.MaxNamedFlaws)] {
		out.AttackedIDs = append(out.AttackedIDs, x.id)
	}
	return out
}

// SortToDo puts groups in the order of report.SortToFix.
func SortToDo(list []FixGroup) {
	yes := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(list, func(a, b FixGroup) int {
		x, y := a.InUse, b.InUse
		attacked := func(u *FixUse) bool { return u.AttackedUse.Counting()+u.AttackedUse.OnDisk > 0 }
		return cmp.Or(yes(y.Now)-yes(x.Now), yes(attacked(y))-yes(attacked(x)), y.Severity.Rank()-x.Severity.Rank(), yes(a.Kind == FixNone)-yes(b.Kind == FixNone),
			y.Flaws.Counting()-x.Flaws.Counting(), b.Findings-a.Findings)
	})
}

func worseLevel(a, b model.Level) model.Level {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// ActionContentsExport is the entry in the audit log for a list of what a machine has.
const ActionContentsExport Action = "machine.export_contents"

// InUseService implements InUse.
type InUseService struct {
	UnimplementedInUse
	store Store
	now   func() time.Time
}

// NewInUseService makes the service. now may be nil.
func NewInUseService(store Store, now func() time.Time) *InUseService {
	return &InUseService{store: store, now: clock(now)}
}

// ToDoFilter is a filter of the list of things to fix.
func ToDoFilter(f FindingFilter) FindingFilter {
	f = openOnly(f)
	if len(f.Verdicts) == 0 {
		f.Verdicts = slices.DeleteFunc(ShownVerdicts(), func(v model.Verdict) bool {
			return v == model.VerdictVersionUnknown || !v.Affected() && v != ExposedByVersion && v != model.VerdictPotential
		})
	}
	return f
}

func (s *InUseService) ToFix(ctx context.Context, p Principal, f FindingFilter, page Page) (List[FixGroup], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[FixGroup]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[FixGroup], error) {
		list, err := r.FixesToDo(ctx, ToDoFilter(f), page)
		if err != nil || len(f.Machines) != 1 {
			return list, err
		}
		c, err := r.ContentsOfMachine(ctx, f.Machines[0])
		if err != nil || c == nil {
			return list, err
		}
		*c = c.For(p)
		for i := range list.Items {
			if g := &list.Items[i]; g.InUse != nil {
				for _, u := range c.Users {
					if u.Package == g.Package {
						g.InUse.How, g.InUse.Part, g.InUse.Places, g.InUse.Programs, g.InUse.Reach, g.InUse.Restart = u.How, u.Part, u.Places, u.Programs, u.Reach, u.Restart
					}
				}
			}
		}
		return list, nil
	})
}

func (s *InUseService) CountToFix(ctx context.Context, p Principal, f FindingFilter) (ToFixCounts, error) {
	if err := p.Require(RoleViewer); err != nil {
		return ToFixCounts{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ToFixCounts, error) { return r.CountToDo(ctx, openOnly(f)) })
}

func (s *InUseService) Contents(ctx context.Context, p Principal, machineID string) (MachineContents, error) {
	if err := p.Require(RoleViewer); err != nil {
		return MachineContents{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (MachineContents, error) {
		if _, err := r.Machine(ctx, machineID); err != nil {
			return MachineContents{}, err
		}
		c, err := r.ContentsOfMachine(ctx, machineID)
		if err != nil || c == nil {
			return MachineContents{}, err
		}
		return c.For(p), nil
	})
}

func (s *InUseService) Changes(ctx context.Context, p Principal, machineID string, page Page) (List[ContentsChanges], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[ContentsChanges]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[ContentsChanges], error) {
		if _, err := r.Machine(ctx, machineID); err != nil {
			return List[ContentsChanges]{}, err
		}
		return r.ContentsChanges(ctx, machineID, page)
	})
}

func (s *InUseService) ExportContents(ctx context.Context, p Principal, machineID string, list ContentsKind, w io.Writer) (int, error) {
	if err := checkContentsList(list); err != nil {
		return 0, err
	}
	c, err := s.Contents(ctx, p, machineID)
	if err != nil {
		return 0, err
	}
	_, rows := contentsTable(c.Inventory, list)
	m, err := query(ctx, s.store, func(ctx context.Context, r Reader) (Machine, error) { return r.Machine(ctx, machineID) })
	if err != nil {
		return 0, err
	}
	// Recorded before the first row leaves: a client that hangs up has the rows that it got.
	entry := p.Entry(s.now(), ActionContentsExport, Object{Kind: "machine", ID: m.ID, Name: m.Name})
	entry.Details = map[string]string{"list": string(list), "rows": strconv.Itoa(len(rows))}
	if err := s.store.Update(ctx, func(tx Tx) error { return tx.AddAudit(ctx, entry) }); err != nil {
		return 0, err
	}
	return WriteContents(w, c.Inventory, list)
}

func checkContentsList(list ContentsKind) error {
	if slices.Contains([]ContentsKind{ContentsPackage, ContentsProgram, ContentsPort}, list) {
		return nil
	}
	return Invalidf("list", "The lists are package, program and port.")
}

// WriteContents writes one list as CSV: packages, programs or ports.
func WriteContents(w io.Writer, inv *model.Inventory, list ContentsKind) (int, error) {
	if err := checkContentsList(list); err != nil {
		return 0, err
	}
	columns, rows := contentsTable(inv, list)
	out, err := NewCSV(w, columns)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		if err := out.Row(row...); err != nil {
			return 0, err
		}
	}
	return len(rows), out.Close()
}

// contentsTable is one list of the contents.
func contentsTable(inv *model.Inventory, list ContentsKind) (columns []string, rows [][]any) {
	if inv == nil {
		inv = &model.Inventory{}
	}
	switch list {
	case ContentsPackage:
		columns = []string{"package", "version", "source", "arch", "maker", "in_use"}
		for _, p := range inv.Packages {
			rows = append(rows, []any{p.Name, p.Version, cmp.Or(p.Source, p.Name), p.Arch, p.Maker, string(p.InUse)})
		}
	case ContentsProgram:
		columns = []string{"program", "with", "package", "version", "place", "account", "processes", "since", "service", "starts", "ports", "older_than_update", "file_is_gone"}
		for _, p := range inv.Programs {
			ports := make([]string, len(p.Ports))
			for i, o := range p.Ports {
				ports[i] = o.String()
			}
			rows = append(rows, []any{p.Name, p.With, p.Package, p.Version, p.Place, p.Account, p.Processes, p.Since, p.Unit, string(p.Starts), strings.Join(ports, ", "), p.Old && !p.Gone, p.Gone})
		}
	case ContentsPort:
		columns = []string{"protocol", "address", "port", "program", "package", "account"}
		for _, p := range append(slices.Clone(inv.Programs), model.RunningProgram{Ports: inv.Ports}) {
			for _, o := range p.Ports {
				rows = append(rows, []any{o.Proto, o.Address, o.Port, p.Name, p.Package, p.Account})
			}
		}
	}
	return columns, rows
}
