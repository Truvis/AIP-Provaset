package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// What the pages about machines and scans show next to the records.

// worst is the worst that is open on a machine and under no exception.
func (w *World) worst(m *machine) core.MachineFindings {
	if m.LastGoodScanAt.IsZero() {
		return ""
	}
	switch w.markOf(m.ID) {
	case core.MarkExposed:
		return core.FindingsExposed
	case core.MarkByVersion:
		return core.FindingsByVersion
	case core.MarkOther:
		return core.FindingsOther
	}
	return core.FindingsNone
}

func accessRank(m core.Machine) int {
	switch {
	case m.Access.Level == core.AccessNone:
		return 0
	case m.LastGoodScanAt.IsZero():
		return 1
	case len(m.Access.Lost) > 0:
		return 2
	case m.Access.Level == core.AccessReduced:
		return 3
	}
	return 4
}

// sorted are the machines of a filter in an order.
func (w *World) sorted(f core.MachineFilter, sort core.MachineSort, order core.Order) ([]core.Machine, error) {
	if sort != "" && !slices.Contains(core.MachineSorts(), sort) {
		return nil, core.Invalidf("sort", "Machines cannot be sorted by %q.", core.Visible(string(sort), 40))
	}
	out := []core.Machine{}
	worst := map[string]int{}
	for _, m := range w.machines {
		if !w.matchMachine(m, f) {
			continue
		}
		out = append(out, m.Machine)
		if sort == core.SortMachineFindings {
			worst[m.ID] = -1
			for _, x := range w.findings {
				if x.machine == m && x.State == core.FindingOpen && !x.Accepted(w.now()) {
					worst[m.ID] = max(worst[m.ID], core.Urgency(x.Shown(), x.Priority, x.KEV, x.Reviewed))
				}
			}
		}
	}
	slices.SortStableFunc(out, func(a, b core.Machine) int {
		d := fold(a.Name, b.Name)
		switch sort {
		case core.SortMachineLastScan:
			d = cmp.Or(a.LastScanAt.Compare(b.LastScanAt), d)
		case core.SortMachineCreated:
			d = cmp.Or(a.CreatedAt.Compare(b.CreatedAt), d)
		case core.SortMachineFindings:
			d = cmp.Or(worst[a.ID]-worst[b.ID], d)
		case core.SortMachineAccess:
			d = cmp.Or(accessRank(a)-accessRank(b), d)
		}
		if order == core.Descending {
			return -d
		}
		return d
	})
	return out, nil
}

func (s machines) Count(ctx context.Context, p core.Principal, f core.MachineFilter, by core.MachineGrouping) ([]core.MachineCount, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	var out []core.MachineCount
	if by == core.GroupNothing {
		out = []core.MachineCount{{}}
	}
	for _, m := range w.machines {
		if !w.matchMachine(m, f) {
			continue
		}
		keys := []string{""}
		switch by {
		case core.GroupOwner:
			keys[0] = m.Owner
		case core.GroupOS:
			keys[0] = m.OS
		case core.GroupTrouble:
			keys[0] = string(core.TroubleOf(m.Machine))
		case core.GroupTag:
			if len(m.Tags) > 0 {
				keys = m.Tags
			}
		}
		for _, k := range keys {
			i := slices.IndexFunc(out, func(c core.MachineCount) bool { return c.Key == k })
			if i < 0 {
				i = len(out)
				out = append(out, core.MachineCount{Key: k})
			}
			out[i].Machines++
			out[i].NotChecked += btoi(!m.Enabled || core.TroubleOf(m.Machine) != core.TroubleNone)
			out[i].Exposed += btoi(w.worst(m) == core.FindingsExposed)
		}
	}
	// Those without a name come last.
	slices.SortStableFunc(out, func(a, b core.MachineCount) int {
		return cmp.Or(btoi(a.Key == "")-btoi(b.Key == ""), fold(a.Key, b.Key))
	})
	return out, nil
}

func neighbours[T any](list []T, id func(T) string, want string) core.Neighbours {
	out := core.Neighbours{Total: core.FindingTotal{N: len(list)}}
	i := slices.IndexFunc(list, func(x T) bool { return id(x) == want })
	if i < 0 {
		return out
	}
	out.Position = i + 1
	if i > 0 {
		out.Previous = id(list[i-1])
	}
	if i < len(list)-1 {
		out.Next = id(list[i+1])
	}
	return out
}

func (s machines) Neighbours(ctx context.Context, p core.Principal, id string, f core.MachineFilter, sort core.MachineSort, order core.Order) (core.Neighbours, error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.sorted(f, sort, order)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.Neighbours{}, err
	}
	return neighbours(list, func(m core.Machine) string { return m.ID }, id), nil
}

// table writes a list in one of the formats of an export.
func table(out io.Writer, opts core.ExportOptions, list any, columns []string, rows [][]any) (int, error) {
	var t core.TableWriter
	var err error
	book := core.NewWorkbook(out)
	switch opts.Format {
	case core.ExportJSON:
		return len(rows), json.NewEncoder(out).Encode(list)
	case core.ExportXLSX:
		t, err = book.Sheet("List", columns)
	default:
		t, err = core.NewCSV(out, columns)
	}
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		if err := t.Row(r...); err != nil {
			return 0, err
		}
	}
	if err := t.Close(); err != nil || opts.Format != core.ExportXLSX {
		return len(rows), err
	}
	return len(rows), book.Close()
}

func (s machines) Export(ctx context.Context, p core.Principal, f core.MachineFilter, opts core.ExportOptions, out io.Writer) (int, error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.sorted(f, core.SortMachineName, core.Ascending)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return 0, err
	}
	var rows [][]any
	for _, m := range list {
		target := m.Target
		if !p.Roles.Has(core.RoleOperator) {
			target = core.WithoutLogin(target)
		}
		rows = append(rows, []any{m.Name, target, m.OS, m.Owner, strings.Join(m.Tags, "; "), string(m.Importance), string(m.Internet), core.AccessLabel(m.Access.Level), m.LastGoodScanAt, m.CreatedAt})
	}
	w.record(p, "machine.export", "machine", "", "", map[string]string{"rows": itoa(len(list)), "format": string(opts.Format)})
	return table(out, opts, list, []string{"name", "target", "os", "owner", "tags", "importance", "internet", "access", "last_good_scan", "added"}, rows)
}

func (s machines) NextScans(ctx context.Context, p core.Principal, id string) ([]core.PlannedScan, error) {
	w, done := s.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return nil, err
	}
	out := []core.PlannedScan{}
	for _, x := range w.schedules {
		n := core.PlannedScan{ScheduleID: x.ID, Name: x.Name, All: x.All, NextRunAt: x.NextRunAt}
		in := x.All || slices.ContainsFunc(x.Machines, func(r core.MachineRef) bool { return r.ID == id })
		for _, t := range x.Tags {
			if hasTag(m, t) && n.Tag == "" {
				in, n.Tag = true, t
			}
		}
		if in && m.Enabled {
			out = append(out, n)
		}
	}
	slices.SortStableFunc(out, func(a, b core.PlannedScan) int {
		return cmp.Or(btoi(a.NextRunAt.IsZero())-btoi(b.NextRunAt.IsZero()), a.NextRunAt.Compare(b.NextRunAt))
	})
	return out, nil
}

func (s machines) Limits(ctx context.Context, p core.Principal) (core.MachineLimits, error) {
	return core.MachineLimits{Networks: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}, Sources: []string{"10.5.0.8"}, AtOnce: atOnce}, p.Require(core.RoleViewer)
}

// ---------- scans ----------

func (s scans) Count(ctx context.Context, p core.Principal, f core.ScanFilter) (int, error) {
	w, done := s.open(ctx)
	defer done()
	return len(w.scansOf(f)), p.Require(core.RoleViewer)
}

func (s scans) Neighbours(ctx context.Context, p core.Principal, id string, f core.ScanFilter) (core.Neighbours, error) {
	w, done := s.open(ctx)
	defer done()
	return neighbours(w.scansOf(f), func(x core.Scan) string { return x.ID }, id), p.Require(core.RoleViewer)
}

func (s scans) Export(ctx context.Context, p core.Principal, f core.ScanFilter, opts core.ExportOptions, out io.Writer) (int, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return 0, err
	}
	list := w.scansOf(f)
	var rows [][]any
	for _, x := range list {
		rows = append(rows, []any{x.ID, string(x.Kind), string(x.State), string(x.Trigger), x.RequestedBy.Name, x.Machines, x.MachinesFailed, x.MachinesSkipped, x.Opened, x.Closed, int(x.ContentVersion), x.StartedAt, x.FinishedAt})
	}
	w.record(p, "scan.export", "scan", "", "", map[string]string{"rows": itoa(len(list)), "format": string(opts.Format)})
	return table(out, opts, list, []string{"id", "kind", "state", "trigger", "started_by", "machines", "not_checked", "left_over", "new_findings", "closed_findings", "content", "started", "ended"}, rows)
}

// changesOf are the events that a scan caused, the oldest first. "" as machine
// means all.
func (w *World) changesOf(scan, machine string) []core.FindingChangeRow {
	var out []core.FindingChangeRow
	for _, f := range w.findings {
		if machine != "" && f.Machine.ID != machine {
			continue
		}
		for _, e := range f.events {
			if e.ScanID == scan {
				out = append(out, core.FindingChangeRow{Event: e, Finding: w.is(f)})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b core.FindingChangeRow) int {
		return cmp.Or(a.Event.At.Compare(b.Event.At), strings.Compare(a.Finding.Machine.Name, b.Finding.Machine.Name))
	})
	return out
}

// countChanges fills the numbers of the scans of the past from the history of
// the findings.
func (w *World) countChanges() {
	type key struct{ scan, machine string }
	opened, closed := map[key]int{}, map[key]int{}
	for _, f := range w.findings {
		for _, e := range f.events {
			switch e.Kind {
			case core.EventOpened, core.EventReopened:
				opened[key{e.ScanID, f.Machine.ID}]++
			case core.EventResolved:
				closed[key{e.ScanID, f.Machine.ID}]++
			}
		}
	}
	for _, x := range w.scans {
		x.Opened, x.Closed = 0, 0
		for i := range x.targets {
			t := &x.targets[i]
			t.Opened, t.Closed = opened[key{x.ID, t.Machine.ID}], closed[key{x.ID, t.Machine.ID}]
			x.Opened, x.Closed = x.Opened+t.Opened, x.Closed+t.Closed
		}
	}
}

func (s scans) Changes(ctx context.Context, p core.Principal, id string, kinds []core.EventKind, pg core.Page) (core.ScanChanges, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.ScanChanges{}, err
	}
	out := core.ScanChanges{Counts: map[core.EventKind]int{}}
	var rows []core.FindingChangeRow
	for _, c := range w.changesOf(x.ID, "") {
		out.Counts[c.Event.Kind]++
		if len(kinds) == 0 || slices.Contains(kinds, c.Event.Kind) {
			rows = append(rows, c)
		}
	}
	out.List, err = page("changes", rows, pg)
	return out, err
}

func (s scans) OfMachine(ctx context.Context, p core.Principal, machineID string, pg core.Page) (core.List[core.MachineScan], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.MachineScan]{}, err
	}
	m, err := w.machine(machineID)
	if err != nil {
		return core.List[core.MachineScan]{}, err
	}
	var out []core.MachineScan
	for _, x := range w.scans {
		if x.Kind != core.KindScan {
			continue
		}
		for _, t := range x.targets {
			if t.Machine.ID != machineID {
				continue
			}
			row := core.MachineScan{Scan: x.Scan, Target: t}
			for _, sch := range w.schedules {
				if sch.ID == x.ScheduleID {
					row.Schedule = sch.Name
				}
			}
			// Before the fact was lost it was read, and a machine that does not
			// answer today answered until its last good scan.
			started := cmp.Or(t.StartedAt, x.CreatedAt)
			if started.Before(m.Access.Since) && len(t.Lost) > 0 {
				row.Target.Lost, row.Target.Access = nil, core.AccessFull
			}
			if m.LastError != "" && t.State == core.TargetCompleted && started.After(m.LastGoodScanAt.Add(time.Hour)) {
				row.Target.State, row.Target.Access = core.TargetFailed, core.AccessNone
			}
			changes := w.changesOf(x.ID, machineID)
			row.Changed, row.Changes = len(changes), changes[:min(len(changes), core.MaxMachineChanges)]
			out = append(out, row)
		}
	}
	return page("machine scans", out, pg)
}
