package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// What lists have next to their rows: numbers, the place of a row, and the
// export of all of them.

// Actions of the exports in the audit log.
const (
	ActionMachineExport Action = "machine.export"
	ActionScanExport    Action = "scan.export"
)

// writeTable writes a list row by row as it is read. next returns one page of
// rows and the cursor of the page after it.
func writeTable(w io.Writer, format ExportFormat, sheet string, columns []string, head exportHead, next func(cursor string) (rows [][]any, more string, err error)) (int, error) {
	var row func(cells []any) error
	var end func() error
	switch format {
	case ExportCSV, "":
		t, err := NewCSV(w, columns)
		if err != nil {
			return 0, err
		}
		row, end = func(cells []any) error { return t.Row(cells...) }, t.Close
	case ExportXLSX:
		book := NewWorkbook(w)
		about, err := book.Sheet("About", []string{"what", "value"})
		if err != nil {
			return 0, err
		}
		for _, line := range [][2]any{{"rows", head.Rows}, {"written at (UTC)", head.At}, {"filter", head.Filter}} {
			if err := about.Row(line[:]...); err != nil {
				return 0, err
			}
		}
		if err := about.Close(); err != nil {
			return 0, err
		}
		t, err := book.Sheet(sheet, columns)
		if err != nil {
			return 0, err
		}
		row = func(cells []any) error { return t.Row(cells...) }
		end = func() error {
			if err := t.Close(); err != nil {
				return err
			}
			return book.Close()
		}
	case ExportJSON:
		about, err := json.Marshal(head)
		if err != nil {
			return 0, err
		}
		if _, err := fmt.Fprintf(w, "{\"about\": %s,\n\"items\": [", about); err != nil {
			return 0, err
		}
		comma := ""
		row = func(cells []any) error {
			var line strings.Builder
			line.WriteString(comma + "\n{")
			comma = ","
			for i, v := range cells {
				if t, ok := v.(time.Time); ok && t.IsZero() {
					v = nil
				}
				value, err := json.Marshal(v)
				if err != nil {
					return err
				}
				if i > 0 {
					line.WriteString(", ")
				}
				fmt.Fprintf(&line, "%q: %s", columns[i], value)
			}
			line.WriteByte('}')
			_, err := io.WriteString(w, line.String())
			return err
		}
		end = func() error { _, err := io.WriteString(w, "\n]}\n"); return err }
	default:
		return 0, Invalidf("format", "The format is csv, xlsx or json.")
	}
	n, cursor := 0, ""
	for {
		rows, more, err := next(cursor)
		if err != nil {
			return n, err
		}
		for _, cells := range rows {
			if err := row(cells); err != nil {
				return n, err
			}
			n++
		}
		if cursor = more; cursor == "" {
			return n, end()
		}
	}
}

// exportOf writes a list from one snapshot. The export is in the audit log
// before the first row leaves.
func exportOf(ctx context.Context, s Store, entry AuditEntry, opts ExportOptions, w io.Writer, filter string, total func(Reader) (int, error), write func(Reader, exportHead) (int, error)) (n int, err error) {
	if !slices.Contains([]ExportFormat{"", ExportCSV, ExportXLSX, ExportJSON}, opts.Format) {
		return 0, Invalidf("format", "The format is csv, xlsx or json.")
	}
	err = s.View(ctx, func(r Reader) error {
		rows, err := total(r)
		if err != nil {
			return err
		}
		entry.Details = map[string]string{"format": string(opts.Format), "rows": strconv.Itoa(rows), "filter": filter}
		if err := s.Update(ctx, func(tx Tx) error { return tx.AddAudit(ctx, entry) }); err != nil {
			return err
		}
		if opts.Begin != nil {
			opts.Begin(rows)
		}
		n, err = write(r, exportHead{At: entry.At, Filter: filter, Rows: rows})
		if err == nil && n != rows {
			err = fmt.Errorf("the export has %d rows and should have %d", n, rows)
		}
		return err
	})
	return n, err
}

// ---------- machines ----------

func (s *MachineService) Count(ctx context.Context, p Principal, f MachineFilter, by MachineGrouping) ([]MachineCount, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) ([]MachineCount, error) { return r.CountMachines(ctx, f, by) })
}

func (s *MachineService) Neighbours(ctx context.Context, p Principal, id string, f MachineFilter, sort MachineSort, order Order) (Neighbours, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Neighbours{}, err
	}
	if err := checkID(id, "machine"); err != nil {
		return Neighbours{}, err
	}
	return query(ctx, s.Store, func(ctx context.Context, r Reader) (Neighbours, error) {
		return r.MachineNeighbours(ctx, id, f, sort, order)
	})
}

func (s *MachineService) Export(ctx context.Context, p Principal, f MachineFilter, opts ExportOptions, w io.Writer) (int, error) {
	if err := p.Require(RoleViewer); err != nil {
		return 0, err
	}
	columns := []string{"name", "target", "os", "owner", "tags", "importance", "internet", "enabled", "access", "version_gap", "containers", "last_scan", "last_good_scan", "last_error", "added", "machine_id"}
	return exportOf(ctx, s.Store, p.Entry(s.now(), ActionMachineExport, Object{Kind: "machines"}), opts, w, EncodeMachineFilter(f).Encode(),
		func(r Reader) (int, error) {
			n, err := r.CountMachines(ctx, f, GroupNothing)
			if err != nil {
				return 0, err
			}
			return n[0].Machines, nil
		},
		func(r Reader, head exportHead) (int, error) {
			own := p.Roles.Has(RoleOperator)
			return writeTable(w, opts.Format, "Machines", columns, head, func(cursor string) (rows [][]any, more string, err error) {
				list, err := r.Machines(ctx, f, SortMachineName, Ascending, Page{Cursor: cursor, Limit: MaxPageSize})
				for _, m := range list.Items {
					if !own { // nor does a page tell them how the scanner logs in
						m.Target = WithoutLogin(m.Target)
						if m.LastError != "" {
							m.LastError = ErrorKindLabel(m.Access.ErrorKind)
						}
					}
					rows = append(rows, []any{m.Name, m.Target, m.OS, m.Owner, strings.Join(m.Tags, "; "), string(m.Importance), string(m.Internet), m.Enabled, AccessLabel(m.Access.Level),
						m.VersionText(), m.Containers.Text(),
						m.LastScanAt, m.LastGoodScanAt, m.LastError, m.CreatedAt, m.ID})
				}
				return rows, list.Next, err
			})
		})
}

// NextScans may be read by viewers: the list of schedules needs operator, and
// when a machine is scanned next is no secret.
func (s *MachineService) NextScans(ctx context.Context, p Principal, id string) ([]PlannedScan, error) {
	m, err := s.Get(ctx, p, id)
	if err != nil {
		return nil, err
	}
	out := []PlannedScan{}
	if !m.Enabled {
		return out, nil
	}
	_, err = query(ctx, s.Store, func(ctx context.Context, r Reader) (struct{}, error) {
		for page := (Page{Limit: MaxPageSize}); ; {
			list, err := r.Schedules(ctx, page)
			if err != nil {
				return struct{}{}, err
			}
			for _, x := range list.Items {
				n := PlannedScan{ScheduleID: x.ID, Name: x.Name, All: x.All}
				if x.Enabled {
					n.NextRunAt = x.NextRunAt
				}
				in := x.All || slices.ContainsFunc(x.Machines, func(ref MachineRef) bool { return ref.ID == id })
				if i := slices.IndexFunc(x.Tags, func(t string) bool {
					return slices.ContainsFunc(m.Tags, func(own string) bool { return strings.EqualFold(t, own) })
				}); i >= 0 {
					in, n.Tag = true, x.Tags[i]
				}
				if in {
					out = append(out, n)
				}
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				return struct{}{}, nil
			}
		}
	})
	// The next run first, and what is switched off last.
	slices.SortStableFunc(out, func(a, b PlannedScan) int {
		switch {
		case a.NextRunAt.IsZero() != b.NextRunAt.IsZero():
			if a.NextRunAt.IsZero() {
				return 1
			}
			return -1
		}
		return a.NextRunAt.Compare(b.NextRunAt)
	})
	return out, err
}

// Limits are what the configuration says. They need no query.
func (s *MachineService) Limits(_ context.Context, p Principal) (MachineLimits, error) {
	if err := p.Require(RoleViewer); err != nil {
		return MachineLimits{}, err
	}
	out := s.MachineOptions.Limits
	if out.Networks == nil {
		out.Networks = []string{}
	}
	if out.Sources == nil {
		out.Sources = []string{}
	}
	return out, nil
}

// ---------- scans ----------

func (s *ScanService) Count(ctx context.Context, p Principal, f ScanFilter) (int, error) {
	if err := p.Require(RoleViewer); err != nil {
		return 0, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (int, error) { return r.CountScans(ctx, f) })
}

func (s *ScanService) Neighbours(ctx context.Context, p Principal, id string, f ScanFilter) (Neighbours, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Neighbours{}, err
	}
	if err := checkID(id, "scan"); err != nil {
		return Neighbours{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Neighbours, error) { return r.ScanNeighbours(ctx, id, f) })
}

func (s *ScanService) OfMachine(ctx context.Context, p Principal, machineID string, page Page) (List[MachineScan], error) {
	out := List[MachineScan]{Items: []MachineScan{}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	if err := checkID(machineID, "machine"); err != nil {
		return out, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[MachineScan], error) {
		if _, err := live(ctx, r, machineID); err != nil {
			return out, err
		}
		scans, err := r.Scans(ctx, ScanFilter{MachineID: machineID, Kind: KindScan}, page)
		if err != nil || len(scans.Items) == 0 {
			return out, err
		}
		out.Next = scans.Next
		ids, place, names := []string{}, map[string]int{}, map[string]string{}
		for i, x := range scans.Items {
			ids, place[x.ID] = append(ids, x.ID), i
			row := MachineScan{Scan: x}
			if x.ScheduleID != "" {
				if _, known := names[x.ScheduleID]; !known {
					sched, err := r.Schedule(ctx, x.ScheduleID)
					if err != nil {
						return out, err
					}
					names[x.ScheduleID] = sched.Name
				}
				row.Schedule = names[x.ScheduleID]
			}
			out.Items = append(out.Items, row)
		}
		targets, err := r.TargetsOfMachine(ctx, machineID, ids)
		if err != nil {
			return out, err
		}
		for _, t := range targets {
			out.Items[place[t.ScanID]].Target = t
		}
		changes, err := r.ChangesOfMachine(ctx, machineID, ids)
		for _, c := range changes {
			row := &out.Items[place[c.Event.ScanID]]
			if row.Changed++; len(row.Changes) < MaxMachineChanges {
				row.Changes = append(row.Changes, c)
			}
		}
		return out, err
	})
}

func (s *ScanService) Export(ctx context.Context, p Principal, f ScanFilter, opts ExportOptions, w io.Writer) (int, error) {
	if err := p.Require(RoleViewer); err != nil {
		return 0, err
	}
	columns := []string{"id", "kind", "state", "trigger", "started_by", "machines", "not_checked", "left_over", "exposed", "exposed_by_version", "new_exposed", "content", "asked_for", "started", "ended"}
	return exportOf(ctx, s.store, p.Entry(s.now(), ActionScanExport, Object{Kind: "scans"}), opts, w, EncodeScanFilter(f).Encode(),
		func(r Reader) (int, error) { return r.CountScans(ctx, f) },
		func(r Reader, head exportHead) (int, error) {
			return writeTable(w, opts.Format, "Scans", columns, head, func(cursor string) (rows [][]any, more string, err error) {
				list, err := r.Scans(ctx, f, Page{Cursor: cursor, Limit: MaxPageSize})
				for _, x := range list.Items {
					rows = append(rows, []any{x.ID, string(x.Kind), string(x.State), string(x.Trigger), x.RequestedBy.Name, x.Machines, x.MachinesFailed, x.MachinesSkipped,
						x.Counts.Exposed - x.ByVersion, x.ByVersion, x.NewExposed, int(x.ContentVersion), x.CreatedAt, x.StartedAt, x.FinishedAt})
				}
				return rows, list.Next, err
			})
		})
}

// ---------- findings, exceptions, filters, reviews ----------

func (s *FindingService) Selected(ctx context.Context, p Principal, sel FindingSelection, page Page) (List[Finding], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[Finding]{}, err
	}
	if err := sel.Check(); err != nil {
		return List[Finding]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Finding], error) {
		return r.FindingsOfSelection(ctx, sel, page)
	})
}

// WithoutUpdate has the findings that no update ends, and the settings that end
// an exposure. A setting is a mitigation of a detection with exposed findings.
func (s *FindingService) WithoutUpdate(ctx context.Context, p Principal, f FindingFilter) (WithoutUpdate, error) {
	out := WithoutUpdate{Groups: []UnfixedPart{}, Settings: []SettingFix{}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	f = openOnly(f)
	exposed := f
	exposed.Verdicts = []model.Verdict{model.VerdictExposed}
	if len(f.Verdicts) > 0 && !slices.Contains(f.Verdicts, model.VerdictExposed) {
		exposed.Verdicts = nil // the filter leaves none
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (WithoutUpdate, error) {
		groups, n, err := r.FindingsWithoutUpdate(ctx, f, MaxWithoutUpdate+1)
		if err != nil {
			return out, err
		}
		out.Findings, out.Groups = n, groups
		if out.More = len(groups) > MaxWithoutUpdate; out.More {
			out.Groups = groups[:MaxWithoutUpdate]
		}
		if len(exposed.Verdicts) == 0 || s.content == nil {
			return out, nil
		}
		onDisk := map[string]int{}
		if disks, err := machinesOnDisk(ctx, r, exposed.Machines); err != nil {
			return out, err
		} else if len(disks) > 0 {
			only := exposed
			only.Machines = disks
			sizes, err := r.GroupSizes(ctx, only, ByDetection, ByNothing)
			if err != nil {
				return out, err
			}
			for _, g := range sizes {
				onDisk[g.Key] += g.Machines
			}
		}
		for page := (Page{Limit: MaxPageSize}); ; {
			list, err := r.FindingsByDetection(ctx, exposed, page)
			if err != nil {
				return out, err
			}
			for _, g := range list.Items {
				d := s.content.ActiveDetection(g.DetectionID)
				if d == nil {
					continue
				}
				if len(d.Mitigations) > 0 && s.content.Automatic(d.ID) {
					x := UnreadSetting(d.ID)
					x.Exposed = g.Verdicts[model.VerdictExposed]
					out.Settings = append(out.Settings, x)
					continue
				}
				for _, m := range d.Mitigations {
					x := SettingOf(d, m)
					if x.Exposed = g.Verdicts[model.VerdictExposed]; needsInstances(m) {
						x.OnDisk = min(onDisk[g.DetectionID], x.Exposed)
						x.Exposed -= x.OnDisk
					}
					out.Settings = append(out.Settings, x)
				}
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				// What somebody has read comes first.
				read, unread := []SettingFix{}, []SettingFix{}
				for _, x := range out.Settings {
					if x.Automatic {
						unread = append(unread, x)
					} else {
						read = append(read, x)
					}
				}
				out.Settings = append(read, unread...)
				return out, nil
			}
		}
	})
}

// machinesOnDisk are the mounted file systems, of some machines or of all for none.
func machinesOnDisk(ctx context.Context, r Reader, of []string) ([]string, error) {
	var out []string
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := r.Machines(ctx, MachineFilter{Kind: AccessRootfs}, SortMachineName, Ascending, page)
		if err != nil {
			return nil, err
		}
		for _, m := range list.Items {
			if len(of) == 0 || slices.Contains(of, m.ID) {
				out = append(out, m.ID)
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			return out, nil
		}
	}
}

func (s *FindingService) Gone(ctx context.Context, p Principal, since time.Time) (Gone, error) {
	out := Gone{Items: []GoneFinding{}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Gone, error) {
		list, err := r.GoneFindings(ctx, since, MaxGone+1)
		if err != nil {
			return out, err
		}
		if out.Items, out.More = list, len(list) > MaxGone; out.More {
			out.Items = list[:MaxGone]
		}
		return out, nil
	})
}

// running is the scan of a machine that has not ended, nil without one.
func (s *FindingService) running(ctx context.Context, machineID string) (*RunningCheck, error) {
	position := 0
	out, err := query(ctx, s.store, func(ctx context.Context, r Reader) (*RunningCheck, error) {
		list, err := r.Scans(ctx, ScanFilter{Kind: KindScan, MachineID: machineID, States: []ScanState{ScanQueued, ScanRunning}}, Page{Limit: MaxPageSize})
		if err != nil || len(list.Items) == 0 {
			return nil, err
		}
		ids := make([]string, len(list.Items))
		for i, x := range list.Items {
			ids[i] = x.ID
		}
		targets, err := r.TargetsOfMachine(ctx, machineID, ids)
		var out *RunningCheck
		for _, t := range targets {
			// The machine can be done in a scan that goes on with others.
			if t.State == TargetRunning || t.State == TargetQueued && out == nil {
				out, position = &RunningCheck{ScanID: t.ScanID, StartedAt: t.StartedAt}, t.Position
			}
		}
		return out, err
	})
	if err != nil || out == nil || out.StartedAt.IsZero() {
		return out, err
	}
	phases, err := s.engine.Phases(ctx, out.ScanID)
	if err != nil {
		return nil, err
	}
	out.Step = int(max(phases[position], PhaseConnect))
	return out, nil
}

func (s *ExceptionService) Total(ctx context.Context, p Principal, f ExceptionFilter) (int, error) {
	if err := p.Require(RoleViewer); err != nil {
		return 0, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (int, error) { return r.CountExceptions(ctx, f) })
}

func (s *FilterService) Counts(ctx context.Context, p Principal, page FilterPage) ([]FilterCount, error) {
	own, err := s.List(ctx, p, page)
	if err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]FilterCount, error) {
		out := []FilterCount{}
		for _, f := range append(StandardFilters(page), own...) {
			n, err := countFilter(ctx, r, f)
			if err != nil {
				return nil, err
			}
			out = append(out, FilterCount{Filter: f, Total: n})
		}
		return out, nil
	})
}

// Directory is the setting review.dir, for the words of the page.
func (s *ReviewService) Directory(_ context.Context, p Principal) (string, error) {
	return s.opts.Dir, p.Require(RoleReviewer)
}

// ExportJSON writes an array with one entry on each line. Like Export it is
// recorded before the first one is sent, and reads page by page.
func (s *AuditService) ExportJSON(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error {
	f, err := s.beginExport(ctx, p, f, "json")
	if err != nil {
		return err
	}
	begin := "["
	for page := (Page{Limit: MaxPageSize}); ; {
		var list List[AuditEntry]
		if err := s.store.View(ctx, func(r Reader) (err error) { list, err = r.AuditEntries(ctx, f, page); return err }); err != nil {
			return err
		}
		for _, e := range list.Items {
			line, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if _, err := io.WriteString(w, begin+"\n"+string(line)); err != nil {
				return err
			}
			begin = ","
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	if begin == "[" { // no entry matches
		_, err = io.WriteString(w, "[]\n")
		return err
	}
	_, err = io.WriteString(w, "\n]\n")
	return err
}
