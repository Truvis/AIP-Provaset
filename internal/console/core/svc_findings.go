package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// Actions of findings in the audit log.
const (
	ActionFindingChange Action = "finding.change"
	ActionFindingExport Action = "finding.export"
)

// ActiveContent gives the active version of a detection. The content service
// of internal/console/engine implements it.
type ActiveContent interface {
	// ActiveDetection returns nil for a detection that is not in the active
	// content. The caller must not change what it gets.
	ActiveDetection(id string) *model.Detection
	// Automatic reports whether an active detection is one that a program has made and that
	// no person has read.
	Automatic(id string) bool
	// Asking lists the detections of the active content that ask a machine for
	// a fact, a name as in Facts.Unknown, in the order of their ids.
	Asking(fact string) []string
}

// FlawReader is an ActiveContent that knows what somebody needs to use a flaw. The store does
// not keep it: it is the same on every machine.
type FlawReader interface {
	// Needs returns "" when nobody has read the flaw for the release.
	Needs(distro, release, source, id string) string
}

// FindingService implements Findings.
type FindingService struct {
	UnimplementedFindings
	store   Store
	engine  Engine
	content ActiveContent
	now     func() time.Time
	exports chan struct{}
}

// maxExports is how many exports run at the same time. Each one keeps a
// connection to the database for as long as the client reads.
const maxExports = 2

// NewFindingService makes the service. content and now may be nil.
func NewFindingService(store Store, engine Engine, content ActiveContent, now func() time.Time) *FindingService {
	return &FindingService{store: store, engine: engine, content: content, now: clock(now), exports: make(chan struct{}, maxExports)}
}

func (s *FindingService) List(ctx context.Context, p Principal, f FindingFilter, sort FindingSort, order Order, page Page) (List[Finding], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[Finding]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Finding], error) {
		return r.Findings(ctx, f, sort, order, page)
	})
}

func (s *FindingService) ByDetection(ctx context.Context, p Principal, f FindingFilter, page Page) (List[DetectionGroup], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[DetectionGroup]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[DetectionGroup], error) {
		return r.FindingsByDetection(ctx, f, page)
	})
}

func (s *FindingService) ByMachine(ctx context.Context, p Principal, f FindingFilter, page Page) (List[MachineGroup], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[MachineGroup]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[MachineGroup], error) {
		return r.FindingsByMachine(ctx, f, page)
	})
}

// openOnly is a filter of the page of fixes: what is closed needs no fix.
func openOnly(f FindingFilter) FindingFilter {
	if len(f.States) == 0 {
		f.States = []FindingState{FindingOpen}
	}
	return f
}

// First returns the most urgent findings of many groups.
func (s *FindingService) First(ctx context.Context, p Principal, f FindingFilter, by FindingGroup, ids []string, each int) (map[string][]Finding, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	switch {
	case by != GroupDetection && by != GroupMachine:
		return nil, Invalidf("group", "Findings are grouped by detection or by machine.")
	case len(ids) > MaxPageSize || each < 1 || each > MaxPageSize:
		return nil, Invalidf("ids", "At most %d groups can be read in one call.", MaxPageSize)
	case len(ids) == 0:
		return map[string][]Finding{}, nil
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (map[string][]Finding, error) {
		return r.FirstFindings(ctx, f, by, ids, each)
	})
}

func (s *FindingService) Fixes(ctx context.Context, p Principal, f FindingFilter, page Page) (List[FixGroup], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[FixGroup]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[FixGroup], error) {
		f := openOnly(f)
		list, err := r.FindingsByFix(ctx, f, page)
		if err != nil {
			return list, err
		}
		return list, withCare(ctx, r, f, list.Items)
	})
}

// withCare writes into each group who takes care of it.
func withCare(ctx context.Context, r Reader, f FindingFilter, groups []FixGroup) error {
	care, err := careOf(ctx, r, f, groups)
	for i := range groups {
		c := care[groups[i].Key]
		groups[i].Care = &c
	}
	return err
}

func (s *FindingService) Fix(ctx context.Context, p Principal, key string) (FixGroup, error) {
	if err := p.Require(RoleViewer); err != nil {
		return FixGroup{}, err
	}
	if _, err := ParseFixKey(key); err != nil {
		return FixGroup{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (FixGroup, error) {
		f := openOnly(FindingFilter{FixKey: key})
		list, err := r.FindingsByFix(ctx, f, Page{Limit: 1})
		if err != nil {
			return FixGroup{}, err
		}
		if len(list.Items) == 0 {
			return FixGroup{}, NotFoundf("No open finding waits for this any more.")
		}
		if err := withCare(ctx, r, f, list.Items); err != nil {
			return FixGroup{}, err
		}
		g := list.Items[0]
		if g.Kind == FixUpdate || g.Kind == FixSubscription {
			g.Installed, err = r.InstalledPackages(ctx, g.Fix, "")
		}
		return g, err
	})
}

func (s *FindingService) Count(ctx context.Context, p Principal, f FindingFilter) ([]FindingCount, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]FindingCount, error) { return r.CountFindings(ctx, f) })
}

func (s *FindingService) Total(ctx context.Context, p Principal, f FindingFilter) (FindingTotal, error) {
	if err := p.Require(RoleViewer); err != nil {
		return FindingTotal{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (FindingTotal, error) { return r.TotalFindings(ctx, f, MaxTotal) })
}

func (s *FindingService) Get(ctx context.Context, p Principal, id string) (FindingDetail, error) {
	if err := p.Require(RoleViewer); err != nil {
		return FindingDetail{}, err
	}
	if err := checkID(id, "finding"); err != nil {
		return FindingDetail{}, err
	}
	system := ""
	d, err := query(ctx, s.store, func(ctx context.Context, r Reader) (d FindingDetail, err error) {
		if d.Finding, err = r.Finding(ctx, id); err != nil {
			return d, err
		}
		m, err := r.Machine(ctx, d.Finding.Machine.ID)
		if err != nil {
			return d, err
		}
		system = m.OS
		if d.Result, err = r.FindingResult(ctx, id); err != nil {
			return d, err
		}
		if d.Result != nil { // the store keeps it beside the finding, because it changes without the rest
			d.Result.InUse, d.Result.Applies = d.Finding.InUse, d.Finding.Applies
		}
		if a := d.Finding.Applies; a != nil && len(a.Takes) > 0 {
			g, err := r.GroundsOfMachine(ctx, d.Finding.Machine.ID)
			if err != nil {
				return d, err
			}
			d.Conditions, d.Tried = Taken(g.Conditions, a), g.TriedFor(d.Finding.DetectionID)
		}
		if d.Finding.ExceptionID != "" && d.Finding.Status != d.Finding.State {
			x, err := r.Exception(ctx, d.Finding.ExceptionID)
			if err != nil {
				return d, err
			}
			d.Exception = &x
		}
		if d.Finding.LastScanID != "" {
			of, err := r.ScanOrigin(ctx, d.Finding.LastScanID)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return d, err
			}
			if err == nil {
				d.LastScan = &of
			}
		}
		if d.Finding.State == FindingOpen && (d.Finding.Fix.Kind == FixUpdate || d.Finding.Fix.Kind == FixSubscription) {
			d.Installed, err = r.InstalledPackages(ctx, d.Finding.Fix, d.Finding.Machine.ID)
		}
		return d, err
	})
	if err == nil && s.content != nil {
		d.Detection = s.content.ActiveDetection(d.Finding.DetectionID)
		d.Automatic = d.Detection != nil && s.content.Automatic(d.Finding.DetectionID)
		if r, ok := s.content.(FlawReader); ok && d.Finding.Applies != nil {
			d.Finding.Applies.Needs = r.Needs(d.Finding.Fix.Distro, d.Finding.Fix.Release, d.Finding.Fix.Package, d.Finding.DetectionID)
		}
	}
	if err == nil {
		d.Chain = ChainOf(d.Result, d.Detection, system)
		d.Running, err = s.running(ctx, d.Finding.Machine.ID)
	}
	return d, err
}

func (s *FindingService) Neighbours(ctx context.Context, p Principal, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Neighbours{}, err
	}
	if err := checkID(id, "finding"); err != nil {
		return Neighbours{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Neighbours, error) {
		return r.FindingNeighbours(ctx, id, f, sort, order)
	})
}

func (s *FindingService) History(ctx context.Context, p Principal, id string, page Page) (List[FindingEvent], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[FindingEvent]{}, err
	}
	if err := checkID(id, "finding"); err != nil {
		return List[FindingEvent]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[FindingEvent], error) {
		if _, err := r.Finding(ctx, id); err != nil {
			return List[FindingEvent]{}, err
		}
		return r.FindingEvents(ctx, id, page)
	})
}

func (s *FindingService) Owners(ctx context.Context, p Principal) ([]string, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]string, error) { return r.Owners(ctx) })
}

func (s *FindingService) UpdateSystems(ctx context.Context, p Principal) ([]Fix, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]Fix, error) { return r.UpdateSystems(ctx) })
}

func (s *FindingService) Preview(ctx context.Context, p Principal, sel FindingSelection) (SelectionPreview, error) {
	if err := p.Require(RoleOperator); err != nil {
		return SelectionPreview{}, err
	}
	if err := sel.Check(); err != nil {
		return SelectionPreview{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (SelectionPreview, error) { return r.PreviewSelection(ctx, sel) })
}

// changePart is how many findings one transaction changes. A large selection
// is done in parts, so that a scan and other people can write in between.
var changePart = MaxSelection

// Change does a large selection in parts. The entry in the audit log is
// written first, with the number of findings that were chosen. When a later
// part fails, the error says how many findings have the change already, and
// repeating it changes the rest.
func (s *FindingService) Change(ctx context.Context, p Principal, sel FindingSelection, change WorkChange) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	var problems Problems
	problems.Add(sel.Check())
	problems.Add(change.Check())
	if err := problems.Err(); err != nil {
		return 0, err
	}
	ids, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]string, error) { return r.SelectedFindings(ctx, sel) })
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, Conflictf("None of these findings is open. Only open findings can be worked on.")
	}
	now, by, done := s.now(), p.Actor(), 0
	first := true
	for part := range slices.Chunk(ids, changePart) {
		n := 0
		err := s.store.Update(ctx, func(tx Tx) (err error) {
			if first {
				if err := tx.AddAudit(ctx, changeEntry(p, now, sel, change, ids)); err != nil {
					return err
				}
			}
			n, err = tx.ChangeWork(ctx, FindingSelection{IDs: part}, change, by, now)
			return err
		})
		if err != nil && !first {
			e := *AsError(err)
			e.Message = fmt.Sprintf("%d of %d findings were changed before a problem came up. Do it again for the rest. %s", done, len(ids), e.Message)
			return done, &e
		}
		if err != nil {
			return 0, err
		}
		done, first = done+n, false
	}
	return done, nil
}

func changeEntry(p Principal, now time.Time, sel FindingSelection, c WorkChange, ids []string) AuditEntry {
	object := Object{Kind: "finding"}
	if len(ids) == 1 {
		object.ID = ids[0]
	}
	e := p.Entry(now, ActionFindingChange, object)
	e.Details = map[string]string{"findings": strconv.Itoa(len(ids))}
	if sel.Filter != nil {
		e.Details["filter"] = EncodeFindingFilter(*sel.Filter).Encode()
	}
	if c.State != nil {
		e.Details["work"] = string(*c.State)
	}
	if c.Owner != nil {
		e.Details["owner"] = *c.Owner
	}
	if c.TicketURL != nil {
		e.Details["ticket_url"] = *c.TicketURL
	}
	if c.Note != nil {
		// The text stands in the history of the finding.
		e.Details["note"] = strconv.Itoa(len([]rune(*c.Note))) + " characters"
	}
	if c.DueAt != nil {
		e.Details["due_at"] = "from the policy"
		if !c.DueAt.IsZero() {
			e.Details["due_at"] = c.DueAt.UTC().Format(time.RFC3339)
		}
	}
	return e
}

func (s *FindingService) CheckAgain(ctx context.Context, p Principal, sel FindingSelection) (Scan, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Scan{}, err
	}
	if err := sel.Check(); err != nil {
		return Scan{}, err
	}
	machines, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]MachineRef, error) { return r.SelectionMachines(ctx, sel) })
	if err != nil {
		return Scan{}, err
	}
	if len(machines) == 0 {
		return Scan{}, Conflictf("There is no machine to check again. The machines of these findings are switched off or deleted.")
	}
	ids := make([]string, len(machines))
	for i, m := range machines {
		ids[i] = m.ID
	}
	var scan Scan
	err = s.store.Update(ctx, func(tx Tx) (err error) {
		scan, err = QueueScan(ctx, tx, p, s.now(), NewScan{MachineIDs: ids})
		return err
	})
	if err != nil {
		return Scan{}, err
	}
	s.engine.Wake()
	return scan, nil
}

// exportColumn is one column of an export.
type exportColumn struct {
	name string
	cell func(f Finding) any
}

// exportColumns are all columns, in their order. A new one goes to the end:
// people have built sheets on the order.
var exportColumns = []exportColumn{
	{"finding_id", func(f Finding) any { return f.ID }},
	{"machine_id", func(f Finding) any { return f.Machine.ID }},
	{"machine", func(f Finding) any { return f.Machine.Name }},
	{"owner", func(f Finding) any { return f.Owner }},
	{"detection_id", func(f Finding) any { return f.DetectionID }},
	{"title", func(f Finding) any { return f.Title }},
	{"state", func(f Finding) any { return string(f.Status) }},
	{"verdict", func(f Finding) any { return string(f.Shown()) }},
	{"basis", func(f Finding) any { return string(f.Basis) }},
	{"severity", func(f Finding) any { return string(f.Severity) }},
	{"priority", func(f Finding) any { return string(f.Priority) }},
	{"known_exploited", func(f Finding) any { return f.KEV }},
	{"package", func(f Finding) any { return f.Package }},
	{"installed_version", func(f Finding) any { return f.InstalledVersion }},
	{"fixed_version", func(f Finding) any { return f.FixedVersion }},
	{"fix", func(f Finding) any { return string(f.Fix.Kind) }},
	{"fix_package", func(f Finding) any { return f.Fix.Package }},
	{"platform", func(f Finding) any { return strings.TrimSpace(f.Fix.Distro + " " + f.Fix.Release) }},
	{"first_seen_at", func(f Finding) any { return f.FirstSeenAt }},
	{"opened_at", func(f Finding) any { return f.OpenedAt }},
	{"last_seen_at", func(f Finding) any { return f.LastSeenAt }},
	{"not_checked", func(f Finding) any { return f.NotChecked }},
	{"not_checked_reason", func(f Finding) any { return f.NotCheckedReason }},
	{"closed_at", func(f Finding) any { return f.ClosedAt }},
	{"resolution", func(f Finding) any { return string(f.Resolution) }},
	{"reopened", func(f Finding) any { return f.Reopened }},
	{"work", func(f Finding) any { return string(f.Work.State) }},
	{"due_at", func(f Finding) any { return f.DueAt }},
	{"due_rule", func(f Finding) any { return f.DueRule }},
	{"note", func(f Finding) any { return f.Work.Note }},
	{"ticket_url", func(f Finding) any { return f.Work.TicketURL }},
	{"accepted_until", func(f Finding) any {
		if f.Status == f.State {
			return time.Time{}
		}
		return f.AcceptedUntil
	}},
	{"missing_facts", func(f Finding) any { return strings.Join(f.MissingFacts, ", ") }},
	{"origin", func(f Finding) any { return string(f.Origin) }},
	{"tier", func(f Finding) any { return string(f.Tier) }},
	{"reviewed", func(f Finding) any { return f.Reviewed }},
	{"last_scan_id", func(f Finding) any { return f.LastScanID }},
}

// ExportColumns returns the names of all columns of an export, in their order.
func ExportColumns() []string {
	out := make([]string, len(exportColumns))
	for i, c := range exportColumns {
		out[i] = c.name
	}
	return out
}

func pickColumns(names []string) ([]exportColumn, error) {
	if len(names) == 0 {
		return exportColumns, nil
	}
	var out []exportColumn
	for _, name := range names {
		i := slices.IndexFunc(exportColumns, func(c exportColumn) bool { return c.name == name })
		if i < 0 {
			return nil, Invalidf("columns", "There is no column %q.", Visible(name, 60))
		}
		if slices.ContainsFunc(out, func(c exportColumn) bool { return c.name == name }) {
			return nil, Invalidf("columns", "The column %s is named twice.", name)
		}
		out = append(out, exportColumns[i])
	}
	return out, nil
}

// Export reads everything from one snapshot, so the number of rows is known
// before the first one is written, and it is the right one.
func (s *FindingService) Export(ctx context.Context, p Principal, f FindingFilter, opts ExportOptions, w io.Writer) (int, error) {
	if err := p.Require(RoleViewer); err != nil {
		return 0, err
	}
	columns, err := pickColumns(opts.Columns)
	if err != nil {
		return 0, err
	}
	if !slices.Contains([]ExportFormat{ExportCSV, ExportXLSX, ExportJSON}, opts.Format) {
		return 0, Invalidf("format", "The format is csv, xlsx or json.")
	}
	select {
	case s.exports <- struct{}{}:
		defer func() { <-s.exports }()
	default:
		return 0, &Error{Code: CodeTooMany, Message: "Other exports are being written. Try again in a minute.", RetryAfter: time.Minute}
	}
	now := s.now()
	n := 0
	err = s.store.View(ctx, func(r Reader) error {
		counts, err := r.CountFindings(ctx, f)
		if err != nil {
			return err
		}
		total := 0
		for _, c := range counts {
			total += c.N
		}
		// Recorded before the first row leaves: a client that hangs up has the
		// rows that it got.
		entry := p.Entry(now, ActionFindingExport, Object{Kind: "findings"})
		entry.Details = map[string]string{"format": string(opts.Format), "rows": strconv.Itoa(total), "filter": EncodeFindingFilter(f).Encode()}
		if err := s.store.Update(ctx, func(tx Tx) error { return tx.AddAudit(ctx, entry) }); err != nil {
			return err
		}
		if opts.Begin != nil {
			opts.Begin(total)
		}
		doc, err := newExport(w, opts.Format, columns, exportHead{At: now, Filter: entry.Details["filter"], Rows: total})
		if err != nil {
			return err
		}
		for page := (Page{Limit: MaxPageSize}); ; {
			list, err := r.Findings(ctx, f, SortFindingUrgency, Descending, page)
			if err != nil {
				return err
			}
			for _, x := range list.Items {
				if err := doc.write(x); err != nil {
					return err
				}
				n++
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				break
			}
		}
		if n != total {
			return fmt.Errorf("the export has %d rows and should have %d", n, total)
		}
		return doc.close()
	})
	return n, err
}

// exportHead says what an export holds.
type exportHead struct {
	At     time.Time `json:"at"`
	Filter string    `json:"filter"`
	Rows   int       `json:"rows"`
}

type export struct {
	write func(Finding) error
	close func() error
}

func newExport(w io.Writer, format ExportFormat, columns []exportColumn, head exportHead) (*export, error) {
	names := make([]string, len(columns))
	for i, c := range columns {
		names[i] = c.name
	}
	cells := make([]any, len(columns))
	row := func(f Finding) []any {
		for i, c := range columns {
			cells[i] = c.cell(f)
		}
		return cells
	}
	switch format {
	case ExportXLSX:
		book := NewWorkbook(w)
		about, err := book.Sheet("About", []string{"what", "value"})
		if err != nil {
			return nil, err
		}
		for _, line := range [][2]any{{"rows", head.Rows}, {"written at (UTC)", head.At}, {"filter", head.Filter}} {
			if err := about.Row(line[:]...); err != nil {
				return nil, err
			}
		}
		if err := about.Close(); err != nil {
			return nil, err
		}
		t, err := book.Sheet("Findings", names)
		if err != nil {
			return nil, err
		}
		return &export{
			write: func(f Finding) error { return t.Row(row(f)...) },
			close: func() error {
				if err := t.Close(); err != nil {
					return err
				}
				return book.Close()
			},
		}, nil
	case ExportJSON:
		return newJSONExport(w, names, row, head)
	}
	t, err := NewCSV(w, names)
	if err != nil {
		return nil, err
	}
	return &export{write: func(f Finding) error { return t.Row(row(f)...) }, close: t.Close}, nil
}

// newJSONExport writes {"about": {...}, "findings": [...]} with one finding on
// each line. The values are as they were read, not prepared for a page.
func newJSONExport(w io.Writer, names []string, row func(Finding) []any, head exportHead) (*export, error) {
	about, err := json.Marshal(head)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(w, "{\"about\": %s,\n\"findings\": [", about); err != nil {
		return nil, err
	}
	first := true
	return &export{
		write: func(f Finding) error {
			var line strings.Builder
			if !first {
				line.WriteByte(',')
			}
			first = false
			line.WriteString("\n{")
			for i, v := range row(f) {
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
				fmt.Fprintf(&line, "%q: %s", names[i], value)
			}
			line.WriteByte('}')
			_, err := io.WriteString(w, line.String())
			return err
		},
		close: func() error { _, err := io.WriteString(w, "\n]}\n"); return err },
	}, nil
}
