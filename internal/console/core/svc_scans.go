package core

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Actions of scans in the audit log.
const (
	ActionScanStart  Action = "scan.start"
	ActionScanCancel Action = "scan.cancel"
)

// ScanService implements Scans. The queue is in the store, the engine works it
// off.
type ScanService struct {
	UnimplementedScans
	store  Store
	engine Engine
	now    func() time.Time

	stop StopOptions
	// stopping makes one stop, or one end of it, after the other.
	stopping sync.Mutex
}

// NewScanService makes the service. now may be nil.
func NewScanService(store Store, engine Engine, now func() time.Time) *ScanService {
	return &ScanService{store: store, engine: engine, now: clock(now)}
}

func (s *ScanService) List(ctx context.Context, p Principal, f ScanFilter, page Page) (List[Scan], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[Scan]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Scan], error) { return r.Scans(ctx, f, page) })
}

func (s *ScanService) Get(ctx context.Context, p Principal, id string) (Scan, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Scan{}, err
	}
	if err := checkID(id, "scan"); err != nil {
		return Scan{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Scan, error) { return r.Scan(ctx, id) })
}

func (s *ScanService) Targets(ctx context.Context, p Principal, id string, states []TargetState, page Page) (List[ScanTarget], error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return List[ScanTarget]{}, err
	}
	list, err := query(ctx, s.store, func(ctx context.Context, r Reader) (List[ScanTarget], error) {
		return r.ScanTargets(ctx, id, states, page)
	})
	if err != nil {
		return list, err
	}
	return list, s.phases(ctx, id, list.Items)
}

func (s *ScanService) Machines(ctx context.Context, p Principal, id string, f TargetFilter, page Page) (List[ScanTarget], error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return List[ScanTarget]{}, err
	}
	list, err := query(ctx, s.store, func(ctx context.Context, r Reader) (List[ScanTarget], error) { return r.TargetsOf(ctx, id, f, page) })
	if err != nil {
		return list, err
	}
	return list, s.phases(ctx, id, list.Items)
}

func (s *ScanService) CountMachines(ctx context.Context, p Principal, id string, f TargetFilter) (int, error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return 0, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (int, error) { return r.CountTargets(ctx, id, f) })
}

func (s *ScanService) OfDetection(ctx context.Context, p Principal, detectionID string) (DetectionRuns, error) {
	if err := p.Require(RoleViewer); err != nil {
		return DetectionRuns{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (DetectionRuns, error) { return r.RunsOf(ctx, detectionID) })
}

func (s *ScanService) FailedDetections(ctx context.Context, p Principal) (map[string]int, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (map[string]int, error) { return r.FailedDetections(ctx) })
}

func (s *ScanService) Times(ctx context.Context, p Principal, id string) (ScanTimes, error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return ScanTimes{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ScanTimes, error) { return r.ScanTimes(ctx, id) })
}

// phases asks the engine what it is doing on the machines that run.
func (s *ScanService) phases(ctx context.Context, id string, targets []ScanTarget) error {
	if !slices.ContainsFunc(targets, func(t ScanTarget) bool { return t.State == TargetRunning }) {
		return nil
	}
	phases, err := s.engine.Phases(ctx, id)
	if err != nil {
		return err
	}
	for i, t := range targets {
		if t.State == TargetRunning {
			targets[i].Phase = phases[t.Position]
		}
	}
	return nil
}

func (s *ScanService) Progress(ctx context.Context, p Principal, id string) (ScanProgress, error) {
	if err := p.Require(RoleViewer); err != nil {
		return ScanProgress{}, err
	}
	if err := checkID(id, "scan"); err != nil {
		return ScanProgress{}, err
	}
	var scan Scan
	var marks string
	running, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]ScanTarget, error) {
		var err error
		if scan, err = r.Scan(ctx, id); err != nil {
			return nil, err
		}
		if marks, err = r.ScanMarks(ctx, id); err != nil || !strings.ContainsRune(marks, rune(MarkRunning)) {
			return nil, err
		}
		list, err := r.ScanTargets(ctx, id, []TargetState{TargetRunning}, Page{Limit: MaxPageSize})
		return list.Items, err
	})
	if err != nil {
		return ScanProgress{}, err
	}
	if err := s.phases(ctx, id, running); err != nil {
		return ScanProgress{}, err
	}
	return NewProgress(scan, marks, running, s.now()), nil
}

func (s *ScanService) Changes(ctx context.Context, p Principal, id string, kinds []EventKind, page Page) (ScanChanges, error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return ScanChanges{}, err
	}
	for _, k := range kinds {
		if !slices.Contains(EventKinds(), k) {
			return ScanChanges{}, Invalidf("kind", "There is no change of the kind %q.", Visible(string(k), 40))
		}
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ScanChanges, error) { return r.ScanChanges(ctx, id, kinds, page) })
}

func (s *ScanService) Report(ctx context.Context, p Principal, id string, w io.Writer) error {
	if err := p.Require(RoleOperator); err != nil {
		return err
	}
	if _, err := s.Get(ctx, p, id); err != nil {
		return err
	}
	packed, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]byte, error) { return r.ScanReport(ctx, id) })
	if err != nil {
		return err
	}
	return WriteScanReport(w, packed)
}

// Start queues a scan of machines by id, by tag or both.
func (s *ScanService) Start(ctx context.Context, p Principal, in NewScan) (Scan, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Scan{}, err
	}
	if len(in.MachineIDs) > MaxSelection {
		return Scan{}, Invalidf("machine_ids", "At most %d machines can be named in one call. Use a tag for more.", MaxSelection)
	}
	// Only the scheduler has a schedule and a window.
	in.ScheduleID, in.StartBefore = "", time.Time{}
	var scan Scan
	err := s.store.Update(ctx, func(tx Tx) (err error) {
		if in.Once {
			if before, err := sentTwice(ctx, tx, p, s.now(), in); err != nil || before != nil {
				if before != nil {
					scan = *before
				}
				return err
			}
		}
		scan, err = QueueScan(ctx, tx, p, s.now(), in)
		return err
	})
	if err != nil {
		return Scan{}, err
	}
	s.engine.Wake()
	return scan, nil
}

// TwiceWithin is how long the same form counts as the same press of a button.
const TwiceWithin = 10 * time.Second

// sentTwice finds the scan that a person has started a moment ago with the same form, nil
// without one. It is asked in the transaction that makes the scan, so two that come at the
// same time make one.
func sentTwice(ctx context.Context, tx Reader, p Principal, now time.Time, in NewScan) (*Scan, error) {
	list, err := tx.Scans(ctx, ScanFilter{Kind: cmp.Or(in.Kind, KindScan), States: []ScanState{ScanQueued, ScanRunning}, Since: now.Add(-TwiceWithin)}, Page{Limit: MaxPageSize})
	if err != nil {
		return nil, err
	}
	var want []string // the machines, read when a scan could be the one
	for i, x := range list.Items {
		if x.RequestedBy.ID != p.Actor().ID || x.Trigger != TriggerManual || cmp.Or(x.Care, CareNormal) != cmp.Or(in.Care, CareNormal) || x.LogLevel != in.LogLevel ||
			x.Scope.All != in.All || !slices.Equal(x.Scope.Tags, in.Tags) {
			continue
		}
		if in.All || len(in.Tags) > 0 && len(in.MachineIDs) == 0 {
			return &list.Items[i], nil
		}
		if want == nil {
			ids := in.MachineIDs
			if in.NotCheckedBy != "" {
				if ids, err = notChecked(ctx, tx, in.NotCheckedBy); err != nil {
					return nil, err
				}
			}
			machines, err := tx.SelectMachines(ctx, ids, in.Tags)
			if err != nil {
				return nil, err
			}
			for _, m := range machines {
				want = append(want, m.ID)
			}
			slices.Sort(want)
		}
		if x.Machines != len(want) {
			continue
		}
		var have []string
		for page := (Page{Limit: MaxPageSize}); ; {
			targets, err := tx.ScanTargets(ctx, x.ID, nil, page)
			if err != nil {
				return nil, err
			}
			for _, t := range targets.Items {
				have = append(have, t.Machine.ID)
			}
			if page.Cursor = targets.Next; page.Cursor == "" {
				break
			}
		}
		if slices.Sort(have); slices.Equal(have, want) {
			return &list.Items[i], nil
		}
	}
	return nil, nil
}

// QueueScan writes a scan and its entry in the audit log. Everything that
// starts a scan goes through it: a person, the API, "check again", an access
// check of many machines and the scheduler. The caller wakes the engine after
// the transaction.
//
// Machines that are paused are left out. It is an error when a machine
// that was named does not exist, and when nothing is left to scan. While
// everything is stopped nothing gets into the queue.
func QueueScan(ctx context.Context, tx Tx, p Principal, now time.Time, in NewScan) (Scan, error) {
	if stop, err := StoredStop(ctx, tx); err != nil {
		return Scan{}, err
	} else if stop != nil {
		return Scan{}, stop.Err()
	}
	switch in.Kind {
	case "":
		in.Kind = KindScan
	case KindScan, KindAccess:
	default:
		return Scan{}, Invalidf("kind", "The kind is scan or access.")
	}
	if in.LogLevel != "" && !slices.Contains(LogLevels(), in.LogLevel) {
		return Scan{}, Invalidf("log_level", "The level of the log is steps, normal or everything.")
	}
	if err := checkCare(in.Care); err != nil {
		return Scan{}, err
	}
	if in.Trigger == "" {
		in.Trigger = TriggerManual
		if p.Kind == KindToken {
			in.Trigger = TriggerAPI
		}
	}
	var machines []Machine
	var err error
	named := len(in.MachineIDs)+len(in.Tags) > 0
	switch {
	case in.NotCheckedBy != "" && (in.All || named):
		return Scan{}, Invalidf("machine_ids", "Name machines and tags, or the scan whose rest is meant, not both.")
	case in.NotCheckedBy != "":
		var ids []string
		if ids, err = notChecked(ctx, tx, in.NotCheckedBy); err == nil && len(ids) == 0 {
			return Scan{}, Conflictf("This scan left no machine out that is still there.")
		}
		if err == nil {
			machines, err = tx.SelectMachines(ctx, ids, nil)
		}
	case in.All && named:
		return Scan{}, Invalidf("machine_ids", "Name machines and tags, or choose all machines, not both.")
	case in.All:
		yes := true
		machines, err = tx.SelectedMachines(ctx, MachineSelection{Filter: &MachineFilter{Enabled: &yes}})
	case !named:
		return Scan{}, Invalidf("machine_ids", "Name at least one machine or one tag.")
	default:
		machines, err = tx.SelectMachines(ctx, in.MachineIDs, in.Tags)
	}
	if err != nil {
		return Scan{}, err
	}
	if err := namedMachines(ctx, tx, in.MachineIDs, machines); err != nil {
		return Scan{}, err
	}
	if len(machines) == 0 {
		return Scan{}, noMachine(in)
	}
	scan := Scan{ID: NewID(), Kind: in.Kind, Trigger: in.Trigger, RequestedBy: p.Actor(), ScheduleID: in.ScheduleID, State: ScanQueued, Strict: in.Strict, Care: in.Care, LogLevel: in.LogLevel,
		Scope: ScopeOf(in, machines), Machines: len(machines), StartBefore: in.StartBefore, CreatedAt: now}
	targets := make([]ScanTarget, len(machines))
	for i, m := range machines {
		targets[i] = ScanTarget{ScanID: scan.ID, Position: i, Machine: m.Ref(), Target: m.Target, State: TargetQueued, OS: m.OS}
		if in.Kind == KindAccess {
			targets[i].Before = m.Before()
		}
	}
	cut, err := tx.CutOff(ctx)
	if err != nil {
		return Scan{}, err
	}
	setTurns(scan.ID, machines, cut, targets)
	if err := tx.InsertScan(ctx, scan, targets); err != nil {
		return Scan{}, err
	}
	entry := p.Entry(now, ActionScanStart, Object{Kind: "scan", ID: scan.ID})
	entry.Details = map[string]string{"kind": string(scan.Kind), "trigger": string(scan.Trigger), "machines": strconv.Itoa(len(machines))}
	if len(machines) == 1 {
		entry.Details["machine"] = machines[0].Name
	}
	if in.All {
		entry.Details["all"] = "true"
	}
	if in.LogLevel != "" {
		entry.Details["log"] = string(in.LogLevel)
	}
	if in.Care != "" {
		entry.Details["care"] = string(in.Care)
	}
	if len(in.Tags) > 0 {
		entry.Details["tags"] = strings.Join(in.Tags, ", ")
	}
	return scan, tx.AddAudit(ctx, entry)
}

// noMachine is the error when nothing is left to scan.
func noMachine(in NewScan) error {
	if len(in.Tags) > 0 {
		return Conflictf("There is no machine to scan. No machine has one of these tags, or all of them are paused.")
	}
	return Conflictf("There is no machine to scan, or all of them are paused.")
}

// setTurns gives each machine of a scan its place in the queue. The one whose
// last try is longest ago comes first, by day, so that a window that is too
// short leaves out others each night. The last try counts and not the last good
// scan: a machine that never answers would else come first for ever. cut has the
// machines whose last scan began and never came to its end. That was a try too,
// or one that ends the whole console each time would keep all others from their
// turn. Inside of one day chance decides, because neighbours by name often share a
// host. It is drawn from the ids, so it can be explained and repeated.
func setTurns(scanID string, machines []Machine, cut map[string]time.Time, targets []ScanTarget) {
	type place struct {
		at   int
		day  Day // "" sorts first: never tried
		lots [sha256.Size]byte
	}
	order := make([]place, len(machines))
	for i, m := range machines {
		order[i] = place{at: i, lots: sha256.Sum256([]byte(scanID + "/" + m.ID))}
		last := m.LastScanAt
		if at := cut[m.ID]; at.After(last) {
			last = at
		}
		if !last.IsZero() {
			order[i].day = DayOf(last)
		}
	}
	slices.SortFunc(order, func(a, b place) int {
		return cmp.Or(cmp.Compare(a.day, b.day), bytes.Compare(a.lots[:], b.lots[:]))
	})
	for turn, x := range order {
		targets[x.at].Turn = turn
	}
}

// notChecked lists the machines that a scan has no answer for and that still
// exist.
func notChecked(ctx context.Context, tx Reader, scanID string) ([]string, error) {
	if err := checkID(scanID, "scan"); err != nil {
		return nil, err
	}
	s, err := tx.Scan(ctx, scanID)
	if err != nil {
		return nil, err
	}
	if !s.State.Ended() {
		return nil, Conflictf("This scan has not ended yet.")
	}
	var ids []string
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := tx.ScanTargets(ctx, scanID, []TargetState{TargetFailed, TargetCancelled, TargetInterrupted, TargetSkipped}, page)
		if err != nil {
			return nil, err
		}
		for _, t := range list.Items {
			if t.Machine.ID != "" {
				ids = append(ids, t.Machine.ID)
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			return ids, nil
		}
	}
}

func (s *ScanService) Left(ctx context.Context, p Principal, id string) (int, error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return 0, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (int, error) {
		ids, err := notChecked(ctx, r, id)
		if err != nil || len(ids) == 0 {
			return 0, err
		}
		machines, err := r.SelectMachines(ctx, ids, nil)
		return len(machines), err
	})
}

// namedMachines refuses an id that is no machine. Machines that are paused
// are fine unless they are all there is.
func namedMachines(ctx context.Context, tx Reader, ids []string, found []Machine) error {
	have := make(map[string]bool, len(found))
	for _, m := range found {
		have[m.ID] = true
	}
	off := ""
	for _, id := range ids {
		if have[id] {
			continue
		}
		m, err := tx.Machine(ctx, id)
		if err == nil && m.Removed() {
			err = NotFoundf("This machine does not exist, or no longer.")
		}
		if err != nil {
			return err
		}
		off = m.Name
	}
	if len(found) == 0 && off != "" {
		return Conflictf("%s is paused. Let its scans go on first.", off)
	}
	return nil
}

// Cancel ends a scan at once. What it found so far stays, and the machines
// that were being read change nothing.
func (s *ScanService) Cancel(ctx context.Context, p Principal, id string) error {
	if err := p.Require(RoleOperator); err != nil {
		return err
	}
	if err := checkID(id, "scan"); err != nil {
		return err
	}
	now := s.now()
	err := s.store.Update(ctx, func(tx Tx) error {
		scan, err := tx.Scan(ctx, id)
		if err != nil {
			return err
		}
		if scan.State.Ended() {
			return Conflictf("This scan has ended already.")
		}
		if _, err := tx.CancelQueuedTargets(ctx, id, now); err != nil {
			return err
		}
		// The state decides. The engine drops the result of a machine whose
		// scan is cancelled by the time it is stored, so it does not matter how
		// far it was.
		scan.State, scan.FinishedAt, scan.EndedBy = ScanCancelled, now, p.Actor()
		if err := tx.UpdateScan(ctx, scan); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, ActionScanCancel, Object{Kind: "scan", ID: id}))
	})
	if err != nil {
		return err
	}
	s.engine.CancelScan(id)
	return nil
}

// CancelMachine ends the scan of one machine. What waits is taken out of the queue here, and
// what runs is ended by the engine, which then stores it as cancelled.
func (s *ScanService) CancelMachine(ctx context.Context, p Principal, id string, position int) error {
	if err := p.Require(RoleOperator); err != nil {
		return err
	}
	if err := checkID(id, "scan"); err != nil {
		return err
	}
	now := s.now()
	running := false
	why := stoppedBy + p.Actor().Public() + "."
	err := s.store.Update(ctx, func(tx Tx) error {
		scan, err := tx.Scan(ctx, id)
		if err != nil {
			return err
		}
		if scan.State.Ended() {
			return Conflictf("This scan has ended already.")
		}
		var t *ScanTarget
		for page := (Page{Limit: MaxPageSize}); t == nil; {
			list, err := tx.ScanTargets(ctx, id, nil, page)
			if err != nil {
				return err
			}
			if i := slices.IndexFunc(list.Items, func(t ScanTarget) bool { return t.Position == position }); i >= 0 {
				t = &list.Items[i]
			} else if page.Cursor = list.Next; page.Cursor == "" {
				return NotFoundf("This scan has no such machine.")
			}
		}
		if t.State.Ended() {
			return Conflictf("The scan is done with this machine already.")
		}
		if running = t.State == TargetRunning; !running {
			t.State, t.Error, t.FinishedAt = TargetCancelled, why, now
			if err := tx.UpdateScanTarget(ctx, *t); err != nil {
				return err
			}
		}
		e := p.Entry(now, ActionScanCancel, Object{Kind: "scan", ID: id})
		e.Details = map[string]string{"machine": t.Machine.Name}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return err
	}
	if running {
		s.engine.CancelTarget(id, position, why)
	}
	s.engine.Wake()
	return nil
}
