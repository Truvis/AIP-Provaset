package core_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// bench is a store with the parts around the services of scans, findings,
// exceptions, targets, filters, the overview and reviews.
type bench struct {
	t       *testing.T
	store   *store.Store
	engine  *benchEngine
	content *benchContent
	notices *benchNotifier
	mu      sync.Mutex
	at      time.Time
	// feed names the detections whose results come from version data alone.
	feed map[string]bool
}

var (
	bg         = context.Background()
	benchStart = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	viewer   = benchUser("vera", core.RoleViewer)
	operator = benchUser("otto", core.RoleOperator)
	admin    = benchUser("ada", core.RoleAdmin)
	reviewer = benchUser("rita", core.RoleReviewer)
)

func benchUser(name string, roles ...core.Role) core.Principal {
	return core.Principal{Kind: core.KindUser, ID: name + "-id", UserID: name + "-id", Name: name, DisplayName: strings.ToUpper(name[:1]) + name[1:] + " Example", Roles: roles, Address: "192.0.2.7"}
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{t: t, engine: &benchEngine{}, content: &benchContent{}, notices: &benchNotifier{}, at: benchStart}
	s, err := store.Open(bg, filepath.Join(t.TempDir(), "console.db"), store.Options{Now: b.now, Compare: vercmp.Compare})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	b.store = s
	b.update(func(tx core.Tx) error {
		for _, p := range []core.Principal{viewer, operator, admin, reviewer} {
			if err := tx.InsertUser(bg, core.UserAuth{User: core.User{ID: p.UserID, Name: p.Name, DisplayName: p.DisplayName, Roles: p.Roles, CreatedAt: benchStart, PasswordChangedAt: benchStart}, PasswordHash: "x"}); err != nil {
				return err
			}
		}
		return nil
	})
	return b
}

func (b *bench) now() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.at
}

func (b *bench) wait(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.at = b.at.Add(d)
}

func (b *bench) update(f func(tx core.Tx) error) {
	b.t.Helper()
	if err := b.store.Update(bg, f); err != nil {
		b.t.Fatal(err)
	}
}

// ask runs one query.
func ask[T any](b *bench, f func(r core.Reader) (T, error)) T {
	b.t.Helper()
	var out T
	if err := b.store.View(bg, func(r core.Reader) (err error) { out, err = f(r); return err }); err != nil {
		b.t.Fatal(err)
	}
	return out
}

func (b *bench) machine(name string, tags ...string) core.Machine {
	b.t.Helper()
	return b.machineTried(name, time.Time{}, tags...)
}

// machineTried is a machine whose last scan was at a time. The queue takes the
// one first whose last try is longest ago.
func (b *bench) machineTried(name string, at time.Time, tags ...string) core.Machine {
	b.t.Helper()
	m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessSSH, Target: "ssh://provaset@" + name + ":22", Tags: append([]string{}, tags...), Enabled: true,
		HostKey: core.HostKeyNone, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: b.now(), LastScanAt: at}
	b.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
	return m
}

// finding is what a scan reports. The digest of the detection is always the
// same one, unless a test says otherwise.
func benchFinding(id string, v model.Verdict, p model.Level) *model.Finding {
	return &model.Finding{ID: id, Title: "Title of " + id, Verdict: v, Basis: model.BasisConditionMet, Severity: model.Severity{Label: p}, Priority: p, Tier: model.TierT1,
		Package: "openssh-server", InstalledVersion: "1.0", FixedVersion: "1.5",
		MatchedRow: &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh", Fixed: "1.5", Status: model.StatusFixed}}
}

// scanned stores the findings of one good scan of a machine. Detections that
// were found before and are not named count as fixed.
func (b *bench) scanned(m core.Machine, digest string, findings ...*model.Finding) map[string]core.Finding {
	b.t.Helper()
	now := b.now()
	scan := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), State: core.ScanCompleted, CreatedAt: now, FinishedAt: now}
	b.update(func(tx core.Tx) error {
		if err := tx.InsertScan(bg, scan, []core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, FinishedAt: now}}); err != nil {
			return err
		}
		m, err := tx.Machine(bg, m.ID)
		if err != nil {
			return err
		}
		current, err := tx.FindingsOfMachine(bg, m.ID)
		if err != nil {
			return err
		}
		res := core.MachineResult{State: core.TargetCompleted, Report: &model.TargetReport{}}
		for id := range current {
			if !slices.ContainsFunc(findings, func(f *model.Finding) bool { return f.ID == id }) {
				res.Results = append(res.Results, core.DetectionResult{DetectionID: id, Finding: benchFinding(id, model.VerdictNotAffected, model.LevelLow)})
			}
		}
		for _, f := range findings {
			r := core.DetectionResult{DetectionID: f.ID, Finding: f}
			if b.feed[f.ID] {
				r.Origin = core.OriginFeed
			}
			res.Results = append(res.Results, r)
		}
		var policy *core.TargetPolicy
		if p, err := tx.TargetPolicy(bg); err == nil {
			policy = &p
		} else if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		changes := core.ApplyScan(m, current, res, core.ScanStamp{ScanID: scan.ID, At: now, ContentVersion: 1, Policy: policy,
			Content: func(string) (core.ContentEntry, bool) { return core.ContentEntry{SHA256: digest}, true }}, core.NewID)
		if err := tx.SaveFindings(bg, changes, core.System("engine").Actor()); err != nil {
			return err
		}
		uses := map[string]core.SeenUse{} // the engine keeps the answers beside the findings
		for _, f := range findings {
			if f.InUse != nil || f.Applies != nil {
				uses[f.ID] = core.SeenUse{Use: f.InUse, Applies: f.Applies}
			}
		}
		if err := tx.SaveUse(bg, m.ID, uses); err != nil {
			return err
		}
		if err := tx.MarkScanned(bg, m.ID, core.ScanMark{At: now, OS: "Debian", Access: core.AccessState{Level: core.AccessFull, Since: now}}); err != nil {
			return err
		}
		return core.AfterMachine(bg, tx, b.notices, core.MachineScanned{Machine: m, ScanID: scan.ID, ScanAt: now, StartedAt: now, Now: now, Changes: changes})
	})
	return ask(b, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) })
}

// audit lists the actions in the audit log, the oldest first.
func (b *bench) audit() []core.AuditEntry {
	b.t.Helper()
	list := ask(b, func(r core.Reader) (core.List[core.AuditEntry], error) {
		return r.AuditEntries(bg, core.AuditFilter{}, core.Page{Limit: core.MaxPageSize})
	}).Items
	slices.Reverse(list)
	return list
}

// audited fails unless the last entry is the action, done by the principal.
func (b *bench) audited(p core.Principal, action core.Action) core.AuditEntry {
	b.t.Helper()
	list := b.audit()
	if len(list) == 0 {
		b.t.Fatalf("nothing is in the audit log, want %s", action)
	}
	last := list[len(list)-1]
	if last.Action != action || last.By.Kind != p.Kind || last.By.ID != p.ID || last.By.Name != p.Name || last.Address != p.Address || last.Outcome != core.OutcomeOK {
		b.t.Fatalf("the last entry is %+v, want %s by %s", last, action, p.Name)
	}
	return last
}

func wantError(t *testing.T, err error, code core.Code, words ...string) {
	t.Helper()
	var e *core.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("got %v, want an error of code %s", err, code)
	}
	for _, w := range words {
		if !strings.Contains(e.Message, w) {
			t.Errorf("the message is %q and should have %q", e.Message, w)
		}
	}
	if e.Message == "" {
		t.Error("the error has no message for people")
	}
}

func no(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type benchEngine struct {
	core.UnimplementedEngine
	woken     int
	cancelled []string
	phases    map[int]core.ScanPhase
	facts     func(m core.Machine, det *model.Detection) (*model.Facts, error)
}

func (e *benchEngine) Wake()                { e.woken++ }
func (e *benchEngine) CancelScan(id string) { e.cancelled = append(e.cancelled, id) }
func (e *benchEngine) Phases(context.Context, string) (map[int]core.ScanPhase, error) {
	return e.phases, nil
}
func (e *benchEngine) CollectFacts(_ context.Context, m core.Machine, det *model.Detection) (*model.Facts, error) {
	return e.facts(m, det)
}

type benchContent struct {
	core.UnimplementedContent
	status core.ContentStatus
	dets   map[string]*model.Detection
	asking map[string][]string
	unread map[string]bool // detections that no person has read
}

func (c *benchContent) Status(context.Context, core.Principal) (core.ContentStatus, error) {
	return c.status, nil
}
func (c *benchContent) Asking(fact string) []string                { return c.asking[fact] }
func (c *benchContent) ActiveDetection(id string) *model.Detection { return c.dets[id] }
func (c *benchContent) Automatic(id string) bool                   { return c.unread[id] }

type benchNotifier struct {
	list []core.Notice
	err  error
}

func (n *benchNotifier) Notify(_ context.Context, _ core.Tx, x core.Notice) error {
	n.list = append(n.list, x)
	return n.err
}
