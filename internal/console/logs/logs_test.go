package logs

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/console/store"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/scan"
	"provaset/internal/vercmp"
)

var (
	bg    = context.Background()
	start = time.Date(2026, 12, 25, 5, 12, 0, 0, time.UTC)

	viewer   = person("vera", core.RoleViewer)
	reviewer = person("rosa", core.RoleReviewer)
	operator = person("otto", core.RoleOperator)
	admin    = person("ada", core.RoleAdmin)
)

func person(name string, roles ...core.Role) core.Principal {
	return core.Principal{Kind: core.KindUser, ID: name + "-id", UserID: name + "-id", Name: name, Roles: roles}
}

func no(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// sets is the content by version. The highest one is in use.
type sets map[int64]*content.Set

func (s sets) SetOf(_ context.Context, version int64) (*content.Set, int64, error) {
	if set := s[version]; set != nil {
		return set, version, nil
	}
	active := int64(0)
	for v := range s {
		active = max(active, v)
	}
	return s[active], active, nil
}

// live is an engine that knows one running machine.
type live struct {
	core.UnimplementedEngine
	scan string
	log  *runlog.Recorder
}

func (l *live) Log(_ context.Context, scanID string, position, after int) (*core.LiveLog, error) {
	if l.log == nil || scanID != l.scan || position != 0 {
		return nil, nil
	}
	return l.log.Live(after), nil
}

type bench struct {
	*Service
	t      testing.TB
	store  *store.Store
	sets   sets
	engine *live
	at     time.Time
}

func newBench(t testing.TB) *bench {
	t.Helper()
	return benchOn(t, filepath.Join(t.TempDir(), "console.db"))
}

func benchOn(t testing.TB, file string) *bench {
	t.Helper()
	b := &bench{t: t, sets: sets{}, engine: &live{}, at: start}
	var err error
	b.store, err = store.Open(bg, file, store.Options{Now: b.time, Compare: vercmp.Compare})
	no(t, err)
	t.Cleanup(func() { b.store.Close() })
	b.Service = New(Options{Store: b.store, Engine: b.engine, Sets: b.sets, Lines: NewRing(start), Steps: 400 * 24 * time.Hour, Now: b.time})
	return b
}

func (b *bench) time() time.Time { return b.at }

func (b *bench) update(f func(tx core.Tx) error) {
	b.t.Helper()
	no(b.t, b.store.Update(bg, f))
}

// set makes the content of a version: the detections of the repository, and lines of
// version data by "distro release".
func (b *bench) set(version int64, data map[string][]string) *content.Set {
	b.t.Helper()
	files, err := filepath.Glob("../../../content/detections/*.json")
	no(b.t, err)
	set := &content.Set{Verified: true, Index: &model.Index{ContentVersion: version, GeneratedAt: start, ExpiresAt: start.AddDate(1, 0, 0)}}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		no(b.t, err)
		det, issues := eval.Lint(raw)
		if det == nil {
			b.t.Fatalf("%s: %v", f, issues)
		}
		set.Detections = append(set.Detections, det)
	}
	var loaded []rows.Loaded
	for name, lines := range data {
		distro, release, _ := strings.Cut(name, " ")
		complete := true
		e := model.Bundle{Kind: model.BundleRows, Distro: distro, Release: release, Complete: &complete, Records: len(lines), Feed: "test-feed", FeedTime: start, URL: "https://feed.example/{id}", Licence: "CC0-1.0"}
		e.Path = model.BundlePath(e)
		head := fmt.Sprintf(`{"kind":"rows","schema_version":"1.0","distro":%q,"release":%q,"ecosystem":"deb","package_kind":"source","feed":"test-feed","feed_time":%q,"url":"https://feed.example/{id}","licence":"CC0-1.0"}`, distro, release, start.Format(time.RFC3339))
		f, err := rows.Parse(e, []byte(head+"\n"+strings.Join(lines, "\n")+"\n"))
		no(b.t, err)
		if len(f.Skipped) > 0 {
			b.t.Fatalf("%+v", f.Skipped)
		}
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	set.Rows = rows.New(loaded, set.Index)
	b.sets[version] = set
	return set
}

func (b *bench) machine(name string, kind core.AccessKind, target string, tags ...string) core.Machine {
	b.t.Helper()
	m := core.Machine{ID: core.NewID(), Name: name, Kind: kind, Target: target, Tags: append([]string{}, tags...), Enabled: true, Owner: "Platform", HostKey: core.HostKeyNone, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: b.at}
	b.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
	return m
}

// scan reads a directory with the real scanner as if it were the machine, and stores
// the log, the facts and the findings that are asked for.
func (b *bench) scan(m core.Machine, root string, version int64, edit ...func(*runlog.End, *model.Facts)) core.Scan {
	b.t.Helper()
	b.at = b.at.Add(time.Hour)
	s := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), State: core.ScanCompleted, ContentVersion: version, CreatedAt: b.at, StartedAt: b.at, FinishedAt: b.at.Add(time.Second)}
	rec := runlog.New(core.RunLog{Kind: core.LogKindOf(s.Kind, m.Kind), ScanID: s.ID, Machine: m.Ref(), Level: core.LogEverything, Engine: scan.Version(), ContentVersion: version, StartedAt: b.at})
	var end runlog.End
	state := core.TargetCompleted
	if root != "" {
		rep, err := scan.Run(bg, b.sets[version], []string{"rootfs:" + root}, scan.Options{Trace: func(string) *model.Tracer { return rec.Tracer() }, OnFacts: func(_ string, f *model.Facts) {
			for _, e := range edit {
				e(&end, f)
			}
			rec.KeepFacts(f)
		}})
		no(b.t, err)
		if rep.Targets[0].Error != "" {
			b.t.Fatal(rep.Targets[0].Error)
		}
	} else {
		state = core.TargetFailed
		end = runlog.End{Result: core.LogFailed, Cause: string(core.ErrorLogin), Error: "ssh: unable to authenticate"}
		rec.Step(time.Now(), model.TraceEvent{Stage: model.StageLogin, Event: model.TraceLogin, Result: model.TraceRefused, Why: model.WhyKeyRefused, Key: "fleet"})
	}
	end.Stored = &model.TraceEvent{Stage: model.StageStore, Event: model.TraceStored, Result: model.TraceOK}
	b.update(func(tx core.Tx) error {
		if err := tx.InsertScan(bg, s, []core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: state, StartedAt: b.at, FinishedAt: b.at}}); err != nil {
			return err
		}
		mark := core.ScanMark{At: b.at, ScanID: s.ID, OS: "Debian GNU/Linux 12", Access: core.AccessState{Level: core.AccessFull}}
		if state == core.TargetFailed {
			mark.Error, mark.Access = "ssh: unable to authenticate", core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorLogin}
		}
		if err := tx.MarkScanned(bg, m.ID, mark); err != nil {
			return err
		}
		return tx.SaveRunLog(bg, rec.Record(end))
	})
	return s
}

// facts reads a directory as a scan with the content of a version does.
func (b *bench) facts(root string, version int64) *model.Facts {
	b.t.Helper()
	f, err := scan.Facts(bg, "rootfs:"+root, b.sets[version].Detections, scan.Options{})
	no(b.t, err)
	return f
}

func debian(t testing.TB, edit map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "root")
	no(t, os.CopyFS(root, os.DirFS("../../collect/testdata/rootfs/debian12")))
	for name, text := range edit {
		file := filepath.Join(root, name)
		no(t, os.MkdirAll(filepath.Dir(file), 0o755))
		no(t, os.WriteFile(file, []byte(text), 0o644))
	}
	return root
}

var sample = map[string][]string{
	"debian 12": {`{"package":"openssh","unfixed":["2098-0001"],"fixed":{"1:9.0-1":["2098-0002"]}}`, `{"package":"xz-utils","unfixed":["2098-0003"]}`},
	"debian 13": {`{"package":"openssh","unfixed":["2098-0004"]}`},
}

// TestRolesSeeWhatTheyMay goes through every line of a log at the highest level for each
// role: a viewer never gets a command, a path or a word of the scanner, a reviewer the
// decisions on top, and an operator everything.
func TestRolesSeeWhatTheyMay(t *testing.T) {
	b := newBench(t)
	b.set(42, sample)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01.example.internal:22")
	s := b.scan(m, debian(t, nil), 42, func(end *runlog.End, f *model.Facts) {
		end.Lost = []string{"listeners"}
		end.Until = start.AddDate(0, 0, -1)
	})
	text := func(p core.Principal, q core.LogQuery) (core.MachineLog, string) {
		t.Helper()
		l, err := b.Of(bg, p, s.ID, 0, q)
		no(t, err)
		data, err := json.Marshal(l)
		no(t, err)
		return l, string(data)
	}
	all := core.LogQuery{All: true}
	op, opText := text(operator, all)
	if !op.Commands || !op.Download || len(op.Lines) != core.MaxLogPage || !op.More || !strings.Contains(opText, "/etc/ssh/sshd_config") || !strings.Contains(opText, `"ev":"compare"`) {
		t.Errorf("the operator: %d lines, more %v", len(op.Lines), op.More)
	}
	rv, rvText := text(reviewer, all)
	if rv.Commands || !strings.Contains(rvText, `"ev":"condition"`) || !strings.Contains(rvText, `"ev":"row"`) {
		t.Errorf("the reviewer: %s", rvText)
	}
	vi, viText := text(viewer, all)
	for name, got := range map[string]string{"viewer": viText, "reviewer": rvText} {
		for _, bad := range []string{`"argv"`, `"path"`, `"ev":"file"`, `"ev":"dir"`, `"msg"`, `"addr"`, "sshd_config", "/var/lib/dpkg", "provaset@"} {
			if strings.Contains(got, bad) {
				t.Errorf("the %s sees %s", name, bad)
			}
		}
	}
	if strings.Contains(viText, `"ev":"row"`) || strings.Contains(viText, `"ev":"condition"`) || strings.Contains(viText, "/etc/") {
		t.Errorf("the viewer sees the decisions or a path: %s", viText)
	}
	if len(vi.Lines) < 5 || vi.Run.Result != core.LogPart || vi.Run.Cause != core.CauseReadLess {
		t.Errorf("the viewer: %+v", vi.Run)
	}
	// All lines and not only the first page: a condition reads files, and their names are
	// the names of its facts.
	conditions := 0
	for _, p := range []core.Principal{viewer, reviewer, operator} {
		paths := 0
		for q := all; ; {
			l, got := text(p, q)
			paths += strings.Count(got, "/etc/") + strings.Count(got, "kv./")
			for _, line := range l.Lines {
				if p.Name == reviewer.Name && line.Event == model.TraceCondition && slices.Contains(line.Reads, "kv") {
					conditions++
				}
			}
			if q.After = l.Last; !l.More {
				break
			}
		}
		if (paths > 0) != (p.Name == operator.Name) {
			t.Errorf("%s sees %d paths", p.Name, paths)
		}
		if l, _ := text(p, core.LogQuery{All: true, Text: "/etc/"}); (len(l.Lines) > 0) != (p.Name == operator.Name) {
			t.Errorf("%s searches for a path and finds %d lines", p.Name, len(l.Lines))
		}
	}
	if conditions == 0 {
		t.Error("no condition of the sample reads a file, so this proves nothing")
	}
	// Who may not see a path does not learn it by a search.
	for _, p := range []core.Principal{viewer, reviewer} {
		if l, _ := text(p, core.LogQuery{All: true, Text: "dpkg/status"}); len(l.Lines) != 0 {
			t.Errorf("%s finds a path: %+v", p.Name, l.Lines)
		}
		if list, err := b.List(bg, p, core.LogFilter{Query: "dpkg/status"}, core.Page{}); err != nil || len(list.Items) != 0 {
			t.Errorf("%s finds a path in the list: %+v, %v", p.Name, list.Items, err)
		}
		if err := b.Download(bg, p, s.ID, 0, io.Discard); !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s downloads the log: %v", p.Name, err)
		}
		if _, err := b.Facts(bg, p, s.ID, 0, "", core.Page{}); !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s reads the facts: %v", p.Name, err)
		}
		if _, err := b.Bundle(bg, p, s.ID, 0, core.BundleQuery{}); !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s makes a bundle: %v", p.Name, err)
		}
		if _, err := b.Everything(bg, p, m.ID, 1); !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s raises the level: %v", p.Name, err)
		}
	}
	if list, err := b.List(bg, operator, core.LogFilter{Query: "dpkg/status"}, core.Page{}); err != nil || len(list.Items) != 1 || list.Searched != 1 {
		t.Errorf("the operator finds it: %+v, %v", list, err)
	}

	// The first look has the steps and what went wrong.
	short, _ := text(operator, core.LogQuery{})
	if len(short.Lines) >= 40 || short.Lines[0].Event == model.TraceCommand && short.Lines[0].Under == 0 {
		t.Errorf("%d lines at the first look", len(short.Lines))
	}
	// Every filter leaves only what fits, and the pages of a log join without a gap.
	for _, q := range []core.LogQuery{{All: true, Detection: "CVE-2024-6387"}, {All: true, Part: "sshd"}, {All: true, Stage: model.StageDecide, Detection: "CVE-2024-6387"}, {All: true, Text: "OPENSSH"}} {
		l, _ := text(operator, q)
		if len(l.Lines) == 0 || len(l.Lines) == core.MaxLogPage {
			t.Errorf("%+v leaves %d lines", q, len(l.Lines))
		}
		for _, line := range l.Lines {
			if q.Stage != "" && line.Stage != q.Stage || q.Part != "" && line.Fact != q.Part {
				t.Errorf("%+v leaves %+v", q, line)
			}
		}
	}
	seen, last := map[int]bool{}, 0
	for q := (core.LogQuery{All: true, Limit: 70}); ; q.After = last {
		l, _ := text(operator, q)
		for _, line := range l.Lines {
			if seen[line.N] {
				t.Fatalf("line %d comes twice", line.N)
			}
			seen[line.N] = true
		}
		if last = l.Last; !l.More {
			break
		}
	}
	if len(seen) != op.Run.Lines {
		t.Errorf("%d of %d lines on all pages", len(seen), op.Run.Lines)
	}
	if _, err := b.Of(bg, viewer, s.ID, 1, all); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("a machine that is not in the scan: %v", err)
	}
	if _, err := b.Of(bg, core.Principal{}, s.ID, 0, all); !errors.Is(err, core.ErrUnauthenticated) {
		t.Errorf("nobody: %v", err)
	}
}

// TestCureAndElsewhere: a problem has its repair for those who may see it, and is found
// on other machines by what it is and not by where.
func TestCureAndElsewhere(t *testing.T) {
	b := newBench(t)
	b.set(42, nil)
	fact := func(end *runlog.End, f *model.Facts) {}
	var scans []core.Scan
	for _, name := range []string{"a", "b", "c"} {
		m := b.machine(name, core.AccessSSH, "ssh://provaset@"+name+":22")
		b.at = b.at.Add(time.Minute)
		s := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), State: core.ScanCompleted, CreatedAt: b.at, StartedAt: b.at}
		rec := runlog.New(core.RunLog{Kind: core.LogSSH, ScanID: s.ID, Machine: m.Ref(), StartedAt: b.at})
		why := model.WhyPermission
		if name == "c" {
			why = model.WhyTooLarge
		}
		rec.Step(time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: "kv./etc/cups/cups-browsed.conf", Result: model.TraceUnknown, Why: why, Msg: "/etc/cups/cups-browsed.conf: permission denied", Missing: []string{"kv./etc/cups/cups-browsed.conf"}, Asked: []string{"CVE-2024-47176"}, AskedN: 1})
		b.update(func(tx core.Tx) error {
			if err := tx.InsertScan(bg, s, []core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted}}); err != nil {
				return err
			}
			return tx.SaveRunLog(bg, rec.Record(runlog.End{}))
		})
		scans = append(scans, s)
	}
	_ = fact
	l, err := b.Of(bg, operator, scans[0].ID, 0, core.LogQuery{})
	no(t, err)
	line := l.Lines[0]
	if !line.Problem || line.Text != "Settings of cups-browsed could not be read: permission denied" || line.Cure == nil || len(line.Cure.Commands) != 1 || line.Cure.Commands[0].Text != "sudo setfacl -m u:provaset:r /etc/cups/cups-browsed.conf" || !strings.Contains(line.Cure.Text, "Asked for by CVE-2024-47176") {
		t.Errorf("the operator: %+v, %+v", line, line.Cure)
	}
	l, err = b.Of(bg, viewer, scans[0].ID, 0, core.LogQuery{})
	no(t, err)
	if c := l.Lines[0].Cure; c == nil || len(c.Commands) != 0 || c.How != "" || l.Lines[0].Fact != "kv" || l.Lines[0].Part != "Settings of cups-browsed" {
		t.Errorf("the viewer: %+v, %+v", l.Lines[0], c)
	}
	e, err := b.Elsewhere(bg, viewer, scans[0].ID, 0, line.N)
	if err != nil || e.Machines != 1 || len(e.First) != 1 || e.First[0].Name != "b" || strings.Contains(e.Query+e.Same, "cups") || strings.Contains(e.Query+e.Same, core.SameLine(&line.TraceEvent)) {
		t.Errorf("elsewhere: %+v, %v", e, err)
	}
	f := core.LogFilter{Same: e.Same}
	if list, err := b.List(bg, viewer, f, core.Page{}); err != nil || list.Total != 2 || list.Causes[core.CauseNotRead] != 2 || len(list.Detections) != 1 || list.Detections[0].Runs != 2 {
		t.Errorf("the list of the same line: %+v, %v", list, err)
	}
	q, err := url.ParseQuery(e.Query)
	no(t, err)
	if f, err = core.ParseLogFilter(q); err != nil || f.Same != e.Same {
		t.Errorf("the address of the list: %+v, %v", f, err)
	}
	// Whoever has the digest of a line can try which path it is, so no address takes one.
	if _, err := core.ParseLogFilter(url.Values{"same": {core.SameLine(&line.TraceEvent)}}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("the digest of a path in an address: %v", err)
	}
	if _, err := b.Elsewhere(bg, viewer, scans[0].ID, 0, 99); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("a line that is not there: %v", err)
	}
	groups, err := b.Groups(bg, viewer, core.LogFilter{}, core.LogsByDetection)
	if err != nil || len(groups.Groups) != 1 || groups.Groups[0].Key != "CVE-2024-47176" || groups.Groups[0].Runs != 3 || len(groups.Groups[0].First) != 3 || groups.Groups[0].Title == "CVE-2024-47176" {
		t.Errorf("by detection: %+v, %v", groups, err)
	}
	for _, by := range core.LogGroupBys() {
		if _, err := b.Groups(bg, viewer, core.LogFilter{Days: 7}, by); err != nil {
			t.Errorf("by %s: %v", by, err)
		}
	}
	if _, err := b.Groups(bg, viewer, core.LogFilter{}, "owner"); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("by something else: %v", err)
	}
}

// TestWhy has the answers that need the console: what is on the list, what somebody has
// accepted, a last scan that failed, a detection that failed, and content that has
// changed.
func TestWhy(t *testing.T) {
	b := newBench(t)
	b.set(41, nil)
	b.set(42, sample)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22", "web")
	fresh := b.machine("new-01", core.AccessSSH, "ssh://provaset@new-01:22")
	shop := b.machine("shop", core.AccessWeb, "https://shop.example.com")
	b.scan(m, debian(t, nil), 42)
	ask := func(m core.Machine, id string) core.MachineWhy {
		t.Helper()
		w, err := b.Why(bg, operator, m.ID, id)
		no(t, err)
		return w
	}
	for id, want := range map[string]model.WhyAnswer{"cve-2098-0002": model.AnswerRepaired, "CVE-2098-0003": model.AnswerNotInstalled, "CVE-2098-0004": model.AnswerNoStatement, "CVE-2026-990012": model.AnswerNoData} {
		if w := ask(m, id); w.Answer != want || w.ScanContent != 42 || w.ContentVersion != 42 || w.ReadAt.IsZero() || w.ScanID == "" || w.Fault {
			t.Errorf("%s: %s, %+v", id, w.Answer, w)
		}
	}
	// The computation has the flaw and the list does not: a fault of the product.
	if w := ask(m, "CVE-2098-0001"); w.Answer != model.AnswerHasIt || !w.Fault {
		t.Errorf("a flaw that the scan should have stored: %+v", w)
	}
	last := func() core.RunLog {
		list, err := b.List(bg, viewer, core.LogFilter{MachineID: m.ID}, core.Page{})
		no(t, err)
		return list.Items[0]
	}
	finding := func(id string, edit func(*core.Finding)) {
		f := core.Finding{ID: core.NewID(), Machine: m.Ref(), Kind: m.Kind, DetectionID: id, Title: id, State: core.FindingOpen, Status: core.FindingOpen, Verdict: model.VerdictExposed, Origin: core.OriginFeed, Basis: model.BasisUnconditional, Severity: model.LevelHigh, Priority: model.LevelHigh, Tier: model.TierT2,
			Package: "openssh-server", InstalledVersion: "1:9.2p1-2+deb12u2", FirstSeenAt: b.at, OpenedAt: b.at, LastSeenAt: b.at, LastScanID: last().ScanID, Work: core.Work{State: core.WorkNone}, Fix: core.Fix{Kind: core.FixNone, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh"}}
		if edit != nil {
			edit(&f)
		}
		b.update(func(tx core.Tx) error {
			return tx.SaveFindings(bg, []core.FindingChange{{Finding: f, New: true, Result: &model.Finding{ID: id, Title: id, Verdict: f.Verdict}, Events: []core.FindingEvent{{FindingID: f.ID, At: b.at, Kind: core.EventOpened, Cause: core.CauseMachine, After: f.Snapshot(b.at)}}}}, operator.Actor())
		})
	}
	finding("CVE-2098-0001", nil)
	if w := ask(m, "CVE-2098-0001"); w.Fault || w.FindingID == "" || w.Status != core.FindingOpen || !strings.Contains(w.Sentence, "on the list of open findings") {
		t.Errorf("on the list: %+v", w)
	}
	// On the list, and the computation says repaired: the list counts.
	finding("CVE-2098-0002", nil)
	if w := ask(m, "CVE-2098-0002"); w.Answer != model.AnswerHasIt || !w.Fault {
		t.Errorf("another answer than the list: %+v", w)
	}
	if w := ask(fresh, "CVE-2098-0002"); w.Answer != model.AnswerNotRead || w.Mark != model.MarkUnknown || !strings.Contains(w.Sentence, "No scan has read it yet") {
		t.Errorf("never read: %+v", w)
	}
	if w := ask(shop, "CVE-2024-6387"); w.Answer != model.AnswerNotRun {
		t.Errorf("no probe: %+v", w)
	}
	if w := ask(shop, "CVE-2021-23017"); w.Answer != model.AnswerNotRead {
		t.Errorf("a web address that has not answered: %+v", w)
	}
	if w := ask(shop, "CVE-2098-0003"); w.Answer != model.AnswerNotRun || w.Mark != model.MarkUnknown {
		t.Errorf("version data and a web address: %+v", w)
	}

	// The last scan failed: what was good is not known any more.
	b.scan(m, "", 42)
	w := ask(m, "CVE-2098-0003")
	if w.Answer != model.AnswerNotRead || w.Since.IsZero() || w.ErrorKind != core.ErrorLogin || !strings.Contains(w.Sentence, "On 25 December 2026 the answer was: not installed") {
		t.Errorf("after a scan that failed: %+v", w)
	}
	if w := ask(m, "CVE-2098-0001"); w.Answer != model.AnswerHasIt {
		t.Errorf("a finding stays after a scan that failed: %+v", w)
	}

	// New content knows a flaw that the scan could not know, and the page says with
	// which content it was computed.
	b.scan(m, debian(t, nil), 41)
	if w := ask(m, "CVE-2098-0003"); w.Answer != model.AnswerNotInstalled || w.ContentVersion != 42 || w.ScanContent != 41 || w.Fault {
		t.Errorf("computed with newer content: %+v", w)
	}

	// All machines, and by detection.
	o, err := b.WhyAll(bg, viewer, "CVE-2098-0003", core.WhyFilter{}, core.Page{})
	no(t, err)
	if o.Machines != 3 || o.Marks[model.MarkHasNot] != 1 || o.Marks[model.MarkUnknown] != 2 || len(o.Items) != 3 || o.Items[2].Machine.Name != "web-01" {
		t.Errorf("all machines: %+v", o)
	}
	if o, err = b.WhyAll(bg, viewer, "CVE-2098-0003", core.WhyFilter{Mark: model.MarkHasNot, Tag: "WEB"}, core.Page{}); err != nil || len(o.Items) != 1 || o.Machines != 3 {
		t.Errorf("one mark: %+v, %v", o, err)
	}
	if o, err = b.WhyAll(bg, viewer, "cve-2024-6387", core.WhyFilter{}, core.Page{Limit: 2}); err != nil || o.Title == "" || len(o.Items) != 2 || o.Next == "" {
		t.Errorf("by detection: %+v, %v", o, err)
	}
	if _, err := b.Why(bg, viewer, m.ID, "openssl"); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("no CVE: %v", err)
	}
	if w, err := b.Why(bg, viewer, m.ID, "CVE-2024-6387"); err != nil || len(w.Steps) != 0 {
		t.Errorf("a viewer sees the rows: %+v, %v", w.Steps, err)
	}
	if w, err := b.Why(bg, reviewer, m.ID, "CVE-2024-6387"); err != nil || len(w.Steps) == 0 {
		t.Errorf("a reviewer sees no rows: %v", err)
	}
}

// TestBrokenDetection: what a detection could not say in the scan is not known, also
// when the computation has an answer now.
func TestBrokenDetection(t *testing.T) {
	b := newBench(t)
	b.set(42, nil)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
	s := b.scan(m, debian(t, nil), 42)
	b.update(func(tx core.Tx) error {
		run, err := tx.RunLogOf(bg, s.ID, 0)
		if err != nil {
			return err
		}
		lines, err := tx.RunLogLines(bg, run.ID, core.LogSteps)
		if err != nil {
			return err
		}
		digest, err := tx.FactsOfRun(bg, run.ID)
		if err != nil {
			return err
		}
		doc, err := tx.FactsDocument(bg, digest)
		if err != nil {
			return err
		}
		next := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), State: core.ScanCompleted, ContentVersion: 42, CreatedAt: b.at}
		if err := tx.InsertScan(bg, next, []core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted}}); err != nil {
			return err
		}
		run.ID, run.ScanID, run.StartedAt = core.NewID(), next.ID, run.StartedAt.Add(time.Minute)
		rec := core.RunLogRecord{RunLog: run, FactsJSON: doc, Steps: append(lines, model.TraceEvent{N: 9999, Stage: model.StageDecide, Event: model.TraceVerdict, Detection: "CVE-2021-3156", Result: model.TraceFailed, Why: model.WhyInternal, Msg: "the evaluation panicked"})}
		runlog.Summarise(&rec)
		return tx.SaveRunLog(bg, rec)
	})
	w, err := b.Why(bg, viewer, m.ID, "CVE-2021-3156")
	if err != nil || w.Answer != model.AnswerNotRun || w.Mark != model.MarkUnknown || !strings.Contains(w.Sentence, "the evaluation panicked") {
		t.Errorf("%+v, %v", w, err)
	}
	o, err := b.WhyAll(bg, viewer, "CVE-2021-3156", core.WhyFilter{}, core.Page{})
	if err != nil || o.Items[0].Answer != model.AnswerNotRun {
		t.Errorf("%+v, %v", o, err)
	}
}

// TestCompare holds a scan against the last good one.
func TestCompare(t *testing.T) {
	b := newBench(t)
	b.set(42, sample)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
	first := b.scan(m, debian(t, nil), 42)
	c, err := b.Compare(bg, viewer, first.ID, 0)
	if err != nil || c.Before != nil || len(c.Changes) != 0 {
		t.Errorf("the first scan: %+v, %v", c, err)
	}
	b.scan(m, "", 42)
	second := b.scan(m, debian(t, map[string]string{"etc/ssh/sshd_config": "LoginGraceTime \x00\n"}), 42)
	c, err = b.Compare(bg, operator, second.ID, 0)
	if err != nil || c.Before == nil || c.Before.ScanID != first.ID {
		t.Fatalf("%+v, %v", c, err)
	}
	kinds := func() map[string]core.LogChangeKind {
		found := map[string]core.LogChangeKind{}
		for _, x := range c.Changes {
			found[x.Name] = x.Kind
		}
		return found
	}
	if found := kinds(); found["sshd"] != core.LogLost {
		t.Errorf("a file that cannot be read any more: %+v", c.Changes)
	}
	status, err := os.ReadFile("../../collect/testdata/rootfs/debian12/var/lib/dpkg/status")
	no(t, err)
	third := b.scan(m, debian(t, map[string]string{"var/lib/dpkg/status": strings.ReplaceAll(string(status), "deb12u2", "deb12u9")}), 42)
	c, err = b.Compare(bg, viewer, third.ID, 0)
	if found := kinds(); err != nil || found["CVE-2024-6387"] != core.LogVerdict {
		t.Errorf("after the update: %+v, %v", c.Changes, err)
	}
}

// TestLive reads the log of a machine that is being scanned.
func TestLive(t *testing.T) {
	b := newBench(t)
	b.set(42, nil)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
	b.engine.scan = core.NewID()
	b.engine.log = runlog.New(core.RunLog{Kind: core.LogSSH, ScanID: b.engine.scan, Machine: m.Ref(), StartedAt: b.at})
	b.engine.log.Step(time.Now(), model.TraceEvent{Stage: model.StageConnect, Event: model.TraceDial, Result: model.TraceOK})
	l, err := b.Of(bg, viewer, b.engine.scan, 0, core.LogQuery{})
	if err != nil || !l.Running || !l.Run.Running || l.Last != 1 || len(l.Lines) != 1 || l.Answer != "Being checked now: connect, stage 1 of 5" || l.Download {
		t.Errorf("%+v, %v", l, err)
	}
	b.engine.log.Step(time.Now(), model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHostKey, Result: model.TraceOK})
	if l, err = b.Of(bg, operator, b.engine.scan, 0, core.LogQuery{After: l.Last}); err != nil || len(l.Lines) != 1 || l.Lines[0].Event != model.TraceHostKey || l.Answer != "Being checked now: log in, stage 2 of 5" {
		t.Errorf("%+v, %v", l, err)
	}
	if err := b.Download(bg, operator, b.engine.scan, 0, io.Discard); !errors.Is(err, core.ErrConflict) {
		t.Errorf("a download while it runs: %v", err)
	}
	if _, err := b.Bundle(bg, operator, b.engine.scan, 0, core.BundleQuery{}); !errors.Is(err, core.ErrConflict) {
		t.Errorf("a bundle while it runs: %v", err)
	}
}

// TestFilesAndBundle: what leaves the console is recorded before, holds no name of a
// machine, an address, a host or a person, and no secret.
func TestFilesAndBundle(t *testing.T) {
	const mark = "LEAK-MARK"
	b := newBench(t)
	b.set(42, sample)
	name := `Pay"roll <db> 01`
	m := b.machine(name, core.AccessSSH, "ssh://svc-scan@payroll-db.corp.meridian.internal:22")
	b.machine("backup-07", core.AccessSSH, "ssh://root@10.40.12.99:22")
	root := debian(t, map[string]string{
		"etc/ssh/sshd_config":                   "AllowUsers jdoe@10.40.12.7\nBanner /home/jdoe/banner\nLoginGraceTime 0\nListenAddress 10.40.12.183\n",
		"etc/nginx/nginx.conf":                  "http { server { listen 10.40.12.183:80; server_name intranet.meridian.com payroll-db; proxy_pass http://backup-07:81/; proxy_set_header Authorization \"Basic " + mark + "\"; include /home/jdoe/sites/*.conf; } }\n",
		"home/jdoe/sites/a.conf":                "add_header X-Admin j.doe@meridian.com;\n",
		"etc/cups/cups-browsed.conf":            "BrowsePoll printers.corp.meridian.internal\nPassword " + mark + "\n",
		"etc/systemd/system/x.service":          "[Service]\nEnvironment=TOKEN=" + mark + "\nExecStart=/bin/true\n",
		"usr/share/doc/something-" + mark + "x": "",
	})
	s := b.scan(m, root, 42)
	audit := func() []core.AuditEntry {
		var out core.List[core.AuditEntry]
		no(t, b.store.View(bg, func(r core.Reader) (err error) {
			out, err = r.AuditEntries(bg, core.AuditFilter{}, core.Page{})
			return err
		}))
		return out.Items
	}

	var file bytes.Buffer
	no(t, b.Download(bg, operator, s.ID, 0, &file))
	head, _, _ := strings.Cut(file.String(), "\n")
	if !strings.Contains(head, `"v":1`) || !strings.Contains(head, `"content":42`) || !json.Valid([]byte(head)) || strings.Contains(file.String(), mark) {
		t.Errorf("the log as a file: %s", head)
	}
	if a := audit(); len(a) != 1 || a[0].Action != ActionLogDownload || a[0].Object.ID != m.ID {
		t.Errorf("the audit log: %+v", a)
	}

	q := core.BundleQuery{CVEs: []string{"CVE-2024-6387", "CVE-2098-0001"}, Facts: true}
	made, err := b.Bundle(bg, operator, s.ID, 0, q)
	no(t, err)
	if len(audit()) != 1 {
		t.Error("looking at a bundle is recorded as if it had left")
	}
	var names []string
	whole := ""
	for _, f := range made.Files {
		names = append(names, f.Name)
		whole += f.Text
		if f.Bytes != len(f.Text) || len(f.SHA256) != 64 {
			t.Errorf("%+v", f)
		}
	}
	if strings.Join(names, " ") != "manifest.json log.jsonl why.json facts.json" {
		t.Errorf("the files: %v", names)
	}
	lower := strings.ToLower(whole)
	for _, bad := range []string{mark, "roll <db>", `roll \u003cdb`, "payroll", "meridian", "10.40.12", "jdoe", "j.doe", "backup-07", "svc-scan", "platform\"", "printers"} {
		if i := strings.Index(lower, strings.ToLower(bad)); i >= 0 {
			t.Errorf("%q is in the bundle: ...%s...", bad, whole[max(0, i-80):min(len(whole), i+60)])
		}
	}
	for _, good := range []string{"m-01", "1:9.2p1", "openssh-server", `left out`, `"names": "replaced"`, "CVE-2024-6387", `"logingracetime": "0"`} {
		if !strings.Contains(whole, good) {
			t.Errorf("%q is not in the bundle", good)
		}
	}
	shown := map[string]string{}
	for _, n := range made.Names {
		if shown[n.Shown] != "" {
			t.Errorf("%s stands for two names", n.Shown)
		}
		shown[n.Shown] = n.Real
	}
	if shown["m-01"] != name {
		t.Errorf("the table of the names: %+v", made.Names)
	}
	// The document is still one that decides in the same way where no value counts.
	var facts model.Facts
	no(t, json.Unmarshal([]byte(made.Files[3].Text), &facts))
	if !facts.LeftOut() {
		t.Error("nothing says that the values were left out")
	}
	x, err := scan.Explain(bg, b.sets[42], &facts, "CVE-2024-6387", false)
	if err != nil || x.Answer != model.AnswerHasIt || x.Verdict != model.VerdictExposed {
		t.Errorf("the facts of the bundle: %+v, %v", x, err)
	}

	var packed bytes.Buffer
	no(t, b.WriteBundle(bg, operator, s.ID, 0, q, &packed))
	z, err := zip.NewReader(bytes.NewReader(packed.Bytes()), int64(packed.Len()))
	if err != nil || len(z.File) != 4 || z.File[0].Name != "manifest.json" {
		t.Errorf("the ZIP file: %v", err)
	}
	if a := audit(); len(a) != 2 || a[0].Action != ActionBundle || len(a[0].Details["sha256"]) != 64 || a[0].Details["real_names"] != "false" {
		t.Errorf("the audit log: %+v", a)
	}

	// The real names are for an admin, and so is the whole document.
	q.RealNames = true
	if _, err := b.Bundle(bg, operator, s.ID, 0, q); !errors.Is(err, core.ErrForbidden) {
		t.Errorf("an operator takes the real names: %v", err)
	}
	if made, err = b.Bundle(bg, admin, s.ID, 0, q); err != nil || !strings.Contains(made.Files[1].Text+made.Files[3].Text, `Pay\"roll`) || strings.Contains(made.Files[3].Text, "10.40.12") || len(made.Names) != 0 {
		t.Errorf("an admin: %v", err)
	}
	if err := b.DownloadFacts(bg, operator, s.ID, 0, io.Discard); !errors.Is(err, core.ErrForbidden) {
		t.Errorf("an operator takes the facts: %v", err)
	}
	file.Reset()
	if err := b.DownloadFacts(bg, admin, s.ID, 0, &file); err != nil || !json.Valid(file.Bytes()) || strings.Contains(file.String(), mark) || strings.Contains(file.String(), "collected_at") {
		t.Errorf("the facts as a file: %v", err)
	}
	if audit()[0].Action != ActionFactsDownload {
		t.Error("the facts were taken without a line in the audit log")
	}
	if _, err := b.Bundle(bg, operator, s.ID, 0, core.BundleQuery{CVEs: make([]string, core.MaxBundleCVEs+1)}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("too many questions: %v", err)
	}
}

// TestNames: a name goes in every form, and what decides about a flaw stays.
func TestNames(t *testing.T) {
	b := newBench(t)
	m := b.machine("db", core.AccessSSH, "ssh://scan@db.corp.meridian.zone:22")
	b.machine("web", core.AccessSSH, "ssh://root@[2a02:898:52::7]:22")
	r, err := b.renamer(bg, whole{run: core.RunLog{Name: m.Name, Machine: m.Ref()}}, []string{"Meridian Ltd."})
	no(t, err)
	for _, x := range [][2]string{ // in this order, because the numbers go up
		{"db", "m-01"},
		{"DB: refused", "m-01: refused"},
		{"the dbus of webmin", "the dbus of webmin"},
		{"x.db.corp.meridian.zone", "host-01"},
		{"mail.CORP.meridian.zone.", "host-02."},
		{"0.0.0.0:22 [::]:22 127.0.0.1 ::1", "0.0.0.0:22 [::]:22 127.0.0.1 ::1"},
		{"dial tcp 10.1.2.3:22: i/o timeout", "dial tcp 192.0.2.1:22: i/o timeout"},
		{"::ffff:10.1.2.3", "192.0.2.1"},
		{"[2a02:898:52::7]:22 fe80::1%eth0", "[2001:db8::1]:22 2001:db8::2%eth0"},
		{"1.2.3.4-1ubuntu5 1:10.2.0.1 1.2.3.4+dfsg", "1.2.3.4-1ubuntu5 1:10.2.0.1 1.2.3.4+dfsg"},
		{"/home/anna/.ssh /home/anna", "/home/account-01/.ssh /home/account-01"},
		{"anna@firma.example.de", "mail-01"},
		{"https://security-tracker.debian.org/x", "https://security-tracker.debian.org/x"},
		{"12:30:45", "12:30:45"},
		// An address at the end of a sentence, in a range, behind the name of a service
		// or between underscores is one, and a version is none.
		{"Nothing answered at 10.40.12.7.", "Nothing answered at 192.0.2.2."},
		{"10.40.12.7-10.40.12.20", "192.0.2.2-192.0.2.3"},
		{"10.40.12.7 - 10.40.12.20", "192.0.2.2 - 192.0.2.3"},
		{"smtp:10.40.12.7 inet:10.40.12.7:25 proxy:[10.40.12.7]", "smtp:192.0.2.2 inet:192.0.2.2:25 proxy:[192.0.2.2]"},
		{"/run/dump_10.40.12.7_24", "/run/dump_192.0.2.2_24"},
		{"linux-6.1.0.13 v1.2.3.4 1.2.3.4.5 0:1.2.3.4 1.2.3.4+x 1.2.3.4rc1", "linux-6.1.0.13 v1.2.3.4 1.2.3.4.5 0:1.2.3.4 1.2.3.4+x 1.2.3.4rc1"},
		{"2a02:0898:0052:0000:0000:0000:0000:0007", "2001:db8::1"}, // the one from above in full
		// What tells a machine from all others.
		{"52:54:00:ab:cd:ef 52-54-00-AB-CD-EF", "00:00:5e:00:53:01 00:00:5e:00:53:01"},
		{"/var/log/journal/4c4c4544004a4b108056b7c04f4d3532/x", "/var/log/journal/id-01/x"},
		{"root=UUID=0b7a2a52-9d0c-4b1e-8f33-0a1b2c3d4e5f", "root=UUID=id-02"},
		// A person behind a domain, below another root, on another system.
		{"/home/CORP/jane.doe/.ssh/config", "/home/account-02/folder-01/.ssh/config"},
		{"/home2/anna /data/home/anna/.x", "/home2/account-01 /data/home/account-01/.x"},
		{`C:\Users\anna\x include ~anna/.my.cnf`, `C:\Users\account-01\folder-02 include ~account-01/.my.cnf`},
		{"web01.prod.meridian.bank", "host-03"},
		{"server.xml log4j2.properties org.apache.catalina.Valve nginx.service a.socket.d", "server.xml log4j2.properties org.apache.catalina.Valve nginx.service a.socket.d"},
		{"was built by Meridian Ltd. and not by Debian", "was built by vendor-01 and not by Debian"},
	} {
		if got := r.replace(x[0]); got != x[1] {
			t.Errorf("%q becomes %q, not %q", x[0], got, x[1])
		}
	}
}

func TestFacts(t *testing.T) {
	b := newBench(t)
	b.set(42, sample)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
	s := b.scan(m, debian(t, nil), 42)
	f, err := b.Facts(bg, operator, s.ID, 0, "", core.Page{})
	if err != nil || f.Group != "os" || len(f.Groups) < 4 || f.Bytes == 0 || len(f.SHA256) != 64 {
		t.Errorf("%+v, %v", f, err)
	}
	for _, g := range f.Groups {
		n := 0
		for page := (core.Page{Limit: 3}); ; {
			x, err := b.Facts(bg, operator, s.ID, 0, g.Key, page)
			no(t, err)
			n += len(x.Items)
			if page.Cursor = x.Next; page.Cursor == "" {
				break
			}
		}
		if n != g.N || g.Name == "" {
			t.Errorf("%s has %d rows, not %d", g.Key, n, g.N)
		}
	}
	if _, err := b.Facts(bg, operator, s.ID, 0, "secrets", core.Page{}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("a group that is not there: %v", err)
	}
	failed := b.scan(m, "", 42)
	if _, err := b.Facts(bg, operator, failed.ID, 0, "", core.Page{}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("a scan that read nothing: %v", err)
	}
}

func TestLevels(t *testing.T) {
	b := newBench(t)
	m := b.machine("web-01", core.AccessSSH, "ssh://provaset@web-01:22")
	if _, err := b.SetLevel(bg, operator, core.LogSteps); !errors.Is(err, core.ErrForbidden) {
		t.Errorf("an operator: %v", err)
	}
	if _, err := b.SetLevel(bg, admin, core.LogEverything); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("everything for all: %v", err)
	}
	if x, err := b.SetLevel(bg, admin, core.LogSteps); err != nil || x.Level != core.LogSteps || x.DetailDays != 30 || x.EverythingDays != 7 || x.StepDays != 400 || x.FactDays != 90 {
		t.Errorf("%+v, %v", x, err)
	}
	for _, hours := range []int{-1, 25} {
		if _, err := b.Everything(bg, operator, m.ID, hours); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%d hours: %v", hours, err)
		}
	}
	if w, err := b.Everything(bg, operator, m.ID, 24); err != nil || !w.Until.Equal(b.at.Add(24*time.Hour)) {
		t.Errorf("%+v, %v", w, err)
	}
	if x, err := b.Settings(bg, operator); err != nil || len(x.Machines) != 1 || x.Machines[0].Machine.ID != m.ID || x.Machines[0].By.Name != "otto" {
		t.Errorf("%+v, %v", x, err)
	}
	if _, err := b.Everything(bg, operator, m.ID, 0); err != nil {
		t.Error(err)
	}
	if x, err := b.Settings(bg, operator); err != nil || len(x.Machines) != 0 {
		t.Errorf("%+v, %v", x, err)
	}
	if _, err := b.Everything(bg, operator, core.NewID(), 1); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("no machine: %v", err)
	}
}

// TestRing: the console remembers its last lines, for an admin, without a secret.
func TestRing(t *testing.T) {
	b := newBench(t)
	var out bytes.Buffer
	log := slog.New(b.opts.Lines.Handler(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelInfo})))
	log.Debug("nobody asks for this")
	log.Info("request", "path", "/", "status", 200)
	log.With("scan", "x").WithGroup("db").Error("the queue stands still", "error", errors.New("password=LEAK-MARK is wrong\nsecond line"), "n", 3)
	l, err := b.Console(bg, admin, 0)
	if err != nil || len(l.Lines) != 1 || l.Lines[0].Level != "error" || l.Last != 1 || !l.Since.Equal(start) {
		t.Fatalf("%+v, %v", l, err)
	}
	if got := fmt.Sprint(l.Lines[0].Values); strings.Contains(got, "LEAK") || strings.Contains(got, "\n") || !strings.Contains(got, "{scan x}") || !strings.Contains(got, "{db.n 3}") {
		t.Errorf("the values: %s", got)
	}
	if !strings.Contains(out.String(), "the queue stands still") {
		t.Error("the line does not reach standard error")
	}
	// What the scanner quotes of a machine, and a value under a telling name.
	log.Warn("the scanner says", "machine", "web-01", "text", `warning: nginx: exit code 1: "unknown directive \"LEAK-MARK\""`, "api_token", "LEAK-MARK")
	if l, err = b.Console(bg, admin, 1); err != nil || strings.Contains(fmt.Sprint(l.Lines), "LEAK") || !strings.Contains(fmt.Sprint(l.Lines), "nginx: exit code 1: (left out)") {
		t.Errorf("what the scanner says: %+v, %v", l.Lines, err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				log.Info("again")
			}
		})
	}
	wg.Wait()
	if l, _ = b.Console(bg, admin, 3991); len(l.Lines) != 11 || l.Last != 4002 || l.Left != 2002 {
		t.Errorf("%d lines up to %d, %d are gone", len(l.Lines), l.Last, l.Left)
	}
	for _, p := range []core.Principal{viewer, operator, reviewer} {
		if _, err := b.Console(bg, p, 0); !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
}

// TestSearchesAreForOperators: the log of a search has addresses of other machines.
func TestSearchesAreForOperators(t *testing.T) {
	b := newBench(t)
	b.set(42, nil)
	rec := runlog.New(core.RunLog{Kind: core.LogDiscovery, ObjectID: core.NewID(), Name: "10.20.1.0/24", StartedAt: b.at})
	rec.Step(time.Now(), model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHost, Result: model.TraceOK, Addr: "10.20.1.7"})
	r := rec.Record(runlog.End{})
	b.update(func(tx core.Tx) error { return tx.SaveRunLog(bg, r) })
	for p, n := range map[*core.Principal]int{&viewer: 0, &reviewer: 0, &operator: 1} {
		for _, f := range []core.LogFilter{{}, {Kinds: []core.LogKind{core.LogDiscovery}}} {
			l, err := b.List(bg, *p, f, core.Page{})
			if err != nil || len(l.Items) != n || l.Total != n || l.Kinds[core.LogDiscovery] != n {
				t.Errorf("%s: %+v, %v", p.Name, l, err)
			}
			if g, err := b.Groups(bg, *p, f, core.LogsByKind); err != nil || len(g.Groups) != n {
				t.Errorf("%s: %+v, %v", p.Name, g, err)
			}
		}
		if _, err := b.Get(bg, *p, r.ID, core.LogQuery{}); (err == nil) != (n == 1) {
			t.Errorf("%s opens it: %v", p.Name, err)
		}
	}
	if !slices.Contains(core.LogKinds(), core.LogDiscovery) {
		t.Error("limit has changed the list of the kinds")
	}
}

// TestWhyWithoutFacts: after an upgrade the console knows the findings of a machine,
// and nothing that the scan before it had read.
func TestWhyWithoutFacts(t *testing.T) {
	seen := time.Date(2026, 12, 26, 13, 20, 0, 0, time.UTC)
	m := core.Machine{ID: "m", Name: "web-01", Enabled: true, LastGoodScanAt: seen}
	flaw := core.Finding{ID: "f", DetectionID: "CVE-2024-6387", State: core.FindingOpen, Status: core.FindingOpen, Verdict: model.VerdictExposed, Origin: core.OriginDetection, Package: "openssh-server", InstalledVersion: "1", FixedVersion: "2", LastSeenAt: seen}
	s := &Service{}
	for name, c := range map[string]struct {
		finding           *core.Finding
		answer            model.WhyAnswer
		detection, reason string
		at                time.Time
	}{
		"with a finding":         {&flaw, model.AnswerHasIt, "CVE-2024-6387", "openssh-server 1, fixed in 2", seen},
		"by version":             {func() *core.Finding { f := flaw; f.Origin = core.OriginFeed; return &f }(), model.AnswerHasIt, "", "fixed in 2", seen},
		"not checked since then": {func() *core.Finding { f := flaw; f.NotChecked = true; return &f }(), model.AnswerHasIt, "", "fixed in 2", time.Time{}},
		"without one":            {nil, model.AnswerNotRead, "", "What its last good scan has read is not kept. The next scan answers it.", time.Time{}},
	} {
		w := s.combine(flaw.DetectionID, notRead(flaw.DetectionID, m), known{machine: m, finding: c.finding}, 2, false)
		if w.Answer != c.answer || w.Detection != c.detection || !w.ReadAt.Equal(c.at) || w.ScanID != "" || !strings.Contains(w.Sentence, c.reason) {
			t.Errorf("%s: %+v", name, w)
		}
	}
}
