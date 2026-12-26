package demo

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestLogsAgreeWithTheFindings asks the real service about every finding of the
// sample. The facts of the sample are then what a scan would have read: no answer is a
// fault, and what the list says is what the scanner says about them.
func TestLogsAgreeWithTheFindings(t *testing.T) {
	for _, opts := range []Options{{}, {Size: Small}, {Size: Large}, {Hostile: true}} {
		w := New(opts)
		s, ctx := Services(w), context.Background()
		seen := map[model.WhyAnswer]int{}
		checked := 0
		for _, f := range w.findings {
			if f.machine == nil || opts.Size == Large && checked > 400 && f.Origin == core.OriginFeed {
				continue
			}
			checked++
			x, err := s.Logs.Why(ctx, boss, f.machine.ID, f.DetectionID)
			if err != nil {
				t.Fatal(err)
			}
			seen[x.Answer]++
			plain, err := s.Logs.Why(ctx, core.Principal{Kind: core.KindUser, ID: "v", UserID: "v", Name: "v", Roles: core.Roles{core.RoleViewer}}, f.machine.ID, f.DetectionID)
			if data, _ := json.Marshal(plain); err != nil || strings.Contains(string(data), "/etc/") || len(plain.Steps) > 0 {
				t.Errorf("%+v: what a viewer reads: %s, %v", opts, data, err)
			}
			if x.Fault {
				t.Errorf("%+v: %s on %s (%s) is %s on the list and %s for the scanner: %s", opts, f.DetectionID, f.machine.Name, f.machine.OS, f.Verdict, x.Answer, x.Sentence)
			}
			if f.State == core.FindingOpen && f.Verdict != model.VerdictVersionUnknown && x.Answer != model.AnswerHasIt {
				t.Errorf("%+v: %s on %s is open, and the answer is %s", opts, f.DetectionID, f.machine.Name, x.Answer)
			}
		}
		for _, id := range load().ids {
			o, err := s.Logs.WhyAll(ctx, boss, id, core.WhyFilter{}, core.Page{Limit: 200})
			if err != nil || o.Machines == 0 {
				t.Fatalf("%+v: %s: %+v, %v", opts, id, o, err)
			}
			for _, x := range o.Items {
				if x.Fault {
					t.Errorf("%+v: %s on %s: %s, %s", opts, id, x.Machine.Name, x.Answer, x.Sentence)
				}
			}
			for _, g := range o.Groups {
				seen[g.Answer] += g.Machines
			}
		}
		if opts.Size == "" && !opts.Hostile && len(seen) < 6 {
			t.Errorf("the sample shows only %v", seen)
		}
	}
}

// TestQuickAnswersKnowNoMore holds the page of a CVE, which answers from what is
// stored, against the answers from the facts. The quick one may know less, and never
// more.
func TestQuickAnswersKnowNoMore(t *testing.T) {
	for _, opts := range []Options{{}, {Size: Large}} {
		w := New(opts)
		s, ctx := Services(w), context.Background()
		ids := slices.Clone(load().ids)
		for _, g := range load().more.Feed[:6] {
			ids = append(ids, g.Flaws[0].ID)
		}
		differ := 0
		for _, id := range ids {
			exact := map[string]core.MachineWhy{}
			for page := (core.Page{Limit: 200}); ; {
				o, err := s.Logs.WhyAll(ctx, boss, id, core.WhyFilter{}, page)
				if err != nil {
					t.Fatal(err)
				}
				for _, x := range o.Items {
					exact[x.Machine.ID] = x
				}
				if page.Cursor = o.Next; page.Cursor == "" {
					break
				}
			}
			for page := (core.Page{Limit: 200}); ; {
				list, err := s.Attacks.Machines(ctx, boss, id, core.CVEMachineFilter{}, page)
				if err != nil {
					t.Fatal(err)
				}
				for _, x := range list.Items {
					sure := exact[x.Machine.ID]
					if x.Mark == sure.Mark || x.Mark == model.MarkUnknown && sure.Mark != model.MarkHas {
						continue
					}
					if differ++; differ < 12 {
						t.Errorf("%+v: %s on %s (%s): %s (%s) from the store, %s (%s) from the facts: %s", opts.Size, id, x.Machine.Name, x.OS, x.Mark, x.Answer, sure.Mark, sure.Answer, sure.Sentence)
					}
				}
				if page.Cursor = list.Next; page.Cursor == "" {
					break
				}
			}
		}
	}
}

// TestLogsOfTheSample goes through every service of the logs with each estate.
func TestLogsOfTheSample(t *testing.T) {
	for _, opts := range []Options{{}, {Size: Empty}, {Size: Large}, {Hostile: true}} {
		w := New(opts)
		s, ctx := Services(w), context.Background()
		list, err := s.Logs.List(ctx, boss, core.LogFilter{}, core.Page{Limit: 200})
		if err != nil {
			t.Fatal(err)
		}
		if opts.Size == Empty {
			continue
		}
		if len(list.Kinds) < 4 || len(list.Detections) == 0 {
			t.Errorf("%+v: %+v, %+v", opts, list.Kinds, list.Detections)
		}
		for _, r := range list.Items {
			l, err := s.Logs.Get(ctx, boss, r.ID, core.LogQuery{All: true})
			if err != nil || len(l.Lines) == 0 || r.What == "" || len(r.Stages) == 0 {
				t.Fatalf("%+v: %+v, %v", opts, r, err)
			}
			for _, x := range l.Lines {
				if x.Text+x.Code == "" || x.Event == model.TraceWarn {
					t.Errorf("%s: %+v", r.Name, x)
				}
			}
			data, err := json.Marshal(l.Lines)
			if text := string(data); err != nil || strings.ContainsAny(text, "\x1b\u202e") {
				t.Errorf("%s has a control character", r.Name)
			}
			if r.ScanID == "" {
				continue
			}
			if _, err := s.Logs.Compare(ctx, boss, r.ScanID, r.Position); err != nil {
				t.Error(err)
			}
		}
		for _, by := range core.LogGroupBys() {
			if g, err := s.Logs.Groups(ctx, boss, core.LogFilter{}, by); err != nil || len(g.Groups) == 0 {
				t.Errorf("%+v by %s: %v", opts, by, err)
			}
		}
		if x, err := s.Logs.Settings(ctx, boss); err != nil || len(x.Machines) != 1 || x.Level != core.LogNormal {
			t.Errorf("%+v: the levels: %+v, %v", opts, x, err)
		}
		less, err := s.Logs.List(ctx, boss, core.LogFilter{Causes: []string{core.CauseReadLess}, Last: true}, core.Page{})
		if err != nil || len(less.Items) == 0 {
			t.Fatalf("%+v: no machine has read less: %v", opts, err)
		}
		r := less.Items[0]
		l, err := s.Logs.Of(ctx, boss, r.ScanID, r.Position, core.LogQuery{})
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(l.Lines, func(x core.LogLine) bool { return x.Was == model.TraceRead })
		if i < 0 || l.Lines[i].Cure == nil || len(l.Lines[i].Cure.Commands) == 0 {
			t.Errorf("%+v: the line that reads less: %d, %+v", opts, i, l.Lines[max(i, 0)])
		}
		b, err := s.Logs.Bundle(ctx, boss, r.ScanID, r.Position, core.BundleQuery{CVEs: []string{"CVE-2024-6387"}, Facts: true})
		if err != nil || len(b.Files) != 4 || !opts.Hostile && strings.Contains(b.Files[1].Text, r.Machine.Name) {
			t.Errorf("%+v: the bundle: %v", opts, err)
		}
	}
}

// TestLiveLogOfTheSample follows a machine while a sample scan runs.
func TestLiveLogOfTheSample(t *testing.T) {
	w := New(Options{Pace: time.Second})
	s, ctx := Services(w), context.Background()
	x, err := s.Scans.Start(ctx, boss, core.NewScan{MachineIDs: []string{w.byName("web-01").ID}, LogLevel: core.LogEverything})
	if err != nil {
		t.Fatal(err)
	}
	last, live := 0, 0
	for range 2000 {
		l, err := s.Logs.Of(ctx, boss, x.ID, 0, core.LogQuery{All: true, After: last})
		if err != nil {
			t.Fatal(err)
		}
		if !l.Running {
			if live < 1 || l.Run.Level != core.LogEverything || l.Run.Result != core.LogRead && l.Run.Result != core.LogPart {
				t.Errorf("%d looks while it ran, then %+v", live, l.Run)
			}
			return
		}
		live += min(len(l.Lines), 1)
		if last = max(last, l.Last); !strings.HasPrefix(l.Answer, "Being checked now") {
			t.Errorf("while it runs: %s", l.Answer)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the scan does not end")
}
