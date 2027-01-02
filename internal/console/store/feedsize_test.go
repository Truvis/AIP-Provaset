package store

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// The second size: 500 machines with 5,000 findings of version data each on
// average, 2.5 million in all. The shape is that of the real feeds: the kernel
// has a third of all flaws, twenty packages have hundreds, and most have a
// few. A flaw is on many machines, and an update ends many flaws.
const (
	feedTimingEnv   = "PROVASET_FEED_TIMING"
	feedMachinesEnv = "PROVASET_FEED_MACHINES"
	feedPackages    = 400
)

// flawsOf is how many flaws a source package has in the feeds.
func flawsOf(p int) int {
	switch {
	case p == 0:
		return 3000
	case p < 21:
		return 800 - 34*p
	case p < 100:
		return 45 - p/4
	}
	return 1 + p%10
}

func feedSource(p int) string {
	if p == 0 {
		return "linux"
	}
	return fmt.Sprintf("source-%03d", p)
}

func feedID(p, j int) string { return fmt.Sprintf("CVE-%d-%d", 2014+j%13, 10_000+p*4200+j) }

// feedHost is what a machine has installed: a share of the packages, and how
// far they are updated.
type feedHost struct {
	index, share, level int
}

func hostOf(i int) feedHost {
	rnd := rand.New(rand.NewPCG(uint64(i), 9))
	h := feedHost{index: i, share: 30 + rnd.IntN(30), level: 6 + rnd.IntN(6)}
	switch {
	case i%100 == 0: // the one that nobody has touched for years
		h.share, h.level = 100, 0
	case i%7 == 0:
		h.share, h.level = 80, 3
	}
	return h
}

func (h feedHost) has(p int) bool { return p == 0 || (p*37+h.index*11)%100 < h.share }

func (h feedHost) inventory() *core.Inventory {
	inv := &core.Inventory{Kernel: "6.1.0-20-amd64"}
	for p := range feedPackages {
		if h.has(p) {
			for _, name := range []string{"lib" + feedSource(p), feedSource(p)} {
				inv.Packages = append(inv.Packages, core.InstalledPackage{Name: name, Version: fmt.Sprintf("1.%d-1", h.level), Source: feedSource(p)})
			}
		}
	}
	slices.SortFunc(inv.Packages, func(a, b core.InstalledPackage) int { return strings.Compare(a.Name, b.Name) })
	return inv
}

// feedFinding is flaw j of package p as the scanner lists it.
func feedFinding(h feedHost, p, j int) *model.Finding {
	levels := []model.Level{model.LevelCritical, model.LevelHigh, model.LevelHigh, model.LevelMedium, model.LevelMedium, model.LevelMedium, model.LevelLow, model.LevelUnknown}
	release, source, id := releases[h.index%len(releases)], feedSource(p), feedID(p, j)
	fixed := fmt.Sprintf("1.%d-1", 1+j%12)
	if j%10 < 3 {
		fixed = ""
	}
	installed := fmt.Sprintf("1.%d-1", h.level)
	level := levels[(j*7+p)%len(levels)]
	row := &model.Row{ID: release.Distro + "-" + release.Release, Ecosystem: release.Ecosystem, Distro: release.Distro, Release: release.Release, Package: source, PackageKind: model.PackageSource, Fixed: fixed, Status: model.StatusFixed,
		Source: model.RowSource{Name: "security-tracker", URL: "https://security-tracker.example.org/tracker/" + id, Licence: "unstated"}}
	if fixed == "" {
		row.Status = model.StatusUnfixed
	}
	f := &model.Finding{ID: id, Kind: model.FindingRows, Title: fmt.Sprintf("In %s before the fix, a crafted message of type %d makes the parser read behind the end of its buffer", source, j), Verdict: model.VerdictExposed, Basis: model.BasisUnconditional,
		Confidence: model.ConfidenceLocal, Severity: model.Severity{Label: level, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}, Priority: level, Tier: model.TierT2, KEV: j%300 == 7, Review: "feed data, batch review by Jane Example",
		Package: "lib" + source, InstalledVersion: installed, FixedVersion: fixed, MatchedRow: row,
		Affected:   []model.AffectedPackage{{Source: source, Ecosystem: release.Ecosystem, Package: "lib" + source, InstalledVersion: installed, FixedVersion: fixed}},
		Evidence:   []model.FactValue{{Path: "os.id", Value: release.Distro}, {Path: "os.version_id", Value: release.Release}, {Path: "pkg.lib" + source + ".version", Value: installed}, {Path: "pkg.lib" + source + ".source", Value: source}},
		References: []model.Reference{{URL: row.Source.URL, Kind: model.RefTracker}, {URL: "https://git.example.org/" + source + "/commit/4f1c" + strconv.Itoa(j), Kind: model.RefAdvisory}, {URL: "https://lists.example.org/archives/2026/msg" + strconv.Itoa(j) + ".html", Kind: model.RefAdvisory}},
		Origin:     &model.RowOrigin{ApprovedBy: "Jane Example", Digest: fmt.Sprintf("%032x", p*100+len(fixed)*13+j%12), Row: row}}
	return f
}

// results is what a scan of the machine says: every flaw it has, and what
// became of those it had.
func (h feedHost) results(earlier []core.EarlierFinding) []core.DetectionResult {
	var out []core.DetectionResult
	open := map[string]bool{}
	settled := map[string]*model.Finding{}
	for p := range feedPackages {
		if !h.has(p) {
			continue
		}
		for j := range flawsOf(p) {
			f := feedFinding(h, p, j)
			if f.FixedVersion == "" || 1+j%12 > h.level {
				open[f.ID] = true
				out = append(out, core.NewDetectionResult(f.ID, f, "", false))
			} else {
				settled[f.ID] = f
			}
		}
	}
	for _, e := range earlier {
		if f := settled[e.DetectionID]; f != nil {
			f.Verdict = model.VerdictNotAffected
			out = append(out, core.NewDetectionResult(f.ID, f, "", false))
		} else if !open[e.DetectionID] {
			out = append(out, core.NewDetectionResult(e.DetectionID, nil, "gone", true))
		}
	}
	return out
}

// feedScan does what the engine does with the result of one machine.
// The time that the test takes to invent the result is added to invented.
func feedScan(tx core.Tx, scanID string, m core.Machine, h feedHost, policy *core.TargetPolicy, digest string, at time.Time, invented *time.Duration) (int, error) {
	current, err := tx.FindingsOfMachine(ctx, m.ID)
	if err != nil {
		return 0, err
	}
	before, err := tx.LastGoodScan(ctx, m.ID)
	if err != nil {
		return 0, err
	}
	earlier := make([]core.EarlierFinding, 0, len(current))
	for id, f := range current {
		earlier = append(earlier, core.EarlierFinding{DetectionID: id, Origin: f.Origin, Fix: f.Fix})
	}
	begin := time.Now()
	inv := h.inventory()
	res := core.MachineResult{State: core.TargetCompleted, Results: h.results(earlier), Files: map[string]string{"rows/debian-12.jsonl.gz": digest}, Inventory: inv}
	*invented += time.Since(begin)
	changes := core.ApplyScan(m, current, res, core.ScanStamp{ScanID: scanID, At: at, Previous: before, Compare: vercmp.Compare, Policy: policy}, core.NewID)
	if err := tx.SaveFindings(ctx, changes, anna); err != nil {
		return 0, err
	}
	if err := tx.SaveInventory(ctx, m.ID, inv); err != nil {
		return 0, err
	}
	begin = time.Now()
	uses := feedUses(h, res.Results)
	*invented += time.Since(begin)
	if err := tx.SaveUse(ctx, m.ID, uses); err != nil {
		return 0, err
	}
	return len(changes), tx.MarkScanned(ctx, m.ID, core.ScanMark{At: at, ScanID: scanID, OS: "Debian GNU/Linux 12", Access: core.AccessState{Level: core.AccessFull, Facts: []string{"os"}, Since: at},
		Versions: core.VersionCheck{State: core.VersionFull, Platform: releases[h.index%len(releases)].Platform()}})
}

// feedUses says what the machine uses: a quarter of the kernel and a third of the packages.
func feedUses(h feedHost, results []core.DetectionResult) map[string]core.SeenUse {
	out := map[string]core.SeenUse{}
	for _, r := range results {
		if r.Finding == nil || r.Finding.MatchedRow == nil {
			continue
		}
		u := model.Use{State: model.UseOnDisk, How: model.HowNotRunning}
		if source := r.Finding.MatchedRow.Package; source == "linux" {
			n := len(r.DetectionID) + int(r.DetectionID[len(r.DetectionID)-1]) + int(r.DetectionID[len(r.DetectionID)-2])*10
			u = model.Use{State: []model.UseState{model.UseNow, model.UseOnDisk, model.UseOnDisk, model.UseNotBuilt}[n%4], How: model.HowLoaded, Part: fmt.Sprint("part", n)}
		} else if (len(source)+int(source[len(source)-1])+h.index)%3 == 0 {
			u = model.Use{State: model.UseNow, How: model.HowRuns, Part: "daemon"}
		}
		answer := map[model.UseState]model.Answer{model.UseNow: model.AnswerNotChecked, model.UseOnDisk: model.AnswerOnlyIf, model.UseNotBuilt: model.AnswerNotInUse}[u.State]
		out[r.DetectionID] = core.SeenUse{Use: &u, Applies: &model.Applies{Answer: answer, Why: "Not running when we looked", Takes: [][]string{{"use-not-running"}}}}
	}
	return out
}

func fillFeed(t testing.TB, s *Store, machines int) {
	t.Helper()
	policy := core.TargetPolicy{Rules: core.SuggestedTargets(), ValidFrom: now.Add(-40 * day), SetBy: anna}
	update(t, s, func(tx core.Tx) error { _, _, err := tx.InsertTargetPolicy(ctx, policy); return err })
	var list []core.Machine
	for i := range machines {
		m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("host-%03d", (i*337)%machines), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://provaset@host-%03d:22", i), Tags: []string{[]string{"prod", "test", "dev"}[i%3], fmt.Sprint("team-", i%10)},
			Enabled: true, HostKey: core.HostKeyApproved, Owner: fmt.Sprint("owner ", i%7), Importance: core.Importances()[i%3], Internet: core.ReachUnknown, CreatedBy: anna, CreatedAt: now.Add(-30 * day)}
		list = append(list, m)
		update(t, s, func(tx core.Tx) error { return tx.InsertMachine(ctx, m) })
	}
	scan := addScan(t, s, now.Add(-day), list...)
	begin, total := time.Now(), 0
	var times []time.Duration
	for i, m := range list {
		one, invented := time.Now(), time.Duration(0)
		update(t, s, func(tx core.Tx) error {
			n, err := feedScan(tx, scan.ID, m, hostOf(i), &policy, "monday", now.Add(-day).Add(time.Duration(i)*time.Second), &invented)
			total += n
			return err
		})
		times = append(times, time.Since(one)-invented)
	}
	slices.Sort(times)
	t.Logf("%d machines and %d findings in %s, a machine in %.0f ms (50%%), %.0f ms (95%%) and %.0f ms at most", machines, total, time.Since(begin).Round(time.Second), at50(times), at95(times), at95(times[len(times)-1:]))
}

// feedPages are the pages that the owner of a large inventory opens all day.
func feedPages(machines []core.Machine) []webPage {
	yes := true
	open := []core.FindingState{core.FindingOpen}
	m, big := machines[len(machines)/2+1], machines[0]
	kernel := core.Fix{Kind: core.FixUpdate, Ecosystem: "deb", Distro: "debian", Release: "12", Package: "linux"}.Key()
	small := core.Fix{Kind: core.FixUpdate, Ecosystem: "deb", Distro: "debian", Release: "12", Package: "source-040"}.Key()
	counts := func(f core.FindingFilter) query {
		return query{"counts", plain(func(r core.Reader) ([]core.FindingCount, error) { return r.CountFindings(ctx, f) })}
	}
	total := func(f core.FindingFilter) query {
		return query{"total", plain(func(r core.Reader) (core.FindingTotal, error) { return r.TotalFindings(ctx, f, core.MaxTotal) })}
	}
	fixes := func(f core.FindingFilter, limit int) query {
		return query{"fixes", paging(func(r core.Reader, p core.Page) (core.List[core.FixGroup], error) {
			return r.FindingsByFix(ctx, f, core.Page{Limit: limit, Cursor: p.Cursor})
		})}
	}
	toDo := func(f core.FindingFilter) []query {
		f = core.ToDoFilter(f)
		return []query{{"to fix", paging(func(r core.Reader, p core.Page) (core.List[core.FixGroup], error) {
			return r.FixesToDo(ctx, f, core.Page{Limit: 50, Cursor: p.Cursor})
		})},
			{"counts to fix", plain(func(r core.Reader) (core.ToFixCounts, error) { return r.CountToDo(ctx, f) })}}
	}
	byMachine := func(f core.FindingFilter) query {
		return query{"machines", paging(func(r core.Reader, p core.Page) (core.List[core.MachineGroup], error) {
			return r.FindingsByMachine(ctx, f, p)
		})}
	}
	grouped := func(f core.FindingFilter) query {
		return query{"groups with their rows", plain(func(r core.Reader) (int, error) {
			page, err := r.FindingsByDetection(ctx, f, core.Page{Limit: 25})
			if err != nil {
				return 0, err
			}
			var ids []string
			for _, g := range page.Items {
				ids = append(ids, g.DetectionID)
			}
			first, err := r.FirstFindings(ctx, f, core.GroupDetection, ids, 10)
			return len(first), err
		})}
	}
	list := func(name string, f core.FindingFilter, sort core.FindingSort, order core.Order) webPage {
		return webPage{"findings " + name, []query{findingsQuery(f, sort, order), total(f)}}
	}
	one := func(m core.Machine) []query {
		f := core.FindingFilter{States: open, Machines: []string{m.ID}}
		return []query{{"machine", plain(func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, m.ID) })}, counts(core.FindingFilter{Machines: f.Machines}), findingsQuery(f, core.SortFindingUrgency, core.Descending), fixes(f, 50)}
	}
	return []webPage{
		{"overview", []query{counts(core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}}), fixes(core.FindingFilter{}, 8), total(core.FindingFilter{Overdue: true}),
			{"exposed machines", plain(func(r core.Reader) (core.SelectionPreview, error) {
				return r.PreviewSelection(ctx, core.FindingSelection{Filter: &core.FindingFilter{States: open, Verdicts: []model.Verdict{model.VerdictExposed}}})
			})},
			{"health", plain(func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(ctx) })},
			{"access", plain(func(r core.Reader) (core.AccessOverview, error) { return r.AccessOverview(ctx) })},
			{"marks", plain(func(r core.Reader) ([]core.MachineMark, error) { return r.MachineMarks(ctx) })}}},
		{"trend of 90 days", []query{{"trend", plain(func(r core.Reader) ([]core.TrendPoint, error) {
			return r.Trend(ctx, core.SpanFilter{}, core.DayOf(now.Add(-89*day)), core.DayOf(now), core.FreshDays)
		})}}},
		{"fixes", []query{fixes(core.FindingFilter{}, 50), counts(core.FindingFilter{States: open})}},
		{"fixes, one tag", []query{fixes(core.FindingFilter{Tags: []string{"team-3"}}, 50)}},
		{"fixes, one owner", []query{fixes(core.FindingFilter{Owners: []string{"owner 3"}}, 50)}},
		{"to fix", toDo(core.FindingFilter{})},
		{"to fix, one machine", toDo(core.FindingFilter{Machines: []string{m.ID}})},
		{"to fix, the largest machine", toDo(core.FindingFilter{Machines: []string{big.ID}})},
		{"to fix, one tag", toDo(core.FindingFilter{Tags: []string{"team-3"}})},
		{"to fix, one owner", toDo(core.FindingFilter{Owners: []string{"owner 3"}})},
		list("in use", core.FindingFilter{States: open, Use: []model.UseState{model.UseNow}}, core.SortFindingUrgency, core.Descending),
		list("in use, one machine", core.FindingFilter{States: open, Machines: []string{m.ID}, Use: []model.UseState{model.UseNow, model.UseNotKnown}}, core.SortFindingUrgency, core.Descending),
		{"the kernel update, its machines", []query{fixes(core.FindingFilter{FixKey: kernel}, 1), byMachine(core.FindingFilter{States: open, FixKey: kernel}), counts(core.FindingFilter{States: open, FixKey: kernel})}},
		{"a small update, its machines", []query{fixes(core.FindingFilter{FixKey: small}, 1), byMachine(core.FindingFilter{States: open, FixKey: small})}},
		{"findings, grouped by detection", []query{grouped(core.FindingFilter{States: open}), counts(core.FindingFilter{States: open})}},
		{"findings, grouped by machine", []query{byMachine(core.FindingFilter{States: open}), counts(core.FindingFilter{States: open})}},
		{"findings, one tag, grouped by detection", []query{grouped(core.FindingFilter{States: open, Tags: []string{"team-3"}}), counts(core.FindingFilter{States: open, Tags: []string{"team-3"}})}},
		list("by urgency", core.FindingFilter{States: open}, core.SortFindingUrgency, core.Descending),
		list("by priority", core.FindingFilter{States: open}, core.SortFindingPriority, core.Descending),
		list("by target date", core.FindingFilter{States: open}, core.SortFindingDue, core.Ascending),
		list("by first seen", core.FindingFilter{States: open}, core.SortFindingFirstSeen, core.Descending),
		list("by detection", core.FindingFilter{States: open}, core.SortFindingDetection, core.Ascending),
		list("by machine", core.FindingFilter{States: open}, core.SortFindingMachine, core.Ascending),
		list("critical, KEV", core.FindingFilter{States: open, Priorities: []model.Level{model.LevelCritical}, KEV: &yes}, core.SortFindingUrgency, core.Descending),
		list("low", core.FindingFilter{States: open, Priorities: []model.Level{model.LevelLow}}, core.SortFindingUrgency, core.Descending),
		list("of one tag", core.FindingFilter{States: open, Tags: []string{"team-3"}}, core.SortFindingUrgency, core.Descending),
		list("of one owner", core.FindingFilter{States: open, Owners: []string{"owner 3"}}, core.SortFindingUrgency, core.Descending),
		list("overdue", core.FindingFilter{Overdue: true}, core.SortFindingDue, core.Ascending),
		list("with a package name", core.FindingFilter{States: open, Query: "source-040"}, core.SortFindingUrgency, core.Descending),
		list("with a CVE", core.FindingFilter{States: open, Query: feedID(3, 5)}, core.SortFindingUrgency, core.Descending),
		list("of one CVE", core.FindingFilter{DetectionID: feedID(3, 5)}, core.SortFindingUrgency, core.Descending),
		{"one machine", one(m)},
		{"the largest machine, 15,900 findings", one(big)},
		{"detections with their findings", []query{{"open", plain(func(r core.Reader) (map[string]int, error) { return r.OpenDetections(ctx) })}}},
		{"search box, a CVE", []query{{"search", plain(func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "CVE-2024-1") })}}},
		{"search box, a package", []query{{"search", plain(func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "source-04") })}}},
		{"owners, for the filter", []query{{"owners", plain(func(r core.Reader) ([]string, error) { return r.Owners(ctx) })}}},
	}
}

// TestFeedTimes is the speed test for version data. It is off by default.
//
//	PROVASET_FEED_TIMING=/path/to/keep.db go test ./internal/console/store -run TestFeedTimes -v -timeout 120m
//
// PROVASET_FEED_MACHINES takes another number of machines than 500.
func TestFeedTimes(t *testing.T) {
	keep := os.Getenv(feedTimingEnv)
	if keep == "" {
		t.Skipf("set %s=1 to fill a database with 2.5 million findings and time the main pages", feedTimingEnv)
	}
	path := filepath.Join(t.TempDir(), "console.db")
	if keep != "1" {
		path = keep
	}
	number := manyMachines
	if n, err := strconv.Atoi(os.Getenv(feedMachinesEnv)); err == nil {
		number = n
	}
	_, err := os.Stat(path)
	s := openAt(t, path, &clock{now})
	if err != nil {
		fillFeed(t, s, number)
		if _, err := s.write.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			t.Fatal(err)
		}
	}
	machines := pages(t, s, 200, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, core.SortMachineCreated, core.Ascending, p)
	})
	byIndex := map[string]core.Machine{}
	for _, m := range machines {
		byIndex[m.Target] = m
	}
	for i := range machines { // in the order in which fillFeed made them
		machines[i] = byIndex[fmt.Sprintf("ssh://provaset@host-%03d:22", i)]
	}
	fi, _ := os.Stat(path)
	n := get(t, s, func(r core.Reader) (core.FindingTotal, error) {
		return r.TotalFindings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, 1<<30)
	})
	t.Logf("%d open findings on %d machines, database of %d MB, %d bytes for a finding, load of the machine %s", n.N, len(machines), fi.Size()>>20, fi.Size()/int64(n.N), loadAverage())

	policy := core.TargetPolicy{Rules: core.SuggestedTargets(), ValidFrom: now.Add(-40 * day), SetBy: anna}
	write := func(name string, i int, digest string, at time.Time, edit func(*feedHost)) {
		h := hostOf(i)
		if edit != nil {
			edit(&h)
		}
		scan := addScan(t, s, at, machines[i])
		begin, changed, invented := time.Now(), 0, time.Duration(0)
		used := cores()
		update(t, s, func(tx core.Tx) (err error) {
			changed, err = feedScan(tx, scan.ID, machines[i], h, &policy, digest, at, &invented)
			return err
		})
		_, own := used()
		t.Logf("write %-44s %6d changes %8.0f ms, %6.0f ms of processor time", name, changed, float64((time.Since(begin)-invented).Microseconds())/1000, own*1000-float64(invented.Milliseconds()))
	}
	round := int(time.Now().Unix() % 100000)
	write("a repeated scan", 1, "tuesday", now.Add(time.Duration(round)*time.Minute), nil)
	write("a repeated scan of the largest machine", 0, "tuesday", now.Add(time.Duration(round)*time.Minute), nil)
	write("an update of every package", 2, "tuesday", now.Add(time.Duration(round)*time.Minute), func(h *feedHost) { h.level = 12 })
	write("and back", 2, "tuesday", now.Add(time.Duration(round+1)*time.Minute), nil)

	list := feedPages(machines)
	alone := measure(t, s, list, 1, 7, 0, nil)
	t.Logf("%-52s %10s %10s", "alone, in ms", "50%", "95%")
	for i, p := range list {
		t.Logf("%-52s %10.1f %10.1f", p.name, at50(alone[i]), at95(alone[i]))
	}
	if os.Getenv("PROVASET_FEED_ALONE") != "" {
		return
	}
	turn := 0
	used := cores()
	var writes []time.Duration
	busy := measure(t, s, list, people, 20, time.Second, func(stop <-chan struct{}) {
		scan := addScan(t, s, now, machines...)
		for ; ; turn++ {
			for i, m := range machines {
				select {
				case <-stop:
					return
				default:
				}
				begin, invented := time.Now(), time.Duration(0)
				if err := s.Update(ctx, func(tx core.Tx) error {
					_, err := feedScan(tx, scan.ID, m, hostOf(i), &policy, "tuesday", now.Add(time.Duration(round+turn+2)*time.Minute), &invented)
					return err
				}); err != nil {
					t.Errorf("the scan could not write: %v", err)
					return
				}
				writes = append(writes, time.Since(begin)-invented)
			}
		}
	})
	others, _ := used()
	slices.Sort(writes)
	t.Logf("%d people with a pause of a second; the scan wrote %d machines, each in %.0f ms (50%%) and %.0f ms (95%%); other programs used %.1f of %d cores", people, len(writes), at50(writes), at95(writes), others, runtime.NumCPU())
	t.Logf("%-52s %10s %10s", "in ms", "50%", "95%")
	for i, p := range list {
		t.Logf("%-52s %10.1f %10.1f", p.name, at50(busy[i]), at95(busy[i]))
		if at95(busy[i]) > float64(bar.Milliseconds()) {
			t.Errorf("%s takes longer than %s", p.name, bar)
		}
	}
}
