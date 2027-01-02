package engine

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestManyMachines scans 500 machines with 100 findings each when
// PROVASET_TIMING is set, and a few of them otherwise. The report of such a
// scan has more than 100 MB and may not be in memory as a whole.
func TestManyMachines(t *testing.T) {
	machines, findings := 40, 10
	if os.Getenv("PROVASET_TIMING") != "" {
		machines, findings = 500, 100
	}
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 8 })
	var ids []string
	for i := range findings {
		ids = append(ids, fmt.Sprintf("CVE-2024-%04d", i))
	}
	b.deliver(contentSet(1, ids...))
	b.start()
	var list []*model.Finding
	for _, id := range ids {
		f := result(id, model.VerdictExposed)
		f.Evidence = []model.FactValue{{Path: "sshd.logingracetime", Value: strings.Repeat("x", 500)}}
		for range 5 {
			f.References = append(f.References, model.Reference{URL: "https://example.com/" + strings.Repeat("a", 100), Kind: "advisory"})
		}
		list = append(list, f)
	}
	var ms []core.Machine
	for i := range machines {
		m := b.machine(fmt.Sprintf("m%03d", i))
		b.host(m, finds(list...))
		ms = append(ms, m)
	}
	for _, name := range []string{"first", "second"} {
		b.wait(time.Hour)
		began := time.Now()
		s := b.queue(ms...)
		peak := uint64(0)
		b.untilWithin(10*time.Minute, "the scan ends", func() bool {
			var stat runtime.MemStats
			runtime.ReadMemStats(&stat)
			peak = max(peak, stat.HeapAlloc)
			time.Sleep(20 * time.Millisecond)
			return ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, s.ID) }).HasReport
		})
		took := time.Since(began)
		s = b.done(s.ID)
		var out bytes.Buffer
		no(t, b.scans.Report(bg, operator, s.ID, &out))
		t.Logf("the %s scan of %d machines with %d findings each took %s, %d ms for each. Largest heap %d MB. The report has %d MB",
			name, machines, findings, took.Round(time.Millisecond), took.Milliseconds()/int64(machines), peak>>20, out.Len()>>20)
		began = time.Now()
		c, err := b.scans.Changes(bg, viewer, s.ID, nil, core.Page{})
		no(t, err)
		changes := time.Since(began)
		began = time.Now()
		_, err = b.scans.Progress(bg, viewer, s.ID)
		no(t, err)
		t.Logf("what it changed (%d findings) takes %s to read, its progress %s", c.Counts[core.EventOpened], changes.Round(time.Millisecond), time.Since(began).Round(time.Millisecond))
		if s.State != core.ScanCompleted || s.Counts.Exposed != machines*findings || len(b.scanned) == 0 {
			t.Errorf("%+v", s)
		}
	}
	p, err := b.scans.Progress(bg, viewer, ask(b, func(r core.Reader) (core.List[core.Scan], error) {
		return r.Scans(bg, core.ScanFilter{}, core.Page{Limit: 1})
	}).Items[0].ID)
	if err != nil || p.Marks != strings.Repeat("x", machines) || p.Done != machines {
		t.Errorf("progress: %+v, %v", p, err)
	}
}

// TestSearchTimes measures the search over a real release: PROVASET_RELEASE is
// the directory that "make content-release-dev" has made, with its bundles.
func TestSearchTimes(t *testing.T) {
	release := os.Getenv("PROVASET_RELEASE")
	if release == "" {
		t.Skip("PROVASET_RELEASE is not set")
	}
	b := newBench(t)
	c := NewContent(ContentOptions{Store: b.store, Log: testLog(t), Source: release, TrustDir: filepath.Join(release, "keys"), StateDir: t.TempDir()})
	close(c.loaded)
	before := heap()
	began := time.Now()
	if _, err := c.Pull(bg, operator); err != nil {
		t.Fatal(err)
	}
	pulled := time.Since(began)
	began = time.Now()
	all, err := c.Counts(bg, viewer, core.DetectionFilter{})
	no(t, err)
	t.Logf("pulled in %s, the list of %d entries was made in %s, all of it takes %d MB", pulled.Round(time.Millisecond), all.All, time.Since(began).Round(time.Millisecond), (heap()-before)>>20)
	words, err := c.Words(bg, viewer)
	no(t, err)
	yes := true
	for name, f := range map[string]core.DetectionFilter{
		"everything": {}, "a CVE": {Query: "CVE-2024-6387"}, "a year": {Query: "CVE-2025"}, "a package": {Query: "openssl"}, "a word of the title": {Query: "buffer"}, "no match": {Query: "qqqqqq"},
		"a platform": {Platform: words.Platforms[0].Word}, "a group": {Group: words.Groups[0].Word}, "a product": {Product: words.Products[0].Word}, "known exploited": {KEV: &yes}, "found here": {Found: &yes},
	} {
		var took []time.Duration
		n := 0
		for range 20 {
			began := time.Now()
			page := core.Page{Limit: 200}
			l, err := c.Detections(bg, viewer, f, page)
			no(t, err)
			counts, err := c.Counts(bg, viewer, f)
			no(t, err)
			took, n = append(took, time.Since(began)), counts.All
			if len(l.Items) != min(n, 200) {
				t.Errorf("%s: %d on the page of %d", name, len(l.Items), n)
			}
		}
		slices.Sort(took)
		t.Logf("%-20s %6d entries, page and numbers in %5.1f ms (50%%) and %5.1f ms (95%%)", name, n, float64(took[10].Microseconds())/1000, float64(took[18].Microseconds())/1000)
		if took[18] > 300*time.Millisecond {
			t.Errorf("%s takes %s", name, took[18])
		}
	}
}

func heap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
