package engine

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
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
		no(t, b.scans.Report(bg, viewer, s.ID, &out))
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
