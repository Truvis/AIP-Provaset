package store

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestScanThingsAgainstTheRule: the database puts the things of a scan together as the rule in
// core does, and the two numbers of the scan are those of its lists. A scan of before the
// migration has no numbers, and none of them is a zero.
func TestScanThingsAgainstTheRule(t *testing.T) {
	s, _ := newStore(t)
	r := rand.New(rand.NewPCG(7, 11))
	var machines []core.Machine
	for i := range core.MaxFixNames + 4 {
		machines = append(machines, addMachine(t, s, fmt.Sprintf("m-%02d", i)))
	}
	var ids []string
	for i := range 20 { // a detection is known once a finding has it
		ids = append(ids, fmt.Sprintf("CVE-2099-%04d", i))
		save(t, s, newFinding(machines[0], ids[i], model.VerdictExposed, model.LevelHigh))
	}
	for round := range 6 {
		scan := addScan(t, s, now, machines...)
		kinds := []core.FixKind{core.FixUpdate, core.FixRestart, core.FixNone, core.FixSetting}
		var all []core.ScanThing
		for i, m := range machines {
			var of []core.ScanThing
			for p := range 5 {
				if r.IntN(3) == 0 {
					continue
				}
				x := core.ScanThing{Fix: core.Fix{Kind: kinds[r.IntN(len(kinds))], Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: fmt.Sprintf("p%d", p)}, Gone: r.IntN(4) == 0, Machine: m.Ref(), Attacked: r.IntN(9) == 0}
				// Two machines of one level have the same flaw: which of two equals speaks is open.
				level := r.IntN(4)
				x.Severity = []model.Level{model.LevelLow, model.LevelMedium, model.LevelHigh, model.LevelCritical}[level]
				x.DetectionID = ids[p*4+level]
				x.Title = "Title of " + x.DetectionID
				x.Version, x.Cause = fmt.Sprint("1.", p*r.IntN(2)), []core.Cause{core.CauseMachine, core.CauseContent, core.CauseAccess, ""}[i%4*(p%2)]
				x.Unread, x.UnreadRating = r.IntN(4) == 0, r.IntN(2) == 0
				of = append(of, x)
			}
			update(t, s, func(tx core.Tx) error { return tx.SaveScanThings(ctx, scan.ID, m.ID, of) })
			all = append(all, of...)
		}
		order := func(a, b core.ScanThingGroup) int {
			return cmp.Or(strings.Compare(fmt.Sprint(a.Gone, a.RuledOut, a.Fix.Kind.Waits(), a.Fix.Thing().Key()), fmt.Sprint(b.Gone, b.RuledOut, b.Fix.Kind.Waits(), b.Fix.Thing().Key())))
		}
		want, got := core.GroupScanThings(all), get(t, s, func(r core.Reader) ([]core.ScanThingGroup, error) { return r.ScanThings(ctx, scan.ID) })
		count := core.ScanCount{}
		for _, g := range want {
			switch {
			case g.Fix.Kind.Waits():
			case g.RuledOut:
				count.RuledOut++
			case g.Gone:
				count.Fixed++
			default:
				count.New++
			}
		}
		same(t, "the numbers of the scan", get(t, s, func(r core.Reader) (core.Scan, error) { return r.Scan(ctx, scan.ID) }).Things, &count)
		slices.SortFunc(want, order)
		slices.SortFunc(got, order)
		same(t, fmt.Sprint("round ", round), got, want)
	}
	old := addScan(t, s, now, machines[0])
	if _, err := s.write.Exec("UPDATE scans SET things_counted = 0 WHERE id = ?", old.ID); err != nil {
		t.Fatal(err)
	}
	if x := get(t, s, func(r core.Reader) (core.Scan, error) { return r.Scan(ctx, old.ID) }); x.Things != nil {
		t.Errorf("a scan that nobody has counted has %+v", x.Things)
	}
}
