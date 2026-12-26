package windows

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/rows"
)

// full is one full update of an invented Windows, and hot one hotpatch.
type full struct {
	number, kernel int // the kernel is as old as the update or a little older
	month          int // place of the last monthly update in it, -1 before the first
}

type hot struct {
	number, month int
	base          int // the full update that it needs, a place in the list
}

type repair struct {
	month   int
	lcuOnly bool // comes with the full update and not with a hotpatch
}

// world is the history of one release: the months of a rows file, and updates
// outside of the cycle and hotpatches between them.
type world struct {
	f       *File
	fulls   []full
	hots    []hot
	repairs map[rows.ID]repair
	os      model.OSFact
	rnd     *rand.Rand
}

func (w *world) chance(n int) bool { return w.rnd.IntN(n) == 0 }

func (w *world) add(number, month int) {
	k := number
	if last := len(w.fulls) - 1; last >= 0 {
		switch before := w.fulls[last]; {
		case before.month == month && w.chance(3):
			k = before.kernel // outside of the cycle, and no new kernel
		case w.chance(3): // a little older, and newer than the monthly update before
			k = max(number-w.rnd.IntN(26), w.f.update(month-1)+1, before.kernel)
		}
	}
	w.fulls = append(w.fulls, full{number, k, month})
}

// newWorld takes the months of f and invents the rest. The rows of the world have
// three repairs for every month. One of them does not come with a hotpatch.
func newWorld(rnd *rand.Rand, f *File, edition string) *world {
	w := &world{rnd: rnd, repairs: map[rows.ID]repair{}, os: model.OSFact{ID: f.Distro, VersionID: f.Release, PrettyName: f.Release, Installation: InstallServer, Edition: edition, Arch: "x64"}}
	if f.Distro == model.WindowsClient {
		w.os.Installation = InstallClient
	}
	s := &statement{fixed: map[int][]rows.ID{}}
	w.f = &File{Distro: f.Distro, Release: f.Release, line: f.line, months: f.months, lines: map[string]*statement{"windows-x64": s}}
	w.add(max(1, f.months[0].update-100), -1)
	base := 0 // the baseline can be from before the first month of the rows
	for i, m := range f.months {
		// Before the month: hotpatches of it, and full updates after the one before.
		hotMonth := mayHotpatch(&w.os) && !m.quarter() && !w.chance(5) // else an unplanned baseline
		between := map[int]bool{}
		from := w.fulls[len(w.fulls)-1].number
		for range w.rnd.IntN(5) {
			if n := from + 1 + w.rnd.IntN(max(1, m.update-from-1)); n < m.update {
				between[n] = true
			}
		}
		for n := from + 1; n < m.update; n++ {
			switch {
			case !between[n]:
			case hotMonth && w.chance(2):
				w.hots = append(w.hots, hot{n, i, base})
			case mayHotpatch(&w.os) && base == len(w.fulls)-1 && w.chance(4): // a second one in the month of the baseline
				w.hots = append(w.hots, hot{n, i - 1, base})
			default:
				w.add(n, i-1)
			}
		}
		w.add(m.update, i)
		if !hotMonth {
			base = len(w.fulls) - 1
		}
		for k := range 3 {
			id, _ := rows.ParseCVE(fmt.Sprintf("CVE-2099-%d", 1000+i*3+k))
			w.repairs[id] = repair{i, k == 0}
			s.fixed[m.update] = append(s.fixed[m.update], id)
		}
	}
	for n := range 3 {
		w.add(f.months[len(f.months)-1].update+3*n+2, len(f.months)-1)
	}
	for i := range w.hots { // Microsoft's days never go back with a higher number
		if i > 0 && w.hots[i].base == w.hots[i-1].base {
			w.hots[i].month = max(w.hots[i].month, w.hots[i-1].month)
		}
	}
	w.f.history.hotpatches = map[int]int{}
	for _, x := range w.fulls {
		w.f.history.full = append(w.f.history.full, x.number)
	}
	s.more.hotpatch = map[rows.ID]int{}
	for _, h := range w.hots {
		w.f.history.hotpatches[h.number] = w.fulls[h.base].number
		for id, r := range w.repairs {
			if !r.lcuOnly && r.month <= h.month && r.month > w.fulls[h.base].month {
				if n, ok := s.more.hotpatch[id]; !ok || h.number < n {
					s.more.hotpatch[id] = h.number
				}
			}
		}
	}
	return w
}

// has reports whether a full update and a hotpatch on it hold a repair.
func (w *world) has(r repair, at, hot int) bool {
	return r.month <= w.fulls[at].month || hot >= 0 && r.month <= w.hots[hot].month && !r.lcuOnly
}

// build writes a number as the files and the log do, often with an older line.
func (w *world) build(number int) string {
	line := w.f.line[2]
	if older, ok := servedWith[line]; ok && !w.chance(4) {
		line = older
	}
	return fmt.Sprintf("10.0.%d.%d", line, number)
}

// pc is one machine of a world. It knows the truth, and its witnesses say what
// Microsoft's pages, one observation and one forum describe. -1 is no hotpatch.
type pc struct {
	*world
	disk, run       int // the full update on the disk, and the one that was started
	diskHot, runHot int
	before          []int // what an uninstall brings back
	pending         bool

	number, lcu, store, file int    // registry, LCUVer, newest rollup of the store, kernel file
	event                    string // the newest event 12, "" when there is none
	stuck                    bool   // an update failed late and left its number in the registry

	// How this machine behaves. Tests W5 and W7 are not done, so all of it is tried.
	early     bool // the registry changes with the installation, not with the restart
	earlyFile bool // the kernel file does
	honest    bool // the signs of a restart are right
	hotLog    bool // the log names the number of the hotpatch
	hotLCU    bool // LCUVer and the store do
	quiet     bool // the log takes no new entries
}

func (p *pc) wanted() int {
	if p.diskHot >= 0 {
		return p.hots[p.diskHot].number
	}
	return p.fulls[p.disk].number
}

func (p *pc) register() {
	p.number, p.lcu = p.wanted(), p.wanted()
	if !p.hotLCU {
		p.lcu = p.fulls[p.disk].number
	}
	p.stuck = false
}

// changed follows every installation and removal.
func (p *pc) changed(restart bool) {
	p.pending = restart
	if p.early || !restart {
		p.register()
	}
	if p.earlyFile {
		p.file = p.fulls[p.disk].kernel
	}
	if p.store = p.fulls[p.disk].number; p.hotLCU {
		p.store = p.wanted()
	}
}

func (p *pc) restart() {
	p.run, p.runHot, p.file = p.disk, p.diskHot, p.fulls[p.disk].kernel
	if p.pending {
		p.register()
	}
	p.pending = false
	switch {
	case p.quiet:
	case p.hotLog && p.runHot >= 0:
		p.event = p.build(p.wanted())
	default:
		p.event = p.build(p.file)
	}
}

func (p *pc) install(full, hot int) {
	p.before = append(p.before, p.disk)
	p.disk, p.diskHot = full, hot
	p.changed(true)
}

// step does one thing with the machine and returns what it was, "" for nothing.
func (p *pc) step() string {
	j := p.disk + 1 + p.rnd.IntN(min(8, len(p.fulls)-p.disk)) // can be one too far
	switch p.rnd.IntN(12) {
	case 0, 1:
		if j < len(p.fulls) {
			p.install(j, -1)
			return fmt.Sprintf("install %d", p.wanted())
		}
	case 2, 3, 4:
		p.restart()
		return "restart"
	case 5, 6: // a hotpatch. Without its baseline the machine gets both (Microsoft's page about Autopatch)
		var fit []int
		for h, x := range p.hots {
			if x.base == p.disk && h > p.diskHot && !p.pending || x.base > p.disk && x.base < p.disk+20 {
				fit = append(fit, h)
			}
		}
		if len(fit) == 0 {
			break
		}
		h := fit[p.rnd.IntN(len(fit))]
		if p.hots[h].base > p.disk {
			p.install(p.hots[h].base, h)
			return fmt.Sprintf("install %d and hotpatch %d", p.fulls[p.disk].number, p.wanted())
		}
		p.diskHot, p.runHot = h, h
		p.changed(false)
		return fmt.Sprintf("hotpatch %d", p.wanted())
	case 7: // take the last one back
		if p.diskHot >= 0 {
			p.diskHot = -1
		} else if n := len(p.before); n > 0 {
			p.disk, p.before = p.before[n-1], p.before[:n-1]
		} else {
			break
		}
		p.changed(true)
		return fmt.Sprintf("uninstall, back to %d", p.wanted())
	case 8: // it fails after the restart, and Windows goes back
		if j < len(p.fulls) && !p.pending && p.fulls[j].number > p.wanted() {
			p.restart()
			p.stuck, p.number = true, p.fulls[j].number
			if p.chance(2) {
				p.store = p.number
			}
			return fmt.Sprintf("%d fails late", p.number)
		}
	case 9:
		p.event = ""
		return "clear the log"
	case 10:
		p.quiet = !p.quiet
		return fmt.Sprintf("the log is quiet: %v", p.quiet)
	}
	return ""
}

// facts is what the recorder gets. Every answer but the registry can be refused.
func (p *pc) facts() *model.Facts {
	os := p.os
	os.Build = Build{Line: p.f.line, Update: p.number}.String()
	u := &model.WinUpdateFact{StartedBuild: p.event, KernelFile: p.build(p.file), LCUVersion: p.build(p.lcu), NewestRollup: p.build(p.store)}
	for _, s := range []*string{&u.StartedBuild, &u.KernelFile, &u.LCUVersion, &u.NewestRollup} {
		if p.chance(5) {
			*s = ""
		}
	}
	if !p.chance(8) {
		u.RestartDue = model.Bool(p.pending && p.honest)
	}
	return &model.Facts{OS: &os, WinUpdate: u}
}

// live sends one machine through its life and looks at every answer on the way:
//
//   - "not affected": the repair runs.
//   - "repaired" by the numbers: the repair is on the disk or runs. The one
//     exception is a registry that nothing contradicts and nothing confirms.
//   - what the kernel proves is on the disk or runs.
//   - "affected": the repair does not run, or the machine waits for a restart.
func live(t *testing.T, w *world, seen map[string]int) {
	p := &pc{world: w, disk: w.rnd.IntN(len(w.fulls)), diskHot: -1, runHot: -1,
		early: w.chance(2), earlyFile: w.chance(2), honest: w.chance(2), hotLog: w.chance(4), hotLCU: w.chance(2)}
	p.changed(true)
	p.restart()
	if w.chance(3) {
		p.event = "10.0.9999.4000" // from before an upgrade
	}
	rules := Proven
	if !p.early || p.honest { // what test W5 has to show, see Rules
		rules = Rules{NumberFollowsRestart: []string{w.os.ID + " " + w.os.VersionID}}
	}
	var steps []string
	for range 25 {
		if s := p.step(); s != "" {
			steps = append(steps, s)
		}
		facts := p.facts()
		m := w.f.weigh(p.number, facts)
		r := Decide(w.f, facts, rules)
		seen["not affected"] += len(r.NotAffected)
		for id, x := range w.repairs {
			bound := w.f.months[x.month].update
			a, clean := w.f.settle(m, w.f.lines["windows-x64"], id, bound, facts), slices.Contains(r.NotAffected, id)
			if w.f.decide(m, bound) == unknown {
				seen["open before"]++
				if a == unknown {
					seen["open now"]++
				}
			}
			there, runs := w.has(x, p.disk, p.diskHot), w.has(x, p.run, p.runHot)
			wrong := ""
			switch {
			case clean && !runs:
				wrong = "it is not affected"
			case bound <= m.started && !there && !runs:
				wrong = "the kernel proves it"
			case a == repaired && !there && !runs:
				if p.stuck && facts.WinUpdate.LCUVersion == "" {
					seen["repaired by a number that nothing contradicts"]++
					continue
				}
				wrong = "it is repaired"
			case a == affected && runs && !p.pending:
				wrong = "it is affected"
			default:
				continue
			}
			t.Fatalf("%s %s: %s, %+v. That is wrong.\nsteps %s\nthe machine says %s %+v\ntruth %+v\nmonths %v\nfull updates %+v\nhotpatches %+v",
				w.os.VersionID, w.os.Edition, wrong, x, strings.Join(steps, ", "), facts.OS.Build, *facts.WinUpdate, *p, w.f.months, w.fulls, w.hots)
		}
	}
}

// Every release that Provaset knows, with invented months.
func TestMachinesThatLiveForAWhile(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	seen := map[string]int{}
	for range 150 {
		for _, r := range releases {
			f := &File{Distro: r.id, Release: r.version, line: [3]int{10, 0, r.build}}
			number, month := 1000, rnd.IntN(12)
			for range 3 + rnd.IntN(14) {
				number += 5 + rnd.IntN(150)
				f.months = append(f.months, monthly{number, fmt.Sprintf("%d-%02d", 2025+month/12, month%12+1)})
				month++
			}
			edition := "ServerStandard"
			if rnd.IntN(2) == 0 {
				edition = "ServerTurbine"
			}
			live(t, newWorld(rnd, f, edition), seen)
		}
	}
	if seen["not affected"] < 200_000 {
		t.Errorf("the machines did not see enough: %v", seen)
	}
	t.Log(seen)
}

// The same with the months of the real rows.
func TestMachinesWithTheRealMonths(t *testing.T) {
	rnd := rand.New(rand.NewPCG(5, 6))
	for _, f := range realFiles(t) {
		seen := map[string]int{}
		for range 100 {
			for _, edition := range []string{"ServerStandard", "ServerTurbine"} {
				live(t, newWorld(rnd, f, edition), seen)
			}
		}
		t.Log(f.Path(), seen)
	}
}
