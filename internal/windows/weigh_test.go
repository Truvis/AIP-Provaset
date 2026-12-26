package windows

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/rows"
)

// witnesses returns a server with the number of the registry and the four builds
// beside it. "" means that the machine refused the answer.
func witnesses(update, started, file, lcu, store string) *model.Facts {
	x := server(update)
	for _, w := range []struct {
		name, n string
		into    *string
	}{{"started_build", started, &x.WinUpdate.StartedBuild}, {"kernel_file", file, &x.WinUpdate.KernelFile}, {"lcu_version", lcu, &x.WinUpdate.LCUVersion}, {"newest_rollup", store, &x.WinUpdate.NewestRollup}} {
		switch {
		case w.n == "":
			x.AddUnknown("winupdate."+w.name, "the machine refused the answer to an ordinary account")
		case strings.Contains(w.n, "."):
			*w.into = w.n
		default:
			*w.into = "10.0.26100." + w.n
		}
	}
	return x
}

// weighed says what the numbers alone decide about the four CVEs with a build,
// before anything is held back.
func weighed(t *testing.T, f *File, facts *model.Facts) (string, machine) {
	t.Helper()
	host, err := ParseBuild(facts.OS.Build)
	if err != nil {
		t.Fatal(err)
	}
	m := f.weigh(host.Update, facts)
	var out []string
	for _, bound := range f.months {
		out = append(out, [...]string{"affected", "open", "repaired"}[f.decide(m, bound.update)])
	}
	return strings.Join(out, " "), m
}

// The months of the file are January 32230, February 32370, March 32522 and
// April 32690. A hotpatch of March has a number between those of February and
// March, and an update outside of the cycle after February has one as well.
func TestTheKernelThatWasStarted(t *testing.T) {
	f := parse(t, head+body)
	const (
		january  = "repaired open open affected"
		february = "repaired repaired open affected"
	)
	for _, c := range []struct {
		name                              string
		update, started, file, lcu, store string
		want, why                         string // why is a part of the reason for the first open answer
		notStarted                        bool
	}{
		{"an update outside of the cycle that left the kernel alone", "32373", "32370", "32370", "32373", "32373", february, "the next one has the repair", false},
		{"a hotpatch of March on the baseline of January", "32440", "32230", "32230", "32440", "32440", january, "from the update 32230", false},
		{"the same, and only the registry knows the hotpatch", "32440", "32230", "32230", "32230", "32230", january, "knows none above 32230", false},
		{"a hotpatch on an unplanned baseline in February", "32440", "32370", "32370", "32440", "32440", february, "the next one has the repair", false},
		{"nobody may read which kernel was started", "32373", "", "32370", "32373", "32373", january, "is not known (the machine refused the answer to an ordinary account)", false},
		{"the file of the kernel was refused", "32373", "32370", "", "32373", "32373", february, "", false},
		{"all but the registry was refused", "32373", "", "", "", "", january, "is not known (", false},
		{"the kernel of February is a little older than its update", "32373", "32366", "32366", "32373", "32373", january, "from the update 32366", false},
		{"a preview that brings a kernel, and a small update behind it", "32440", "32430", "32430", "32440", "32440", february, "", false},
		{"the same, and nobody knows the file", "32440", "32430", "", "32440", "32440", january, "from the update 32430", false},
		{"the log names the number of a hotpatch", "32440", "32440", "32230", "32440", "32440", january, "from the update 32440", true},
		{"the same number everywhere is no hotpatch, so March is missing", "32440", "32440", "32440", "32440", "32440", "repaired repaired affected affected", "", false},
		{"the log is from before the upgrade", "32373", "10.0.22621.4000", "32370", "32373", "32373", january, "10.0.22621.4000, is none of this release", false},
		{"the log names more than the registry", "32373", "32522", "32522", "32373", "32373", january, "from the update 32522", false},
		{"February is on the disk and was not started", "32373", "32230", "32370", "32373", "32373", january, "from the update 32230", true},
		{"February was taken back, and the machine still runs it", "32373", "32370", "32230", "32373", "32373", january, "from the update 32370", true},
		{"behind a baseline whose kernel is a little older", "32700", "32684", "32684", "32700", "32700", "repaired repaired repaired repaired", "", false},
		{"behind a baseline that was never started", "32700", "32522", "32522", "32700", "32700", "repaired repaired repaired repaired", "", true},
		{"a monthly update that failed late: the number is too high", "32522", "32370", "32370", "32370", "32370", "repaired repaired open affected", "LCUVer beside it knows none above 32370", true},
		{"the same, and only the store says so", "32522", "32370", "32370", "", "32370", "repaired repaired open affected", "the store of Windows knows none above 32370", true},
		{"a monthly update, and the kernel is a little older", "32522", "32518", "32518", "32522", "32522", "repaired repaired repaired affected", "", false},
		{"a monthly update that was never started", "32522", "32370", "32370", "32522", "32522", "repaired repaired repaired affected", "", true},
	} {
		facts := witnesses(c.update, c.started, c.file, c.lcu, c.store)
		got, m := weighed(t, f, facts)
		if got != c.want || m.notStarted != c.notStarted {
			t.Errorf("%s:\n got %s, not started %v\nwant %s", c.name, got, m.notStarted, c.want)
		}
		r := Decide(f, facts, tested)
		if whys := fmt.Sprint(r.Unknown); !strings.Contains(whys, c.why) {
			t.Errorf("%s: %q is in no reason: %s", c.name, c.why, whys)
		}
		if r.RestartDue != c.notStarted || c.notStarted && len(r.NotAffected) != 0 {
			t.Errorf("%s: a restart is missing: %v, and %d CVEs are not affected", c.name, r.RestartDue, len(r.NotAffected))
		}
		if r = Decide(f, facts, Proven); len(r.NotAffected) != 0 {
			t.Errorf("%s: %s before test W5", c.name, say(r))
		}
	}
}

// Windows 11 26H2 calls itself 26300. Its files, its store and its log say 26100.
func TestTheFilesCanCarryAnOlderBuildLine(t *testing.T) {
	text := strings.NewReplacer(`"windows-server"`, `"windows-client"`, `"2025"`, `"11-26h2"`, "26100", "26300").Replace(head + body)
	f := parse(t, text)
	facts := witnesses("1", "32370", "32370", "32373", "32373")
	facts.OS.ID, facts.OS.VersionID, facts.OS.Build, facts.OS.Installation, facts.OS.Edition = model.WindowsClient, "11-26h2", "10.0.26300.32373", InstallClient, "Enterprise"
	if got, _ := weighed(t, f, facts); got != "repaired repaired open affected" {
		t.Error(got)
	}
	for _, c := range []struct {
		id, version, build string
		want               int
	}{
		{model.WindowsClient, "11-26h2", "10.0.26100.7", 7}, {model.WindowsClient, "11-26h2", "10.0.26300.7", 7}, {model.WindowsClient, "11-26h2", "10.0.26200.7", -1},
		{model.WindowsClient, "11-24h2", "10.0.26100.7", 7}, {model.WindowsClient, "11-24h2", "10.0.26300.7", -1},
		{model.WindowsClient, "11-23h2", "10.0.22621.7", 7}, {model.WindowsClient, "10-22h2", "10.0.19041.7", 7}, {model.WindowsClient, "10-21h2", "10.0.19041.7", 7},
		{model.WindowsServer, "2025", "10.0.26100.7", 7}, {model.WindowsServer, "2022", "10.0.26100.7", -1}, {model.WindowsServer, "2022", "10.0.0.7", -1},
		{model.WindowsServer, "", "10.0.26100.7", -1}, {model.WindowsServer, "2025", "10.0.26100", -1}, {model.WindowsServer, "2025", "", -1},
	} {
		n, ok := UpdateOf(&model.OSFact{ID: c.id, VersionID: c.version}, c.build)
		if ok != (c.want >= 0) || ok && n != c.want {
			t.Errorf("%s %s, %s: %d %v", c.id, c.version, c.build, n, ok)
		}
	}
}

// full is one full update of an invented Windows, and hot one hotpatch.
type full struct {
	number, kernel int // the kernel is as old as the update or a little older
	month          int // place of the last monthly update in it
}

type hot struct {
	number, month int
	base          int // the full update that it needs, a place in the list
}

type repair struct {
	month   int
	lcuOnly bool // comes with the full update and not with a hotpatch
}

// Machines are invented together with what they really have, and with witnesses
// that are refused, late or wrong in the ways that Microsoft's pages, one
// observation and one forum name. A repair that is missing is never called
// repaired, one that runs is never called affected, and what the kernel proves is
// running.
func TestAgainstInventedMachines(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	chance := func(n int) bool { return rnd.IntN(n) == 0 }
	kinds := map[string]int{}
	for range 60000 {
		start, n := rnd.IntN(12), 4+rnd.IntN(16)
		f := &File{line: [3]int{10, 0, 26100}, lines: map[string]*statement{}}
		repairs := map[rows.ID]repair{}
		fixed := map[int][]rows.ID{}
		var fulls []full
		var hots []hot
		number, base := 1000, -1
		add := func(month int) {
			kernel := number
			if chance(3) {
				kernel -= rnd.IntN(8)
			}
			if chance(3) && len(fulls) > 0 && fulls[len(fulls)-1].month == month {
				kernel = fulls[len(fulls)-1].kernel // outside of the cycle, and no new kernel
			}
			fulls = append(fulls, full{number, kernel, month})
		}
		for m := range n {
			quarter := (start+m)%3 == 0
			hotMonth := base >= 0 && !quarter && !chance(6) // else an unplanned baseline
			for hotMonth && (len(hots) == 0 || hots[len(hots)-1].month != m || chance(3)) {
				number += 1 + rnd.IntN(20)
				hots = append(hots, hot{number, m, base})
			}
			number += 10 + rnd.IntN(100)
			f.months = append(f.months, monthly{number, time.Date(2025, time.Month(1+start+m), 1, 0, 0, 0, 0, time.UTC).Format("2006-01")})
			for k := range 3 {
				id, _ := rows.ParseCVE(fmt.Sprintf("CVE-2099-%d", 1000+m*3+k))
				repairs[id] = repair{m, k == 0}
				fixed[number] = append(fixed[number], id)
			}
			add(m)
			if !hotMonth {
				base = len(fulls) - 1
			}
			for chance(2) { // outside of the cycle, or a preview, or a hotpatch behind a baseline
				number += 1 + rnd.IntN(20)
				if !hotMonth && chance(3) {
					hots = append(hots, hot{number, m, base})
				} else {
					add(m)
				}
			}
			number += rnd.IntN(20)
		}

		// What is installed, what was started, and what the machine says.
		var installed, running func(repair) bool
		var update, started, file, lcu, store int
		kind := ""
		switch at := fulls[rnd.IntN(len(fulls))]; {
		case chance(2) && len(hots) > 0:
			kind = "a hotpatch"
			h := hots[rnd.IntN(len(hots))]
			at = fulls[h.base]
			installed = func(r repair) bool { return r.month <= at.month || r.month <= h.month && !r.lcuOnly }
			running = installed
			update, started, file, lcu, store = h.number, at.kernel, at.kernel, h.number, h.number
			if chance(2) {
				lcu = at.number
			}
			if chance(2) {
				store = at.number
			}
			if chance(4) {
				kind, started = "a hotpatch whose number is in the log", h.number
			}
		case chance(4):
			kind = "a full update that was not started"
			old := fulls[rnd.IntN(len(fulls))]
			if old.number >= at.number {
				continue
			}
			installed = func(r repair) bool { return r.month <= at.month }
			running = func(r repair) bool { return r.month <= old.month }
			update, started, file, lcu, store = at.number, old.kernel, old.kernel, at.number, at.number
			if chance(2) {
				file = at.kernel
			}
			if chance(3) { // the number changes with the restart: then the registry speaks about the old one
				update, lcu, installed = old.number, old.number, running
			}
		case chance(5):
			kind = "a full update that failed late"
			old := fulls[rnd.IntN(len(fulls))]
			if old.number >= at.number {
				continue
			}
			installed = func(r repair) bool { return r.month <= old.month }
			running = installed
			update, started, file, lcu, store = at.number, old.kernel, old.kernel, old.number, old.number
		default:
			kind = "a full update"
			installed = func(r repair) bool { return r.month <= at.month }
			running = installed
			update, started, file, lcu, store = at.number, at.kernel, at.kernel, at.number, at.number
		}
		text := func(n int) string {
			if chance(5) {
				return ""
			}
			return strconv.Itoa(n)
		}
		facts := witnesses(strconv.Itoa(update), text(started), text(file), text(lcu), text(store))
		if kind == "a full update that failed late" && facts.WinUpdate.LCUVersion == "" && facts.WinUpdate.NewestRollup == "" {
			continue // then nothing on the machine contradicts the registry for certain
		}
		// A release without hotpatches is decided by its number.
		if !strings.HasPrefix(kind, "a hotpatch") && chance(3) {
			facts.OS.VersionID = "2022"
			facts.OS.Build = strings.Replace(facts.OS.Build, "26100", "20348", 1)
			for _, s := range []*string{&facts.WinUpdate.StartedBuild, &facts.WinUpdate.KernelFile, &facts.WinUpdate.LCUVersion, &facts.WinUpdate.NewestRollup} {
				*s = strings.Replace(*s, "26100", "20348", 1)
			}
		}
		kinds[kind]++
		m := f.weigh(update, facts)
		for bound, ids := range fixed {
			a := f.decide(m, bound)
			for _, id := range ids {
				r := repairs[id]
				if a == repaired && !installed(r) || a == affected && running(r) || bound <= m.started && !running(r) {
					t.Fatalf("%s, build %d, witnesses %+v, bound %d, months %v, updates %+v, hotpatches %+v: answer %d, installed %v, running %v, started in full up to %d",
						kind, update, *facts.WinUpdate, bound, f.months, fulls, hots, a, installed(r), running(r), m.started)
				}
			}
		}
	}
	if len(kinds) != 5 || slices.Min([]int{kinds["a hotpatch"], kinds["a full update"], kinds["a full update that failed late"], kinds["a full update that was not started"], kinds["a hotpatch whose number is in the log"]}) < 500 {
		t.Errorf("some kinds of machines were hardly tried: %v", kinds)
	}
}
