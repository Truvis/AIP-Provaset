package windows

import (
	"fmt"

	"provaset/internal/model"
)

// machine is what the witnesses of one machine say together, as numbers of
// updates (docs/PLATFORMS.md section 2.5, "What counts when they disagree").
//
// The registry names the update that was installed. The kernel that was started
// (event 12 of the System log) has the number of the update that runs, or a lower
// one: not every update brings a new kernel, and a hotpatch never does. It
// changes the kernel in memory and leaves the file and its number alone. So a
// kernel with the number n is the proof that a full update with the number n or a
// higher one was started, and full updates hold everything before them.
type machine struct {
	host    int  // the number in the registry
	sure    int  // the highest number that no other witness contradicts
	started int  // the last monthly update that is proven to be started in full, -1 when none is
	hot     bool // the number in the registry can be the one of a hotpatch
	// notStarted is true when an update is installed and the kernel shows that
	// the machine was not started since, whatever the signs of a restart say.
	notStarted bool
	notes      []string // contradictions, in sentences

	gap, torn string // reasons of an open answer
}

const hotpatched = "A hotpatch has a lower number than the monthly update with the same repairs, and some repairs come only with the monthly update"

// why returns the reason why a bound is open.
func (m *machine) why(bound int) string {
	switch {
	case bound > m.host:
		return "the build is between two monthly updates, and the next one has the repair. " + hotpatched
	case bound > m.sure:
		return m.torn
	}
	return m.gap
}

// weigh puts the witnesses together. One that was refused, or that is not of
// this release, takes no part: the answer is then the one without it.
func (f *File) weigh(host int, facts *model.Facts) machine {
	m := machine{host: host, sure: host, started: -1, hot: mayHotpatch(facts.OS)}
	gap := func(why string) {
		m.gap = "the build is between two monthly updates, and it is not proven that the monthly update with the repair was started in full: " + why + ". " + hotpatched
	}
	gap("the build that was started last is not known" + because(facts, "winupdate.started_build"))
	u := facts.WinUpdate
	if u == nil {
		return m
	}
	number := func(build string) (int, bool) { return UpdateOf(facts.OS, build) }

	// An update that failed late can leave a number in the registry that is too
	// high. The lowest of the three counts for "repaired".
	for _, w := range []struct{ name, build string }{{"the value LCUVer beside it", u.LCUVersion}, {"the store of Windows", u.NewestRollup}} {
		if n, ok := number(w.build); ok && n < m.sure {
			m.sure = n
			m.torn = fmt.Sprintf("the registry has the update %d, and %s knows none above %d. An update that failed can leave a number that is too high", host, w.name, n)
			if m.hot {
				m.torn += ", and after a hotpatch it may look like this too"
			}
			m.notes = append(m.notes, m.torn)
		}
	}

	started, ok := number(u.StartedBuild)
	if !ok {
		if u.StartedBuild != "" {
			gap("the build that was started last, " + u.StartedBuild + ", is none of this release")
		}
		return m
	}
	gap(fmt.Sprintf("the kernel that was started is from the update %d", started))
	file, read := number(u.KernelFile)
	switch {
	case read && file != started:
		m.notStarted = true
		m.notes = append(m.notes, fmt.Sprintf("the kernel on the disk is from the update %d, and the one that was started from %d: the machine was not restarted since the last change", file, started))
	case started > host:
		m.notes = append(m.notes, fmt.Sprintf("the kernel that was started is from the update %d, and the registry has only %d: one of the two is wrong", started, host))
	case f.skipped(m, started):
		m.notStarted = true
		m.notes = append(m.notes, fmt.Sprintf("the kernel that was started is from the update %d, and the registry has %d. Every monthly update that we have looked at brings a new kernel, and this one is too old for the last monthly update that the machine must have: that update was probably never started", started, host))
	}

	// Nobody has looked at the log of a machine with a hotpatch yet (test W7).
	// Should the log name the number of the hotpatch, the file on the disk does
	// not. So a number that is no monthly one needs both.
	last, monthly := f.upTo(started)
	if started > m.sure || read && file < started || !monthly && (!read || file != started) {
		return m
	}
	m.started = f.update(last)
	if started == host {
		m.hot = false // the number of the registry is the one of a full update
	}
	return m
}

// upTo returns the place of the last monthly update that is not above n, -1 when
// there is none, and whether it is n.
func (f *File) upTo(n int) (int, bool) {
	i, monthly := f.from(n)
	if !monthly {
		i--
	}
	return i, monthly
}

// skipped reports whether the last monthly update that the machine must have was
// never started: the kernel is not newer than the monthly update before it. All
// 112 monthly updates that we could compare (docs/PLATFORMS.md section 2.5) bring
// a kernel that is newer than that. When the number can be the one of a
// hotpatch, the machine must have the last baseline and no later month.
func (f *File) skipped(m machine, started int) bool {
	last, monthly := f.upTo(m.host)
	if m.hot && !monthly {
		last = f.baseline(last + 1)
	}
	for i := last - 1; i >= 0; i-- {
		if f.months[i].month != f.months[last].month {
			return started <= f.months[i].update
		}
	}
	return false
}
