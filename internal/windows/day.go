package windows

import (
	"cmp"
	"fmt"
	"slices"
	"time"
)

// The rule of the day. A few flaws have a repair that no source gives a number for:
// Microsoft names an update that stands in none of its tables. For these the file has
// the day on which Microsoft published the flaw, and the day of every cumulative
// update. Cumulative updates hold everything before them, so the two days say something:
//
//   - The last update of the machine is from an earlier month than the flaw: the
//     repair came later, and the machine does not have it.
//   - It is from a later month: the machine has the repair.
//   - The same month: nobody knows. A flaw can come after the update of its month.
//     CVE-2018-8653 came on 19 December 2018, eight days after it, and
//     CVE-2019-1367 on 23 September 2019, thirteen days after it.
//
// Two traps end in "nobody knows" as well. A flaw that did not come out with an update
// can be older than its repair (CVE-2017-0037 was public weeks before) or younger. So
// its day counts only when an update of the release came out within three days of it.
// And a flaw that Microsoft gives no update for has no day in the file at all
// (CVE-2020-1040, provaforge/microsoft/rows.py).

// withUpdate is how many days a flaw and the update that repairs it can lie apart.
const withUpdate = 3

// daily is one cumulative update and the day on which it came out.
type daily struct {
	update int
	day    time.Time
}

func (d daily) month() string { return d.day.Format("2006-01") }

func (f *File) newDays(said map[string]string) ([]daily, error) {
	var out []daily
	for build, text := range said {
		b, err := ParseBuild(build)
		if err != nil {
			return nil, err
		}
		day, err := time.Parse(time.DateOnly, text)
		if err != nil || b.Line != f.line {
			return nil, fmt.Errorf("the day %.20q of build %s is not usable", text, b)
		}
		out = append(out, daily{b.Update, day})
	}
	slices.SortFunc(out, func(a, b daily) int { return cmp.Compare(a.update, b.update) })
	return out, nil
}

// upToDay returns the last cumulative update that is not above n. ok is false when
// there is none.
func (f *File) upToDay(n int) (daily, bool) {
	i, exact := slices.BinarySearchFunc(f.days, n, func(d daily, n int) int { return d.update - n })
	if !exact {
		i--
	}
	if i < 0 {
		return daily{}, false
	}
	return f.days[i], true
}

// byDay answers for a flaw that has a day and no build. The text says how it came about.
func (f *File) byDay(m machine, day string) (answer, string) {
	flaw, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return unknown, whyNoBuild
	}
	month := flaw.Format("2006-01")
	together := slices.ContainsFunc(f.days, func(d daily) bool {
		apart := d.day.Sub(flaw).Abs()
		return apart <= withUpdate*24*time.Hour
	})
	if !together {
		return unknown, "no source names the build with the repair, and Microsoft published the flaw on " + day + ", when no update of this release came out: the days say nothing"
	}
	// What the machine has for certain, and the most that it can have.
	if has, ok := f.upToDay(min(m.sure, max(m.full, m.started))); ok && has.month() > month {
		return repaired, ""
	}
	newest := f.days[len(f.days)-1]
	most, listed := f.upToDay(m.host)
	switch {
	case m.host > newest.update:
		// The number is newer than the file.
	case listed && most.month() < month && (!m.hot || most.update == m.host):
		return affected, fmt.Sprintf("no source names the build with the repair. The last cumulative update of this machine is of %s, and Microsoft published the flaw and its repair on %s", most.day.Format(time.DateOnly), day)
	}
	return unknown, "no source names the build with the repair, and by the days nobody can tell: Microsoft published the flaw on " + day + ", and the last cumulative update that this machine has for certain is not of a later month"
}
