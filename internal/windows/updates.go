package windows

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"provaset/internal/rows"
)

// Files that Microsoft's own documents and pages were read for know every
// update of a release and say which hotpatch repairs a flaw
// (docs/research/platforms/microsoft.md). With them a number between two monthly
// updates is placed exactly:
//
//   - The number of a cumulative update, also of a preview or of one outside of the
//     cycle, holds everything before it. The number decides.
//   - The number of a hotpatch holds its baseline, and beyond that only what
//     Microsoft names a hotpatch for. For the rest the full update is missing,
//     although the number of the hotpatch can be above that of the repair.
//   - Any other number is not placed. It can be newer than the file.
//
// Decide asks the witnesses of the machine first (weigh.go): they tell whether an
// update really started. Only where they leave a flaw open, and none of them
// contradicts the registry, this list decides (settle).

// history is the list of the updates of a release.
type history struct {
	full       []int       // the cumulative ones, ascending
	hotpatches map[int]int // hotpatch -> the last update before it that such a machine has in full
}

// extra is what a line says beyond the first repaired cumulative update.
type extra struct {
	hotpatch map[rows.ID]int      // the first hotpatch with the repair
	beside   map[rows.ID][]string // KB numbers: a machine with hotpatches needs one of these packages
	packages map[rows.ID][]string // KB numbers: every machine needs one of these, and no build shows it
	step     map[rows.ID]bool     // the update alone does not end it, by Microsoft's words
	day      map[rows.ID]string   // when Microsoft published a flaw of which no source names a build
}

var kbRE = regexp.MustCompile(`^[0-9]{6,7}$`)

func newHistory(full []int, hotpatches map[string]int) (history, error) {
	h := history{full: full}
	for i, n := range full {
		if n <= 0 || i > 0 && n <= full[i-1] {
			return h, fmt.Errorf("the list of updates is not in order at %d", n)
		}
	}
	for text, base := range hotpatches {
		n, err := strconv.Atoi(text)
		if err != nil || strconv.Itoa(n) != text || base >= n {
			return h, fmt.Errorf("the hotpatch %.20q on the update %d is not usable", text, base)
		}
		if _, listed := slices.BinarySearch(full, base); !listed {
			return h, fmt.Errorf("the hotpatch %d has a baseline that is no update of the file: %d", n, base)
		}
		if h.hotpatches == nil {
			h.hotpatches = map[int]int{}
		}
		h.hotpatches[n] = base
	}
	return h, nil
}

// extra reads the members of a line that a file from the CVE List alone lacks.
// They speak only about flaws that the line names anyway.
func (f *File) extra(p *packageLine, s *statement) (extra, error) {
	x := extra{hotpatch: map[rows.ID]int{}, beside: map[rows.ID][]string{}, packages: map[rows.ID][]string{}, step: map[rows.ID]bool{}, day: map[rows.ID]string{}}
	fixed, open := map[rows.ID]bool{}, map[rows.ID]bool{}
	for _, ids := range s.fixed {
		for _, id := range ids {
			fixed[id] = true
		}
	}
	for _, id := range s.open {
		open[id] = true
	}
	each := func(ids []string, known map[rows.ID]bool, use func(rows.ID) error) error {
		for _, text := range ids {
			id, ok := rows.ParseCVE("CVE-" + text)
			if !ok || !known[id] {
				return fmt.Errorf("the id %.40q does not belong to a flaw of this kind", text)
			}
			if err := use(id); err != nil {
				return err
			}
		}
		return nil
	}
	for build, ids := range p.Hotpatch {
		b, err := ParseBuild(build)
		if err != nil || b.Line != f.line {
			return x, fmt.Errorf("the hotpatch %.40q is not of the line of the file", build)
		}
		if err := each(ids, fixed, func(id rows.ID) error {
			if _, twice := x.hotpatch[id]; twice {
				return errors.New("a flaw has two hotpatches")
			}
			x.hotpatch[id] = b.Update
			return nil
		}); err != nil {
			return x, err
		}
	}
	for _, part := range []struct {
		said  map[string][]string
		known map[rows.ID]bool
		into  map[rows.ID][]string
	}{{p.HotpatchKB, fixed, x.beside}, {p.PackageKB, open, x.packages}} {
		for kb, ids := range part.said {
			if !kbRE.MatchString(kb) {
				return x, fmt.Errorf("%.20q is no KB number", kb)
			}
			if err := each(ids, part.known, func(id rows.ID) error {
				part.into[id] = append(part.into[id], kb)
				return nil
			}); err != nil {
				return x, err
			}
		}
	}
	for day, ids := range p.Day {
		if _, err := time.Parse(time.DateOnly, day); err != nil || len(f.days) == 0 {
			return x, fmt.Errorf("%.20q is no day, or the file does not know the days of its updates", day)
		}
		if err := each(ids, open, func(id rows.ID) error {
			if x.day[id] != "" || x.packages[id] != nil {
				return errors.New("a flaw has two days, or a package of its own repairs it")
			}
			x.day[id] = day
			return nil
		}); err != nil {
			return x, err
		}
	}
	return x, each(p.Step, fixed, func(id rows.ID) error { x.step[id] = true; return nil })
}

// exactly answers for one flaw what Microsoft's list says about a machine whose
// registry has the number host. bound is the first cumulative update with the
// repair, hot is true when the machine can get hotpatches, and kbs are the KB
// numbers that it lists. ok is false when the number is not in the list: then
// only the rule by months and by the started kernel is left.
//
// "Repaired" is meant as in decide: the update brought the repair. A flaw in step
// needs more than that.
func (f *File) exactly(s *statement, id rows.ID, bound, host int, hot bool, kbs []string) (a answer, ok bool) {
	base, hotpatched := f.history.hotpatches[host]
	n, named := s.more.hotpatch[id]
	if !hot || !hotpatched {
		if _, full := slices.BinarySearch(f.history.full, host); !full {
			return unknown, false
		}
		switch {
		case bound <= host:
			return repaired, true
		case hot && named && n <= host:
			// An update that failed late can leave its number on a machine that runs
			// this hotpatch.
			return unknown, true
		}
		return affected, true
	}
	if bound <= base {
		return repaired, true
	}
	if needed := s.more.beside[id]; needed != nil {
		if slices.ContainsFunc(kbs, func(kb string) bool { return slices.Contains(needed, kb) }) {
			return repaired, true
		}
		return unknown, true // the list of a machine can lack a package that is there
	}
	if named && n <= host {
		return repaired, true
	}
	return affected, true
}
