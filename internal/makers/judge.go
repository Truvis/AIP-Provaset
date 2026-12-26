package makers

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/cve"
	"provaset/internal/model"
	"provaset/internal/scheme"
)

// Answer is what a file says about one flaw in one version.
type Answer uint8

const (
	Affected Answer = iota
	Unknown
	Good // the version is repaired, or never had the flaw
)

func (a Answer) String() string { return []string{"affected", "unknown", "not affected"}[a] }

// Question is one installation of a system, a program or a library.
type Question struct {
	// Version is in the form of the scheme of the file.
	Version string
	// Patches are the repairs that leave the version as it was and that somebody has
	// seen in place. Nil means that nobody looked, and empty that there are none.
	Patches []string
	// System is the operating system that a program runs on: windows, linux or macos. It
	// matters for flaws that only one of them has. Empty when it is not known.
	System string
	// Branch and KBs are for a program that is told apart by the updates of Windows,
	// .NET Framework: the name of the branch, and the KB numbers that the machine lists.
	Branch string
	KBs    []string
}

// Said is the answer about one flaw.
type Said struct {
	ID     cve.ID
	Answer Answer
	// Fixed is the first repaired version for whoever stays on the branch of the
	// installed one. Empty when nobody names one. Later is the first one of a newer
	// branch, when Fixed is empty.
	Fixed, Later string
	// Unless names the repairs that nobody could look for. Only for Affected.
	Unless []model.Unless
	// Why says why the answer is unknown.
	Why string
}

const (
	whyUndetermined = "a notice of the maker names it, and the data of Provaset has no version from it that can be compared. That does not mean that this version is fine"
	whySilent       = "the data of Provaset has no statement about this version. That does not mean that it is fine: makers often say nothing about an older or a forgotten branch"
	whyListed       = "the data of Provaset lists affected versions only, and this one is not in the list. That does not mean that it is fine"
	whyUnread       = "the version cannot be read"
	whyStep         = "the update is there, and by the words of the maker it alone does not end the flaw: a setting or a second update is needed, and Provaset does not look at that yet"
	whySince        = "the maker names no repaired version for this branch. A version that came out later than the repair has it, and this one is older"
)

// Judge answers for every flaw that a file names for a program, a library or a system.
// known is false when the file says nothing about it. An error means that the version
// cannot be placed: then nothing was compared, and no answer may be made from it.
func (f *File) Judge(name string, q Question) (said []Said, known bool, err error) {
	if f.Name != "" {
		if name != f.Distro {
			return nil, false, nil
		}
		said, err = f.branch(q)
		return said, true, err
	}
	l := f.about(name)
	if l == nil {
		return nil, false, nil
	}
	return l.judge(&f.Header, q), true, nil
}

// judge is the order of docs/PLATFORMS.md section 2.4. The first one that fits counts:
//
//  1. A range or a listed version that holds it: affected.
//  2. "repaired" that holds it: good.
//  3. "unknown", "else_unknown" and "undetermined": unknown.
//  4. A flaw that says nothing about the branch of the version: good when the branch is
//     newer than every affected one, else unknown. Where the records name single
//     versions, always unknown.
//  5. A version between the last affected one of its branch and the first repaired one,
//     in front of the first repaired one when nothing else is said about the branch, or
//     behind the end of what is called good when nothing before it is affected: unknown.
//     Any other: good.
//
// A version that the scheme cannot read is unknown everywhere.
func (l *line) judge(h *Header, q Question) []Said {
	s, err := l.scheme(h)
	if err != nil {
		panic("makers: " + err.Error()) // Parse has checked it
	}
	here, readable := s.Parse(q.Version)
	branch := s.Branch(here)
	flaws := map[cve.ID]*flaw{}
	about := func(ids []string, fn func(*flaw)) {
		for _, text := range ids {
			id, _ := cve.Parse([]byte(text)) // Parse has checked it
			x := flaws[id]
			if x == nil {
				x = &flaw{}
				flaws[id] = x
			}
			fn(x)
		}
	}
	// point takes one statement "affected". to is nil for a single version.
	point := func(from string, to *string, ids []string) {
		span := newSpan(s, from, to)
		there := s.Branch(span.start)
		order, comparable := scheme.Compare(span.start, here)
		inside := span.holds(here)
		same := scheme.CompareBranches(there, branch) == 0
		about(ids, func(x *flaw) {
			if x.newest == nil || scheme.CompareBranches(there, x.newest) > 0 {
				x.newest = there
			}
			x.affected = x.affected || inside
			x.spans = append(x.spans, span)
			if to != nil && *to != "" {
				x.repairs = append(x.repairs, *to)
			}
			if same {
				x.spoken = true
				if comparable && order > 0 {
					x.ahead = true
				} else {
					x.behind = true
				}
			}
		})
	}
	for _, r := range l.Ranges {
		point(r.Introduced, &r.Fixed, r.IDs)
	}
	for version, ids := range l.Listed {
		point(version, nil, ids)
	}
	for _, r := range l.Repaired {
		span := newSpan(s, r.From, &r.Below)
		order, comparable := scheme.Compare(span.start, here)
		inside := span.holds(here)
		same := scheme.CompareBranches(s.Branch(span.start), branch) == 0
		ended := false
		if !span.open {
			o, ok := scheme.Compare(span.end, here)
			ended = ok && o <= 0
		}
		about(r.IDs, func(x *flaw) {
			x.good = x.good || inside
			x.repairs, x.goods = append(x.repairs, r.From), append(x.goods, span)
			if same {
				x.spoken = true
				if comparable && order > 0 {
					x.later = true
				} else if ended {
					x.ended = true
				}
			}
		})
	}
	for _, r := range l.Unknown {
		none := ""
		span := newSpan(s, r.From, &none)
		inside := span.holds(here)
		same := scheme.CompareBranches(s.Branch(span.start), branch) == 0
		about(r.IDs, func(x *flaw) {
			x.spoken = x.spoken || same
			x.unknown = x.unknown || inside
			x.unsure = append(x.unsure, span)
		})
	}
	about(l.ElseUnknown, func(x *flaw) { x.unknown = true })
	about(l.Undetermined, func(x *flaw) { x.open = true })

	out := make([]Said, 0, len(flaws))
	for id, x := range flaws {
		a := Said{ID: id, Answer: Unknown, Why: whySilent}
		if !s.Ordered {
			a.Why = whyListed
		}
		switch {
		case x.open:
			a.Why = whyUndetermined
		case !readable:
			a.Why = whyUnread
		case x.affected:
			a.Answer, a.Why = Affected, ""
			a.Fixed, a.Later = x.advice(s, here, branch)
		case x.good:
			a.Answer, a.Why = Good, ""
		case x.unknown || x.ended && !x.behind || x.later && (x.behind || !x.ahead):
		case x.spoken || s.Ordered && x.newest != nil && scheme.CompareBranches(branch, x.newest) > 0:
			a.Answer, a.Why = Good, ""
		}
		out = append(out, a)
	}
	patched(out, l.Unless, q.Patches, func(from, below string) bool {
		if from == "" && below == "" {
			return true
		}
		if !readable {
			return false // nobody can say whether the patch is one for this version
		}
		order := func(v string) (int, bool) {
			k, _ := s.Parse(v)
			return scheme.Compare(here, k)
		}
		after, ok := order(from)
		before, too := order(below)
		return (from == "" || ok && after >= 0) && (below == "" || too && before < 0)
	})
	slices.SortFunc(out, func(a, b Said) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// flaw is what the statements of a line say about one flaw and one version.
type flaw struct {
	affected, good, unknown, open bool
	newest                        []scheme.Part // the newest affected branch
	// What is said about the branch of the version: anything, affected before the
	// version, affected after it, good after it, good up to a version before it.
	spoken, behind, ahead, later, ended bool

	spans   []span   // the affected versions
	goods   []span   // the versions that somebody calls repaired
	unsure  []span   // the versions that nobody speaks about
	repairs []string // where an affected range ends or a repaired one begins
}

// span is the versions from start on: one, those in front of end, or all to the end of
// the line of versions.
type span struct {
	start, end   scheme.Key
	single, open bool
}

// newSpan reads the two ends of a statement. to is nil for a single version.
func newSpan(s *scheme.Scheme, from string, to *string) span {
	x := span{single: to == nil, open: to != nil && *to == ""}
	x.start, _ = s.Parse(from) // Parse of the file has checked them
	if !x.single && !x.open {
		x.end, _ = s.Parse(*to)
	}
	return x
}

func (x *span) holds(k scheme.Key) bool {
	order, ok := scheme.Compare(x.start, k)
	if !ok || order > 0 || x.single {
		return ok && order == 0
	}
	if x.open {
		return true
	}
	order, ok = scheme.Compare(k, x.end)
	return ok && order < 0
}

// advice returns the first repaired version of the branch of the installed one, or the
// first one of a newer branch. The end of a range can be affected by another range of
// the same flaw, and is no advice then.
func (x *flaw) advice(s *scheme.Scheme, here scheme.Key, branch []scheme.Part) (fixed, later string) {
	var best scheme.Key
	place := func(k scheme.Key) int { return scheme.CompareBranches(s.Branch(k), branch) }
	for _, version := range x.repairs {
		k, _ := s.Parse(version)
		order, ok := scheme.Compare(k, here)
		side := place(k)
		holds := func(a span) bool { return a.holds(k) }
		if s.Name == "netscaler" && last(s.Branch(k)) != last(branch) {
			continue // the FIPS builds are a product of their own, and nobody changes from one to the other by an update
		}
		if side < 0 || side == 0 && (!ok || order <= 0) || side > 0 && !s.Ordered ||
			slices.ContainsFunc(x.spans, holds) || slices.ContainsFunc(x.unsure, holds) && !slices.ContainsFunc(x.goods, holds) {
			continue // affected again, or only the version behind the last one that somebody has looked at
		}
		if fixed+later != "" {
			if place(best) < side || place(best) == side &&
				cmp.Or(scheme.CompareBranches(s.Branch(best), s.Branch(k)), scheme.CompareBranches(best.Order, k.Order)) <= 0 {
				continue
			}
		}
		best, fixed, later = k, "", ""
		if side == 0 {
			fixed = version
		} else {
			later = version
		}
	}
	return fixed, later
}

// patched looks at the repairs that leave the version as it was. One that somebody has
// seen in place ends the flaw. One that nobody could look for stays with the finding.
func patched(said []Said, unless []limits, seen []string, for_ func(from, below string) bool) {
	if len(unless) == 0 {
		return
	}
	at := make(map[cve.ID]*Said, len(said))
	for i := range said {
		at[said[i].ID] = &said[i]
	}
	for _, x := range unless {
		if !for_(x.From, x.Below) {
			continue
		}
		in := slices.ContainsFunc(seen, func(p string) bool { return strings.EqualFold(p, x.Patch) })
		for _, text := range x.IDs {
			id, _ := cve.Parse([]byte(text))
			switch a := at[id]; {
			case in:
				// Also when the version was unknown: the patch is the better witness.
				*a = Said{ID: id, Answer: Good}
			case a.Answer == Affected && seen == nil:
				a.Unless = append(a.Unless, model.Unless{Patch: x.Patch, Where: x.Where})
			}
		}
	}
}

// ErrBranch is the error for a version that belongs to no branch of a program.
type ErrBranch struct{ Program, Version string }

func (e *ErrBranch) Error() string {
	return fmt.Sprintf("the version %.60s of %s belongs to no branch that the data knows", e.Version, e.Program)
}

// branch answers from the one line that the version belongs to.
func (f *File) branch(q Question) ([]Said, error) {
	all := f.all()
	var l *line
	var before func(version string) bool // whether the installed version lacks what came with that one
	fail := &ErrBranch{f.Name, q.Version}
	var s *scheme.Scheme
	var here scheme.Key
	if f.Scheme == schemeKB {
		fail.Version = q.Branch
		if i := slices.IndexFunc(all, func(x *line) bool { return x.Package == q.Branch }); i >= 0 {
			l = all[i]
		} else {
			return nil, fail
		}
		have := -1
		for i, kb := range l.Updates {
			if slices.Contains(q.KBs, kb) {
				have = i
			}
		}
		if have < 0 {
			return nil, fmt.Errorf("the machine lists none of the updates of %s that the data knows, and an update that is missing in its list can be there", f.Name)
		}
		before = func(kb string) bool { return have < slices.Index(l.Updates, kb) }
	} else {
		s, _ = scheme.Get(f.Scheme)
		var ok bool
		if here, ok = s.Parse(q.Version); !ok {
			return nil, fmt.Errorf("%.60q is no version of %s that can be read", q.Version, f.Name)
		}
		for _, x := range all {
			if x.Line != "" && begins(here, x.Line) {
				l = x
			} else if x.From != "" {
				// They go up, and the last one that is not above the version counts.
				if from, _ := s.Parse(x.From); scheme.CompareBranches(from.Order, here.Order) <= 0 {
					l = x
				}
			}
		}
		if l == nil {
			return nil, fail
		}
		before = func(version string) bool {
			k, _ := s.Parse(version)
			return scheme.CompareBranches(here.Order, k.Order) < 0
		}
	}

	step, elsewhere := map[string]bool{}, map[string]bool{}
	for _, id := range l.Step {
		step[id] = true
	}
	for systems, ids := range l.Only {
		if q.System != "" && !slices.Contains(strings.Fields(systems), q.System) {
			for _, id := range ids {
				elsewhere[id] = true
			}
		}
	}
	var out []Said
	add := func(ids []string, a Said) {
		for _, text := range ids {
			x := a
			x.ID, _ = cve.Parse([]byte(text))
			switch {
			case elsewhere[text]:
				x = Said{ID: x.ID, Answer: Good}
			case x.Answer == Good && step[text]:
				x.Answer, x.Why = Unknown, whyStep
			}
			out = append(out, x)
		}
	}
	for version, ids := range l.Fixed {
		if before(version) {
			add(ids, Said{Answer: Affected, Fixed: version})
		} else {
			add(ids, Said{Answer: Good})
		}
	}
	for version, ids := range l.Since {
		if before(version) {
			add(ids, Said{Answer: Unknown, Why: whySince})
		} else {
			add(ids, Said{Answer: Good})
		}
	}
	add(l.Unfixed, Said{Answer: Affected})
	add(l.Undetermined, Said{Answer: Unknown, Why: whyUndetermined})
	patched(out, l.Unless, q.Patches, func(from, below string) bool {
		return (from == "" || !before(from)) && (below == "" || before(below))
	})
	slices.SortFunc(out, func(a, b Said) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func last(branch []scheme.Part) (p scheme.Part) {
	if len(branch) > 0 {
		p = branch[len(branch)-1]
	}
	return p
}

// begins reports whether a version begins with the numbers of a line: 16.0.20625.
func begins(here scheme.Key, line string) bool {
	parts := strings.Split(line, ".")
	if len(parts) > len(here.Order) {
		return false
	}
	for i, p := range parts {
		if fmt.Sprint(here.Order[i].Num) != p {
			return false
		}
	}
	return true
}
