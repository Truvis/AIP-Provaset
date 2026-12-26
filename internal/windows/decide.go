package windows

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/cve"
	"provaset/internal/model"
)

// Rules holds what tests on real machines have shown.
type Rules struct {
	// NumberFollowsRestart lists the releases, for example "windows-server
	// 2022", for which it is proven that Windows shows the new build only
	// after the restart, or that a restart which is due can always be seen.
	// For every other release nothing is "not affected". Test W5 decides, and
	// what it shows on one release says nothing about another.
	NumberFollowsRestart []string
	// Programs lists the names of programs, as the rows have them, for which test W6 has
	// shown on a real machine that the version stands where the recorder reads it, and
	// that it changes with an update. For every other one nothing is "not affected".
	Programs []string
}

// Proven is what is known today: nothing. Do not add a release without the
// recorded files of test W5 from a machine with that release, and no program
// without those of test W6.
var Proven = Rules{}

func (r Rules) proven(os *model.OSFact) bool {
	return slices.Contains(r.NumberFollowsRestart, os.ID+" "+os.VersionID)
}

// Open is a CVE that cannot be decided, with the reason.
type Open struct {
	ID    cve.ID
	Fixed string // the build that repairs it, "" when there is none that can be used
	Why   string
}

// Hit is a CVE that the machine has.
type Hit struct {
	ID    cve.ID
	Fixed Build  // the zero Build when only the day of the flaw decided
	Month string // of the update that repairs it, "" when it is no monthly one
	Why   string // how the day or a setting decided, "" when a build did
	// Setting is true when the machine has the update and lacks a setting.
	Setting  bool
	Evidence []model.FactValue
}

// Result is what the rows say about one machine.
type Result struct {
	// Kind is the line of the file that was used, "windows-core-x64".
	Kind        string
	Affected    []Hit
	Unknown     []Open
	NotAffected []cve.ID
	// Held is the number of CVEs that the build speaks for and that are not
	// called "not affected", and HeldWhy says why.
	Held    int
	HeldWhy string
	// Incomplete says in sentences what is missing from the answer.
	Incomplete []string
	// RestartDue is true when an update waits for a restart.
	RestartDue bool
}

const (
	waits      = "an update waits for a restart: until then the machine runs the old files"
	whyNoBuild = "the CVE record names this release and no build that can be used"
)

type answer uint8

const (
	affected answer = iota
	unknown
	repaired
)

// decide compares a machine with one bound (docs/PLATFORMS.md section 2.5).
func (f *File) decide(m machine, bound int) answer {
	at, monthly := f.from(m.host)
	between := m.hot && !monthly // at is then the first monthly update above it
	switch {
	case bound > m.host && !between, bound > m.host && at < len(f.months) && bound > f.months[at].update:
		return affected // with a hotpatch: a whole month is missing
	case bound <= max(m.started, m.full):
		return repaired
	}
	return unknown
}

// settle asks Microsoft's list where the rule by months and by the started kernel
// has no answer, and only when no witness contradicts the registry.
func (f *File) settle(m machine, s *statement, id cve.ID, bound int, facts *model.Facts) answer {
	a := f.decide(m, bound)
	if a == unknown && m.sure == m.host && !m.notStarted {
		var kbs []string
		if facts.WinUpdate != nil {
			for _, kb := range facts.WinUpdate.KB {
				kbs = append(kbs, strings.TrimPrefix(kb.ID, "KB"))
			}
		}
		if exact, ok := f.exactly(s, id, bound, m.host, mayHotpatch(facts.OS), kbs); ok {
			return exact
		}
	}
	return a
}

// from returns the place of the first monthly update that is not below n, and
// whether it is n.
func (f *File) from(n int) (int, bool) {
	return slices.BinarySearchFunc(f.months, n, func(m monthly, n int) int { return m.update - n })
}

// update returns the number of the monthly update at a place, -1 for the place -1.
func (f *File) update(i int) int {
	if i < 0 {
		return -1
	}
	return f.months[i].update
}

// baseline returns the place of the last quarter month before f.months[at], -1
// when there is none. Of several updates in that month the first one counts:
// nobody knows which of them the machine has.
func (f *File) baseline(at int) int {
	for i := at - 1; i >= 0; i-- {
		if !f.months[i].quarter() {
			continue
		}
		for i > 0 && f.months[i-1].month == f.months[i].month {
			i--
		}
		return i
	}
	return -1
}

// Kind returns the name of the line for a machine: the kind of installation
// and the architecture. ok is false when one of them is not known.
func Kind(os *model.OSFact) (string, bool) {
	kind := "windows-"
	if os.Installation == InstallCore {
		kind = "windows-core-"
	}
	return kind + os.Arch, os.Installation != "" && packageRE.MatchString(kind+os.Arch)
}

// Decide compares a machine with the rows about its release. f is nil when there
// are none. It always returns a result: what could not be compared is in
// Incomplete.
func Decide(f *File, facts *model.Facts, rules Rules) *Result {
	r := &Result{Incomplete: []string{"only Windows itself was compared with version data. No program was checked, and of the settings only those of three flaws: CVE-2013-3900, CVE-2017-8563 and CVE-2023-24932"}}
	if facts.Parts != nil {
		r.Incomplete[0] = "Windows itself and the programs that Provaset looks for were compared with version data. Any other program was not looked at, and of the settings only those of three flaws: CVE-2013-3900, CVE-2017-8563 and CVE-2023-24932"
	}
	stop := func(format string, args ...any) *Result {
		r.Incomplete = append([]string{fmt.Sprintf(format, args...)}, r.Incomplete...)
		return r
	}
	os := facts.OS
	if os == nil || os.VersionID == "" {
		return stop("nothing was compared: the release of Windows is not known%s", because(facts, model.UnknownOS))
	}
	due, dueKnown := false, false
	if u := facts.WinUpdate; u != nil && u.RestartDue != nil {
		due, dueKnown = *u.RestartDue, true
	}
	r.RestartDue = due
	if due {
		r.Incomplete = append(r.Incomplete, waits)
	}
	if f == nil {
		return stop("there is no version data for %s: its flaws were not checked", os.PrettyName)
	}
	host, err := ParseBuild(os.Build)
	if err != nil {
		return stop("nothing was compared: the number of the installed update is not known%s", because(facts, "os.build"))
	}
	if f.Distro != os.ID || f.Release != os.VersionID || host.Line != f.line {
		return stop("nothing was compared: the build %s does not belong to the version data of %s %s", host, f.Distro, f.Release)
	}
	kind, ok := Kind(os)
	if !ok {
		return stop("nothing was compared: the kind of installation or the architecture is not known%s", because(facts, "os.arch"))
	}
	r.Kind = kind
	s := f.lines[kind]
	if s == nil {
		return stop("the version data of %s says nothing about this kind of installation (%s)", os.PrettyName, kind)
	}

	m := f.weigh(host.Update, facts)
	r.Incomplete = append(r.Incomplete, m.notes...)
	if m.notStarted && !due {
		due, r.RestartDue = true, true
		r.Incomplete = append(r.Incomplete, waits)
	}
	hold := ""
	switch {
	case due:
		hold = "an update waits for a restart, and it is not known which repairs came with it"
	case !dueKnown:
		hold = "it is not known whether an update waits for a restart"
	case !rules.proven(os):
		hold = "it is not proven yet when " + os.PrettyName + " changes its build number, before or after the restart"
	}
	// "Not affected" needs a second witness, because an update that failed can
	// leave a number that is too high. That is LCUVer. The store also names updates
	// that failed. The log can be silent since an older start.
	for update, ids := range s.fixed {
		bound := Build{Line: f.line, Update: update}
		for _, id := range ids {
			a := f.settle(m, s, id, update, facts)
			// One of the three settings that decide after the update.
			if set, ok := settings[id.String()]; ok && a != affected {
				is, why := set.look(facts)
				switch {
				case is == affected:
					r.Affected = append(r.Affected, Hit{ID: id, Why: why, Setting: true, Evidence: set.evidence(facts)})
					continue
				case is == unknown || a == unknown:
					if why == "" {
						why = m.why(update)
					}
					r.Unknown = append(r.Unknown, Open{id, bound.String(), why})
					continue
				}
			}
			step := ""
			if settings[id.String()].step == "" && s.more.step[id] {
				step = "the update alone does not end it, by Microsoft's words: a setting or a second update is needed, and Provaset does not look at that yet"
			}
			switch {
			case a == affected:
				r.Affected = append(r.Affected, Hit{ID: id, Fixed: bound, Month: f.month(update)})
			case step != "":
				r.Unknown = append(r.Unknown, Open{id, bound.String(), step})
			case a == unknown:
				r.Unknown = append(r.Unknown, Open{id, bound.String(), m.why(update)})
			case hold != "" || update > m.second:
				r.Held++
			default:
				r.NotAffected = append(r.NotAffected, id)
			}
		}
	}
	for _, id := range s.open {
		// The rows name the flaw and no build, because no update repairs it.
		if set, ok := settings[id.String()]; ok {
			switch is, why := set.look(facts); is {
			case affected:
				r.Affected = append(r.Affected, Hit{ID: id, Why: why, Setting: true, Evidence: set.evidence(facts)})
			case unknown:
				r.Unknown = append(r.Unknown, Open{id, "", why})
			default:
				if hold != "" {
					r.Held++
				} else {
					r.NotAffected = append(r.NotAffected, id)
				}
			}
			continue
		}
		why := whyNoBuild
		if kbs := s.more.packages[id]; kbs != nil {
			why = "KB" + strings.Join(kbs, " or KB") + " repairs it, a package of its own: no build of Windows shows whether it is there"
		}
		if day := s.more.day[id]; day != "" {
			a, how := f.byDay(m, day)
			why = how
			switch {
			case a == affected:
				r.Affected = append(r.Affected, Hit{ID: id, Why: how})
				continue
			case a == repaired:
				// The day is no build, so it is held back until the release is proven,
				// like every other answer of this kind.
				if hold != "" || m.second < 0 {
					r.Held++
				} else {
					r.NotAffected = append(r.NotAffected, id)
				}
				continue
			}
		}
		r.Unknown = append(r.Unknown, Open{id, "", why})
	}
	slices.SortFunc(r.Affected, func(a, b Hit) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(r.Unknown, func(a, b Open) int { return cmp.Compare(a.ID, b.ID) })
	slices.Sort(r.NotAffected)
	if r.Held > 0 {
		hold = cmp.Or(hold, "no second witness confirms the number of the registry, and an update that failed can leave one that is too high")
		r.HeldWhy = hold
		r.Incomplete = append(r.Incomplete, fmt.Sprintf("by its build %s the machine has the repairs of %d CVEs. They are not called \"not affected\", because %s", host, r.Held, hold))
	}
	if n := len(f.months); n > 0 && host.Update > f.months[n-1].update {
		r.Incomplete = append(r.Incomplete, fmt.Sprintf("the build %s is newer than the last monthly update in the version data of %s: what it repairs beyond that is not known", host, f.FeedTime.UTC().Format(time.DateOnly)))
	}
	return r
}

func (f *File) month(update int) string {
	if i, ok := f.from(update); ok {
		return f.months[i].month
	}
	return ""
}

func because(facts *model.Facts, paths ...string) string {
	for _, u := range facts.Unknown {
		if slices.Contains(paths, u.Path) {
			return " (" + strings.TrimSuffix(u.Reason, ".") + ")"
		}
	}
	return ""
}
