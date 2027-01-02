package applies

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Parts names the parts of the kernel that a flaw is in. ok is false when nobody knows them.
type Parts func(id string) (names []string, ok bool)

// Judge gives the answers for one machine.
type Judge struct {
	file  *File
	facts *model.Facts
	parts Parts
	// running is the build of the kernel that runs, as its rows name it, and "" when the machine
	// does not say which one it is.
	running string
	// arch is the processor of most packages, once somebody has asked.
	arch *string
	read map[string]*model.ConditionRead
	// words has what a finding takes from a condition of the file that is not in read: its word
	// and its short reason.
	words map[string]*Condition
	// open has the doors that a real test went through, by the name of the condition.
	open map[string][]Opened
	// blind is true when the scan does not look at what runs on such a target.
	blind bool
}

// NotLooked says that the scan never looks at what runs on a target of this kind. Another
// account would see no more, and the reason must not send anybody to look for one.
func (j *Judge) NotLooked() { j.blind = true }

// Opened is a door of this machine that a real test went through (docs/REAL_TESTS.md section
// 6). Nobody has to doubt that the program with the flaw has answered.
type Opened struct {
	// Door is the name of the condition, and Seen the sentence of the test.
	Door, Seen string
	// Reviewed is true when a person has read the test.
	Reviewed bool
	// Alone are the flaws that need nothing but this door. They have answered.
	Alone []string
}

// New prepares the answers. file is nil when the content says nothing about the release, and
// parts can be nil.
func New(file *File, facts *model.Facts, parts Parts) *Judge {
	if parts == nil {
		parts = func(string) ([]string, bool) { return nil, false }
	}
	j := &Judge{file: file, facts: facts, parts: parts, read: map[string]*model.ConditionRead{}, words: map[string]*Condition{}, open: map[string][]Opened{}}
	if b, ok := kernels.Running(facts); ok && kernels.Which(facts).State == kernels.Known {
		j.running = b.Version
	}
	return j
}

// by says who has read the test.
func (o Opened) by() model.TriedBy {
	if o.Reviewed {
		return model.TriedReviewed
	}
	return model.TriedAutomatic
}

// Open says that a real test went through a door of this machine. The
// name of the door is the name of the condition, or stands in its doors. It is there then, also against a setting
// that says otherwise, because what was tried counts more than what was read. A test that no
// person has read does not win against a setting that was read: one of the two is wrong, and
// nobody knows which. There is no call for a door that was shut: that holds for one account,
// one place and one moment, and it proves nothing. It has to come before Mark.
func (j *Judge) Open(o Opened) { j.open[o.Door] = append(j.open[o.Door], o) }

// answered is the test that got an answer from the flaw itself, one that a person has read
// before any other.
func (j *Judge) answered(id string) (o Opened, ok bool) {
	for _, door := range slices.Sorted(maps.Keys(j.open)) {
		for _, x := range j.open[door] {
			if slices.Contains(x.Alone, id) && (!ok || x.Reviewed && !o.Reviewed) {
				o, ok = x, true
			}
		}
	}
	return o, ok
}

// tried is the best test that went through a door of a condition.
func (j *Judge) tried(c *Condition) (o Opened, ok bool) {
	for _, door := range append([]string{c.ID}, c.Doors...) {
		for _, x := range j.open[door] {
			if !ok || x.Reviewed && !o.Reviewed {
				o, ok = x, true
			}
		}
	}
	return o, ok
}

// Wants returns the questions for a machine: what the conditions of these findings ask, each
// once. Those that the package list or the version answers are not among them. Who can use
// the machine is always asked when there is a finding: what an account can start rests on it.
func Wants(file *File, findings []model.Finding, parts Parts) []Ask {
	if len(findings) == 0 {
		return nil
	}
	account := Ask{Fact: FactAccounts}
	seen, out := map[string]bool{account.Reading(): true}, []Ask{account}
	add := func(a Ask) {
		if !seen[a.Reading()] {
			seen[a.Reading()] = true
			out = append(out, a)
		}
	}
	for i := range findings {
		f := &findings[i]
		for _, a := range f.Affected {
			for names := range file.takes(source(a), f.ID) {
				for _, name := range names {
					switch ask := file.Conditions[name].Fact; {
					case ask == nil || ask.Fact == FactBuild || ask.Fact == FactPackages:
					case ask.Fact == FactKernelPart:
						if parts != nil {
							names, _ := parts(f.ID)
							for _, part := range names {
								if one := (Ask{Fact: FactKmod, Name: part}); one.Check() == nil {
									add(one)
								}
							}
						}
					default:
						add(*ask)
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b Ask) int { return strings.Compare(a.Reading(), b.Reading()) })
	return out
}

// source is the package of a finding as the file names it.
func source(a model.AffectedPackage) string {
	name, _ := kernels.Alias(a.Source, "")
	return name
}

// Mark writes the answer into each finding and returns the conditions behind them, by their
// ids. Findings carry in InUse what the scan saw of the thing that the flaw is in.
func (j *Judge) Mark(findings []model.Finding) []model.ConditionRead {
	for i := range findings {
		if f := &findings[i]; f.Verdict.Listed() {
			f.Applies = j.Of(f)
			for _, names := range f.Applies.Takes {
				for _, name := range names {
					j.read[name].Flaws++
				}
			}
		}
	}
	out := make([]model.ConditionRead, 0, len(j.read))
	for _, id := range slices.Sorted(maps.Keys(j.read)) {
		if c := j.read[id]; c.Flaws > 0 {
			out = append(out, *c)
		}
	}
	return out
}

// Of is the answer for one finding: the most urgent one of everything that has the flaw here.
// Each of its packages has an answer of its own, and so has a program that no package brought.
// What nobody has read for one of them, nobody has read, whatever a line says about another one.
//
// A detection that no person has read counts where nobody else has said what the flaw takes, and
// it never makes an answer less urgent: where somebody else has found the flaw too, the answer
// without the detection stays when it is the more urgent one.
func (j *Judge) Of(f *model.Finding) *model.Applies {
	out := j.of(f)
	if f.Automatic != nil && f.Automatic.Denied != nil && strings.HasSuffix(out.Why, model.UnreadWhy) {
		// The word of the maker stands beside that of a program, and is never cut.
		more := model.UnreadWhy + ", and " + model.Lower(short(f.Automatic.Denied.Says(), 90))
		out.Why = short(strings.TrimSuffix(out.Why, model.UnreadWhy), model.MaxWhy-len([]rune(more))) + more
	}
	if out.Unread = f.Unread(); f.Automatic != nil && f.Automatic.Before != nil {
		before := *f.Automatic.Before
		before.InUse = f.InUse
		if was := j.of(&before); was.Answer.Rank() > out.Answer.Rank() {
			out = was
		} else {
			out.Unread = was.Answer != out.Answer
		}
	}
	return out
}

func (j *Judge) of(f *model.Finding) *model.Applies {
	trial := j.trial(f)
	if items := j.ofFinding(f); items != nil {
		if !j.unreadCheck(f, items) {
			return j.answer(append(trial, items...))
		}
		items[0].answered = model.TrialUnread
		trial = append(trial, items[0])
	}
	var best *model.Applies
	own := j.byUnread(f)
	needs, unread, checked := "", len(f.Affected) == 0 && own == nil, len(f.Affected) == 0 && own != nil
	take := func(answer *model.Applies) {
		if best == nil || answer.Answer.Rank() > best.Answer.Rank() {
			best = answer
		}
	}
	for _, a := range f.Affected {
		l, ok := j.line(f, a)
		if !ok {
			if own != nil && about(f.Automatic.Found, a) {
				checked = true
			} else {
				unread = true
			}
			continue
		}
		answer := j.answer(append(slices.Clone(trial), j.ofLine(f, l, a, len(trial) > 0)...))
		answer.Needs, needs = l.Needs, cmp.Or(needs, l.Needs)
		take(answer)
	}
	if checked {
		take(j.answer(append(slices.Clone(trial), own...)))
	}
	switch {
	case !unread:
	case f.Kind == model.FindingDetection && f.Basis == model.BasisUnconditional:
		take(j.answer(slices.Concat(trial, j.onlyVersion(f))))
	default:
		take(j.answer(slices.Concat(trial, j.ofUse(f.InUse, true))))
	}
	best.Needs = cmp.Or(best.Needs, needs) // it is about the flaw and not about one package
	return best
}

// line is what the content says about a flaw in one affected thing. A program that no package
// brought has none: its version and its parts are its own.
func (j *Judge) line(f *model.Finding, a model.AffectedPackage) (*Flaws, bool) {
	if a.Place != "" {
		return nil, false
	}
	return j.file.Of(source(a), f.ID, j.version(a))
}

// unreadCheck reports whether a detection that no person has read has found its condition there,
// while the content has a line about the flaw, which persons have read. Then neither wins: both
// stand in the answer, and where they say the opposite nobody knows. What is proven for the
// build of this kernel counts before the check, as for every detection.
func (j *Judge) unreadCheck(f *model.Finding, items []item) bool {
	return f.Automatic != nil && f.Verdict == model.VerdictExposed && f.Basis == model.BasisConditionMet && len(items) == 1 &&
		slices.ContainsFunc(f.Affected, func(a model.AffectedPackage) bool { _, ok := j.line(f, a); return ok })
}

// byUnread has the conditions of a detection that no person has read, for a flaw that something
// else has found too, such as the version data. It is nil when there is none, or when it says no
// more than that.
func (j *Judge) byUnread(f *model.Finding) []item {
	if f.Automatic == nil || f.Automatic.Found == nil {
		return nil
	}
	own := *f.Automatic.Found
	own.InUse, own.Automatic, own.Review = f.InUse, f.Automatic, model.AutomaticReview
	if items := j.ofFinding(&own); items != nil || own.Basis != model.BasisUnconditional {
		return items
	}
	return j.onlyVersion(&own)
}

// about reports whether a finding is about an affected package.
func about(f *model.Finding, a model.AffectedPackage) bool {
	return slices.ContainsFunc(f.Affected, func(x model.AffectedPackage) bool {
		return x.Package == a.Package && x.Place == a.Place || x.Place == "" && a.Place == "" && x.Source != "" && source(x) == source(a)
	})
}

// onlyVersion is a flaw that takes nothing but the version, as somebody has found who studied it.
func (j *Judge) onlyVersion(f *model.Finding) []item {
	return append([]item{j.own(f, model.ConditionThere, model.VersionHasIt, "", "", "", false)}, j.notThere(f.InUse)...)
}

// own is the condition that a finding has of its own. That of a detection which no person has read
// begins with the words of model.UnreadTitle, as its title does, and proves nothing.
func (j *Judge) own(f *model.Finding, state model.ConditionState, asks, read, means, word string, proven bool) item {
	id, mark := "check-"+strings.ToLower(f.ID), f.UnreadDecides()
	if mark {
		asks, means, proven = model.UnreadTitle+asks, "", false
	}
	j.read[id] = &model.ConditionRead{ID: id, Shape: model.ShapeCheck, Asks: short(asks, 200), Read: read, State: state, Means: short(means, 200), Proven: proven}
	return item{names: []string{id}, word: word, alone: mark}
}

// ofFinding has the conditions of a finding that says itself what decided: one of a single
// detection with a condition, one that nobody can decide, and one that is about the whole
// machine. Nil is none of these. What the scan saw of the thing that the flaw is in is one
// more condition of it.
//
// A detection that has found its own condition there has the answer already. That the thing did
// not run when the scan looked says nothing against it then, and only what is proven for this
// machine does, such as a part that this kernel does not have.
func (j *Judge) ofFinding(f *model.Finding) []item {
	word := WordNotInUse // the part with the flaw is not used
	if f.Basis == model.BasisMitigationApplied {
		word = WordProtected // a setting stands in the way
	}
	own := func(state model.ConditionState, asks, read, means string, proven bool) item {
		return j.own(f, state, asks, read, means, word, proven)
	}
	setting := cmp.Or(f.Reason.Takes, "The setting that the check looks at lets the flaw in")
	if f.UnreadDecides() {
		setting = cmp.Or(model.PlainWords(f.Reason.Takes), "The setting that an automatic check looks at lets the flaw in")
	}
	notRead := func() item {
		return own(model.ConditionNotRead, setting, short(f.NotReadWords(), 100), "", false)
	}
	evidence := func() string {
		read := f.Reason.Read
		if read == "" {
			read, _ = model.SayRead(f.Evidence, nil, model.DecidedAll)
		}
		return short(read, 120)
	}
	used := j.notThere(f.InUse)
	proven := slices.DeleteFunc(slices.Clone(used), func(it item) bool { return !j.read[it.names[0]].Proven })
	switch missing := f.NotRead(); {
	// While nobody knows whether the version has the flaw, nothing else is a question.
	case f.Verdict == model.VerdictVersionUnknown:
		return []item{own(model.ConditionNotRead, "The machine has the version with the flaw", "The version could not be compared.", "", false)}
	case f.Verdict == model.VerdictPotential:
		return []item{own(model.ConditionNotRead, "The machine has the version with the flaw", "Only seen from outside.", "", false)}
	case f.Basis == model.BasisTriedOpen: // the test stands in front (trial)
		return append([]item{own(model.ConditionThere, model.VersionHasIt, "", "", false)}, proven...)
	case f.Kind == model.FindingPlatform || f.Basis == model.BasisPlatformEOL || f.Basis == model.BasisRetired:
		return []item{own(model.ConditionThere, "It gets no repairs any more", "", "", false)}
	case f.Verdict == model.VerdictExposed && len(missing) > 0: // a setting can stand in the way, and nobody could look
		return append([]item{notRead()}, proven...)
	case f.Verdict == model.VerdictExposed && f.Basis == model.BasisConditionMet:
		return append([]item{own(model.ConditionThere, setting, evidence(), "", false)}, proven...)
	case f.Verdict == model.VerdictAffectedNotExposed:
		return append([]item{own(model.ConditionNotThere, setting, evidence(), cmp.Or(f.Reason.Means, "The settings of this machine shut the flaw out."), f.Tier == model.TierT1 && f.Reviewed)}, used...)
	case f.Verdict == model.VerdictAffectedExposureUnknown && f.Reason.Shut: // it was read, and nobody has shown that it protects
		return append([]item{own(model.ConditionNotThere, setting, evidence(), "", false)}, used...)
	case f.Verdict == model.VerdictAffectedExposureUnknown:
		return append([]item{notRead()}, used...)
	}
	return nil
}

// notThere is what the scan saw of the thing that a flaw is in, when it speaks against the
// flaw, and nothing when it does not.
func (j *Judge) notThere(u *model.Use) []item {
	switch u.StateOf() {
	case model.UseOnDisk, model.UseNotBuilt, model.UseNotInstalled:
		return j.ofUse(u, false)
	case model.UseBlocked:
		if j.partsProven() {
			return j.ofUse(u, false)
		}
	}
	return nil
}

// item is one entry of what a flaw takes. word is what the answer is called when it is
// proven and not there. alone is true when one reader alone says that the flaw takes it.
type item struct {
	names []string
	word  string
	alone bool
	// answered is set for a test that the flaw itself has answered to.
	answered model.Trial
}

// ofLine reads the conditions of a line for one package.
//
// A line holds for the versions that were read. What a flaw takes can change with the next
// build, so another version gets the answer of a flaw that nobody has read, until somebody or
// the pipeline has shown that the line still holds. The reason says which version was read, and
// what the answer would be there.
//
// A kernel is more than its version: Debian builds three from one source, and somebody can build
// another one. So its settings have to be those that were read, too.
//
// answered says that the flaw itself has answered to a test, which stands in front already. Then
// what was read stays as it was read, so that both statements meet in the answer.
func (j *Judge) ofLine(f *model.Finding, l *Flaws, a model.AffectedPackage, answered bool) []item {
	version := j.version(a)
	id, why := "", ""
	switch {
	case !slices.Contains(j.file.Architectures, j.architecture(a)):
		id, why = "another-processor-read", "It was read for another processor than this one"
	case version == "":
		id, why = "kernel-not-known", "Nobody knows which build of the kernel runs"
	case slices.Contains(l.Not, version):
		id, why = "taken-back", "What was read does not hold for this version"
	case !slices.Contains(l.Versions, version):
		id, why = j.elsewhere(f, l, a, l.Versions[len(l.Versions)-1], version)
	case kernels.IsSource(a.Ecosystem, source(a)):
		id, why = j.anotherKind(f, l, a, version)
	}
	if id != "" {
		out := j.ofUse(f.InUse, false)
		if state := f.InUse.StateOf(); state == model.UseNow || state == model.UseCanStart {
			out = append(out, j.notRead(id, "What else this flaw takes", why))
		}
		return out
	}
	return j.ofRead(f, l, a, version, answered)
}

// ofRead reads the conditions of a line as if it held for this version.
func (j *Judge) ofRead(f *model.Finding, l *Flaws, a model.AffectedPackage, version string, answered bool) []item {
	var out []item
	// What the build rules of the kernel say about exactly this build is proven for every flaw.
	if u := f.InUse; u.StateOf() != model.UseOnDisk {
		out = j.notThere(u)
	}
	for _, names := range l.All {
		it := item{alone: len(l.CheckedBy) == 0}
		for _, name := range names {
			c := j.file.Conditions[name]
			id := name
			var r model.Reading
			switch {
			case c.Fact == nil:
			case c.Fact.Fact == FactBuild:
				// One condition can stand for several packages and versions.
				id, r = id+"-"+idOf(l.Package), model.ReadValue(BuildRead, version)
			case c.Fact.Fact == FactKernelPart:
				var part string
				if r, part = j.part(f, l, version); part != "" {
					id += "-" + idOf(part)
				}
			case c.Fact.Fact == FactPackages:
				r = installed(j.facts, c.Fact.Names)
			default:
				var asked bool
				if r, asked = j.facts.Readings[c.Fact.Reading()]; !asked {
					r = model.NotRead(c.Unread)
				}
			}
			now := j.condition(id, c, r)
			if !answered {
				now = j.through(now, c)
			}
			j.step(now, c, r)
			for old := j.read[id]; old != nil && (old.State != now.State || old.Read != now.Read); old = j.read[id] {
				id += "-2"
				now.ID = id
			}
			if j.read[id] == nil {
				j.read[id], j.words[id] = now, c
			}
			it.names = append(it.names, id)
			it.word = cmp.Or(it.word, c.Word)
		}
		out = append(out, it)
	}
	return out
}

// elsewhere is the reason of a flaw that was read for other versions than the one of this
// machine: the newest of them, and which answer everything that was read on this machine gives
// there. It is a word behind "Not checked" and no answer: a new build can have another way in.
func (j *Judge) elsewhere(f *model.Finding, l *Flaws, a model.AffectedPackage, read, version string) (id, why string) {
	there, word := j.there(f, l, a, version)
	why = "Read for " + read + word + ", not for " + version
	if len(why) > maxWhy {
		why = "Read for " + read + word + ", not for this version"
	}
	return "another-version-" + idOf(read) + "-" + idOf(string(there)), why
}

// there is what the line would say about this machine if it held for its build.
func (j *Judge) there(f *model.Finding, l *Flaws, a model.AffectedPackage, version string) (answer model.Answer, word string) {
	if answer = j.answer(j.ofRead(f, l, a, version, false)).Answer; answer != model.AnswerNotChecked {
		word = " (there: " + answer.Word() + ")"
	}
	return answer, word
}

// anotherKind is the reason of a flaw that was read for this version of the kernel, and not for
// the settings that this one was built with. "" when they are the same.
func (j *Judge) anotherKind(f *model.Finding, l *Flaws, a model.AffectedPackage, version string) (id, why string) {
	mine := ""
	if j.facts.KernelParts != nil {
		mine = j.facts.KernelParts.Settings
	}
	read := j.file.builds[l.Package][version].Settings
	switch {
	case len(read) == 0:
		return "kernel-settings-not-written-down", "Nobody wrote down which kind of this kernel was read"
	case mine == "":
		return "kernel-settings-not-read", "The settings that this kernel was built with could not be read"
	case slices.Contains(slices.Collect(maps.Values(read)), mine):
		return "", ""
	}
	there, word := j.there(f, l, a, version)
	return "another-kind-" + idOf(version) + "-" + idOf(string(there)), "Read for another kind of the kernel " + version + word
}

func idOf(s string) string {
	return strings.Trim(nameRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// partsProven reports whether the build rules at hand are those of the kernel that runs.
func (j *Judge) partsProven() bool {
	return j.facts.KernelParts != nil && j.facts.KernelParts.Proven && !j.facts.KernelParts.NotCompared
}

// rulesOf reports the same for the files of one flaw. Somebody has changed another rule since, or
// nobody knows, and code has shown for each build since one with the rules at hand that those of
// this flaw are the same: it carries nothing else to another build. An answer that was carried to an
// older build comes from the next one that somebody has read, and the same holds on that way.
func (j *Judge) rulesOf(l *Flaws, version string) bool {
	if k := j.facts.KernelParts; j.partsProven() || k == nil || !k.Proven || !slices.Contains(l.Carried, version) {
		return j.partsProven()
	}
	base, passed := "", false // the last build before it that somebody has read, or else the first one after it
	for _, v := range l.Versions {
		if v == version {
			passed = true
		} else if !slices.Contains(l.Carried, v) {
			base = v
		}
		if passed && base != "" {
			break
		}
	}
	shown, _ := j.file.Rules(l.Package, base, j.facts.KernelParts.TreeVersion)
	return shown && base != ""
}

// part reads the parts of the kernel that a flaw is in, the most urgent one when there are
// several, and names it. A part that is not loaded shuts a flaw out only when nobody but root
// or a device can have it loaded, and that is asked for each part of the flaw.
func (j *Judge) part(f *model.Finding, l *Flaws, version string) (r model.Reading, name string) {
	u := f.InUse
	if u == nil {
		return model.NotRead("Nobody knows in which part of the kernel it is."), ""
	}
	read := func(value, shown string) (model.Reading, string) { return model.ReadValue(value, shown), u.Part }
	switch u.State {
	case model.UseNow:
		if u.How == model.HowLoaded {
			if r := j.facts.Readings[Ask{Fact: FactKmod, Name: u.Part}.Reading()]; len(r.Values) > 1 && r.Values[0] == model.ModuleLoaded {
				return model.Reading{Values: r.Values, Shown: u.Part + " is " + r.Text()}, u.Part
			}
			return read(model.ModuleLoaded, u.Part+" is loaded")
		}
		return read(model.ModuleBuiltIn, "it is in the kernel itself")
	case model.UseCanStart:
		return read(model.ModuleAccounts, "every account can have "+u.Part+" loaded")
	case model.UseNotBuilt:
		return read(model.ModuleNotBuilt, cmp.Or(u.Part, "it")+" is not in this build of the kernel")
	case model.UseNotKnown:
		if u.How == model.HowNewBuild && j.rulesOf(l, version) { // by the rules at hand it is not built, and those of this flaw are the same here
			return read(model.ModuleNotBuilt, cmp.Or(u.Part, "it")+" is not in this build of the kernel")
		}
	case model.UseNotInstalled:
		return read(model.ModuleMissing, u.Part+" is not on this machine")
	case model.UseOnDisk, model.UseBlocked:
		names, ok := j.parts(f.ID)
		if !ok || len(names) == 0 || !j.rulesOf(l, version) {
			return model.NotRead("The build rules at hand are not those of this kernel."), u.Part
		}
		// The most urgent one of the parts decides.
		for _, want := range []string{"", model.ModuleLoaded, model.ModuleBuiltIn, model.ModuleAccounts, model.ModuleBlacklisted, model.ModulePlug, model.ModuleDevice, model.ModuleBlocked, model.ModuleMissing} {
			for _, part := range names {
				r := j.facts.Readings[Ask{Fact: FactKmod, Name: part}.Reading()]
				switch {
				case want == "" && len(r.Values) != 1:
					return model.NotRead(cmp.Or(r.Unread, "By whom "+part+" can be loaded could not be read.")), part
				case want != "" && r.Values[0] == want:
					return model.ReadValue(want, part+": "+cmp.Or(r.Text(), want)), part
				}
			}
		}
	}
	return model.NotRead(u.Words()), u.Part
}

// version is the installed version of the source that a finding is about.
func (j *Judge) version(a model.AffectedPackage) string {
	p, ok := j.facts.Pkg[a.Package]
	if !ok {
		return a.InstalledVersion
	}
	name, version := kernels.Alias(p.EffectiveSource(a.Package), p.EffectiveSourceVersion())
	if kernels.IsSource(a.Ecosystem, name) && (j.running != "" || kernels.IsImage(a.Ecosystem, a.Package)) {
		return j.running
	}
	return version
}

// architecture is the processor that a package was built for. One that is the same for all of
// them counts as built for that of most packages.
func (j *Judge) architecture(a model.AffectedPackage) string {
	if p, ok := j.facts.Pkg[a.Package]; ok && !anyArch(p.Arch) {
		return p.Arch
	}
	if j.arch == nil {
		count := map[string]int{}
		for _, p := range j.facts.Pkg {
			if !anyArch(p.Arch) {
				count[p.Arch]++
			}
		}
		most := ""
		for _, name := range slices.Sorted(maps.Keys(count)) {
			if count[name] > count[most] {
				most = name
			}
		}
		j.arch = &most
	}
	return *j.arch
}

func anyArch(name string) bool { return name == "" || name == "all" || name == "noarch" }

// condition puts a reading and a condition together.
func (j *Judge) condition(id string, c *Condition, r model.Reading) *model.ConditionRead {
	out := &model.ConditionRead{ID: id, Shape: c.Shape, Asks: c.Asks, Proven: c.Proven != nil}
	switch c.Shape {
	case ShapePerson:
		out.State, out.Read, out.Means = model.ConditionPerson, "The machine cannot show it", c.Unread
		out.ShutBy = c.ShutBy
		return out
	case ShapeNotReadYet:
		out.State, out.Read = model.ConditionNotRead, c.Unread
		return out
	}
	if len(r.Values) == 0 {
		out.State, out.Read = model.ConditionNotRead, cmp.Or(r.Unread, c.Unread)
		return out
	}
	out.Read = strings.ReplaceAll(c.Shown, "{value}", strings.ReplaceAll(r.Text(), "`", ""))
	switch {
	case slices.ContainsFunc(r.Values, func(v string) bool { return matches(c.Open, v) }):
		out.State, out.Means, out.ShutBy = model.ConditionThere, c.True, c.ShutBy
	case !slices.ContainsFunc(r.Values, func(v string) bool { return !matches(c.Shut, v) && !matches(c.Loose, v) }):
		out.State, out.Means = model.ConditionNotThere, c.False
		if slices.ContainsFunc(r.Values, func(v string) bool { return matches(c.Loose, v) }) {
			out.Proven = false // it holds for the moment only
			return out
		}
		out.Keep = strings.ReplaceAll(c.Keep, "{value}", strings.ReplaceAll(r.Text(), "`", ""))
	default:
		out.State = model.ConditionNotRead // a value that nobody has looked at
	}
	return out
}

// withRestart is behind a step for a part of the kernel that is loaded already.
const withRestart = " with a restart"

// step corrects what shuts a part of the kernel out. A line for modprobe stops a part that is
// not loaded yet, and nothing else: one that is loaded goes on working until the machine starts
// again, and one that is in the kernel itself is there for good.
func (j *Judge) step(now *model.ConditionRead, c *Condition, r model.Reading) {
	if c.Shape != ShapeKernelModule || now.ShutBy == "" {
		return
	}
	loaded, later := slices.Contains(r.Values, model.ModuleLoaded), slices.Contains(r.Values, model.ModuleBlocked)
	line, _, _ := strings.Cut(strings.TrimPrefix(c.ShutBy, "`"), "`")
	switch {
	case slices.Contains(r.Values, model.ModuleBuiltIn):
		now.ShutBy = ""
	case loaded && later:
		now.ShutBy = "A restart of the machine, now that `" + line + "` is in /etc/modprobe.d,"
	case loaded:
		now.ShutBy += withRestart
	}
}

// through changes what was read about a condition when a real test went through its door. What
// was tried counts more than what was read. When nobody has read the test and the setting says
// no, one of the two is wrong, and that is "could not be read".
func (j *Judge) through(now *model.ConditionRead, c *Condition) *model.ConditionRead {
	o, tried := j.tried(c)
	if !tried || c.Fact == nil {
		return now
	}
	out := *now
	if now.State == model.ConditionThere || now.State == model.ConditionNotThere {
		out.Value = now.Read
	}
	if now.State == model.ConditionThere { // what was read says the same, and it is what somebody can change
		out.Tried = o.by()
		return &out
	}
	if seen := strings.ReplaceAll(o.Seen, "`", ""); o.Reviewed || now.State != model.ConditionNotThere {
		if out.Value != "" { // the setting says no, and the door was open all the same
			seen = short(now.Read, 120) + " was read, and a test got in: " + seen
		}
		out.State, out.Read, out.Means, out.ShutBy, out.Keep, out.Tried = model.ConditionThere, seen, c.True, c.ShutBy, "", o.by()
	} else {
		out.State, out.Read, out.Means, out.Keep, out.Tried = model.ConditionNotRead, short(now.Read, 120)+" was read, and a test that no person has read got in: "+seen, "", "", o.by()
	}
	return &out
}

// trial is the test that the flaw itself has answered to, as the first condition. A potential
// finding and one with an unknown version have none: a door says nothing about a version. And
// where a check says no against a test that nobody has read, the verdict has both already.
func (j *Judge) trial(f *model.Finding) []item {
	o, ok := j.answered(f.ID)
	if !ok || f.Verdict != model.VerdictExposed || f.Kind == model.FindingPlatform {
		return nil
	}
	id := model.TriedPrefix + idOf(o.Door)
	j.read[id] = &model.ConditionRead{ID: id, Shape: model.ShapeTried, Asks: "A harmless test got in", Read: strings.ReplaceAll(o.Seen, "`", ""), State: model.ConditionThere, Tried: o.by()}
	trial := model.TrialUnread
	if o.Reviewed {
		trial = model.TrialRead
	}
	return []item{{names: []string{id}, word: WordOnlyIf, answered: trial}}
}

// account is the condition of everything that an account does by itself, for content that has
// none of its own under this name.
var account = &Condition{ID: "account-here", Shape: ShapeAccounts, Fact: &Ask{Fact: FactAccounts}, Open: []string{model.ReadSome}, Shut: []string{model.ReadNone},
	Asks: "Somebody here is not root", Shown: "{value}", True: "An account or a program without root is enough.", False: "Only root is here.", Unread: "The accounts could not be read.", Word: WordOnlyIf}

// ofUse makes conditions of what the scan saw of the thing that a flaw is in. It is the only
// thing that is known about a flaw that nobody has read, so rest says that there is more to
// know.
//
// What every account can start is there, as soon as somebody is there who is not root: the one
// who attacks does it, and waits for nobody. "Only if" stands for what somebody else has to do,
// and for what is not there at the moment without a proof that it stays away.
func (j *Judge) ofUse(u *model.Use, rest bool) []item {
	if u == nil {
		if u = (&model.Use{State: model.UseNotKnown, How: model.HowNotTold}); j.blind {
			u.How = model.HowNotLooked
		}
	}
	c := &model.ConditionRead{Shape: model.ShapeInUse, State: model.ConditionThere, Asks: "It is used here", Read: u.Words()}
	word, reason := WordOnlyIf, ""
	var out []item
	switch u.StateOf() {
	case model.UseNow:
		if u.How == model.HowLoaded || u.How == model.HowBuiltIn {
			c.Asks = "This kernel uses the part"
		}
	case model.UseCanStart:
		if c.Asks = "An account can start it"; u.How == model.HowLoadable {
			c.Asks = "An account can have the part of the kernel loaded"
		}
		who := account
		if j.file != nil && j.file.Conditions[account.ID] != nil {
			who = j.file.Conditions[account.ID]
		}
		r, asked := j.facts.Readings[who.Fact.Reading()]
		if !asked {
			r = model.NotRead(who.Unread)
		}
		if j.read[who.ID] == nil {
			j.read[who.ID], j.words[who.ID] = j.condition(who.ID, who, r), who
		}
		out = append(out, item{names: []string{who.ID}, word: WordOnlyIf})
	case model.UseOnDisk:
		if c.State, c.Asks = model.ConditionNotThere, "Somebody starts it"; u.How == model.HowNotLoaded {
			c.Asks = "A device or root has " + cmp.Or(u.Part, "the part") + " loaded"
		}
	case model.UseBlocked:
		// It was tried in the lab: modprobe does what "install" and the start line say, and the
		// kernel refuses everything when loading is switched off (docs/SPEC.md section 5.6).
		c.Asks, c.State, c.Proven = "The part of the kernel can be loaded", model.ConditionNotThere, j.partsProven()
		word = WordProtected
	case model.UseNotInstalled:
		c.Asks, c.State, c.Proven = "The package with this part of the kernel is installed", model.ConditionNotThere, true
		word, reason = WordNotInUse, "The package with the part is not installed"
	case model.UseNotBuilt:
		c.Asks, c.State, c.Proven = "This kernel has the part", model.ConditionNotThere, true
		word, reason = WordNotInUse, "Not built into this kernel"
	default:
		c.State = model.ConditionNotRead
	}
	c.ID = strings.Trim("use-"+strings.ReplaceAll(string(u.How), "_", "-")+"-"+idOf(u.Part), "-")
	if j.read[c.ID] == nil {
		j.read[c.ID] = c
	}
	if reason != "" {
		j.words[c.ID] = &Condition{Short: reason}
	}
	out = append(out, item{names: []string{c.ID}, word: word})
	if rest && c.State == model.ConditionThere {
		out = append(out, j.notRead(model.ShapeNotSorted, "What else this flaw takes", "Nobody has read this flaw yet"))
	}
	return out
}

// notRead is a condition that the engine makes itself for what nobody has read.
func (j *Judge) notRead(id, asks, why string) item {
	if j.read[id] == nil {
		j.read[id] = &model.ConditionRead{ID: id, Shape: model.ShapeNotSorted, Asks: asks, Read: why, State: model.ConditionNotRead}
		j.words[id] = &Condition{Short: why}
	}
	return item{names: []string{id}, word: WordOnlyIf}
}

// nameRE matches what an id of a condition cannot have.
var nameRE = regexp.MustCompile(`[^a-z0-9]+`)

// answer puts the conditions of a flaw together. What follows from them says model.Decide, and
// nothing else makes an answer. What one reader alone says proves nothing.
func (j *Judge) answer(items []item) *model.Applies {
	out := &model.Applies{Checked: !slices.ContainsFunc(items, func(it item) bool { return it.alone })}
	takes := make([]model.Taken, len(items))
	by := make([]*model.ConditionRead, len(items)) // the one of each group that decides
	for i, it := range items {
		if !slices.ContainsFunc(out.Takes, func(o []string) bool { return slices.Equal(o, it.names) }) {
			out.Takes = append(out.Takes, it.names)
		}
		one := make([]model.ConditionRead, 0, len(it.names))
		for _, name := range it.names {
			one = append(one, *j.read[name])
		}
		state, proven, k := model.StateOf(one)
		if takes[i] = (model.Taken{State: state, Proven: proven && !it.alone, Word: model.Answer(it.word), Answered: it.answered}); k >= 0 {
			by[i] = j.read[it.names[k]]
		}
	}
	answer, i := model.Decide(takes)
	switch out.Answer = answer; {
	case i >= 0 && answer == model.AnswerNotChecked && takes[i].Answered != model.TrialNone:
		if out.Why = model.WhyTestAgainst; by[i].Shape == model.ShapeCheck {
			out.Why = model.WhyCheckAgainst
		}
	case i >= 0 && answer == model.AnswerOnlyIf && takes[i].State == model.ConditionNotThere:
		out.Why = onlyIf(by[i])
	case i >= 0:
		out.Why = j.why(by[i])
	case answer == model.AnswerYes:
		// The reason is what somebody can change, and else the first thing that is there.
		at := max(0, slices.IndexFunc(by, func(c *model.ConditionRead) bool { return c != nil && c.ShutBy != "" }))
		if by[at] != nil {
			out.Why = j.why(by[at])
		}
	}
	return out
}

// maxWhy is the longest reason behind an answer, without what was read.
const maxWhy = 100

// onlyIf is the reason behind "Only if" when something is not there. What would have to be so
// stands behind the word, and never what is so: who reads "Only if LoginGraceTime 0" changes the
// setting that protects. What was read comes after it, in words that say that it was read.
func onlyIf(c *model.ConditionRead) string {
	asks, unread := strings.CutPrefix(c.Asks, model.UnreadTitle)
	out := short(model.Lower(strings.TrimSuffix(model.PlainRead(asks), ".")), maxWhy)
	read := strings.TrimSuffix(model.PlainRead(c.Read), ".")
	if read != "" && slices.Contains([]string{ShapeKernelSetting, ShapeServerSetting, model.ShapeCheck}, c.Shape) {
		out += " (read: " + short(read, 60) + ")"
	}
	if unread {
		out += model.UnreadWhy
	}
	return out
}

// why is the one short reason behind an answer. That of a detection which no person has read says
// so behind it.
func (j *Judge) why(c *model.ConditionRead) string {
	if asks, unread := strings.CutPrefix(c.Asks, model.UnreadTitle); unread {
		own := *c
		own.Asks = asks
		return j.reason(&own) + model.UnreadWhy
	}
	return j.reason(c)
}

func (j *Judge) reason(c *model.ConditionRead) string {
	w := j.words[c.ID]
	setting := c.Shape == ShapeKernelSetting || c.Shape == ShapeServerSetting
	text := c.Asks
	switch c.State {
	case model.ConditionPerson:
		text = model.Lower(c.Asks)
	case model.ConditionNotThere:
		if text = cmp.Or(c.Read, c.Means); w != nil && w.Short != "" {
			text = w.Short
		} else if !setting && w != nil {
			text = cmp.Or(c.Means, c.Read)
		}
	case model.ConditionNotRead:
		if text = cmp.Or(c.Read, c.Asks); w != nil && w.Short != "" && c.Shape == ShapeNotReadYet {
			text = w.Short
		}
	case model.ConditionThere:
		if setting && c.ShutBy != "" && c.Tried == "" || c.Shape == model.ShapeInUse || c.Shape == model.ShapeCheck || c.Shape == model.ShapeTried {
			text = cmp.Or(c.Read, c.Asks)
		}
	}
	text = strings.TrimSuffix(model.PlainRead(text), ".")
	if setting {
		// "kernel.unprivileged_bpf_disabled 2" is long, and its last part says it.
		// One word alone, such as the "enabled" of net.mptcp.enabled, does not.
		if key, value, ok := strings.Cut(text, " "); ok && !strings.Contains(value, " ") {
			names := strings.Split(key, ".")
			last := len(names) - 1
			if last > 0 && !strings.Contains(names[last], "_") {
				last--
			}
			text = strings.Join(names[last:], ".") + " " + value
		}
	}
	return short(text, maxWhy)
}

func short(s string, most int) string {
	r := []rune(s)
	if len(r) <= most {
		return s
	}
	return strings.TrimSpace(string(r[:most-3])) + "..."
}

// ShutBy lists what shuts flaws of an entry out: the steps of the conditions that are there,
// with the number of flaws that apply now and would be "Protected" afterwards. So the condition
// has to be proven, and somebody has to have checked what the flaw takes.
func ShutBy(findings []*model.Finding, conditions []model.ConditionRead) []model.ShutBy {
	by := map[string]*model.ConditionRead{}
	for i := range conditions {
		by[conditions[i].ID] = &conditions[i]
	}
	// A part that is loaded takes the same line and a restart, and both are one step.
	restart := map[string]bool{}
	for _, c := range conditions {
		if line, ok := strings.CutSuffix(c.ShutBy, withRestart); ok && c.Proven && c.State == model.ConditionThere {
			restart[line] = true
		}
	}
	step := func(c *model.ConditionRead) string {
		line := strings.TrimSuffix(c.ShutBy, withRestart)
		if restart[line] {
			line += withRestart
		}
		return line
	}
	n := map[string]*model.ShutBy{}
	for _, f := range findings {
		if f.Applies == nil || f.Applies.Answer != model.AnswerYes || !f.Applies.Checked {
			continue
		}
		done := map[string]bool{}
		for _, names := range f.Applies.Takes {
			there := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return by[name] == nil || by[name].State != model.ConditionThere })
			if len(there) != 1 { // another one of several lets it in all the same
				continue
			}
			if c := by[there[0]]; c.Proven && c.ShutBy != "" && !done[step(c)] {
				do := step(c)
				done[do] = true
				if n[do] == nil {
					n[do] = &model.ShutBy{Do: do, Condition: c.ID}
				}
				n[do].Flaws++
			}
		}
	}
	out := make([]model.ShutBy, 0, len(n))
	for _, s := range n {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b model.ShutBy) int { return cmp.Or(b.Flaws-a.Flaws, strings.Compare(a.Do, b.Do)) })
	return out[:min(len(out), model.MaxShutBy)]
}
