package applies

import (
	"cmp"
	"fmt"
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
	// running is the build of the kernel that runs, as its rows name it.
	running string
	// arch is the processor of most packages, once somebody has asked.
	arch *string
	read map[string]*model.ConditionRead
	// words has what a finding takes from a condition of the file that is not in read: its word
	// and its short reason.
	words map[string]*Condition
	// open has the conditions that a real test found there, and what it saw.
	open map[string]string
}

// New prepares the answers. file is nil when the content says nothing about the release, and
// parts can be nil.
func New(file *File, facts *model.Facts, parts Parts) *Judge {
	if parts == nil {
		parts = func(string) ([]string, bool) { return nil, false }
	}
	j := &Judge{file: file, facts: facts, parts: parts, read: map[string]*model.ConditionRead{}, words: map[string]*Condition{}, open: map[string]string{}}
	if b, ok := kernels.Running(facts); ok {
		j.running = b.Version
	}
	return j
}

// Open says that a real test went through a door of this machine. The
// name of the door is the name of the condition. It is there then, also against a setting
// that says otherwise, because what was tried counts more than what was read. There is no
// call for a door that was shut: that holds for one account, one place and one moment, and
// it proves nothing. It has to come before Mark.
func (j *Judge) Open(condition, seen string) { j.open[condition] = seen }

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
			l, ok := file.Of(source(a), f.ID)
			if !ok {
				continue
			}
			for _, names := range l.All {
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

// Of is the answer for one finding: the most urgent one of its packages.
func (j *Judge) Of(f *model.Finding) *model.Applies {
	if own := j.ofFinding(f); own != nil {
		return own
	}
	var best *model.Applies
	take := func(a *model.Applies) {
		if best == nil || a.Answer.Rank() > best.Answer.Rank() {
			best = a
		}
	}
	for _, a := range f.Affected {
		if l, ok := j.file.Of(source(a), f.ID); ok && a.Place == "" {
			answer := j.answer(j.ofLine(f, l, a))
			answer.Needs = l.Needs
			take(answer)
		}
	}
	if best == nil {
		best = j.answer(j.ofUse(f.InUse, true))
	}
	return best
}

// ofFinding answers for a finding that says itself what decided: one of a single detection
// with a condition, one that nobody can decide, and one that is about the whole machine.
func (j *Judge) ofFinding(f *model.Finding) *model.Applies {
	word := WordNotInUse // the part with the flaw is not used
	if f.Basis == model.BasisMitigationApplied {
		word = WordProtected // a setting stands in the way
	}
	own := func(state model.ConditionState, asks, read, means string, proven bool) *model.Applies {
		id := "check-" + strings.ToLower(f.ID)
		j.read[id] = &model.ConditionRead{ID: id, Shape: model.ShapeCheck, Asks: asks, Read: read, State: state, Means: means, Proven: proven}
		return j.answer([]item{{names: []string{id}, word: word}})
	}
	evidence := func() string {
		var out []string
		for _, e := range f.Evidence {
			if e.Value != nil && len(out) < 2 {
				out = append(out, "`"+short(fmt.Sprintf("%s %v", strings.ReplaceAll(e.Path, "`", ""), e.Value), 80)+"`")
			}
		}
		return strings.Join(out, ", ")
	}
	switch {
	case f.Verdict == model.VerdictVersionUnknown:
		return own(model.ConditionNotRead, "The machine has the version with the flaw", "The version could not be compared.", "", false)
	case f.Kind == model.FindingPlatform || f.Basis == model.BasisPlatformEOL || f.Basis == model.BasisRetired:
		return own(model.ConditionThere, "It gets no repairs any more", "", "", false)
	case f.Verdict == model.VerdictPotential && f.InUse == nil:
		return own(model.ConditionNotRead, "The machine has the version with the flaw", "Only seen from outside.", "", false)
	case f.Basis == model.BasisConditionMet:
		return own(model.ConditionThere, "The setting that the check looks at lets the flaw in", evidence(), "", false)
	case f.Verdict == model.VerdictAffectedNotExposed:
		return own(model.ConditionNotThere, "The setting that the check looks at lets the flaw in", evidence(), "The settings of this machine shut the flaw out.", f.Tier == model.TierT1 && f.Reviewed)
	case f.Verdict == model.VerdictAffectedExposureUnknown:
		return own(model.ConditionNotRead, "The setting that the check looks at lets the flaw in", short(strings.Join(f.MissingFacts, ", "), 100)+" could not be read.", "", false)
	}
	return nil
}

// item is one entry of what a flaw takes. word is what the answer is called when it is
// proven and not there. alone is true when one reader alone says that the flaw takes it.
type item struct {
	names []string
	word  string
	alone bool
}

// ofLine reads the conditions of a line for one package.
//
// A line holds for the versions that were read. What a flaw takes can change with the next
// build, so another version gets the answer of a flaw that nobody has read, until somebody or
// the pipeline has shown that the line still holds.
func (j *Judge) ofLine(f *model.Finding, l *Flaws, a model.AffectedPackage) []item {
	version, why := j.version(a), ""
	switch {
	case !slices.Contains(l.Versions, version):
		why = "It was read for another version than this one"
	case !slices.Contains(j.file.Architectures, j.architecture(a)):
		why = "It was read for another processor than this one"
	}
	if why != "" {
		out := j.ofUse(f.InUse, false)
		if len(out) > 0 && (f.InUse.StateOf() == model.UseNow || f.InUse.StateOf() == model.UseCanStart) {
			out = append(out, j.notRead("another-version", "What else this flaw takes", why))
		}
		return out
	}
	var out []item
	// What the build rules of the kernel say about exactly this build is proven for every flaw.
	if u := f.InUse; u != nil && (u.State == model.UseNotBuilt || u.State == model.UseNotInstalled || u.State == model.UseBlocked && j.partsProven()) {
		out = j.ofUse(u, false)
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
				if r, part = j.part(f); part != "" {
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

func idOf(s string) string {
	return strings.Trim(nameRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// partsProven reports whether the build rules are those of the kernel that runs.
func (j *Judge) partsProven() bool { return j.facts.KernelParts != nil && j.facts.KernelParts.Proven }

// part reads the parts of the kernel that a flaw is in, the most urgent one when there are
// several, and names it. A part that is not loaded shuts a flaw out only when nobody but root
// or a device can have it loaded, and that is asked for each part of the flaw.
func (j *Judge) part(f *model.Finding) (r model.Reading, name string) {
	u := f.InUse
	if u == nil {
		return model.NotRead("Nobody knows in which part of the kernel it is."), ""
	}
	read := func(value, shown string) (model.Reading, string) { return model.ReadValue(value, shown), u.Part }
	switch u.State {
	case model.UseNow:
		if u.How == model.HowLoaded {
			return read(model.ModuleLoaded, u.Part+" is loaded")
		}
		return read(model.ModuleBuiltIn, "it is in the kernel itself")
	case model.UseCanStart:
		return read(model.ModuleAccounts, "every account can have "+u.Part+" loaded")
	case model.UseNotBuilt:
		return read(model.ModuleNotBuilt, cmp.Or(u.Part, "it")+" is not in this build of the kernel")
	case model.UseNotInstalled:
		return read(model.ModuleMissing, u.Part+" is not on this machine")
	case model.UseOnDisk, model.UseBlocked:
		names, ok := j.parts(f.ID)
		if !ok || len(names) == 0 || !j.partsProven() {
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
	if j.running != "" && kernels.IsSource(a.Ecosystem, name) {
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
	if seen, tried := j.open[c.ID]; tried {
		out.State, out.Read, out.Means, out.ShutBy = model.ConditionThere, strings.ReplaceAll(seen, "`", ""), c.True, c.ShutBy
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
		u = &model.Use{State: model.UseNotKnown, How: model.HowNotTold}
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

// answer puts the conditions of a flaw together. The first line that fits counts:
//
//	not there, and that is proven      Protected, or Not in use
//	not there, and nobody has shown it Only if
//	could not be read                  Not checked
//	somebody has to do something       Only if
//	everything is there                Yes
func (j *Judge) answer(items []item) *model.Applies {
	out := &model.Applies{Checked: !slices.ContainsFunc(items, func(it item) bool { return it.alone })}
	for _, it := range items {
		if !slices.ContainsFunc(out.Takes, func(o []string) bool { return slices.Equal(o, it.names) }) {
			out.Takes = append(out.Takes, it.names)
		}
	}
	first := func(want func(model.ConditionState, bool) bool) (item, *model.ConditionRead) {
		for _, it := range items {
			if state, proven, c := j.group(it.names); want(state, proven && !it.alone) {
				return it, c
			}
		}
		return item{}, nil
	}
	if it, c := first(func(s model.ConditionState, proven bool) bool { return s == model.ConditionNotThere && proven }); c != nil && it.word != WordOnlyIf {
		out.Answer = model.AnswerProtected
		if it.word == WordNotInUse {
			out.Answer = model.AnswerNotInUse
		}
		out.Why = j.why(c)
	} else if _, c := first(func(s model.ConditionState, _ bool) bool { return s == model.ConditionNotThere }); c != nil {
		// What would have to be so stands behind "Only if", and not what is so.
		out.Answer, out.Why = model.AnswerOnlyIf, short(lower(model.PlainRead(c.Asks)), maxWhy)
	} else if _, c := first(func(s model.ConditionState, _ bool) bool { return s == model.ConditionNotRead }); c != nil {
		out.Answer, out.Why = model.AnswerNotChecked, j.why(c)
	} else if _, c := first(func(s model.ConditionState, _ bool) bool { return s == model.ConditionPerson }); c != nil {
		out.Answer, out.Why = model.AnswerOnlyIf, j.why(c)
	} else {
		out.Answer = model.AnswerYes
		// The reason is what somebody can change, and else the first thing that is there.
		_, c := first(func(model.ConditionState, bool) bool { return true })
		for _, it := range items {
			if _, _, x := j.group(it.names); x != nil && x.ShutBy != "" {
				c = x
				break
			}
		}
		if c != nil {
			out.Why = j.why(c)
		}
	}
	return out
}

// group is the state of conditions of which one is enough, and the one that decided.
func (j *Judge) group(names []string) (state model.ConditionState, proven bool, by *model.ConditionRead) {
	proven = true
	for _, want := range []model.ConditionState{model.ConditionThere, model.ConditionNotRead, model.ConditionPerson, model.ConditionNotThere} {
		for _, name := range names {
			if c := j.read[name]; c != nil && c.State == want && by == nil {
				state, by = want, c
			}
		}
	}
	for _, name := range names {
		// "Not there" holds for all of them, so each one needs its proof.
		if c := j.read[name]; c == nil || !c.Proven {
			proven = false
		}
	}
	return state, proven, by
}

// maxWhy is the longest reason behind an answer.
const maxWhy = 100

// why is the one short reason behind an answer.
func (j *Judge) why(c *model.ConditionRead) string {
	w := j.words[c.ID]
	setting := c.Shape == ShapeKernelSetting || c.Shape == ShapeServerSetting
	text := c.Asks
	switch c.State {
	case model.ConditionPerson:
		text = lower(c.Asks)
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
		if setting && c.ShutBy != "" || c.Shape == model.ShapeInUse {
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

func lower(s string) string {
	word, _, _ := strings.Cut(s, " ")
	if word == "" || len(word) > 1 && strings.ToLower(word[1:]) != word[1:] || word == "Linux" || word == "Windows" { // QEMU, IPv6
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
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
			if c := by[there[0]]; c.Proven && c.ShutBy != "" && !done[c.ShutBy] {
				done[c.ShutBy] = true
				if n[c.ShutBy] == nil {
					n[c.ShutBy] = &model.ShutBy{Do: c.ShutBy, Condition: c.ID}
				}
				n[c.ShutBy].Flaws++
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
