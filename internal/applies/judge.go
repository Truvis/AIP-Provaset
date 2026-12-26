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

// Judge gives the answers for one machine.
type Judge struct {
	file  *File
	facts *model.Facts
	// running is the build of the kernel that runs, as its rows name it.
	running string
	read    map[string]*model.ConditionRead
	// words has what a finding takes from a condition of the file that is not in read: its word
	// and its short reason.
	words map[string]*Condition
}

// New prepares the answers. file is nil when the content says nothing about the release.
func New(file *File, facts *model.Facts) *Judge {
	j := &Judge{file: file, facts: facts, read: map[string]*model.ConditionRead{}, words: map[string]*Condition{}}
	if b, ok := kernels.Running(facts); ok {
		j.running = b.Version
	}
	return j
}

// Wants returns the questions for a machine: what the conditions of these findings ask, each
// once. Those that the package list or the version answers are not among them.
func Wants(file *File, findings []model.Finding) []Ask {
	if file == nil {
		return nil
	}
	seen, out := map[string]bool{}, []Ask(nil)
	for i := range findings {
		f := &findings[i]
		for _, a := range f.Affected {
			l, ok := file.Of(source(a), f.ID)
			if !ok {
				continue
			}
			for _, names := range l.All {
				for _, name := range names {
					ask := file.Conditions[name].Fact
					if ask == nil || ask.Fact == FactBuild || ask.Fact == FactPackages || seen[ask.Reading()] {
						continue
					}
					seen[ask.Reading()] = true
					out = append(out, *ask)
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
			take(j.answer(j.ofLine(f, l, a)))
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
	own := func(state model.ConditionState, asks, read, means string, proven bool) *model.Applies {
		id := "check-" + strings.ToLower(f.ID)
		j.read[id] = &model.ConditionRead{ID: id, Shape: model.ShapeCheck, Asks: asks, Read: read, State: state, Means: means, Proven: proven}
		return j.answer([]item{{names: []string{id}, word: WordProtected}})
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
// proven and not there.
type item struct {
	names []string
	word  string
}

// ofLine reads the conditions of a line for one package.
func (j *Judge) ofLine(f *model.Finding, l *Flaws, a model.AffectedPackage) []item {
	var out []item
	// What the build rules of the kernel say about exactly this build is proven for every flaw,
	// also for one whose line was written for another build.
	if u := f.InUse; u != nil && (u.State == model.UseNotBuilt || u.State == model.UseNotInstalled) {
		out = j.ofUse(u, false)
	}
	version := j.version(a)
	for _, names := range l.All {
		it := item{}
		for _, name := range names {
			c := j.file.Conditions[name]
			id := name
			if c.Fact != nil && c.Fact.Fact == FactBuild {
				// One condition can stand for several packages and versions.
				id = name + "-" + strings.Trim(nameRE.ReplaceAllString(strings.ToLower(l.Package), "-"), "-")
			}
			now := j.condition(id, c, l, version)
			for old := j.read[id]; old != nil && (old.State != now.State || old.Read != now.Read); old = j.read[id] {
				id += "-2" // the line of another flaw was written for other versions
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

// condition asks the readings of the machine.
func (j *Judge) condition(id string, c *Condition, l *Flaws, version string) *model.ConditionRead {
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
	var r model.Reading
	switch c.Fact.Fact {
	case FactPackages:
		r = installed(j.facts, c.Fact.Names)
	case FactBuild:
		if r = model.ReadValue(BuildAnother, version); slices.Contains(l.Versions, version) {
			r = model.ReadValue(BuildRead, version)
		}
	default:
		var asked bool
		if r, asked = j.facts.Readings[c.Fact.Reading()]; !asked {
			r = model.NotRead(c.Unread)
		}
	}
	if len(r.Values) == 0 {
		out.State, out.Read = model.ConditionNotRead, cmp.Or(r.Unread, c.Unread)
		return out
	}
	out.Read = strings.ReplaceAll(c.Shown, "{value}", strings.ReplaceAll(r.Text(), "`", ""))
	switch {
	case slices.ContainsFunc(r.Values, func(v string) bool { return matches(c.Open, v) }):
		out.State, out.Means, out.ShutBy = model.ConditionThere, c.True, c.ShutBy
	case !slices.ContainsFunc(r.Values, func(v string) bool { return !matches(c.Shut, v) }):
		out.State, out.Means = model.ConditionNotThere, c.False
		out.Keep = strings.ReplaceAll(c.Keep, "{value}", strings.ReplaceAll(r.Text(), "`", ""))
	default:
		out.State = model.ConditionNotRead // a value that nobody has looked at
	}
	return out
}

// ofUse makes conditions of what the scan saw of the thing that a flaw is in. It is the only
// thing that is known about a flaw that nobody has read, so rest says that there is more to
// know.
func (j *Judge) ofUse(u *model.Use, rest bool) []item {
	if u == nil {
		u = &model.Use{State: model.UseNotKnown, How: model.HowNotTold}
	}
	part := "`" + u.Part + "`"
	c := &model.ConditionRead{Shape: model.ShapeInUse, State: model.ConditionThere, Asks: "Something here uses it"}
	word, reason := WordOnlyIf, ""
	switch u.State {
	case model.UseNow:
		switch u.How {
		case model.HowLoaded:
			c.Asks, c.Read = "The part of the kernel is loaded", part+" is loaded"
		case model.HowBuiltIn:
			c.Asks, c.Read = "This kernel has the part", "It is in the kernel itself"
		case model.HowStarts, model.HowOnDemand:
			c.Read = part + " starts on its own"
		case model.HowAnyAccount:
			c.Read = "Every account can start " + part + " with the rights of another one"
		default:
			c.Read = part + " runs"
		}
		if u.Part == "" && strings.Contains(c.Read, "``") {
			c.Read = "It runs"
		}
	case model.UseOnDisk:
		c.State, c.Read = model.ConditionNotThere, "Nothing that runs uses it now"
		if u.How == model.HowNotLoaded {
			c.Asks, c.Read = "The part of the kernel is loaded", part+" is not loaded now"
		}
	case model.UseBlocked:
		c.Asks, c.State, c.Read = "The part of the kernel can be loaded", model.ConditionNotThere, part+" is blocked"
	case model.UseNotInstalled:
		c.Asks, c.State, c.Read, c.Proven = "The package with this part of the kernel is installed", model.ConditionNotThere, part+" is not on this machine", true
		word, reason = WordNotInUse, "The package with the part is not installed"
	case model.UseNotBuilt:
		c.Asks, c.State, c.Read, c.Proven = "This kernel has the part", model.ConditionNotThere, "The settings of this build leave it out", true
		word, reason = WordNotInUse, "Not built into this kernel"
	default:
		c.State, c.Read = model.ConditionNotRead, notKnown[u.How]
		c.Read = cmp.Or(c.Read, "Nobody could look")
	}
	c.ID = strings.Trim("use-"+strings.ReplaceAll(string(u.How), "_", "-")+"-"+nameRE.ReplaceAllString(strings.ToLower(u.Part), "-"), "-")
	if j.read[c.ID] == nil {
		j.read[c.ID] = c
	}
	if reason != "" {
		j.words[c.ID] = &Condition{Short: reason}
	}
	out := []item{{names: []string{c.ID}, word: word}}
	if rest && c.State == model.ConditionThere {
		if j.read[notReadYet] == nil {
			j.read[notReadYet] = &model.ConditionRead{ID: notReadYet, Shape: model.ShapeNotSorted, Asks: "What else this flaw takes", Read: "Nobody has read this flaw yet", State: model.ConditionNotRead}
			j.words[notReadYet] = &Condition{Short: "Nobody has read this flaw yet"}
		}
		out = append(out, item{names: []string{notReadYet}, word: WordOnlyIf})
	}
	return out
}

const notReadYet = "not-read-yet"

// nameRE matches what an id of a condition cannot have.
var nameRE = regexp.MustCompile(`[^a-z0-9]+`)

// notKnown says why nobody knows whether something is in use.
var notKnown = map[model.UseHow]string{
	model.HowNotTold: "This account may not look into every program", model.HowNoData: "The content does not say which part of the kernel it is",
	model.HowNoList: "The machine did not tell which parts of the kernel it has", model.HowOtherBuild: "The kernel that runs is another build than the one on the disk",
	model.HowRead: "Programs read its files, and nobody sees that", model.HowAtStart: "It is used while the machine starts", model.HowOffline: "Nothing runs on a file system",
}

// answer puts the conditions of a flaw together. The first line that fits counts:
//
//	not there, and that is proven      Protected, or Not in use
//	not there, and nobody has shown it Only if
//	could not be read                  Not checked
//	somebody has to do something       Only if
//	everything is there                Yes
func (j *Judge) answer(items []item) *model.Applies {
	out := &model.Applies{}
	for _, it := range items {
		if !slices.ContainsFunc(out.Takes, func(o []string) bool { return slices.Equal(o, it.names) }) {
			out.Takes = append(out.Takes, it.names)
		}
	}
	first := func(want func(model.ConditionState, bool) bool) (item, *model.ConditionRead) {
		for _, it := range items {
			if state, proven, c := j.group(it.names); want(state, proven) {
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
		out.Answer, out.Why = model.AnswerOnlyIf, j.why(c)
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
		if key, value, ok := strings.Cut(text, " "); ok && !strings.Contains(value, " ") {
			text = key[strings.LastIndex(key, ".")+1:] + " " + value
		}
	}
	return short(text, maxWhy)
}

func lower(s string) string {
	word, _, _ := strings.Cut(s, " ")
	if word == "" || strings.ToUpper(word) == word && len(word) > 1 { // QEMU, GRUB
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
// with the number of flaws that apply now and would not any more.
func ShutBy(findings []*model.Finding, conditions []model.ConditionRead) []model.ShutBy {
	by := map[string]*model.ConditionRead{}
	for i := range conditions {
		by[conditions[i].ID] = &conditions[i]
	}
	n := map[string]*model.ShutBy{}
	for _, f := range findings {
		if f.Applies == nil || f.Applies.Answer != model.AnswerYes {
			continue
		}
		done := map[string]bool{}
		for _, names := range f.Applies.Takes {
			there := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return by[name] == nil || by[name].State != model.ConditionThere })
			if len(there) != 1 { // another one of several lets it in all the same
				continue
			}
			if c := by[there[0]]; c.ShutBy != "" && !done[c.ShutBy] {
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
