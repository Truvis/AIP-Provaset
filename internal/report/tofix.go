package report

import (
	"cmp"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Users says which programs use an installed package now, from where the widest of them can
// be reached, and whether one runs since before an update.
type Users func(source, binary string) (programs []string, reach model.Reach, old bool)

// Shuts says which steps shut some findings out before an update is there.
type Shuts func(findings []*model.Finding) []model.ShutBy

// ToFix makes the list of things to fix from the findings of one target (docs/SPEC.md
// section 5.5). setting reports whether a detection names a setting that ends its flaw.
// Every function can be nil.
//
// A flaw that nobody can decide (version_unknown) is in no entry: there is nothing to do for
// it. One that needs updates of two packages is in the entries of both.
func ToFix(findings []model.Finding, setting func(id string) bool, users Users, shuts Shuts) []model.ToFix {
	if setting == nil {
		setting = func(string) bool { return false }
	}
	waits := func(f *model.Finding) bool {
		return len(f.Affected) == 1 && f.MatchedRow != nil && kernels.IsSource(f.MatchedRow.Ecosystem, f.Affected[0].Source) &&
			slices.ContainsFunc(f.Notes, func(n string) bool { return strings.HasPrefix(n, kernels.FixedAndWaits) })
	}
	var out []model.ToFix
	kindOf := map[FixClass]model.ToFixKind{FixUpdate: model.ToFixUpdate, FixSubscription: model.ToFixSubscription, FixBranch: model.ToFixBranch, FixNone: model.ToFixNone}
	for _, u := range Updates(findings) {
		// One group can hold flaws that a restart ends, those that a setting ends, and the rest.
		parts := map[model.ToFixKind][]*model.Finding{}
		for _, f := range u.Findings {
			kind := kindOf[u.Class]
			switch {
			case waits(f):
				kind = model.ToFixRestart
			case kind == model.ToFixNone && setting(f.ID):
				kind = model.ToFixSetting
			}
			parts[kind] = append(parts[kind], f)
		}
		for _, kind := range model.ToFixKinds() {
			list := parts[kind]
			if len(list) == 0 {
				continue
			}
			t := model.ToFix{Kind: kind, Possible: u.Potential, Unread: u.Unread, Package: u.Source, Module: u.Module, Installed: u.Package, Version: u.InstalledVersion}
			var fixed []string
			eco := model.Ecosystem("")
			for _, f := range list {
				for _, p := range f.Affected {
					if u.holds(p) {
						eco = p.Ecosystem
						fixed = highest(scheme(f, p), fixed, p.FixedVersion)
						if len(fixed) == 1 && fixed[0] == p.FixedVersion {
							t.InstalledIsHigher = p.InstalledIsHigher
						}
						t.Subscription = cmp.Or(t.Subscription, p.Subscription)
						if p.Place != "" && !slices.Contains(t.Places, p.Place) && len(t.Places) < model.MaxPlaces {
							t.Places = append(t.Places, p.Place)
						}
					}
				}
			}
			switch len(fixed) {
			case 0:
			case 1:
				t.FixedVersion = fixed[0]
			default:
				t.FixedVersions = fixed
			}
			if len(list) == 1 {
				t.Title = list[0].Title
			}
			count(&t, list)
			if shuts != nil {
				t.ShutBy = shuts(list)
			}
			update := kind == model.ToFixUpdate || kind == model.ToFixSubscription || kind == model.ToFixBranch
			if t.Kernel = kernels.IsSource(eco, u.Source); t.Kernel && (update || kind == model.ToFixRestart) {
				t.Restart = model.StartMachine
			}
			slices.Sort(t.Places)
			if !t.Kernel {
				best := 0
				for _, f := range list {
					if r := f.InUse.StateOf().Rank(); f.InUse != nil && r > best {
						best, t.How, t.Part = r, f.InUse.How, f.InUse.Part
					}
				}
			}
			if !t.Kernel && len(t.Places) == 0 && users != nil {
				old := false
				t.Programs, t.Reach, old = users(u.Source, u.Package)
				if update && (len(t.Programs) > 0 || old) {
					t.Restart = model.StartPrograms
				}
			}
			out = append(out, t)
		}
	}
	for i := range findings {
		f := &findings[i]
		if len(f.Affected) > 0 || !f.Verdict.Affected() && f.Verdict != model.VerdictPotential {
			continue
		}
		t := model.ToFix{Kind: model.ToFixOther, Possible: f.Verdict == model.VerdictPotential, Package: f.Package, Version: f.InstalledVersion, FixedVersion: f.FixedVersion, Title: f.Title, Unread: f.Unread()}
		switch {
		case f.Kind == model.FindingPlatform:
			t.Kind = model.ToFixRelease
		case f.FixedVersion != "":
			t.Kind = model.ToFixUpdate
		case f.Unread(): // nobody is asked to change a setting because of it
		case setting(f.ID) || f.Basis == model.BasisConditionMet || f.Basis == model.BasisTriedOpen:
			t.Kind = model.ToFixSetting
		}
		count(&t, []*model.Finding{f})
		out = append(out, t)
	}
	SortToFix(out)
	return out
}

// count fills the numbers of an entry. The findings are in the order of their urgency.
func count(t *model.ToFix, findings []*model.Finding) {
	t.Severity, t.Highest = model.LevelUnknown, model.LevelUnknown
	rest := model.LevelUnknown
	for _, f := range findings {
		t.Flaws++
		t.Applies.Add(f.Applies.AnswerOf(), 1)
		t.Use.Add(f.InUse)
		level := f.Priority
		if urgency(level, f.KEV) > level.Rank() {
			level = model.LevelCritical // attacked, and nobody has rated it
		}
		t.Highest = worse(t.Highest, level)
		if f.KEV {
			t.Attacked++
			t.AttackedApplies.Add(f.Applies.AnswerOf(), 1)
			t.AttackedUse.Add(f.InUse)
		}
		if f.Applies.AnswerOf().Counts() {
			t.Counts, t.Severity = true, worse(t.Severity, level)
		} else {
			rest = worse(rest, level)
		}
	}
	if !t.Counts {
		t.Severity = rest
	}
	t.Answer = t.Applies.Answer()
	if len(findings) == 1 && findings[0].Applies != nil {
		t.Why = findings[0].Applies.Why
	}
	order := slices.Clone(findings)
	slices.SortStableFunc(order, func(a, b *model.Finding) int {
		x, y := a.Applies.AnswerOf(), b.Applies.AnswerOf()
		return cmp.Or(compareBool(b.KEV && y.Counts(), a.KEV && x.Counts()), y.Rank()-x.Rank(), compareBool(b.KEV, a.KEV))
	})
	t.First = []string{}
	for _, f := range order {
		if len(t.First) < model.MaxFirstFlaws {
			t.First = append(t.First, f.ID)
		}
		if f.KEV && len(t.AttackedIDs) < model.MaxNamedFlaws {
			t.AttackedIDs = append(t.AttackedIDs, f.ID)
		}
	}
}

func worse(a, b model.Level) model.Level {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// SortToFix puts entries in the order in which somebody should work on them: those with a
// flaw that can apply before all others, the attacked ones first, then by severity, and
// inside a severity by the answer. What nobody can do yet stands behind what can be done. What
// only detections say that no person has read stands behind everything of its severity, however
// many there are and whatever they say.
func SortToFix(list []model.ToFix) {
	kinds := model.ToFixKinds()
	attacked := func(x model.ToFix) bool { return x.AttackedApplies.Counting() > 0 }
	slices.SortStableFunc(list, func(a, b model.ToFix) int {
		return cmp.Or(
			compareBool(a.Possible, b.Possible),
			compareBool(b.Counts, a.Counts),
			compareBool(attacked(b) && !b.Unread, attacked(a) && !a.Unread),
			-cmp.Compare(a.Severity.Rank(), b.Severity.Rank()),
			compareBool(a.Unread, b.Unread),
			compareBool(attacked(b), attacked(a)),
			-cmp.Compare(a.Answer.Rank(), b.Answer.Rank()),
			compareBool(a.Kind == model.ToFixNone, b.Kind == model.ToFixNone),
			-cmp.Compare(a.Applies.Counting(), b.Applies.Counting()),
			-cmp.Compare(a.Flaws, b.Flaws),
			cmp.Compare(slices.Index(kinds, a.Kind), slices.Index(kinds, b.Kind)),
			strings.Compare(a.Package, b.Package),
			strings.Compare(a.Module, b.Module),
			strings.Compare(a.Version, b.Version),
			strings.Compare(a.Title, b.Title),
		)
	})
}
