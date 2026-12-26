package report

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// FixClass says what it takes to end the findings of an update.
type FixClass string

const (
	FixUpdate       FixClass = "update"       // a fixed version is published for everybody
	FixSubscription FixClass = "subscription" // a fixed version is published for subscribers only
	FixNone         FixClass = "none"         // no fixed version exists
)

// Update is a group of findings that one update of one source package ends,
// or that wait for one. People install updates and not CVEs: on a host that
// misses a few months of them, thousands of findings are some fifty updates.
type Update struct {
	Class FixClass
	// Source, Module, Package and InstalledVersion are those of the
	// affected package, see model.AffectedPackage.
	Source           string
	Module           string
	Package          string
	InstalledVersion string
	// FixedVersion is the lowest version that ends every finding of the
	// group: the highest of their fixed versions. Versions that cannot be
	// compared are all named, joined by " and ". Empty for FixNone.
	FixedVersion string
	fixed        []string
	// Subscription names the service for FixSubscription.
	Subscription string
	// Priority is the highest priority in the group.
	Priority model.Level
	// Exploited counts the findings that are known to be exploited.
	Exploited int
	// Findings holds the findings, highest priority first. One finding is in
	// several groups when several packages carry the flaw.
	Findings []*model.Finding
}

// Fixed returns the version that fixes one finding of the group.
func (u *Update) Fixed(f *model.Finding) string {
	for _, p := range f.Affected {
		if u.holds(p) {
			return p.FixedVersion
		}
	}
	return ""
}

func (u *Update) holds(p model.AffectedPackage) bool {
	return p.Source == u.Source && p.Module == u.Module && p.InstalledVersion == u.InstalledVersion && classOf(p) == u.Class
}

func classOf(p model.AffectedPackage) FixClass {
	switch {
	case p.FixedVersion == "":
		return FixNone
	case p.Subscription != "":
		return FixSubscription
	}
	return FixUpdate
}

// Updates groups the findings of one target by the update that ends them.
// Findings that name no affected package are left out: a setting, a probe or
// a program that was not installed from a package. The groups are in the
// order of their class, then the highest priority goes first, then the number
// of exploited findings and of all findings.
func Updates(findings []model.Finding) []*Update {
	type key struct {
		class                     FixClass
		source, module, installed string
	}
	groups := map[key]*Update{}
	var out []*Update
	for i := range findings {
		f := &findings[i]
		if !f.Verdict.Affected() {
			continue
		}
		var seen []*Update // one finding counts once per group
		for _, p := range f.Affected {
			k := key{classOf(p), p.Source, p.Module, p.InstalledVersion}
			u := groups[k]
			if u == nil {
				u = &Update{Class: k.class, Source: p.Source, Module: p.Module, Package: p.Package,
					InstalledVersion: p.InstalledVersion, Subscription: p.Subscription, Priority: f.Priority}
				groups[k] = u
				out = append(out, u)
			}
			u.fixed = highest(scheme(f, p), u.fixed, p.FixedVersion)
			if slices.Contains(seen, u) {
				continue
			}
			seen = append(seen, u)
			u.Findings = append(u.Findings, f)
			if f.Priority.Rank() > u.Priority.Rank() {
				u.Priority = f.Priority
			}
			if f.KEV {
				u.Exploited++
			}
		}
	}
	classes := []FixClass{FixUpdate, FixSubscription, FixNone}
	slices.SortStableFunc(out, func(a, b *Update) int {
		return cmp.Or(
			cmp.Compare(slices.Index(classes, a.Class), slices.Index(classes, b.Class)),
			-cmp.Compare(a.Priority.Rank(), b.Priority.Rank()),
			-cmp.Compare(a.Exploited, b.Exploited),
			-cmp.Compare(len(a.Findings), len(b.Findings)),
			strings.Compare(a.Source, b.Source),
			strings.Compare(a.Module, b.Module),
			strings.Compare(a.InstalledVersion, b.InstalledVersion),
		)
	})
	for _, u := range out {
		u.FixedVersion = strings.Join(u.fixed, " and ")
		slices.SortStableFunc(u.Findings, func(a, b *model.Finding) int {
			return cmp.Or(-cmp.Compare(a.Priority.Rank(), b.Priority.Rank()), compareBool(b.KEV, a.KEV), strings.Compare(a.ID, b.ID))
		})
	}
	return out
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// scheme returns the version scheme of an affected package. It is not always
// that of the row that decided: a detection can know a program by the version
// it prints and name a package the feeds call affected as well.
func scheme(f *model.Finding, p model.AffectedPackage) string {
	if p.Ecosystem != "" {
		return p.Ecosystem.Scheme()
	}
	if f.MatchedRow != nil && f.MatchedRow.Ecosystem != model.EcosystemProduct {
		return f.MatchedRow.Ecosystem.Scheme()
	}
	return ""
}

var numbers = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){0,9}$`)

// highest adds a fixed version to the ones of a group and drops those that are
// lower than another. More than one is left only when versions cannot be
// compared: naming one of them would promise more than is known. The scheme of a
// system or of a program outside of packages stands in its row file, and this package
// does not know it. Versions of numbers and dots alone have one order in all of them.
func highest(scheme string, have []string, v string) []string {
	if v == "" {
		return have
	}
	var out []string
	for _, a := range have {
		if scheme == "" && numbers.MatchString(a) && numbers.MatchString(v) {
			scheme = model.SchemeGeneric
		}
		c, err := vercmp.Compare(scheme, a, v)
		switch {
		case a == v || err == nil && c >= 0:
			return have
		case err != nil:
			out = append(out, a)
		}
	}
	return append(out, v)
}
