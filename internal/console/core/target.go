package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
)

// Importance is how much a machine matters.
type Importance string

const (
	ImportanceLow    Importance = "low"
	ImportanceNormal Importance = "normal"
	ImportanceHigh   Importance = "high"
)

// Importances returns every value, the highest first.
func Importances() []Importance {
	return []Importance{ImportanceHigh, ImportanceNormal, ImportanceLow}
}

// Reach says whether a machine can be reached from the internet.
type Reach string

const (
	ReachYes     Reach = "yes"
	ReachNo      Reach = "no"
	ReachUnknown Reach = "unknown"
)

// Reaches returns every value.
func Reaches() []Reach { return []Reach{ReachYes, ReachNo, ReachUnknown} }

// TargetRule gives a number of days to some findings. An empty list means
// every value.
type TargetRule struct {
	// Name is shown next to the date, for example "Known exploited".
	Name       string        `json:"name"`
	Days       int           `json:"days"`
	Priorities []model.Level `json:"priorities,omitempty"`
	// Verdicts: "exposed" takes what is exposed by version with it, and
	// "exposed_by_version" means these alone.
	Verdicts []model.Verdict `json:"verdicts,omitempty"`
	// KnownExploited limits the rule to findings that are known to be
	// exploited.
	KnownExploited bool         `json:"known_exploited,omitempty"`
	Importance     []Importance `json:"importance,omitempty"`
	Reachable      []Reach      `json:"reachable,omitempty"`
}

func (r TargetRule) matches(f Finding, m Machine) bool {
	return (len(r.Priorities) == 0 || slices.Contains(r.Priorities, f.Priority)) &&
		(len(r.Verdicts) == 0 || slices.Contains(r.Verdicts, f.Verdict) || slices.Contains(r.Verdicts, f.Shown())) &&
		(!r.KnownExploited || f.KEV) &&
		(len(r.Importance) == 0 || slices.Contains(r.Importance, m.Importance)) &&
		(len(r.Reachable) == 0 || slices.Contains(r.Reachable, m.Internet))
}

// TargetPolicy are the rules for target dates. Each change is a new version,
// and the old ones stay, so that a report can say which rule was in force.
// Without a policy no finding has a target. A nil policy is valid and does
// nothing.
type TargetPolicy struct {
	Version int64 `json:"version"`
	// Off ends the targets from this version on.
	Off       bool         `json:"off"`
	Rules     []TargetRule `json:"rules"`
	ValidFrom time.Time    `json:"valid_from"`
	SetBy     Actor        `json:"set_by"`
}

// SuggestedTargets fill the form of the first policy. They are starting
// values and come from no standard. The page says so.
func SuggestedTargets() []TargetRule {
	return []TargetRule{
		{Name: "Known exploited", Days: 14, KnownExploited: true},
		{Name: "Critical", Days: 15, Priorities: []model.Level{model.LevelCritical}},
		{Name: "High", Days: 30, Priorities: []model.Level{model.LevelHigh}},
		{Name: "Medium", Days: 90, Priorities: []model.Level{model.LevelMedium}},
		{Name: "Low", Days: 180, Priorities: []model.Level{model.LevelLow}},
	}
}

// Limits of a policy.
const (
	MaxTargetRules = 50
	MaxTargetDays  = 3650
)

// Check reports every problem of the policy.
func (p *TargetPolicy) Check() error {
	var all Problems
	if !p.Off && len(p.Rules) == 0 {
		all.Addf("rules", "Add at least one rule, or switch the targets off.")
	}
	if len(p.Rules) > MaxTargetRules {
		return Invalidf("rules", "A policy has at most %d rules.", MaxTargetRules)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		field := fmt.Sprintf("rules.%d", i)
		key := strings.ToLower(strings.TrimSpace(r.Name))
		switch {
		case key == "" || utf8.RuneCountInString(r.Name) > 60 || Visible(r.Name, 0) != r.Name:
			all.Addf(field+".name", "A rule needs a name of one line with at most 60 visible characters.")
		case key == DueByPerson || seen[key]:
			all.Addf(field+".name", "The name %q is taken.", r.Name)
		}
		if r.Days < 1 || r.Days > MaxTargetDays {
			all.Addf(field+".days", "The number of days must be from 1 to %d.", MaxTargetDays)
		}
		seen[key] = true
		for _, l := range r.Priorities {
			if !l.Valid() {
				all.Addf(field+".priorities", "There is no priority %q.", Visible(string(l), 40))
			}
		}
		for _, v := range r.Verdicts {
			if !slices.Contains(ShownVerdicts(), v) {
				all.Addf(field+".verdicts", "There is no finding with the verdict %q.", Visible(string(v), 40))
			}
		}
		for _, x := range r.Importance {
			if !slices.Contains(Importances(), x) {
				all.Addf(field+".importance", "The importance is low, normal or high.")
			}
		}
		for _, x := range r.Reachable {
			if !slices.Contains(Reaches(), x) {
				all.Addf(field+".reachable", "Reachable from the internet is yes, no or unknown.")
			}
		}
	}
	return all.Err()
}

// Rule returns the rule that counts for a finding: the one with the fewest
// days among those that match, and the first of these.
func (p *TargetPolicy) Rule(f Finding, m Machine) (TargetRule, bool) {
	var best TargetRule
	if p == nil || p.Off {
		return best, false
	}
	for _, r := range p.Rules {
		if (best.Days == 0 || r.Days < best.Days) && r.matches(f, m) {
			best = r
		}
	}
	return best, best.Days > 0
}

// SetDue gives an open finding the target date that the policy has for it.
// start is where the clock starts when the finding has no date yet, usually
// the start of the episode. It never starts before the policy was set.
//
// A date that a person set stays. When the days change because the finding
// got worse or because the policy changed, a shorter target starts now, and a
// longer one moves the date by the difference. So nobody is overdue the
// moment a rule changes, and nobody gains time from two changes.
func (p *TargetPolicy) SetDue(f *Finding, m Machine, start time.Time) {
	if f.DueRule == DueByPerson {
		return
	}
	if p != nil && p.ValidFrom.After(start) {
		start = p.ValidFrom
	}
	rule, ok := p.Rule(*f, m)
	switch {
	case !ok:
		f.DueAt, f.DueRule, f.DueDays = time.Time{}, "", 0
		return
	case f.DueDays == 0 || f.DueAt.IsZero():
		f.DueAt = start.Add(days(rule.Days))
	case rule.Days < f.DueDays:
		if at := start.Add(days(rule.Days)); at.Before(f.DueAt) {
			f.DueAt = at
		}
	case rule.Days > f.DueDays:
		f.DueAt = f.DueAt.Add(days(rule.Days - f.DueDays))
	}
	f.DueRule, f.DueDays = rule.Name, rule.Days
}

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

// TargetPreview is what a new policy would change today.
type TargetPreview struct {
	// Earlier and Later count open findings whose date would move, Added those
	// that would get one, Removed those that would lose it.
	Earlier int `json:"earlier"`
	Later   int `json:"later"`
	Added   int `json:"added"`
	Removed int `json:"removed"`
	// OverdueNow and OverdueThen are the findings past their date, those with
	// a date that a person set included.
	OverdueNow  int `json:"overdue_now"`
	OverdueThen int `json:"overdue_then"`
	// Examples are findings that would change, at most MaxPreviewRows, the
	// earliest new date first.
	Examples []TargetPreviewRow `json:"examples"`
}

// TargetPreviewRow is a finding with the date that it would get.
type TargetPreviewRow struct {
	Finding Finding   `json:"finding"`
	DueAt   time.Time `json:"due_at,omitzero"`
	DueRule string    `json:"due_rule,omitempty"`
}

// MaxPreviewRows bounds TargetPreview.Examples.
const MaxPreviewRows = 20

// Targets manages the target policy. Reading needs viewer, Set needs admin.
// internal/console/core implements it.
//
//console:service
type Targets interface {
	// Preview says what Set would change, and stores nothing. It needs admin.
	Preview(ctx context.Context, p Principal, rules []TargetRule, off bool) (TargetPreview, error)
	// Current is the policy in force. Without one it is not found.
	Current(ctx context.Context, p Principal) (TargetPolicy, error)
	History(ctx context.Context, p Principal, page Page) (List[TargetPolicy], error)
	// Set stores a new version and gives every open finding its date. It
	// returns the number of findings whose date changed.
	Set(ctx context.Context, p Principal, rules []TargetRule, off bool) (TargetPolicy, int, error)
}

// TargetReader reads the policies.
type TargetReader interface {
	// TargetPolicy returns the newest version, also when it is off, or not
	// found.
	TargetPolicy(ctx context.Context) (TargetPolicy, error)
	TargetPolicies(ctx context.Context, page Page) (List[TargetPolicy], error)
	// PreviewTargetPolicy compares the dates of the open findings with those
	// that a policy would give them.
	PreviewTargetPolicy(ctx context.Context, p TargetPolicy) (TargetPreview, error)
}

// TargetWriter changes them.
type TargetWriter interface {
	// InsertTargetPolicy stores a new version, sets its number, and gives the
	// open findings their dates. It returns the number of dates that changed.
	InsertTargetPolicy(ctx context.Context, p TargetPolicy) (TargetPolicy, int, error)
}
