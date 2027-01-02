package core

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/policy"
)

// Where real tests run, and where not (docs/REAL_TESTS.md section 4). It is the first part of
// the rules of docs/SCAN_CONTROL.md section 4, and holds their two functions tests.ask and
// tests.touch. A scan reads the rules when it begins with a machine.

// TestRules are the rules as they are stored.
type TestRules struct {
	// Policies are the rules. A machine is named by its target, for example
	// "device:ssh://scan@10.1.2.3:22", and a tag by "tag:web".
	Policies  []policy.Rule `json:"policies"`
	UpdatedAt time.Time     `json:"updated_at,omitzero"`
	UpdatedBy Actor         `json:"updated_by,omitzero"`
}

const (
	// ActionTestRules is the change of the rules in the audit log.
	ActionTestRules Action = "scan.test_rules"
	// testRulesSetting is the key of the rules in the settings. No key means the built-in
	// values: tests that ask run, and those that touch do not.
	testRulesSetting = "scan.test_rules"
	// maxTestRules keeps the list one that a person can read.
	maxTestRules = 500
)

// StoredTestRules reads the rules for a scan. Rules that cannot be read switch every real
// test off: nobody knows which machine somebody wanted to spare.
func StoredTestRules(ctx context.Context, r SettingReader) (*policy.Rules, error) {
	rules, err := storedTestRules(ctx, r)
	if err != nil {
		return nil, err
	}
	out := &policy.Rules{Version: policy.Format, Policies: rules.Policies}
	if out.Check(true) != nil {
		return &policy.Rules{Version: policy.Format, Policies: []policy.Rule{{At: policy.Organisation, Set: map[policy.Function]bool{policy.TestsAsk: false, policy.TestsTouch: false}, Reason: "the stored rules cannot be read"}}}, nil
	}
	return out, nil
}

func storedTestRules(ctx context.Context, r SettingReader) (TestRules, error) {
	out := TestRules{Policies: []policy.Rule{}}
	x, err := r.Setting(ctx, testRulesSetting)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if json.Unmarshal(x.Value, &out.Policies) != nil || out.Policies == nil {
		out.Policies = []policy.Rule{{}} // no good rule, so Check refuses it
	}
	out.UpdatedAt, out.UpdatedBy = x.UpdatedAt, x.UpdatedBy
	return out, nil
}

// TestRules implements Scans.
func (s *ScanService) TestRules(ctx context.Context, p Principal) (TestRules, error) {
	if err := p.Require(RoleViewer); err != nil {
		return TestRules{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (TestRules, error) { return storedTestRules(ctx, r) })
}

// SetTestRules implements Scans.
func (s *ScanService) SetTestRules(ctx context.Context, p Principal, rules []policy.Rule) (TestRules, error) {
	if err := p.Require(RoleOperator); err != nil {
		return TestRules{}, err
	}
	if rules == nil {
		rules = []policy.Rule{}
	}
	if err := CheckTestRules(rules); err != nil {
		return TestRules{}, err
	}
	var out TestRules
	err := s.store.Update(ctx, func(tx Tx) error {
		old, err := storedTestRules(ctx, tx)
		if err != nil {
			return err
		}
		now := s.now()
		if err := MayChangeTestRules(p, now, old.Policies, rules); err != nil {
			return err
		}
		value, err := json.Marshal(rules)
		if err != nil {
			return err
		}
		out = TestRules{Policies: rules, UpdatedAt: now, UpdatedBy: p.Actor()}
		if err := tx.SetSetting(ctx, Setting{Key: testRulesSetting, Value: value, UpdatedAt: now, UpdatedBy: p.Actor()}); err != nil {
			return err
		}
		e := p.Entry(now, ActionTestRules, Object{})
		e.Details = TestRulesDetails(old.Policies, rules)
		return tx.AddAudit(ctx, e)
	})
	return out, err
}

// CheckTestRules says what is wrong with a list of rules.
func CheckTestRules(rules []policy.Rule) error {
	if len(rules) > maxTestRules {
		return Invalidf("policies", "At most %d rules.", maxTestRules)
	}
	for _, r := range rules {
		if strings.HasPrefix(r.At, policy.Kind+":") {
			return Invalidf("policies", "The console does not know the kind of a device yet. Use a tag.")
		}
	}
	if err := (&policy.Rules{Version: policy.Format, Policies: rules}).Check(true); err != nil {
		return Invalidf("policies", "%s", Visible(err.Error(), 300)+".")
	}
	return nil
}

// MayChangeTestRules follows from the risk of each change (docs/SCAN_CONTROL.md section 4.6):
// an operator may make things safer for a time and go back to the usual. Less checked for
// good is for an admin, and unusual input for a program is for an admin who has just given the
// password again. That last one no API token can do.
func MayChangeTestRules(p Principal, now time.Time, before, after []policy.Rule) error {
	admin, proof := false, false
	look := func(in, notIn []policy.Rule, added bool) {
		for _, r := range in {
			if slices.ContainsFunc(notIn, func(x policy.Rule) bool { return sameRule(r, x) }) {
				continue
			}
			if on, set := r.Set[policy.TestsAsk]; set && on != added && (r.Until.IsZero() || !added) {
				admin = true // less is checked for good
			}
			if on, set := r.Set[policy.TestsTouch]; set && on == added {
				admin, proof = true, true // unusual input at more places
			}
		}
	}
	look(after, before, true)
	look(before, after, false)
	if admin {
		if err := p.Require(RoleAdmin); err != nil {
			return err
		}
	}
	if proof {
		return p.RequireProof(now)
	}
	return nil
}

// mayChangeTags holds the tags of a machine to the same right as the rules that hang on them. A
// tag that switches unusual input on for a machine, and one that keeps it off, is set and taken
// away by an admin who has just given the password again. Else whoever may write a tag could
// switch the tests on without knowing it.
func mayChangeTags(ctx context.Context, r SettingReader, p Principal, now time.Time, before, after []string) error {
	rules, err := storedTestRules(ctx, r)
	if err != nil {
		return err
	}
	has := func(tags []string, name string) bool {
		return slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(t, name) })
	}
	for _, x := range rules.Policies {
		name, isTag := strings.CutPrefix(x.At, policy.Tag+":")
		on, set := x.Set[policy.TestsTouch]
		if !isTag || !set || !x.Until.IsZero() && !now.Before(x.Until) || has(before, name) == has(after, name) || has(after, name) != on {
			continue
		}
		what := "The tag " + Visible(name, 100) + " switches tests with unusual input on for its machines. "
		if !on {
			what = "The tag " + Visible(name, 100) + " keeps tests with unusual input away from its machines. "
		}
		if err := p.Require(RoleAdmin); err != nil {
			return &Error{Code: CodeForbidden, Field: "tags", Message: what + "Only an admin can change it."}
		}
		return p.RequireProof(now)
	}
	return nil
}

func sameRule(a, b policy.Rule) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// TestRulesDetails is what the audit log keeps of a change.
func TestRulesDetails(before, after []policy.Rule) map[string]string {
	text := func(rules []policy.Rule) string {
		var out []string
		for _, r := range rules {
			for _, f := range policy.Functions() {
				if on, set := r.Set[f.Function]; set {
					out = append(out, r.At+" "+string(f.Function)+" "+map[bool]string{true: "on", false: "off"}[on])
				}
			}
		}
		return Visible(strings.Join(out, ", "), 1000)
	}
	return map[string]string{"before": text(before), "after": text(after), "rules": strconv.Itoa(len(after))}
}
