package demo

import (
	"context"

	"provaset/internal/console/core"
	"provaset/internal/policy"
)

func (s scans) TestRules(ctx context.Context, p core.Principal) (core.TestRules, error) {
	w, done := s.open(ctx)
	defer done()
	return w.testRules, p.Require(core.RoleViewer)
}

func (s scans) SetTestRules(ctx context.Context, p core.Principal, rules []policy.Rule) (core.TestRules, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.TestRules{}, err
	}
	if err := core.CheckTestRules(rules); err != nil {
		return core.TestRules{}, err
	}
	now := w.now()
	if err := core.MayChangeTestRules(p, now, w.testRules.Policies, rules); err != nil {
		return core.TestRules{}, err
	}
	w.record(p, core.ActionTestRules, "", "", "", core.TestRulesDetails(w.testRules.Policies, rules))
	w.testRules = core.TestRules{Policies: append([]policy.Rule{}, rules...), UpdatedAt: now, UpdatedBy: p.Actor()}
	return w.testRules, nil
}
