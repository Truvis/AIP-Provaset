package core

import (
	"context"
	"strconv"
	"time"
)

// ActionTargetPolicy is a new target policy in the audit log.
const ActionTargetPolicy Action = "target_policy.set"

// TargetService implements Targets.
type TargetService struct {
	UnimplementedTargets
	store Store
	now   func() time.Time
}

// NewTargetService makes the service. now may be nil.
func NewTargetService(store Store, now func() time.Time) *TargetService {
	return &TargetService{store: store, now: clock(now)}
}

func (s *TargetService) Current(ctx context.Context, p Principal) (TargetPolicy, error) {
	if err := p.Require(RoleViewer); err != nil {
		return TargetPolicy{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (TargetPolicy, error) { return r.TargetPolicy(ctx) })
}

func (s *TargetService) History(ctx context.Context, p Principal, page Page) (List[TargetPolicy], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[TargetPolicy]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[TargetPolicy], error) { return r.TargetPolicies(ctx, page) })
}

func (s *TargetService) Preview(ctx context.Context, p Principal, rules []TargetRule, off bool) (TargetPreview, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return TargetPreview{}, err
	}
	policy := TargetPolicy{Off: off, Rules: rules, ValidFrom: s.now()}
	if err := policy.Check(); err != nil {
		return TargetPreview{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (TargetPreview, error) { return r.PreviewTargetPolicy(ctx, policy) })
}

func (s *TargetService) Set(ctx context.Context, p Principal, rules []TargetRule, off bool) (TargetPolicy, int, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return TargetPolicy{}, 0, err
	}
	now := s.now()
	policy := TargetPolicy{Off: off, Rules: rules, ValidFrom: now, SetBy: p.Actor()}
	if err := policy.Check(); err != nil {
		return TargetPolicy{}, 0, err
	}
	changed := 0
	err := s.store.Update(ctx, func(tx Tx) (err error) {
		if policy, changed, err = tx.InsertTargetPolicy(ctx, policy); err != nil {
			return err
		}
		e := p.Entry(now, ActionTargetPolicy, Object{Kind: "target_policy", ID: strconv.FormatInt(policy.Version, 10)})
		e.Details = map[string]string{"off": strconv.FormatBool(off), "rules": strconv.Itoa(len(rules)), "dates_changed": strconv.Itoa(changed)}
		return tx.AddAudit(ctx, e)
	})
	return policy, changed, err
}
