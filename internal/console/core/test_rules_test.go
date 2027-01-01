package core_test

import (
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/policy"
)

func rule(at string, f policy.Function, on bool, until time.Time) policy.Rule {
	return policy.Rule{At: at, Set: map[policy.Function]bool{f: on}, Reason: "a reason", Until: until}
}

// TestTestRules: who may change what follows from the risk, every change is in the audit log,
// and a scan reads what was stored.
func TestTestRules(t *testing.T) {
	b := newBench(t)
	scans := core.NewScanService(b.store, b.engine, b.now)
	later := b.now().Add(24 * time.Hour)
	fresh := admin
	fresh.ProofAt = b.now()
	none := []policy.Rule{}
	offForNow := []policy.Rule{rule("tag:web", policy.TestsAsk, false, later)}
	off := []policy.Rule{rule("tag:web", policy.TestsAsk, false, time.Time{})}
	touch := []policy.Rule{rule("device:ssh://scan@a:22", policy.TestsTouch, true, later)}
	token := fresh
	token.Kind = core.KindToken
	for _, c := range []struct {
		name string
		p    core.Principal
		to   []policy.Rule
		code core.Code // "" when it is taken
	}{
		{"a viewer", viewer, offForNow, core.CodeForbidden},
		{"an operator, off for a time", operator, offForNow, ""},
		{"an operator, back to the usual", operator, none, ""},
		{"an operator, off for good", operator, off, core.CodeForbidden},
		{"an admin, off for good", admin, off, ""},
		{"an operator takes that back", operator, none, ""},
		{"an operator, touching", operator, touch, core.CodeForbidden},
		{"an admin, touching, without the password", admin, touch, core.CodeProofRequired},
		{"a token of an admin, touching", token, touch, core.CodeProofRequired},
		{"an admin, touching, with the password", fresh, touch, ""},
		{"an operator, no more touching", operator, none, ""},
		{"touching everywhere", fresh, []policy.Rule{rule("organisation", policy.TestsTouch, true, later)}, core.CodeInvalid},
		{"a kind that nobody knows", fresh, []policy.Rule{rule("kind:printer", policy.TestsAsk, false, later)}, core.CodeInvalid},
		{"a function that is not there", fresh, []policy.Rule{rule("tag:web", "tests.exploit", true, later)}, core.CodeInvalid},
	} {
		got, err := scans.SetTestRules(bg, c.p, c.to)
		if c.code != "" {
			if code := core.AsError(err).Code; err == nil || code != c.code {
				t.Errorf("%s: %v, want %s", c.name, err, c.code)
			}
			continue
		}
		if err != nil || len(got.Policies) != len(c.to) {
			t.Errorf("%s: %+v %v", c.name, got, err)
			continue
		}
		if e := b.audited(c.p, core.ActionTestRules); e.Details["before"] == e.Details["after"] {
			t.Errorf("%s: the audit log says %v", c.name, e.Details)
		}
		if got, err = scans.TestRules(bg, viewer); err != nil || len(got.Policies) != len(c.to) || got.UpdatedBy.Name != c.p.Name {
			t.Errorf("%s: read again: %+v %v", c.name, got, err)
		}
	}

	_, err := scans.SetTestRules(bg, operator, offForNow)
	no(t, err)
	stored := func() *policy.Rules {
		return ask(b, func(r core.Reader) (*policy.Rules, error) { return core.StoredTestRules(bg, r) })
	}
	web := policy.Subject{Tags: []string{"web"}}
	if stored().Decide(policy.TestsAsk, web, b.now()).On || !stored().Decide(policy.TestsAsk, policy.Subject{}, b.now()).On {
		t.Error("the stored rule does not hold")
	}
	// Rules that nobody can read spare every machine.
	for _, broken := range []string{`{"x":1}`, `[{"at":"internet:all","set":{"tests.ask":true}}]`, `null`} {
		b.update(func(tx core.Tx) error {
			return tx.SetSetting(bg, core.Setting{Key: "scan.test_rules", Value: []byte(broken), UpdatedAt: b.now()})
		})
		if stored().Decide(policy.TestsAsk, policy.Subject{}, b.now()).On {
			t.Errorf("%s: tests run although nobody can read the rules", broken)
		}
	}
}
