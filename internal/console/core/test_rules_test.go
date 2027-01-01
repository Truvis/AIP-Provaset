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

// TestTagsThatSwitchTestsOn: whoever may write a tag cannot switch unusual input on with it, nor
// take the tag away that keeps it off.
func TestTagsThatSwitchTestsOn(t *testing.T) {
	b := newBench(t)
	scans, machines := core.NewScanService(b.store, b.engine, b.now), core.NewMachineService(core.MachineOptions{Store: b.store, Engine: b.engine, Now: b.now})
	fresh := admin
	fresh.ProofAt = b.now()
	_, err := scans.SetTestRules(bg, fresh, []policy.Rule{rule("tag:lab", policy.TestsTouch, true, time.Time{}), rule("tag:spared", policy.TestsTouch, false, time.Time{}), rule("tag:old", policy.TestsAsk, false, time.Time{})})
	no(t, err)
	tags := func(s ...string) *[]string { return &s }
	web := b.machine("web-01", "web")
	for _, c := range []struct {
		name string
		p    core.Principal
		to   *[]string
		code core.Code
	}{
		{"an operator sets the tag", operator, tags("web", "LAB"), core.CodeForbidden},
		{"an admin without the password", admin, tags("web", "lab"), core.CodeProofRequired},
		{"an admin with the password", fresh, tags("web", "lab"), ""},
		{"an operator sets another one", operator, tags("web", "lab", "old"), ""},
		{"an operator takes it away", operator, tags("web"), ""},
		{"an operator keeps the tests away", operator, tags("web", "spared"), ""},
		{"an operator lets them in again", operator, tags("web"), core.CodeForbidden},
	} {
		_, err := machines.Update(bg, c.p, web.ID, core.MachineChange{Tags: c.to})
		if code := codeOf(err); code != c.code {
			t.Errorf("%s: %v, want %q", c.name, err, c.code)
		}
	}
	if _, err := machines.ChangeMany(bg, operator, core.MachineSelection{IDs: []string{web.ID}}, core.MachineBulkChange{AddTags: []string{"lab"}}); codeOf(err) != core.CodeForbidden {
		t.Errorf("many at once: %v", err)
	}
	if _, err := machines.Create(bg, operator, core.NewMachine{Name: "web-02", Kind: core.AccessWeb, URL: "http://10.1.2.3", Tags: []string{"lab"}}); codeOf(err) != core.CodeForbidden {
		t.Errorf("a new machine: %v", err)
	}
}

func codeOf(err error) core.Code {
	if err == nil {
		return ""
	}
	return core.AsError(err).Code
}
