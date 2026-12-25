package eval

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// notExposed returns a detection and facts that evaluate to
// affected_not_exposed by a false precondition.
func notExposed(mods ...func(*model.Detection)) (*model.Detection, *model.Facts) {
	det := newDetection(append([]func(*model.Detection){func(d *model.Detection) {
		d.Exposure = condition(exposureExpr)
		d.Validation = model.Validation{Tier: model.TierT1, MayLower: true, Fixtures: []string{"lab/demo-off"}, ApprovedBy: []string{"reviewer-a"}}
	}}, mods...)...)
	facts := newFacts(func(f *model.Facts) {
		f.Unit = map[string]model.UnitFact{testUnit: {Enabled: model.Bool(false), Active: model.Bool(false)}}
	})
	return det, facts
}

// SPEC section 5: affected_not_exposed is lowered one level only when the
// detection is T1 with may_lower, the scan is not strict and the content is
// not older than its expiry. Otherwise the report says why not.
func TestLoweringRules(t *testing.T) {
	cases := []struct {
		name     string
		mod      func(*model.Detection)
		opts     Options
		priority model.Level
		lowered  bool
		reasons  []string // substrings of the note when not lowered
	}{
		{name: "T1, may_lower, approved, not strict, not expired", priority: model.LevelMedium, lowered: true},
		{
			name: "T3", mod: func(d *model.Detection) { d.Validation = model.Validation{Tier: model.TierT3} },
			priority: model.LevelHigh, reasons: []string{"tier T3 content may not lower priority"},
		},
		{
			name: "T2", mod: func(d *model.Detection) { d.Validation = model.Validation{Tier: model.TierT2} },
			priority: model.LevelHigh, reasons: []string{"tier T2 content may not lower priority"},
		},
		{
			name: "draft", mod: func(d *model.Detection) { d.Validation = model.Validation{Tier: model.TierDraft} },
			priority: model.LevelHigh, reasons: []string{"tier draft content may not lower priority"},
		},
		{
			name: "T3 that claims may_lower", mod: func(d *model.Detection) { d.Validation.Tier = model.TierT3 },
			priority: model.LevelHigh, reasons: []string{"tier T3 content may not lower priority"},
		},
		{
			name: "T1 without may_lower", mod: func(d *model.Detection) { d.Validation.MayLower = false },
			priority: model.LevelHigh, reasons: []string{"does not set may_lower"},
		},
		{
			name: "T1 with may_lower and no approver", mod: func(d *model.Detection) { d.Validation.ApprovedBy = nil },
			priority: model.LevelHigh, reasons: []string{"may_lower has no approver"},
		},
		{name: "strict mode", opts: Options{Strict: true}, priority: model.LevelHigh, reasons: []string{"strict mode"}},
		{name: "expired content", opts: Options{ContentExpired: true}, priority: model.LevelHigh, reasons: []string{"past its expiry"}},
		{
			name: "strict and expired", opts: Options{Strict: true, ContentExpired: true},
			priority: model.LevelHigh, reasons: []string{"strict mode", "past its expiry"},
		},
		{
			name: "T3, strict and expired", mod: func(d *model.Detection) { d.Validation = model.Validation{Tier: model.TierT3} },
			opts:     Options{Strict: true, ContentExpired: true},
			priority: model.LevelHigh, reasons: []string{"tier T3", "strict mode", "past its expiry"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mods []func(*model.Detection)
			if c.mod != nil {
				mods = append(mods, c.mod)
			}
			det, facts := notExposed(mods...)
			got := mustEvaluate(t, det, facts, c.opts)
			if got.Verdict != model.VerdictAffectedNotExposed {
				t.Fatalf("verdict %s", got.Verdict)
			}
			if got.Priority != c.priority {
				t.Errorf("priority %s, want %s (note %q)", got.Priority, c.priority, got.Lowering)
			}
			if got.Severity.Label != model.LevelHigh {
				t.Errorf("severity changed to %s: lowering touches the priority only", got.Severity.Label)
			}
			if c.lowered {
				if !strings.HasPrefix(got.Lowering, "lowered from high to medium") || !strings.Contains(got.Lowering, "reviewer-a") {
					t.Errorf("lowering note %q", got.Lowering)
				}
				return
			}
			if !strings.HasPrefix(got.Lowering, "not lowered: ") {
				t.Errorf("lowering note %q does not start with \"not lowered: \"", got.Lowering)
			}
			for _, r := range c.reasons {
				if !strings.Contains(got.Lowering, r) {
					t.Errorf("lowering note %q does not mention %q", got.Lowering, r)
				}
			}
		})
	}
}

// Lowering moves one level and stops at info. An unrated severity is not
// lowered.
func TestLoweringOneLevel(t *testing.T) {
	for label, want := range map[model.Level]model.Level{
		model.LevelCritical: model.LevelHigh,
		model.LevelHigh:     model.LevelMedium,
		model.LevelMedium:   model.LevelLow,
		model.LevelLow:      model.LevelInfo,
		model.LevelInfo:     model.LevelInfo,
		model.LevelUnknown:  model.LevelUnknown,
	} {
		det, facts := notExposed(func(d *model.Detection) { d.Severity.Label = label })
		got := mustEvaluate(t, det, facts, Options{})
		if got.Priority != want {
			t.Errorf("severity %s: priority %s, want %s", label, got.Priority, want)
		}
		if want == label && !strings.HasPrefix(got.Lowering, "not lowered: ") {
			t.Errorf("severity %s: note %q, want a reason for not lowering", label, got.Lowering)
		}
		if want != label && !strings.HasPrefix(got.Lowering, "lowered from "+string(label)+" to "+string(want)) {
			t.Errorf("severity %s: note %q", label, got.Lowering)
		}
	}
}

// Only affected_not_exposed is ever lowered. Every other verdict keeps the
// vendor severity as its priority and has no lowering note, also for T1
// content with may_lower.
func TestOnlyNotExposedIsLowered(t *testing.T) {
	t1 := func(d *model.Detection) {
		d.Validation = model.Validation{Tier: model.TierT1, MayLower: true, Fixtures: []string{"lab/demo"}, ApprovedBy: []string{"reviewer-a"}}
	}
	for _, app := range allApps {
		for _, exp := range allExps {
			for _, mit := range allMits {
				det, facts := cellInputs(cell{app, exp, mit})
				t1(det)
				got := mustEvaluate(t, det, facts, Options{})
				if got.Verdict == model.VerdictAffectedNotExposed {
					if got.Priority != model.LevelMedium || !strings.HasPrefix(got.Lowering, "lowered from high to medium") {
						t.Errorf("%s/%s/%s: priority %s, note %q", app, exp, mit, got.Priority, got.Lowering)
					}
					continue
				}
				if got.Priority != model.LevelHigh || got.Lowering != "" {
					t.Errorf("%s/%s/%s: verdict %s has priority %s and note %q", app, exp, mit, got.Verdict, got.Priority, got.Lowering)
				}
			}
		}
	}
}

// A mitigation that applies lowers under the same rule as a false
// precondition.
func TestLoweringByMitigation(t *testing.T) {
	det, facts := cellInputs(cell{appAffected, expTrue, mitTrue})
	det.Validation = model.Validation{Tier: model.TierT1, MayLower: true, Fixtures: []string{"lab/demo"}, ApprovedBy: []string{"reviewer-a", "reviewer-b"}}
	got := mustEvaluate(t, det, facts, Options{})
	if got.Basis != model.BasisMitigationApplied || got.Priority != model.LevelMedium {
		t.Errorf("basis %s, priority %s", got.Basis, got.Priority)
	}
	if !strings.Contains(got.Lowering, "reviewer-a, reviewer-b") {
		t.Errorf("note %q does not name the approvers", got.Lowering)
	}
	got = mustEvaluate(t, det, facts, Options{Strict: true})
	if got.Priority != model.LevelHigh || !strings.Contains(got.Lowering, "strict mode") {
		t.Errorf("strict: priority %s, note %q", got.Priority, got.Lowering)
	}
}

// An invalid severity label does not leak into the priority.
func TestInvalidSeverityLabel(t *testing.T) {
	det := newDetection(func(d *model.Detection) { d.Severity.Label = "urgent" })
	got := mustEvaluate(t, det, newFacts(), Options{})
	if got.Priority != model.LevelUnknown {
		t.Errorf("priority %q, want unknown", got.Priority)
	}
}

func TestNotesAndLoweringFitTheReportSchema(t *testing.T) {
	long := strings.Repeat("reviewer-with-a-long-name ", 40)
	det, facts := notExposed(func(d *model.Detection) { d.Validation.ApprovedBy = []string{long} })
	got := mustEvaluate(t, det, facts, Options{})
	if len(got.Lowering) > 500 {
		t.Errorf("lowering note has %d bytes, the report schema allows 500", len(got.Lowering))
	}
	if s := truncate("héllo wörld", 6); len(s) > 6 || !strings.HasSuffix(s, "...") {
		t.Errorf("truncate cut to %q", s)
	}
}
