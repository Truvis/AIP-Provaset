package eval

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// The columns of the verdict table in SPEC section 5.
type (
	appState string
	expState string
	mitState string
)

const (
	appNotApplicable  appState = "not_applicable"
	appNotAffected    appState = "not_affected"
	appVersionUnknown appState = "version_unknown"
	appAffected       appState = "affected"

	expNone    expState = "none"
	expTrue    expState = "true"
	expFalse   expState = "false"
	expUnknown expState = "unknown"

	mitNone    mitState = "none"
	mitTrue    mitState = "true"
	mitFalse   mitState = "false"
	mitUnknown mitState = "unknown"
)

type cell struct {
	app appState
	exp expState
	mit mitState
}

type expected struct {
	verdict model.Verdict
	basis   model.Basis
}

// truthTable is the SPEC table written out cell by cell: 4 applicabilities
// x 4 exposure states x 4 mitigation states. It is deliberately a literal
// and not computed, so that it checks verdictFor instead of repeating it.
//
//	| not_affected    | any                    | any                   | not_affected              | version
//	| version_unknown | any                    | any                   | version_unknown           | no row for this platform
//	| affected        | none defined           | no                    | exposed                   | unconditional
//	| affected        | true                   | no (false or unknown) | exposed                   | condition met
//	| affected        | false                  | any                   | affected_not_exposed      | precondition false
//	| affected        | true, unknown or none  | yes                   | affected_not_exposed      | mitigation applied
//	| affected        | unknown                | no (false or unknown) | affected_exposure_unknown | lists missing facts
//
// "No finding" for a package that is not installed is the verdict
// not_applicable with basis not_installed.
var truthTable = map[cell]expected{
	{appNotApplicable, expNone, mitNone}:       {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expNone, mitTrue}:       {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expNone, mitFalse}:      {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expNone, mitUnknown}:    {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expTrue, mitNone}:       {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expTrue, mitTrue}:       {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expTrue, mitFalse}:      {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expTrue, mitUnknown}:    {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expFalse, mitNone}:      {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expFalse, mitTrue}:      {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expFalse, mitFalse}:     {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expFalse, mitUnknown}:   {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expUnknown, mitNone}:    {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expUnknown, mitTrue}:    {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expUnknown, mitFalse}:   {model.VerdictNotApplicable, model.BasisNotInstalled},
	{appNotApplicable, expUnknown, mitUnknown}: {model.VerdictNotApplicable, model.BasisNotInstalled},

	{appNotAffected, expNone, mitNone}:       {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expNone, mitTrue}:       {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expNone, mitFalse}:      {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expNone, mitUnknown}:    {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expTrue, mitNone}:       {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expTrue, mitTrue}:       {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expTrue, mitFalse}:      {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expTrue, mitUnknown}:    {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expFalse, mitNone}:      {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expFalse, mitTrue}:      {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expFalse, mitFalse}:     {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expFalse, mitUnknown}:   {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expUnknown, mitNone}:    {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expUnknown, mitTrue}:    {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expUnknown, mitFalse}:   {model.VerdictNotAffected, model.BasisVersion},
	{appNotAffected, expUnknown, mitUnknown}: {model.VerdictNotAffected, model.BasisVersion},

	{appVersionUnknown, expNone, mitNone}:       {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expNone, mitTrue}:       {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expNone, mitFalse}:      {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expNone, mitUnknown}:    {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expTrue, mitNone}:       {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expTrue, mitTrue}:       {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expTrue, mitFalse}:      {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expTrue, mitUnknown}:    {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expFalse, mitNone}:      {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expFalse, mitTrue}:      {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expFalse, mitFalse}:     {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expFalse, mitUnknown}:   {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expUnknown, mitNone}:    {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expUnknown, mitTrue}:    {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expUnknown, mitFalse}:   {model.VerdictVersionUnknown, model.BasisNoRow},
	{appVersionUnknown, expUnknown, mitUnknown}: {model.VerdictVersionUnknown, model.BasisNoRow},

	{appAffected, expNone, mitNone}:    {model.VerdictExposed, model.BasisUnconditional},
	{appAffected, expNone, mitTrue}:    {model.VerdictAffectedNotExposed, model.BasisMitigationApplied},
	{appAffected, expNone, mitFalse}:   {model.VerdictExposed, model.BasisUnconditional},
	{appAffected, expNone, mitUnknown}: {model.VerdictExposed, model.BasisUnconditional},

	{appAffected, expTrue, mitNone}:    {model.VerdictExposed, model.BasisConditionMet},
	{appAffected, expTrue, mitTrue}:    {model.VerdictAffectedNotExposed, model.BasisMitigationApplied},
	{appAffected, expTrue, mitFalse}:   {model.VerdictExposed, model.BasisConditionMet},
	{appAffected, expTrue, mitUnknown}: {model.VerdictExposed, model.BasisConditionMet},

	{appAffected, expFalse, mitNone}:    {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse},
	{appAffected, expFalse, mitTrue}:    {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse},
	{appAffected, expFalse, mitFalse}:   {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse},
	{appAffected, expFalse, mitUnknown}: {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse},

	{appAffected, expUnknown, mitNone}:    {model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown},
	{appAffected, expUnknown, mitTrue}:    {model.VerdictAffectedNotExposed, model.BasisMitigationApplied},
	{appAffected, expUnknown, mitFalse}:   {model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown},
	{appAffected, expUnknown, mitUnknown}: {model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown},
}

var (
	allApps = []appState{appNotApplicable, appNotAffected, appVersionUnknown, appAffected}
	allExps = []expState{expNone, expTrue, expFalse, expUnknown}
	allMits = []mitState{mitNone, mitTrue, mitFalse, mitUnknown}
)

const (
	exposureExpr   = `unit["demo.service"].enabled`
	mitigationExpr = `sysctl["kernel.demo_hardening"] == "1"`
	exposurePath   = "unit.demo.service.enabled"
	mitigationPath = "sysctl.kernel.demo_hardening"
)

// cellInputs builds a detection and a target that put Evaluate in one cell
// of the table.
func cellInputs(c cell) (*model.Detection, *model.Facts) {
	det := newDetection(func(d *model.Detection) {
		if c.exp != expNone {
			d.Exposure = condition(exposureExpr)
			d.Requires = append(d.Requires, model.FactRequest{Fact: model.FactUnit, Name: testUnit})
		}
		if c.mit != mitNone {
			d.Mitigations = []model.Mitigation{mitigation("m1", mitigationExpr)}
			d.Requires = append(d.Requires, model.FactRequest{Fact: model.FactSysctl, Key: testSysctl})
		}
	})
	facts := newFacts(func(f *model.Facts) {
		switch c.app {
		case appNotApplicable:
			f.Pkg = map[string]model.PkgFact{}
		case appNotAffected:
			f.Pkg["demo"] = model.PkgFact{Version: "2.0-1", Source: "demo", Manager: model.ManagerDpkg}
		case appVersionUnknown:
			f.OS = &model.OSFact{ID: "ubuntu", VersionID: "24.04", Family: "debian"}
		}
		switch c.exp {
		case expTrue:
			f.Unit = map[string]model.UnitFact{testUnit: {Enabled: model.Bool(true), Active: model.Bool(true)}}
		case expFalse:
			f.Unit = map[string]model.UnitFact{testUnit: {Enabled: model.Bool(false), Active: model.Bool(false)}}
		case expUnknown:
			f.AddUnknown(exposurePath, "unit files could not be read")
		}
		switch c.mit {
		case mitTrue:
			f.Sysctl = map[string]string{testSysctl: "1"}
		case mitFalse:
			f.Sysctl = map[string]string{testSysctl: "0"}
		case mitUnknown:
			f.AddUnknown(mitigationPath, "offline rootfs: no runtime state")
		}
	})
	return det, facts
}

// TestVerdictTruthTable drives Evaluate through every cell of the SPEC
// table with a real detection and real facts, and asserts the verdict, the
// basis and what the finding says about missing facts and mitigations.
func TestVerdictTruthTable(t *testing.T) {
	if len(truthTable) != len(allApps)*len(allExps)*len(allMits) {
		t.Fatalf("the table has %d cells, want %d", len(truthTable), len(allApps)*len(allExps)*len(allMits))
	}
	for _, app := range allApps {
		for _, exp := range allExps {
			for _, mit := range allMits {
				c := cell{app, exp, mit}
				want, ok := truthTable[c]
				if !ok {
					t.Fatalf("no expectation for %+v", c)
				}
				t.Run(fmt.Sprintf("%s/exposure_%s/mitigation_%s", app, exp, mit), func(t *testing.T) {
					det, facts := cellInputs(c)
					got := mustEvaluate(t, det, facts, Options{})
					if got.Verdict != want.verdict || got.Basis != want.basis {
						t.Fatalf("verdict %s, basis %s, want %s, %s (notes %v)", got.Verdict, got.Basis, want.verdict, want.basis, got.Notes)
					}
					if got.Confidence != model.ConfidenceLocal {
						t.Errorf("confidence %q, want local", got.Confidence)
					}
					if got.ID != det.ID || got.Title != det.Title || got.Tier != det.Validation.Tier {
						t.Errorf("finding does not carry the detection's id, title and tier: %+v", got)
					}
					if got.Priority != model.LevelHigh {
						t.Errorf("priority %s, want the severity (high): T3 content never lowers", got.Priority)
					}

					// Missing facts: only an open verdict lists them, and
					// only the exposure condition's paths.
					wantMissing := []string{}
					if want.verdict == model.VerdictAffectedExposureUnknown {
						wantMissing = []string{exposurePath}
					}
					if got.MissingFacts == nil || !sameSet(got.MissingFacts, wantMissing) {
						t.Errorf("missing_facts %v, want %v", got.MissingFacts, wantMissing)
					}

					affected := app == appAffected
					// A true mitigation is named, whatever decided the verdict.
					if wantApplied := affected && mit == mitTrue; wantApplied != (len(got.MitigationsApplied) == 1 && got.MitigationsApplied[0] == "m1") {
						t.Errorf("mitigations_applied %v, want m1 listed: %v", got.MitigationsApplied, wantApplied)
					}
					// "note unknown mitigations"
					if wantNote := affected && mit == mitUnknown; wantNote != hasNote(got, "mitigation m1 could not be evaluated: unknown facts: "+mitigationPath) {
						t.Errorf("notes %v, want a note about the unknown mitigation: %v", got.Notes, wantNote)
					}
					if missing, undecided := got.MitigationUndecided("m1"); undecided != (affected && mit == mitUnknown) || undecided && !slices.Equal(missing, []string{mitigationPath}) {
						t.Errorf("a page reads from the notes %v that the mitigation is unknown: %v, %v", got.Notes, undecided, missing)
					}
					// The lowering note exists exactly for affected_not_exposed.
					if (got.Verdict == model.VerdictAffectedNotExposed) != (got.Lowering != "") {
						t.Errorf("lowering note %q on verdict %s", got.Lowering, got.Verdict)
					}
					// The row that decided is reported for affected and not_affected.
					if wantRow := app == appAffected || app == appNotAffected; wantRow != (got.MatchedRow != nil) {
						t.Errorf("matched_row present: %v, want %v", got.MatchedRow != nil, wantRow)
					}
					if app == appNotApplicable && (got.Package != "" || len(got.Evidence) != 0) {
						t.Errorf("not_applicable carries package %q and evidence %v", got.Package, got.Evidence)
					}
					if got.Evidence == nil || got.References == nil {
						t.Error("the finding is not normalised: nil evidence or references")
					}
					// Unknown is never reported as fixed or as not exposed.
					if affected && exp == expUnknown && mit != mitTrue && got.Verdict != model.VerdictAffectedExposureUnknown {
						t.Errorf("an unknown exposure was reported as %s", got.Verdict)
					}
				})
			}
		}
	}
}

// TestVerdictFunction checks the pure table function against the same
// literal table.
func TestVerdictFunction(t *testing.T) {
	apps := map[appState]model.Applicability{
		appNotApplicable: model.ApplicabilityNotApplicable, appNotAffected: model.ApplicabilityNotAffected,
		appVersionUnknown: model.ApplicabilityVersionUnknown, appAffected: model.ApplicabilityAffected,
	}
	exps := map[expState]exposureState{
		expNone: exposureNone, expTrue: exposureTrue, expFalse: exposureFalse, expUnknown: exposureUnknown,
	}
	for c, want := range truthTable {
		verdict, basis := verdictFor(apps[c.app], exps[c.exp], c.mit == mitTrue)
		if verdict != want.verdict || basis != want.basis {
			t.Errorf("%+v: got %s, %s, want %s, %s", c, verdict, basis, want.verdict, want.basis)
		}
		if !verdict.Valid() {
			t.Errorf("%+v: %q is not a verdict", c, verdict)
		}
	}
}

// "Any mitigation true" with more than one mitigation.
func TestSeveralMitigations(t *testing.T) {
	cases := []struct {
		name    string
		values  [2]string // sysctl values for m1 and m2: "1" true, "0" false, "" unknown
		verdict model.Verdict
		basis   model.Basis
		applied []string
		unknown []string // mitigation ids that must be noted as not evaluated
	}{
		{"false, false", [2]string{"0", "0"}, model.VerdictExposed, model.BasisConditionMet, nil, nil},
		{"false, true", [2]string{"0", "1"}, model.VerdictAffectedNotExposed, model.BasisMitigationApplied, []string{"m2"}, nil},
		{"true, true", [2]string{"1", "1"}, model.VerdictAffectedNotExposed, model.BasisMitigationApplied, []string{"m1", "m2"}, nil},
		{"unknown, true", [2]string{"", "1"}, model.VerdictAffectedNotExposed, model.BasisMitigationApplied, []string{"m2"}, []string{"m1"}},
		{"false, unknown", [2]string{"0", ""}, model.VerdictExposed, model.BasisConditionMet, nil, []string{"m2"}},
		{"unknown, unknown", [2]string{"", ""}, model.VerdictExposed, model.BasisConditionMet, nil, []string{"m1", "m2"}},
	}
	keys := [2]string{"kernel.demo_one", "kernel.demo_two"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			det := newDetection(func(d *model.Detection) {
				d.Exposure = condition(exposureExpr)
				d.Mitigations = []model.Mitigation{
					mitigation("m1", `sysctl["kernel.demo_one"] == "1"`),
					mitigation("m2", `sysctl["kernel.demo_two"] == "1"`),
				}
			})
			facts := newFacts(func(f *model.Facts) {
				f.Unit = map[string]model.UnitFact{testUnit: {Enabled: model.Bool(true)}}
				f.Sysctl = map[string]string{}
				for i, v := range c.values {
					if v == "" {
						f.AddUnknown(model.UnknownSysctl(keys[i]), "offline")
					} else {
						f.Sysctl[keys[i]] = v
					}
				}
			})
			got := mustEvaluate(t, det, facts, Options{})
			if got.Verdict != c.verdict || got.Basis != c.basis {
				t.Fatalf("verdict %s, basis %s, want %s, %s", got.Verdict, got.Basis, c.verdict, c.basis)
			}
			if !sameSet(got.MitigationsApplied, c.applied) {
				t.Errorf("mitigations_applied %v, want %v", got.MitigationsApplied, c.applied)
			}
			for _, id := range c.unknown {
				if !hasNote(got, "mitigation "+id+" could not be evaluated") {
					t.Errorf("no note about mitigation %s in %v", id, got.Notes)
				}
			}
			for _, id := range c.applied {
				if !hasNote(got, "mitigation "+id+" is true") {
					t.Errorf("no note that mitigation %s is true in %v", id, got.Notes)
				}
			}
			if len(got.MissingFacts) != 0 {
				t.Errorf("missing_facts %v: an unknown mitigation is noted, not listed", got.MissingFacts)
			}
		})
	}
}

// An exposure that is unknown because of a run-time error is still
// affected_exposure_unknown. missing_facts names the fact the failing part
// read and the notes say why.
func TestExposureRuntimeErrorIsUnknown(t *testing.T) {
	det := newDetection(func(d *model.Detection) {
		d.Exposure = condition(`"legacy" in kv["/etc/demo/demo.conf"]["protocols"]`)
	})
	facts := newFacts(func(f *model.Facts) {
		f.KV = map[string]map[string][]string{testConf: {}} // the file exists and does not set the key
	})
	got := mustEvaluate(t, det, facts, Options{})
	if got.Verdict != model.VerdictAffectedExposureUnknown || got.Basis != model.BasisExposureUnknown {
		t.Fatalf("verdict %s, basis %s, want affected_exposure_unknown", got.Verdict, got.Basis)
	}
	if want := []string{model.UnknownKV(testConf)}; !sameSet(got.MissingFacts, want) {
		t.Errorf("missing_facts %v, want %v: the fact the failing read depends on", got.MissingFacts, want)
	}
	if !hasNote(got, "exposure could not be evaluated: no such key: protocols (reading kv./etc/demo/demo.conf)") {
		t.Errorf("notes %v do not say why", got.Notes)
	}
	if v, ok := evidenceValue(got, "kv./etc/demo/demo.conf.protocols"); !ok || v != false {
		t.Errorf("evidence does not show that the key is absent: %v", got.Evidence)
	}
}

// missing_facts is never empty for affected_exposure_unknown. A condition
// that fails without reading any fact says nothing about the target, so it
// is an evaluation error and not a finding with nothing to act on.
func TestExposureErrorWithoutFactsIsAnError(t *testing.T) {
	det := newDetection(func(d *model.Detection) { d.Exposure = condition(`1 / 0 == 1`) })
	if got, err := Evaluate(det, newFacts(), Options{}); err == nil {
		t.Errorf("got verdict %s with missing_facts %v, want an error", got.Verdict, got.MissingFacts)
	} else if !strings.Contains(err.Error(), "reads no fact") {
		t.Errorf("error %v does not say what is wrong", err)
	}
	// On a target that is not affected the condition is not evaluated.
	facts := newFacts(func(f *model.Facts) { f.Pkg = map[string]model.PkgFact{} })
	if got := mustEvaluate(t, det, facts, Options{}); got.Verdict != model.VerdictNotApplicable {
		t.Errorf("verdict %s, want not_applicable", got.Verdict)
	}
}

func TestReviewedFollowsProvenance(t *testing.T) {
	for _, c := range []struct {
		names []string
		want  bool
	}{{nil, false}, {[]string{}, false}, {[]string{"  "}, false}, {[]string{"reviewer-a"}, true}} {
		det := newDetection(func(d *model.Detection) { d.Provenance.ReviewedBy = c.names })
		if got := mustEvaluate(t, det, newFacts(), Options{}); got.Reviewed != c.want {
			t.Errorf("reviewed_by %q: reviewed %v, want %v", c.names, got.Reviewed, c.want)
		}
	}
}

// The finding for an unknown exposure names exactly the facts the exposure
// depended on, not every unknown fact of the target.
func TestMissingFactsAreTheOnesDependedOn(t *testing.T) {
	det := newDetection(func(d *model.Detection) {
		d.Exposure = condition(`unit["demo.service"].enabled && "legacy" in kv["/etc/demo/demo.conf"]["protocols"] && listening("udp", 9631)`)
	})
	facts := newFacts(func(f *model.Facts) {
		f.KV = map[string]map[string][]string{testConf: {"protocols": {"legacy"}}}
		f.AddUnknown(model.UnknownUnitEnabled(testUnit), "offline")
		f.AddUnknown(model.UnknownUnitActive(testUnit), "offline")
		f.AddUnknown(model.UnknownListeners, "offline")
		f.AddUnknown(model.UnknownSSHD, "offline")
		f.AddUnknown(model.UnknownProc("demod"), "offline")
	})
	got := mustEvaluate(t, det, facts, Options{})
	if got.Verdict != model.VerdictAffectedExposureUnknown {
		t.Fatalf("verdict %s", got.Verdict)
	}
	want := []string{model.UnknownListeners, model.UnknownUnitEnabled(testUnit)}
	if !sameSet(got.MissingFacts, want) {
		t.Errorf("missing_facts %v, want %v", got.MissingFacts, want)
	}
	// With the listener known to be absent the condition is false, whatever
	// the unit state is.
	facts.Unknown = nil
	facts.AddUnknown(model.UnknownUnitEnabled(testUnit), "offline")
	facts.Listeners = []model.Listener{}
	got = mustEvaluate(t, det, facts, Options{})
	if got.Verdict != model.VerdictAffectedNotExposed || got.Basis != model.BasisPreconditionFalse {
		t.Errorf("verdict %s, basis %s, want affected_not_exposed by precondition_false", got.Verdict, got.Basis)
	}
}

func TestEvaluateRejectsNilInput(t *testing.T) {
	if f, err := Evaluate(nil, newFacts(), Options{}); err == nil || f != nil {
		t.Errorf("Evaluate(nil detection) = %v, %v", f, err)
	}
	if f, err := Evaluate(newDetection(), nil, Options{}); err == nil || f != nil {
		t.Errorf("Evaluate(nil facts) = %v, %v", f, err)
	}
}

// A detection whose expression does not compile fails on every target, also
// on one where the package is not installed.
func TestBrokenExpressionFailsEverywhere(t *testing.T) {
	det := newDetection(func(d *model.Detection) { d.Exposure = condition(`unit["demo.service"].enabld`) })
	for name, facts := range map[string]*model.Facts{
		"affected":      newFacts(),
		"not installed": newFacts(func(f *model.Facts) { f.Pkg = map[string]model.PkgFact{} }),
	} {
		if f, err := Evaluate(det, facts, Options{}); err == nil {
			t.Errorf("%s: got finding %+v, want an error", name, f)
		}
	}
	det = newDetection(func(d *model.Detection) { d.Mitigations = []model.Mitigation{mitigation("m1", `nosuch == 1`)} })
	if _, err := Evaluate(det, newFacts(), Options{}); err == nil {
		t.Error("a mitigation that does not compile did not fail the evaluation")
	}
}

// Evaluate does not change the detection or the facts it is given.
func TestEvaluateDoesNotMutateInputs(t *testing.T) {
	det, facts := cellInputs(cell{appAffected, expUnknown, mitUnknown})
	before := fmt.Sprintf("%+v|%+v|%+v", *det, *facts, facts.Unknown)
	for i := 0; i < 3; i++ {
		mustEvaluate(t, det, facts, Options{})
	}
	if after := fmt.Sprintf("%+v|%+v|%+v", *det, *facts, facts.Unknown); after != before {
		t.Errorf("inputs changed:\nbefore %s\nafter  %s", before, after)
	}
}
