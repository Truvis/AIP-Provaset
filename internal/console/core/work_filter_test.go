package core

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"provaset/internal/model"
)

// TestExceptionAndDetectionFilters is TestFilterRoundTrip for the filters of
// the other lists.
func TestExceptionAndDetectionFilters(t *testing.T) {
	yes, no := true, false
	x := ExceptionFilter{InForce: &no, Kind: ExceptionFalseAlarm, DetectionID: det, Scope: ScopeTag, Query: "own build & patch", Covers: &yes, EndsWithin: 14, EndedWithin: 60}
	d := DetectionFilter{Query: "expat", Severity: model.LevelUnknown, Tier: model.TierT1, KEV: &yes, Attacks: AttackCodePublic, Reviewed: &no, Automatic: &yes, Probe: &yes, Conditions: &no, Platform: "debian 12", Found: &yes, Origin: OriginFeed,
		Group: "security", Product: "openssl", Type: "version", Tag: "code-execution"}
	for _, v := range []any{x, d} {
		r := reflect.ValueOf(v)
		for i := range r.NumField() {
			// The end of an exception is for the sweep and stands in no address.
			if name := r.Type().Field(i).Name; r.Field(i).IsZero() && name != "ExpiresBefore" {
				t.Errorf("%s.%s is not covered by this test", r.Type().Name(), name)
			}
		}
	}
	back := func(q url.Values) url.Values { out, _ := url.ParseQuery(q.Encode()); return out }
	if got, err := ParseExceptionFilter(back(EncodeExceptionFilter(x))); err != nil || !reflect.DeepEqual(got, x) {
		t.Errorf("%v\ngot  %+v\nwant %+v", err, got, x)
	}
	if got, err := ParseDetectionFilter(back(EncodeDetectionFilter(d))); err != nil || !reflect.DeepEqual(got, d) {
		t.Errorf("%v\ngot  %+v\nwant %+v", err, got, d)
	}
	if len(EncodeExceptionFilter(ExceptionFilter{})) != 0 || len(EncodeDetectionFilter(DetectionFilter{})) != 0 {
		t.Error("an empty filter has a query")
	}
	for query, field := range map[string]string{"state=open": "state", "kind=risk": "kind", "scope=machine": "scope", "covers=1": "covers", "ends_within=0": "ends_within", "nonsense=1": "nonsense"} {
		q, _ := url.ParseQuery(query)
		if _, err := ParseExceptionFilter(q); err == nil || AsError(err).Field != field {
			t.Errorf("%s: %v", query, err)
		}
	}
	for query, field := range map[string]string{"severity=bad": "severity", "tier=draft": "tier", "origin=rows": "origin", "found=here": "found", "sort=x": "sort"} {
		q, _ := url.ParseQuery(query)
		if _, err := ParseDetectionFilter(q); err == nil || AsError(err).Field != field {
			t.Errorf("%s: %v", query, err)
		}
	}
}

// Each reason has words of its own, and "no vendor data" is said only of missing
// data.
func TestWordsOfUnknown(t *testing.T) {
	seen := map[UnknownWords]Fix{}
	for _, f := range []Fix{{Kind: FixUnknown, Package: "openssl"}, {Kind: FixUnknown, Distro: "debian", Release: "12", Package: "openssl"}, {Kind: FixUnknown, Package: "confluence", Release: "all"}, {Kind: FixBuild}, {Kind: FixRestart}, {Kind: FixStop}, {Kind: FixUnread}, {Kind: FixDisputed}} {
		w := WordsOfUnknown(f)
		if other, twice := seen[w]; twice || w.State == "" || w.Text == "" || w.Lead == "" || w.Do == "" {
			t.Errorf("%+v and %+v: %+v", f, other, w)
		}
		if seen[w] = f; strings.Contains(w.Text+w.Lead, "No vendor data") != (f.Kind == FixUnknown && f.Loose()) {
			t.Errorf("%+v: %+v", f, w)
		}
	}
}

func TestWhyUnfixed(t *testing.T) {
	for _, tc := range []struct {
		f    Finding
		want WhyUnfixed
	}{
		{Finding{Fix: Fix{Kind: FixUpdate}}, ""},
		{Finding{Fix: Fix{Kind: FixUnknown}, Verdict: model.VerdictVersionUnknown}, UnfixedNoData},
		{Finding{Fix: Fix{Kind: FixUnknown}, Verdict: model.VerdictPotential}, UnfixedBanner},
		{Finding{Fix: Fix{Kind: FixUnknown, Package: "openssl"}, Verdict: model.VerdictVersionUnknown}, UnfixedNoData},
		{Finding{Fix: Fix{Kind: FixUnknown, Distro: "debian", Release: "12", Package: "openssl"}, Verdict: model.VerdictVersionUnknown}, UnfixedUndecided},
		{Finding{Fix: Fix{Kind: FixBuild}, Verdict: model.VerdictVersionUnknown}, UnfixedBuild},
		{Finding{Fix: Fix{Kind: FixRestart}, Verdict: model.VerdictVersionUnknown}, UnfixedRestart},
		{Finding{Fix: Fix{Kind: FixDisputed}, Verdict: model.VerdictVersionUnknown}, UnfixedDisputed},
		{Finding{Fix: Fix{Kind: FixRelease}, Verdict: model.VerdictExposed}, UnfixedRelease},
		{Finding{Fix: Fix{Kind: FixNone}, Verdict: model.VerdictExposed}, UnfixedNoFix},
		{Finding{Fix: Fix{Kind: FixSetting}, Verdict: model.VerdictExposed}, UnfixedSetting},
		{Finding{Fix: Fix{Kind: FixSubscription}, Verdict: model.VerdictExposed}, UnfixedSubscription},
	} {
		why, ok := WhyUnfixedOf(tc.f)
		if why != tc.want || ok != (tc.want != "") {
			t.Errorf("%+v: %q %v", tc.f.Fix, why, ok)
		}
		if ok && WhyUnfixedLabel(why) == WhyUnfixedLabel("x") {
			t.Errorf("%q has no name", why)
		}
		// "No vendor data" is one reason and not the word for all of them.
		if ok && (WhyNoVersion(tc.f) == "No vendor data") != (why == UnfixedNoData) {
			t.Errorf("%q is called %q", why, WhyNoVersion(tc.f))
		}
	}
}
