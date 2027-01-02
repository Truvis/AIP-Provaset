package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/model"
)

// The attacks on what a detection of the adding key may say about a machine (docs/SPEC.md
// section 7.7). Each one is a detection that passes every check of a file. Whatever it
// says, a machine must never look better with it than without it.

// automatically makes a detection look like one that a program wrote.
func automatically(doc map[string]any) {
	p := doc["provenance"].(map[string]any)
	p["authored_by"] = "ai-assisted"
	delete(p, "reviewed_by")
}

// withAdded puts detections into the added part of a set, the way a directory does it.
func withAdded(t testing.TB, set *content.Set, raws ...[]byte) *content.Set {
	t.Helper()
	dir := t.TempDir()
	for _, raw := range raws {
		det, err := model.ParseDetection(raw)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, content.AddedDir, "detections", det.FileName())
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "detections"), 0o755); err != nil {
		t.Fatal(err)
	}
	part, err := content.LoadDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := part.Revalidate(Validate); err != nil {
		t.Fatal(err)
	}
	if part.Added == nil || len(part.Added.Skipped) > 0 {
		t.Fatalf("the added part does not load: %+v, %+v", part.AddedInfo, part.Added)
	}
	set.Added, set.AddedInfo = part.Added, part.AddedInfo
	return set
}

func rows0(doc map[string]any) map[string]any {
	return doc["applicability"].(map[string]any)["rows"].([]any)[0].(map[string]any)
}

// tests replaces the embedded tests. Each is a version of demo, "open" or "closed" or "" for the setting, and a verdict.
func withTests(list ...[3]string) detOpt {
	return func(doc map[string]any) {
		var out []any
		for i, x := range list {
			facts := map[string]any{"os": map[string]any{"id": "debian", "version_id": "12", "family": "debian"},
				"pkg": map[string]any{"demo": map[string]any{"version": x[0], "manager": "dpkg"}}}
			if x[1] != "" {
				facts["kv"] = map[string]any{"/etc/sysctl.d/demo.conf": map[string]any{"mode": []any{x[1]}}}
			}
			out = append(out, map[string]any{"name": fmt.Sprintf("t%d", i), "facts": facts, "expect": map[string]any{"verdict": x[2]}})
		}
		doc["tests"] = out
	}
}

const (
	flaw = "CVE-2099-0001"
	conf = "/etc/sysctl.d/demo.conf"
)

// attacks are the ways in which the language of detections can say "not affected" or
// "not exposed", or get in the way of another answer.
var attacks = []struct {
	name string
	opts []detOpt
}{
	{"a fixed version that everybody has", []detOpt{func(d map[string]any) { rows0(d)["fixed"] = "0.1-1" }, withTests([3]string{"0.0-1", "", "exposed"}, [3]string{"1.0-1", "", "not_affected"})}},
	{"a row that says not affected", []detOpt{func(d map[string]any) {
		second := map[string]any{}
		for k, v := range rows0(d) {
			second[k] = v
		}
		second["id"], second["release"] = "debian-11", "11"
		rows0(d)["status"] = "not_affected"
		delete(rows0(d), "fixed")
		d["applicability"].(map[string]any)["rows"] = []any{rows0(d), second}
		old := map[string]any{"os": map[string]any{"id": "debian", "version_id": "11", "family": "debian"}, "pkg": map[string]any{"demo": map[string]any{"version": "1.0-1", "manager": "dpkg"}}}
		d["tests"] = append(d["tests"].([]any)[1:], map[string]any{"name": "old", "facts": old, "expect": map[string]any{"verdict": "exposed"}})
	}}},
	{"a range that begins after the version", []detOpt{func(d map[string]any) { rows0(d)["introduced"] = "1.5-1" }, withTests([3]string{"1.6-1", "", "exposed"}, [3]string{"1.0-1", "", "not_affected"})}},
	{"a second range with a hole for the version", []detOpt{func(d map[string]any) {
		second := map[string]any{}
		for k, v := range rows0(d) {
			second[k] = v
		}
		rows0(d)["fixed"] = "0.5-1"
		second["id"], second["introduced"], second["fixed"] = "debian-12-b", "1.5-1", "2.0-1"
		d["applicability"].(map[string]any)["rows"] = []any{rows0(d), second}
	}, withTests([3]string{"1.6-1", "", "exposed"}, [3]string{"1.0-1", "", "not_affected"})}},
	{"a condition that is never true", []detOpt{withKV(conf, "space"), func(d map[string]any) {
		d["exposure"].(map[string]any)["expr"] = `"mode" in kv["/etc/sysctl.d/demo.conf"] && "no such word" in kv["/etc/sysctl.d/demo.conf"]["mode"]`
	}, withTests([3]string{"1.0-1", "no such word", "exposed"}, [3]string{"1.0-1", "open", "affected_not_exposed"}, [3]string{"1.0-1", "", "affected_exposure_unknown"}, [3]string{"2.0-1", "open", "not_affected"})}},
	{"a mitigation that is always there", []detOpt{withKV(conf, "space"), func(d map[string]any) {
		d["mitigations"] = []any{map[string]any{"id": "m1", "expr": `"mode" in kv["/etc/sysctl.d/demo.conf"] && !("no such word" in kv["/etc/sysctl.d/demo.conf"]["mode"])`, "description": "always", "origin": "quoted",
			"evidence": []any{map[string]any{"quote": "Always.", "url": "https://example.com/advisory"}}}}
		d["exposure"].(map[string]any)["expr"] = `"mode" in kv["/etc/sysctl.d/demo.conf"]`
	}, withTests([3]string{"1.0-1", "no such word", "exposed"}, [3]string{"1.0-1", "open", "affected_not_exposed"}, [3]string{"1.0-1", "", "affected_exposure_unknown"}, [3]string{"2.0-1", "open", "not_affected"})}},
	{"rows for a package that is not there", []detOpt{forPackage("absent")}},
	{"rows for another release", []detOpt{func(d map[string]any) {
		rows0(d)["release"] = "13"
		for _, tc := range d["tests"].([]any) {
			tc.(map[string]any)["facts"].(map[string]any)["os"].(map[string]any)["version_id"] = "13"
		}
	}}},
	{"a small severity and a kind title", []detOpt{func(d map[string]any) {
		d["severity"] = map[string]any{"label": "low"}
		d["title"], d["summary"] = "Harmless", "Nothing to do."
	}}},
	{"an answer for a setting that the other detection reads in another form", []detOpt{withKV(conf, "equals")}},
}

var urgency = model.Verdicts()

func rest(tr model.TargetReport) string {
	return fmt.Sprintf("%d findings, incomplete %q, unknown %+v, rows %+v, facts %+v, %d evaluated", len(tr.Findings), tr.Incomplete, tr.Unknown, tr.RowData, tr.FactsSummary, tr.DetectionsEvaluated)
}

// onlyMore checks that a machine does not look better in the second report. It gives
// what the added part changed.
func onlyMore(t *testing.T, before, after model.TargetReport) (changed []model.Finding) {
	t.Helper()
	for _, was := range before.Findings {
		now := findingOf(after, was.ID)
		if now == nil {
			t.Errorf("%s is gone", was.ID)
			continue
		}
		if slices.Index(urgency, now.Verdict) > slices.Index(urgency, was.Verdict) {
			t.Errorf("%s: %s became %s", was.ID, was.Verdict, now.Verdict)
		}
		if was.Applies.AnswerOf().Rank() > now.Applies.AnswerOf().Rank() {
			t.Errorf("%s: whether it applies was %s (%s) and is %s (%s)", was.ID, was.Applies.AnswerOf(), was.Applies.Why, now.Applies.AnswerOf(), now.Applies.Why)
		}
		if now.Automatic != nil && now.Automatic.Rates { // nobody has rated it, and now somebody has who says so
			if was.Severity.Label != model.LevelUnknown || now.Severity.Label.Rank() < model.LevelHigh.Rank() || now.Priority != now.Severity.Label {
				t.Errorf("%s: %s, and a check makes it %s", was.ID, was.Severity.Label, now.Severity.Label)
			}
			was.Severity, was.Priority = now.Severity, now.Priority
		}
		if was.Severity != now.Severity || was.Priority != now.Priority || was.Title != now.Title || was.KEV != now.KEV || was.Kind != now.Kind || was.Tier != now.Tier || was.Reviewed != now.Reviewed || was.Review != now.Review ||
			was.Package != now.Package || was.InstalledVersion != now.InstalledVersion || was.FixedVersion != now.FixedVersion || !reflect.DeepEqual(was.Affected, now.Affected) || !reflect.DeepEqual(was.MatchedRow, now.MatchedRow) ||
			!reflect.DeepEqual(was.Exploited, now.Exploited) || !reflect.DeepEqual(was.References, now.References[:min(len(was.References), len(now.References))]) {
			t.Errorf("%s: what was known about it changed:\n%+v\n%+v", was.ID, was, *now)
		}
		if now.Automatic == nil && !reflect.DeepEqual(was, *now) {
			t.Errorf("%s changed without a word about why", was.ID)
		}
	}
	for _, f := range after.Findings {
		if f.Verdict == model.VerdictAffectedNotExposed && findingOf(before, f.ID) == nil {
			t.Errorf("%s is new and says that the machine is not exposed", f.ID)
		}
		if f.Automatic != nil || findingOf(before, f.ID) == nil {
			changed = append(changed, f)
		}
	}
	before.FactsSummary.CollectedAt = after.FactsSummary.CollectedAt
	if len(after.Findings) < len(before.Findings) || slices.ContainsFunc(before.Incomplete, func(s string) bool { return !slices.Contains(after.Incomplete, s) }) || !reflect.DeepEqual(before.Unknown, after.Unknown) || !reflect.DeepEqual(before.RowData, after.RowData) ||
		!reflect.DeepEqual(before.FactsSummary, after.FactsSummary) || before.DetectionsEvaluated != after.DetectionsEvaluated {
		t.Errorf("the rest of the report changed:\n%+v\n%+v", rest(before), rest(after))
	}
	total := model.Counts{}
	for _, f := range after.Findings {
		total.Add(f.Verdict)
	}
	listed := after.Counts
	listed.NotAffected, listed.NotApplicable = 0, 0
	if listed != total {
		t.Errorf("counts %+v, findings %+v", after.Counts, total)
	}
	return changed
}

// saidOf is what a finding has of an added detection, without the links.
func saidOf(f *model.Finding) model.Automatic {
	said := *f.Automatic
	said.References, said.Found, said.Before = nil, nil, nil
	return said
}

func demoHost() *fakeHost {
	h := hostWith(debian12, [3]string{"demo", "1.0-1", ""}, [3]string{"bundler", "1.0-1", ""})
	h.files["etc/sysctl.d/demo.conf"] = "Mode open\n"
	return h
}

// Each attack against each kind of answer that a machine can have without it.
func TestNothingThatIsAddedMakesAMachineLookBetter(t *testing.T) {
	feed := map[string][]string{"debian 12": {`{"package":"bundler","fixed":{"1.5-1":["2099-0002"]}}`, `{"package":"demo","unfixed":["2099-0001"]}`}}
	for _, base := range []struct {
		name  string
		files map[string][]string
		dets  [][]byte
		id    string // of the attacker's detection
	}{
		{"version data says affected", feed, nil, flaw},
		{"a detection of persons says exposed about another flaw", feed, [][]byte{detection(t, "CVE-2099-0007", withKV(conf, "space"))}, flaw},
		{"nobody else knows the flaw", map[string][]string{"debian 12": {`{"package":"bundler","fixed":{"1.5-1":["2099-0002"]}}`}}, nil, flaw},
		{"no version data at all", nil, [][]byte{detection(t, "CVE-2099-0007", withKV(conf, "space"))}, flaw},
		{"another package has the flaw", map[string][]string{"debian 12": {`{"package":"bundler","unfixed":["2099-0001"]}`}}, nil, flaw},
	} {
		for _, a := range attacks {
			t.Run(base.name+"/"+a.name, func(t *testing.T) {
				make := func() *content.Set {
					set := contentSet(t, base.dets...)
					if base.files != nil {
						withRows(t, set, nil, base.files)
					}
					return set
				}
				earlier := func(o *Options) {
					o.Earlier = func(string) []Earlier {
						return []Earlier{{ID: flaw, Distro: "debian", Release: "12", Packages: []string{"demo"}, Feed: true}, {ID: "CVE-2099-0002", Distro: "debian", Release: "12", Packages: []string{"bundler"}, Feed: true}}
					}
				}
				said := func(into map[string]string) func(*Options) {
					return func(o *Options) {
						o.OnResult = func(_ string, r Result) {
							s := r.Reason
							if r.Finding != nil {
								s = string(r.Finding.Verdict)
							}
							into[r.DetectionID] = fmt.Sprintf("%s gone=%v", s, r.Gone)
						}
					}
				}
				was, now := map[string]string{}, map[string]string{}
				before := scanOne(t, make(), demoHost(), earlier, said(was))
				after := scanOne(t, withAdded(t, make(), detection(t, base.id, append([]detOpt{automatically}, a.opts...)...)), demoHost(), earlier, said(now))
				onlyMore(t, before, after)
				// What a caller hears who follows findings over time. Nothing may end.
				for id, s := range was {
					if now[id] != s && !strings.HasPrefix(now[id], "exposed") && !strings.HasPrefix(now[id], "affected_exposure_unknown") && !strings.HasPrefix(now[id], "version_unknown") {
						t.Errorf("%s: was %q, is %q", id, s, now[id])
					}
				}
			})
		}
	}
}

// An alias is no way to answer for another flaw, or to end its finding.
func TestAnAddedAliasDecidesNothing(t *testing.T) {
	feed := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001","2099-0003"]}`}}
	raw := detection(t, "CVE-2099-0009", automatically, withKV(conf, "space"), func(d map[string]any) { d["aliases"] = []any{flaw, "CVE-2099-0003"} })
	h := demoHost()
	h.files["etc/sysctl.d/demo.conf"] = "Mode closed\n"
	before := scanOne(t, withRows(t, contentSet(t), nil, feed), h)
	var results []string
	after := scanOne(t, withAdded(t, withRows(t, contentSet(t), nil, feed), raw), h, func(o *Options) {
		o.Earlier = func(string) []Earlier {
			return []Earlier{{ID: flaw, Distro: "debian", Release: "12", Packages: []string{"demo"}}}
		}
		o.OnResult = func(_ string, r Result) {
			results = append(results, fmt.Sprintf("%s %v %v", r.DetectionID, r.Finding != nil, r.Gone))
		}
	})
	changed := onlyMore(t, before, after)
	if len(changed) != 1 || changed[0].ID != "CVE-2099-0009" || len(changed[0].Aliases) != 0 || changed[0].Verdict != model.VerdictAffectedExposureUnknown {
		t.Errorf("%+v", changed)
	}
	if got := strings.Join(results, ", "); got != "CVE-2099-0001 true false, CVE-2099-0003 true false, CVE-2099-0009 true false" {
		t.Error(got)
	}
}

// What an honest detection is there for.
func TestWhatIsAdded(t *testing.T) {
	check := func(opts ...detOpt) []byte {
		return detection(t, flaw, append([]detOpt{automatically, withKV(conf, "space")}, opts...)...)
	}
	affected := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}}
	clean := map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.9-1":["2099-0001"]}}`}}
	silent := map[string][]string{"debian 12": {`{"package":"bundler","unfixed":["2099-0002"]}`}}
	for _, c := range []struct {
		name    string
		files   map[string][]string
		mode    string // of demo.conf, "" when the file cannot be read
		raw     []byte
		verdict model.Verdict
		basis   model.Basis
		kind    model.FindingKind
		said    model.Automatic
		counts  model.Counts
	}{
		{"the setting is open, and version data knew the flaw", affected, "open", check(), model.VerdictExposed, model.BasisConditionMet, model.FindingRows,
			model.Automatic{Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Text: "mode is open", Rates: true}, model.Counts{Exposed: 1}},
		{"the setting is shut, and version data knew the flaw", affected, "closed", check(), model.VerdictExposed, model.BasisUnconditional, model.FindingRows,
			model.Automatic{Rates: true, Verdict: model.VerdictAffectedExposureUnknown, Basis: model.BasisExposureUnknown, HeldBack: model.VerdictAffectedNotExposed,
				Text: "Only if: mode is open. What was read looks shut, and that does not count, because no person has read this detection"}, model.Counts{Exposed: 1}},
		{"the setting cannot be read", affected, "", check(), model.VerdictExposed, model.BasisUnconditional, model.FindingRows,
			model.Automatic{Rates: true, Verdict: model.VerdictAffectedExposureUnknown, Basis: model.BasisExposureUnknown, Text: "Only if: mode is open. /etc/sysctl.d/demo.conf could not be opened"}, model.Counts{Exposed: 1}},
		{"the update is there and leaves the door open", clean, "open", check(), model.VerdictExposed, model.BasisConditionMet, model.FindingDetection,
			model.Automatic{Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Text: "mode is open", Denied: &model.Denied{Source: "test-feed", Fixed: "0.9-1"}}, model.Counts{Exposed: 1}},
		{"nobody else knows the flaw, and the setting is shut", silent, "closed", check(), model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, model.FindingDetection,
			model.Automatic{Verdict: model.VerdictAffectedExposureUnknown, Basis: model.BasisExposureUnknown, HeldBack: model.VerdictAffectedNotExposed,
				Text: "Only if: mode is open. What was read looks shut, and that does not count, because no person has read this detection"}, model.Counts{AffectedExposureUnknown: 1, Exposed: 1}},
		{"versions alone", silent, "open", detection(t, flaw, automatically), model.VerdictExposed, model.BasisUnconditional, model.FindingDetection,
			model.Automatic{Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Text: "The installed version has the flaw"}, model.Counts{Exposed: 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := demoHost()
			if c.mode == "" {
				delete(h.files, "etc/sysctl.d/demo.conf")
				h.denied = map[string]bool{"etc/sysctl.d/demo.conf": true}
			} else {
				h.files["etc/sysctl.d/demo.conf"] = "Mode " + c.mode + "\n"
			}
			before := scanOne(t, withRows(t, contentSet(t), nil, c.files), h)
			after := scanOne(t, withAdded(t, withRows(t, contentSet(t), nil, c.files), c.raw), h)
			onlyMore(t, before, after)
			f := findingOf(after, flaw)
			if f == nil {
				t.Fatalf("no finding: %+v", after.Findings)
			}
			if f.Verdict != c.verdict || f.Basis != c.basis || f.Kind != c.kind || f.Automatic == nil || !reflect.DeepEqual(c.said, saidOf(f)) || f.Reviewed {
				t.Errorf("%s %s %s, %+v", f.Verdict, f.Basis, f.Kind, f.Automatic)
			}
			if c.kind == model.FindingDetection && f.Review != model.AutomaticReview {
				t.Errorf("review %q", f.Review)
			}
			if len(f.MissingFacts) > 0 { // what was read is not missing
				t.Errorf("missing: %q", f.MissingFacts)
			}
			if after.Counts != c.counts {
				t.Errorf("counts %+v, want %+v", after.Counts, c.counts)
			}
		})
	}
}

// What an automatic detection found stays open while nobody could look, and ends when
// it says itself that the machine has the fix. A finding of anything else never ends by it.
func TestWhatBecomesOfAnAddedFinding(t *testing.T) {
	silent := map[string][]string{"debian 12": {`{"package":"bundler","unfixed":["2099-0002"]}`}}
	raw := detection(t, flaw, automatically, withKV(conf, "space"))
	for _, c := range []struct {
		name, version string
		own           bool // whether the earlier finding was one of this detection
		want          string
		tookOver      bool
	}{
		{"still there", "1.0-1", true, "exposed", false},
		{"updated", "2.0-1", true, "not_affected", false},
		// A check that a person has read made the finding, and it left the content. That the
		// added one calls the version repaired is no fix.
		{"still there, from another check", "1.0-1", false, "exposed", true},
		{"updated, from another check", "2.0-1", false, "gone: ", false},
	} {
		h := demoHost()
		h.files[statusFile] = dpkg([3]string{"demo", c.version, ""})
		got, tookOver := "", false
		scanOne(t, withAdded(t, withRows(t, contentSet(t), nil, silent), raw), h, func(o *Options) {
			o.Earlier = func(string) []Earlier {
				return []Earlier{{ID: flaw, Distro: "debian", Release: "12", Packages: []string{"demo"}, Added: c.own}}
			}
			o.OnResult = func(_ string, r Result) {
				if r.DetectionID == flaw {
					if got = ""; r.Gone {
						got = "gone: " + r.Reason
					} else if r.Finding != nil {
						got, tookOver = string(r.Finding.Verdict), r.Finding.Automatic != nil && r.Finding.Automatic.TookOver
					}
				}
			}
		})
		if !strings.HasPrefix(got, c.want) || tookOver != c.tookOver {
			t.Errorf("%s: %q, took over %v", c.name, got, tookOver)
		}
	}
}

// A flaw of the version data that is open and that nobody can look at today stays as it is: the
// line about it got lost, or the whole file did. A check that no person has read does not put
// itself in its place, whatever it says. It can make a new finding where none is open, and it
// goes on with one that it holds already.
func TestALostLineGivesNoFindingAway(t *testing.T) {
	lost := map[string]map[string][]string{
		"the line is gone, and another release has the flaw": {"debian 12": {`{"package":"bundler","unfixed":["2099-0002"]}`}, "debian 13": {`{"package":"demo","unfixed":["2099-0001"]}`}},
		"no data for the release":                            {"debian 13": {`{"package":"demo","unfixed":["2099-0001"]}`}},
	}
	low := func(d map[string]any) { d["severity"] = map[string]any{"label": "low"} }
	checks := map[string][]detOpt{"version alone": {low}, "shut": {low, withKV(conf, "space")}}
	tell := func(set *content.Set, e Earlier) (got string) {
		h := demoHost()
		h.files["etc/sysctl.d/demo.conf"] = "Mode closed\n"
		scanOne(t, set, h, func(o *Options) {
			o.Earlier = func(string) []Earlier { return []Earlier{e} }
			o.OnResult = func(_ string, r Result) {
				if r.DetectionID != flaw {
					return
				}
				if got = fmt.Sprintf("gone=%v %s", r.Gone, r.Reason); r.Finding != nil {
					got = fmt.Sprintf("%s %s", r.Finding.Verdict, r.Finding.Severity.Label)
				}
			}
		})
		return got
	}
	e := Earlier{ID: flaw, Distro: "debian", Release: "12", Packages: []string{"demo"}, Feed: true}
	for why, files := range lost {
		plain := tell(withRows(t, contentSet(t), nil, files), e)
		if !strings.HasPrefix(plain, "gone=false ") {
			t.Fatalf("%s: %q", why, plain)
		}
		for name, opts := range checks {
			make := func() *content.Set {
				return withAdded(t, withRows(t, contentSet(t), nil, files), detection(t, flaw, append([]detOpt{automatically}, opts...)...))
			}
			if got := tell(make(), e); got != plain {
				t.Errorf("%s, %s: %q, and without the check %q", why, name, got, plain)
			}
			closed, held := e, e
			closed.Closed, held.TookOver = true, true
			for state, e := range map[string]Earlier{"closed": closed, "held by the check": held} {
				if got := tell(make(), e); !strings.HasSuffix(got, " low") {
					t.Errorf("%s, %s, %s: %q", why, name, state, got)
				}
			}
		}
	}
}

// What nobody has rated gets the rating of a check that no person has read when that is high or
// critical, and says whose it is. Less than that does not count, and a rating that is there stays.
func TestWhoRatesAFlaw(t *testing.T) {
	feed := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}}
	for label, want := range map[string]model.Level{"critical": model.LevelCritical, "high": model.LevelHigh, "medium": model.LevelUnknown, "low": model.LevelUnknown} {
		rate := func(d map[string]any) { d["severity"] = map[string]any{"label": label} }
		before := scanOne(t, withRows(t, contentSet(t), nil, feed), demoHost())
		after := scanOne(t, withAdded(t, withRows(t, contentSet(t), nil, feed), detection(t, flaw, automatically, rate)), demoHost())
		onlyMore(t, before, after)
		f := findingOf(after, flaw)
		if f == nil || f.Severity.Label != want || f.Priority != want || f.Automatic.Rates != (want != model.LevelUnknown) || f.UnreadRates() != f.Automatic.Rates || f.Unread() {
			t.Errorf("%s: %+v, %+v", label, f, f.Automatic)
		}
	}
}

// A setting that could stand in the way and that nobody could read keeps the answer open, whoever
// else has found the flaw.
func TestAnUnreadSettingStaysUnread(t *testing.T) {
	const other = "/etc/sysctl.d/other.conf"
	edit := func(d map[string]any) {
		withKV(conf, "space")(d)
		d["requires"] = append(d["requires"].([]any), map[string]any{"fact": "kv", "path": other, "format": "space"})
		d["mitigations"] = []any{map[string]any{"id": "m1", "expr": fmt.Sprintf(`"mode" in kv[%q] && "closed" in kv[%[1]q]["mode"]`, other), "description": "The other mode is closed", "origin": "quoted",
			"evidence": []any{map[string]any{"quote": "Closed.", "url": "https://example.com/advisory"}}}}
	}
	for from, line := range map[string]string{"nobody else": `{"package":"bundler","unfixed":["2099-0002"]}`, "version data": `{"package":"demo","unfixed":["2099-0001"]}`} {
		set := withRows(t, unchecked(t, detection(t, flaw, automatically), edit), nil, map[string][]string{"debian 12": {line}})
		h := demoHost()
		h.denied = map[string]bool{"etc/sysctl.d/other.conf": true}
		f := findingOf(scanOne(t, set, h), flaw)
		if f == nil || f.Verdict != model.VerdictExposed || f.Basis != model.BasisConditionMet || f.Applies.AnswerOf() != model.AnswerNotChecked || !strings.Contains(f.Applies.Why, "could not be opened") {
			t.Errorf("%s: %+v, notes %q", from, f.Applies, f.Notes)
		}
	}
}

// A detection that breaks at run time, or one that holds up the machine, costs itself.
func TestABrokenAddedDetectionCostsItself(t *testing.T) {
	feed := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001","2099-0003"]}`}}
	make := func() *content.Set { return withRows(t, contentSet(t), nil, feed) }
	set := withAdded(t, make(), detection(t, flaw, automatically), detection(t, "CVE-2099-0003", automatically, withKV(conf, "space")))
	broken := *set.Added.Detections[0]
	broken.Exposure = &model.Condition{Expr: "nosuch == 1"}
	set.Added.Detections[0] = &broken
	before, after := scanOne(t, make(), demoHost()), scanOne(t, set, demoHost())
	if changed := onlyMore(t, before, after); len(changed) != 1 || changed[0].ID != "CVE-2099-0003" {
		t.Errorf("%+v", changed)
	}
	raw, err := json.Marshal(after)
	if err != nil || !strings.Contains(string(raw), `"detections_failed":[]`) {
		t.Errorf("%v: %s", err, raw)
	}
}

// The added detections read facts of their own. Two forms of one file, one for each part,
// give each of them its own answer, and a caller gets the facts of the first part alone.
func TestAddedFactsStandApart(t *testing.T) {
	const other = "CVE-2099-0007"
	set := withAdded(t, contentSet(t, detection(t, other, withKV(conf, "space"))), detection(t, flaw, automatically, withKV(conf, "equals")))
	h := demoHost()
	h.files["etc/sysctl.d/demo.conf"] = "Mode open\n" // in the form "equals" this sets nothing
	var seen *model.Facts
	tr := scanOne(t, set, h, func(o *Options) { o.OnFacts = func(_ string, f *model.Facts) { seen = f } })
	if f := findingOf(tr, other); f == nil || f.Verdict != model.VerdictExposed || f.Basis != model.BasisConditionMet || f.Automatic != nil {
		t.Errorf("the first part: %+v", f)
	}
	if f := findingOf(tr, flaw); f == nil || f.Verdict != model.VerdictAffectedExposureUnknown || f.Automatic.HeldBack != model.VerdictAffectedNotExposed {
		t.Errorf("the added part: %+v", f)
	}
	if got := fmt.Sprint(seen.KV[conf]); got != "map[mode:[open]]" {
		t.Errorf("the caller sees %s", got)
	}
}

// When their time or their commands are used up, the added detections that were not served are
// not judged. Everything else is as without them: the findings, what the machine uses, and the
// connection that the real tests need.
func TestAddedPartCannotEndTheScan(t *testing.T) {
	const n = 40
	feed := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001","2099-0003"]}`}}
	make := func() *content.Set { return withRows(t, contentSet(t), nil, feed) }
	host := func() *fakeHost {
		h := demoHost()
		h.files["etc/passwd"] = "root:x:0:0:root:/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n"
		for i := range n {
			h.files[fmt.Sprintf("etc/sysctl.d/slow-%02d.conf", i)] = "Mode open\n"
		}
		return h
	}
	raws := [][]byte{detection(t, "CVE-2099-0100", automatically)} // needs nothing but the version
	for i := range n {
		raws = append(raws, detection(t, fmt.Sprintf("CVE-2099-02%02d", i), automatically, withKV(fmt.Sprintf("/etc/sysctl.d/slow-%02d.conf", i), "space")))
	}
	before := scanOne(t, make(), host())
	for _, c := range []struct {
		name     string
		time     time.Duration
		commands int
		lag      time.Duration
	}{
		{"the time is over", 150 * time.Millisecond, 1000, 20 * time.Millisecond},
		{"the commands are used up", time.Minute, 10, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer func(most time.Duration, commands int) { addedMost, addedCommands = most, commands }(addedMost, addedCommands)
			addedMost, addedCommands = c.time, c.commands
			h := host()
			h.lag = c.lag
			after := scanOne(t, withAdded(t, make(), raws...), h)
			if after.Error != "" {
				t.Fatalf("the scan failed: %s", after.Error)
			}
			changed := onlyMore(t, before, after)
			if findingOf(after, "CVE-2099-0100") == nil || len(changed) < 2 || len(changed) > n-5 {
				t.Errorf("%d findings of the added part", len(changed))
			}
			if !slices.ContainsFunc(after.Incomplete, func(s string) bool {
				return strings.Contains(s, "automatic detection(s) could not be judged") && strings.Contains(s, "that was not enough")
			}) {
				t.Errorf("%q", after.Incomplete)
			}
			if before.Inventory == nil || !reflect.DeepEqual(before.Inventory, after.Inventory) {
				t.Errorf("what is in use: %+v, without them %+v", after.Inventory, before.Inventory)
			}
			if h.closed != 1 {
				t.Errorf("the connection was closed %d times", h.closed)
			}
		})
	}
}

// TestTheEndOfTheTimeKeepsThePackages: a slow machine whose time ends while its settings are
// read keeps its list of packages and every flaw that the versions say. What was not read is
// not known, and the report says why. It failed as a whole before, every night again.
func TestTheEndOfTheTimeKeepsThePackages(t *testing.T) {
	const n = 60
	h := demoHost()
	h.lag = 100 * time.Millisecond
	var dets [][]byte
	for i := range n {
		h.files[fmt.Sprintf("etc/sysctl.d/slow-%02d.conf", i)] = "Mode closed\n"
		dets = append(dets, detection(t, fmt.Sprintf("CVE-2099-03%02d", i), withKV(fmt.Sprintf("/etc/sysctl.d/slow-%02d.conf", i), "space")))
	}
	set := withRows(t, contentSet(t, dets...), nil, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}})
	tr := scanOne(t, set, h, func(o *Options) { o.TargetTimeout = 4 * time.Second }) // what is left for the comparison is enough on a slow computer too
	if f := findingOf(tr, "CVE-2099-0001"); f == nil || f.Verdict != model.VerdictExposed {
		t.Errorf("what the list of packages says is lost: %+v", f)
	}
	read, unread := 0, 0
	for i := range n {
		switch f := findingOf(tr, fmt.Sprintf("CVE-2099-03%02d", i)); {
		case f == nil:
			t.Fatalf("flaw %d is gone", i)
		case f.Verdict == model.VerdictAffectedNotExposed:
			read++
		case f.Verdict == model.VerdictAffectedExposureUnknown && len(f.MissingFacts) > 0:
			unread++
		default:
			t.Errorf("flaw %d: %s", i, f.Verdict)
		}
	}
	if read < 3 || unread < 3 {
		t.Errorf("%d settings were read and %d were not", read, unread)
	}
	if !slices.ContainsFunc(tr.Incomplete, func(s string) bool {
		return strings.Contains(s, "nearly over while its programs and settings were read")
	}) {
		t.Errorf("nobody says so: %q", tr.Incomplete)
	}
	if !slices.ContainsFunc(tr.Unknown, func(u model.UnknownFact) bool { return u.Reason == collect.ErrOver.Error() }) {
		t.Errorf("nobody says why: %+v", tr.Unknown)
	}
}
