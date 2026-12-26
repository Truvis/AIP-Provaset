package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
)

// agrees holds the explanation of every CVE that the content knows against what
// the scan decided from the same facts. The helper run calls it, so every test of
// this package that scans something is a test of the explanations too.
func agrees(t *testing.T, set *content.Set, facts *model.Facts, strict bool) (looked int) {
	t.Helper()
	if facts.OS == nil || facts.Pkg == nil {
		return 0
	}
	data := set.Rows.On(facts, time.Now())
	opts := eval.Options{Strict: strict}
	if set.Rows.HasRows() {
		opts.Feeds = data.For(facts.OS)
	}
	r := newResults(data, facts)
	var found answers
	nowhere := map[string]bool{} // by a detection that speaks for this release and found nothing
	for _, det := range set.Detections {
		f, err := evaluate(context.Background(), det, facts, opts)
		if err != nil {
			found.missing(det, err.Error())
			continue
		}
		if f.Verdict == model.VerdictNotApplicable {
			for _, id := range det.OtherCVEs() {
				nowhere[id] = true
			}
		}
		found = append(found, Result{DetectionID: det.ID})
		r.answer(det, f, eval.Decides(det, facts, opts))
	}
	tr := &model.TargetReport{}
	r.finish(tr, time.Now())
	j := newJudged(&scanner{data: data, started: time.Now()})
	j.parts(context.Background(), facts)
	r.join(j, tr)
	e := NewExplainer(set, strict)
	var ids []string
	for _, det := range set.Detections {
		ids = append(append(ids, det.ID), det.OtherCVEs()...)
	}
	for _, c := range set.Rows.Listing().CVEs {
		ids = append(ids, c.ID.String())
	}
	for _, f := range tr.Findings {
		ids = append(ids, f.ID)
	}
	for id := range j.goodPart {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var earlier []Earlier
	for _, id := range slices.Compact(ids) {
		named := data.Named(id, facts.OS)
		x := Earlier{ID: id, Feed: true, Distro: facts.OS.ID, Release: facts.OS.VersionID, Packages: slices.Concat(named.Here, named.Distro)}
		if len(x.Packages) == 0 && len(named.Programs) > 0 { // the finding before was about a program
			x.Packages, x.Release = named.Programs[:1], model.ReleaseAll
			for _, p := range facts.Parts {
				if files := data.About(p.Kind, p.Name); p.Name == named.Programs[0] && len(files) > 0 {
					x.Distro = files[0].File.Entry.Distro
				}
			}
		}
		earlier = append(earlier, x)
	}
	skipped := map[string]string{}
	for _, s := range set.Skipped {
		skipped[s.ID] = s.Reason
	}
	for _, x := range r.follow(found, earlier, skipped) {
		looked++
		got, err := e.Explain(context.Background(), facts, x.DetectionID)
		if err != nil {
			t.Errorf("%s: %v", x.DetectionID, err)
			continue
		}
		if got.Sentence == "" || got.Title == "" || got.Mark != got.Answer.Mark() {
			t.Errorf("%s: no words for %+v", x.DetectionID, got)
		}
		want := ""
		switch f := x.Finding; {
		case f == nil && got.Mark == model.MarkHas:
			want = "no finding"
		case f == nil && got.Answer == model.AnswerNotInstalled && nowhere[x.DetectionID]:
		case f == nil && got.Mark == model.MarkHasNot && !x.Gone:
			want = "nothing known: " + x.Reason
		case f == nil:
		case f.Verdict == model.VerdictVersionUnknown:
			if got.Mark != model.MarkUnknown {
				want = "version unknown"
			}
		case f.Verdict == model.VerdictNotAffected, f.Verdict == model.VerdictNotApplicable:
			if got.Mark == model.MarkHas {
				want = string(f.Verdict)
			}
		case got.Answer == model.AnswerOtherEntry:
		case got.Mark != model.MarkHas || got.Verdict != f.Verdict || got.Installed != f.InstalledVersion || got.Fixed != f.FixedVersion:
			want = fmt.Sprintf("%s, %s %s, fixed in %s", f.Verdict, f.Package, f.InstalledVersion, f.FixedVersion)
		}
		if want != "" {
			text, _ := json.Marshal(got)
			t.Errorf("%s: the scan says %s, and the explanation %s", x.DetectionID, want, text)
		}
	}
	return looked
}

// TestExplainAgreesWithTheScan does the same for the real detections, invented
// version data about the packages that are there, and the three mounted systems.
func TestExplainAgreesWithTheScan(t *testing.T) {
	var raws [][]byte
	files, err := filepath.Glob("../../content/detections/*.json")
	if err != nil || len(files) < 5 {
		t.Fatalf("%d detections, %v", len(files), err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
	}
	for _, name := range []string{"debian12", "rocky9", "alpine319"} {
		t.Run(name, func(t *testing.T) {
			set := contentSet(t, raws...)
			facts, err := Facts(t.Context(), "rootfs:../collect/testdata/rootfs/"+name, set.Detections, Options{})
			if err != nil {
				t.Fatal(err)
			}
			// Every third package is affected, every third one repaired, and the rest is
			// known in another release only.
			var here, there []string
			i := 0
			for _, bin := range slices.Sorted(func(yield func(string) bool) {
				for name := range facts.Pkg {
					if !yield(name) {
						return
					}
				}
			}) {
				p := facts.Pkg[bin]
				i++
				line := fmt.Sprintf(`{"package":%q,"%%s"}`, p.EffectiveSource(bin))
				if slices.ContainsFunc(append(here, there...), func(l string) bool { return strings.Contains(l, fmt.Sprintf(`"package":%q`, p.EffectiveSource(bin))) }) {
					continue
				}
				id := fmt.Sprintf("2098-%04d", 1000+i)
				switch i % 3 {
				case 0:
					here = append(here, strings.Replace(line, `"%s"`, `"unfixed":["`+id+`"]`, 1))
				case 1:
					here = append(here, strings.Replace(line, `"%s"`, fmt.Sprintf(`"fixed":{"0.0.1-1":[%q]}`, id), 1))
				default:
					there = append(there, strings.Replace(line, `"%s"`, `"unfixed":["`+id+`"]`, 1))
				}
			}
			here = append(here, `{"package":"not-there-at-all","unfixed":["2098-0001"]}`)
			there = append(there, `{"package":"not-there-either","unfixed":["2098-0002"]}`)
			slices.Sort(here)
			slices.Sort(there)
			if facts.OS.ID == "debian" {
				set = withRows(t, set, nil, map[string][]string{"debian 12": here, "debian 11": there})
			}
			if n := agrees(t, set, facts, false); n < len(files) {
				t.Errorf("only %d ids were compared", n)
			}
		})
	}
}

// TestTenAnswers has one case for each answer that facts and content can give.
func TestTenAnswers(t *testing.T) {
	const id = "CVE-2099-0001"
	demo := func(v string) [3]string { return [3]string{"demo", v, ""} }
	host := func(release string, more map[string]string, pkgs ...[3]string) *fakeHost {
		h := hostWith(release, pkgs...)
		for k, v := range more {
			h.files[k] = v
		}
		return h
	}
	row := func(lines ...string) map[string][]string { return map[string][]string{"debian 12": lines} }
	nothing := map[string][]string{"debian 12": {`{"package":"vim","unfixed":["2099-0777"]}`}}
	for _, c := range []struct {
		name   string
		dets   [][]byte
		files  map[string][]string
		host   *fakeHost
		ask    string
		answer model.WhyAnswer
		says   string
	}{
		{"not installed, by a row", nil, row(`{"package":"demo","unfixed":["2099-0001"]}`), host(debian12, nil, [3]string{"vim", "1", ""}), id, model.AnswerNotInstalled, "about the package demo. That package is not on this machine"},
		{"not installed, by a detection", [][]byte{detection(t, id)}, nothing, host(debian12, nil, [3]string{"vim", "1", ""}), id, model.AnswerNotInstalled, "That package is not on this machine"},
		{"only another release names a package, which can have another name here", nil, map[string][]string{"debian 12": nothing["debian 12"], "debian 11": {`{"package":"demo3.9","unfixed":["2099-0001"]}`}}, host(debian12, nil, [3]string{"demo3.11", "1", ""}), id, model.AnswerNoStatement, "Other releases of the distribution name demo3.9, which is not on this machine"},
		{"repaired, by a row", nil, row(`{"package":"demo","fixed":{"2.0-1":["2099-0001"]}}`), host(debian12, nil, demo("2.0-2")), id, model.AnswerRepaired, "Installed is demo 2.0-2, and the flaw is fixed since 2.0-1"},
		{"repaired, by a detection", [][]byte{detection(t, id)}, nothing, host(debian12, nil, demo("2.0-1")), id, model.AnswerRepaired, "fixed since 2.0-1"},
		{"the vendor says no", nil, row(`{"package":"demo","not_affected":["2099-0001"]}`), host(debian12, nil, demo("2.0-2")), id, model.AnswerNotAffected, "the vendor says that debian 12 is not affected"},
		{"no statement for this release", nil, map[string][]string{"ubuntu 24.04": {`{"package":"vim","unfixed":["2099-0777"]}`}, "ubuntu 22.04": {`{"package":"demo","unfixed":["2099-0001"]}`}}, host(ubuntu24, nil, demo("1.0-1")), id, model.AnswerNoStatement, "There are statements for ubuntu 22.04"},
		// Debian names every package of a release, so this one is from somewhere else.
		{"no statement for this release, of a package that is not in it", nil, map[string][]string{"debian 12": nothing["debian 12"], "debian 11": {`{"package":"demo","unfixed":["2099-0001"]}`}}, host(debian12, nil, demo("1.0-1")), id, model.AnswerNotCompared, "is in no data for Debian 12"},
		{"only another distribution knows it", nil, map[string][]string{"debian 12": nothing["debian 12"], "ubuntu 24.04": {`{"package":"demo","unfixed":["2099-0001"]}`}}, host(debian12, nil, [3]string{"vim", "1", ""}), id, model.AnswerNoStatement, "ubuntu 24.04"},
		{"a feed that was not read in full says less", nil, map[string][]string{"-debian 12": nothing["debian 12"], "debian 11": {`{"package":"demo","unfixed":["2099-0001"]}`}}, host(debian12, nil, [3]string{"vim", "1", ""}), id, model.AnswerNoStatement, ""},
		{"a detection for another system only", [][]byte{detection(t, id)}, nil, host(ubuntu24, nil, [3]string{"vim", "1", ""}), id, model.AnswerNoStatement, "no version data for ubuntu 24.04"},
		{"no data", [][]byte{detection(t, "CVE-2099-0002")}, nothing, host(debian12, nil, demo("1.0-1")), "cve-2026-990012", model.AnswerNoData, "That says nothing about this machine"},
		{"not compared: the vendor has not decided", nil, row(`{"package":"demo","undetermined":["2099-0001"]}`), host(debian12, nil, demo("1.0-1")), id, model.AnswerNotCompared, ""},
		{"not run", [][]byte{detection(t, id)}, nothing, host(debian12, nil, demo("1.0-1")), id, model.AnswerNotRun, "It failed on this machine"},
		{"has it", nil, row(`{"package":"demo","fixed":{"2.0-1":["2099-0001"]}}`), host(debian12, nil, demo("1.0-1")), id, model.AnswerHasIt, "This machine has it: demo 1.0-1, fixed in 2.0-1"},
		{"has it, and a setting prevents it", [][]byte{detection(t, id, withKV("/etc/demo.conf", "space"))}, nothing, host(debian12, map[string]string{"etc/demo.conf": "Mode closed\n"}, demo("1.0-1")), id, model.AnswerHasIt, "keeps the flaw from being used"},
		{"has it, and the setting was not read", [][]byte{detection(t, id, withKV("/etc/demo.conf", "space"))}, nothing, host(debian12, map[string]string{"etc/demo.conf": "Mode \x00\n"}, demo("1.0-1")), id, model.AnswerHasIt, "is not known"},
		{"another entry", [][]byte{detection(t, "CVE-2099-0002", func(doc map[string]any) { doc["aliases"] = []any{id} })}, nothing, host(debian12, nil, demo("1.0-1")), id, model.AnswerOtherEntry, "The entry CVE-2099-0002 stands for it here"},
	} {
		t.Run(c.name, func(t *testing.T) {
			set := contentSet(t, c.dets...)
			if c.files != nil {
				set = withRows(t, set, nil, c.files)
			}
			if c.answer == model.AnswerNotRun {
				set.Detections[0].Exposure = &model.Condition{Expr: "nosuch == 1"} // the way no lint would let through
			}
			var facts *model.Facts
			scanOne(t, set, c.host, func(o *Options) { o.OnFacts = func(_ string, f *model.Facts) { facts = f } })
			got, err := Explain(t.Context(), set, facts, c.ask, false)
			if err != nil {
				t.Fatal(err)
			}
			if got.Answer != c.answer || !strings.Contains(got.Sentence, c.says) {
				t.Errorf("%s: %s\n%+v", got.Answer, got.Sentence, got)
			}
			if got.Answer == model.AnswerHasIt && len(got.Steps) == 0 {
				t.Error("no step says how")
			}
		})
	}

	// What was not read is not known, whatever the content says.
	set := withRows(t, contentSet(t), nil, row(`{"package":"demo","unfixed":["2099-0001"]}`))
	for _, facts := range []*model.Facts{nil, {}, {OS: &model.OSFact{ID: "debian", VersionID: "12"}, Unknown: []model.UnknownFact{{Path: "pkg", Reason: `dpkg database: "hunter2 in a line": permission denied`}}}} {
		got, err := Explain(t.Context(), set, facts, id, false)
		if err != nil || got.Answer != model.AnswerNotRead || got.Mark != model.MarkUnknown || strings.Contains(got.Sentence, "hunter2") {
			t.Errorf("%+v, %v", got, err)
		}
	}
	if _, err := Explain(t.Context(), set, &model.Facts{}, "<script>", false); !errors.Is(err, ErrNoSuchID) {
		t.Errorf("a question about nothing: %v", err)
	}
	if got, err := Explain(t.Context(), nil, &model.Facts{OS: &model.OSFact{ID: "debian"}, Pkg: map[string]model.PkgFact{}}, id, false); err != nil || got.Answer != model.AnswerNoData {
		t.Errorf("without content: %+v, %v", got, err)
	}
	marks := map[model.WhyMark]int{}
	for _, a := range model.WhyAnswers() {
		marks[a.Mark()]++
	}
	if marks[model.MarkUnknown] != 5 || marks[model.MarkHasNot] != 3 || model.WhyAnswer("new").Mark() != model.MarkUnknown {
		t.Errorf("the marks: %v", marks)
	}
}
