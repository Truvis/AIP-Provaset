package scan

import (
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/rows"
)

const lacks = "the content has no version data about "

// others are the gaps of a target without the sentence about a kind of version data that
// the small contents of the tests do not have.
func others(tr model.TargetReport) []string {
	return slices.DeleteFunc(slices.Clone(tr.Incomplete), func(s string) bool { return strings.HasPrefix(s, lacks) })
}

// A machine without a finding, and a kind of version data that the content does not have:
// the report says that nobody asked.
func TestAKindThatTheContentDoesNotHave(t *testing.T) {
	program := `{"kind":"rows","schema_version":"1.3","distro":"maker-tomcat","release":"all","ecosystem":"program","package_kind":"binary","scheme":"early2","feed":"maker-tomcat","feed_time":"2026-12-25T00:00:00Z","url":"https://tomcat.example/{id}","licence":"x"}
{"package":"tomcat","name":"Apache Tomcat","ranges":[{"introduced":"9.0.0","fixed":"9.0.99","ids":["2099-0001"]}]}
`
	debian := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0002"]}`}}
	host := debianHost("1.0-1", nil)
	for _, c := range []struct {
		name string
		tr   model.TargetReport
		want []model.DataKind
		says string // "" for nothing beside what is said about the release
	}{
		{"Linux with rows about packages alone", scanOne(t, withRows(t, contentSet(t), nil, debian), host), []model.DataKind{model.DataPrograms}, "programs and libraries that no distribution packages"},
		{"Linux with both", func() model.TargetReport {
			set := contentSet(t)
			set.Rows = both(t, debian, program)
			return scanOne(t, set, host)
		}(), nil, ""},
		{"Linux with no version data at all", scanOne(t, contentSet(t), host), []model.DataKind{model.DataLinux, model.DataPrograms}, "programs and libraries that no distribution packages"},
		{"Windows with rows about programs of others alone", scanRecorded(t, "facts:server-2019", makerFiles(t, nil, program), nil), []model.DataKind{model.DataWindows}, "Windows and the products of Microsoft"},
		{"Windows with no version data at all", scanRecorded(t, "facts:server-2019", nil, nil), []model.DataKind{model.DataWindows, model.DataPrograms}, "Windows and the products of Microsoft, and none about programs and libraries that no distribution packages"},
	} {
		if !slices.Equal(c.tr.NotCompared, c.want) {
			t.Errorf("%s: not compared %q, want %q", c.name, c.tr.NotCompared, c.want)
		}
		said := slices.DeleteFunc(slices.Clone(c.tr.Incomplete), func(s string) bool { return !strings.HasPrefix(s, lacks) })
		var want []string
		if c.says != "" {
			want = []string{lacks + c.says + ". Nothing of that was compared on this machine"}
		}
		if !slices.Equal(said, want) {
			t.Errorf("%s: %q, want %q", c.name, said, want)
		}
	}
}

// Everything that a content has of each kind, with the attacked flaws that it names.
func TestWhatAContentHoldsOfEachKind(t *testing.T) {
	network := `{"kind":"rows","schema_version":"1.3","distro":"fortios","release":"all","ecosystem":"device","package_kind":"binary","scheme":"fortios","feed":"cve-list","feed_time":"2026-12-20T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"x"}
{"package":"fortios","undetermined":["2099-0003"],"ranges":[{"introduced":"7.0.0","fixed":"7.0.4","ids":["2099-0001"]}],"repaired":[{"from":"7.0.4","ids":["2099-0002"]}]}
`
	server := inventedRows("windows-server", "2022", "10.0.20348", `{"10.0.20348.100":"2026-11"}`, `{"package":"windows-x64","fixed":{"10.0.20348.100":["2099-0001"]},"undetermined":["2099-0004"]}`)
	kev := `{"kind":"signals","schema_version":"1.0","feed":"cisa-kev","feed_time":"2026-12-23T18:00:00Z","url":"https://kev.example/","licence":"x","kev":[` +
		`{"id":"2099-0001","added":"2099-01-01","ransomware":false},{"id":"2099-0002","added":"2099-01-01","ransomware":true},{"id":"2099-0003","added":"2099-01-01","ransomware":true},{"id":"2099-0004","added":"2099-01-01","ransomware":true}]}` + "\n"
	entry := model.Bundle{Kind: model.BundleSignals, Path: "signals.json.gz", Records: 4, Feed: "cisa-kev", FeedTime: rowsTime, URL: "https://kev.example/", Licence: "x"}
	signals, err := rows.Parse(entry, []byte(kev))
	if err != nil {
		t.Fatal(err)
	}
	loaded := append(packageFiles(t, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0002"],"not_affected":["2099-0001"]}`}}), makerLoaded(t, network, server)...)
	data := rows.New(append(loaded, rows.Loaded{Entry: entry, File: signals, Status: model.BundleCurrent}), nil)
	got := data.Kinds()
	day := func(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }
	// What is only repaired, only undetermined or not affected can make no finding.
	want := []model.DataKindState{
		{Kind: model.DataLinux, Files: 1, Statements: 2, Oldest: rowsTime, Newest: rowsTime, Attacked: 1},
		{Kind: model.DataPrograms},
		{Kind: model.DataWindows, Files: 1, Statements: 2, Oldest: day(25), Newest: day(25), Attacked: 1},
		{Kind: model.DataNetwork, Files: 1, Statements: 3, Oldest: day(20), Newest: day(20), Attacked: 1},
	}
	for i := range want {
		want[i].Words = want[i].Kind.Words()
		if i >= len(got) || got[i] != want[i] {
			t.Errorf("%s: %+v, want %+v", want[i].Kind, got[min(i, len(got)-1)], want[i])
		}
	}
	if data.Listed() != 4 {
		t.Errorf("%d attacked flaws", data.Listed())
	}
	var none *rows.Data
	if k := none.Kinds(); len(k) != 4 || k[0].Files != 0 || none.Listed() != 0 || none.HasKind(model.DataLinux) {
		t.Errorf("without version data: %+v", k)
	}
}
