package rows

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/spectest"
	"provaset/schema"
)

const site = "https://tti.example.org/"

func intelEntry(records int) model.Bundle {
	b := model.Bundle{Kind: model.BundleIntel, Records: records, Feed: "tti", FeedTime: feedTime, URL: site, Licence: "Cite and link"}
	b.Path = model.BundlePath(b)
	return b
}

func intelText(links ...string) string {
	return `{"kind":"intel","schema_version":"1.0","feed":"tti","feed_time":"2026-12-23T18:00:00Z","url":"` + site +
		`","licence":"Cite and link","publisher":"TRUV.IS","reports":3,"links":[` + strings.Join(links, ",") + `]}`
}

// link writes one link. edit holds pairs of member and JSON value. The value ""
// takes the member out.
func link(cve, report string, edit ...string) string {
	m := map[string]json.RawMessage{
		"id": json.RawMessage(`"` + cve + `"`), "report": json.RawMessage(`"` + report + `"`), "title": json.RawMessage(`"A report"`),
		"url": json.RawMessage(`"` + site + `reports/` + report + `-a.html"`), "activity": json.RawMessage(`"exploited in the wild"`),
		"last_reported": json.RawMessage(`"2026-11-02"`), "as_of": json.RawMessage(`"2026-12-22"`),
		"proofs": json.RawMessage(`["https://example.org/proof"]`), "made_by": json.RawMessage(`"rule"`), "read_at": json.RawMessage(`"2026-12-23T18:00:00Z"`),
	}
	for i := 0; i < len(edit); i += 2 {
		if edit[i+1] == "" {
			delete(m, edit[i])
		} else {
			m[edit[i]] = json.RawMessage(edit[i+1])
		}
	}
	out, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(out)
}

func parseIntel(t *testing.T, links ...string) *File {
	t.Helper()
	f, err := Parse(intelEntry(len(links)), []byte(intelText(links...)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestThreatReports(t *testing.T) {
	d := data(nil, parseIntel(t,
		link("CVE-2099-0001", "TT-20990101-1"),
		link("CVE-2099-0001", "TT-20990101-2", "last_reported", "", "activity", `"observed in the wild"`, "made_by", `"person"`, "confirmed_by", `"Jane Example"`, "confirmed_on", `"2026-12-23"`),
		link("CVE-2099-0002", "TT-20990101-1", "last_reported", `"2026-11"`),
		link("CVE-2099-10000", "TT-20990101-1")))
	got := d.ThreatReports("CVE-2099-0001")
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	want := model.ThreatReport{
		Publisher: "TRUV.IS", Report: "TT-20990101-1", Title: "A report", URL: site + "reports/TT-20990101-1-a.html", Activity: model.ActivityExploited,
		LastReported: "2026-11-02", AsOf: "2026-12-22", LinkedBy: model.LinkedByRule, ReadAt: feedTime,
	}
	first := got[0]
	if len(first.Proofs) != 1 || first.Proofs[0] != "https://example.org/proof" {
		t.Errorf("proofs %v", first.Proofs)
	}
	first.Proofs = nil
	if first.Publisher != want.Publisher || first.Report != want.Report || first.Title != want.Title || first.URL != want.URL || first.Activity != want.Activity ||
		first.LastReported != want.LastReported || first.AsOf != want.AsOf || first.LinkedBy != want.LinkedBy || !first.ReadAt.Equal(want.ReadAt) {
		t.Errorf("got  %+v\nwant %+v", first, want)
	}
	for i, want := range []string{
		"Exploited in the wild, latest activity in the report 2 November 2026, as of 22 December 2026. TRUV.IS TT-20990101-1",
		"Observed in the wild, date of the last activity not given, as of 22 December 2026. TRUV.IS TT-20990101-2",
	} {
		if got[i].Statement() != want {
			t.Errorf("%q, want %q", got[i].Statement(), want)
		}
	}
	if s := d.ThreatReports("CVE-2099-0002")[0].Statement(); !strings.Contains(s, "latest activity in the report November 2026,") {
		t.Errorf("%q", s)
	}
	if got[1].ConfirmedBy != "Jane Example" || got[1].ConfirmedOn != "2026-12-23" {
		t.Errorf("%+v", got[1])
	}
	var none *Data
	if none.ThreatReports("CVE-2099-0001") != nil || d.ThreatReports("CHK-2099-0001") != nil || d.ThreatReports("CVE-2099-9999") != nil || none.WithoutThreatReports() != nil {
		t.Error("a CVE without a report has one")
	}
}

// A threat report is no entry of the CISA catalogue, and the other way round.
func TestThreatReportsAndTheCatalogue(t *testing.T) {
	kev := model.Bundle{Kind: model.BundleSignals, Path: "signals.json.gz", Records: 2, Feed: "cisa-kev", FeedTime: feedTime, URL: "https://kev.example/", Licence: "x"}
	signals, err := Parse(kev, []byte(`{"kind":"signals","schema_version":"1.0","feed":"cisa-kev","feed_time":"2026-12-23T18:00:00Z","url":"https://kev.example/","licence":"x","kev":[{"id":"2099-0001","added":"2099-01-02","ransomware":false},{"id":"2099-0002","added":"2099-01-02","ransomware":false}]}`))
	if err != nil {
		t.Fatal(err)
	}
	files := func() []*File {
		return []*File{
			parseRows(t, "debian", "12", `{"package":"demo","unfixed":["2099-0001","2099-0002","2099-0003","2099-0004"]}`), signals,
			// The last one is about a CVE that no package here has.
			parseIntel(t, link("CVE-2099-0002", "TT-20990101-1"), link("CVE-2099-0003", "TT-20990101-1"), link("CVE-2099-0009", "TT-20990101-1")),
		}
	}
	d := data(nil, files()...)
	host := d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"demo": pkg("1.0-1", "", "")}))
	if got := strings.Join(host.IDs(), " "); got != "CVE-2099-0001 CVE-2099-0002 CVE-2099-0003 CVE-2099-0004" {
		t.Fatalf("findings %s", got)
	}
	for id, want := range map[string][3]bool{ // CISA, threat report, known exploited
		"CVE-2099-0001": {true, false, true}, "CVE-2099-0002": {true, true, true}, "CVE-2099-0003": {false, true, true}, "CVE-2099-0004": {},
	} {
		f := d.Finding(host, id, nil)
		if got := [3]bool{f.KEV, len(f.ThreatReports) == 1, f.KnownExploited()}; got != want || f.KEV != (f.Exploited != nil) {
			t.Errorf("%s: %v, want %v", id, got, want)
		}
	}
	off := d.WithoutThreatReports()
	if f := off.Finding(host, "CVE-2099-0003", nil); f.KnownExploited() || f.ThreatReports != nil {
		t.Errorf("switched off, and the finding has %+v", f.ThreatReports)
	}
	if f := off.Finding(host, "CVE-2099-0002", nil); !f.KEV || len(d.ThreatReports("CVE-2099-0002")) != 1 {
		t.Error("switching the reports off took something else along")
	}
	withdrawn := data(&model.Index{Withdrawn: []model.Withdrawn{{ID: "CVE-2099-0002", Reason: "no flaw"}}}, files()...)
	if withdrawn.ThreatReports("CVE-2099-0002") != nil || withdrawn.ThreatReports("CVE-2099-0003") == nil {
		t.Error("withdrawn does not hold for the links")
	}
	// Taking back our own check says nothing about the report of somebody else.
	if revoked := data(&model.Index{Revoked: []string{"CVE-2099-0002"}}, files()...); len(revoked.ThreatReports("CVE-2099-0002")) != 1 {
		t.Error("a check was taken back, and its link went along")
	}
}

func TestThreatReportsBadFile(t *testing.T) {
	good := link("CVE-2099-0002", "TT-20990101-1")
	person := []string{"made_by", `"person"`, "confirmed_by", `"Jane Example"`, "confirmed_on", `"2026-12-23"`}
	with := func(edit ...string) []string { return []string{link("CVE-2099-0002", "TT-20990101-1", edit...)} }
	for _, c := range []struct {
		name  string
		links []string
		want  string
	}{
		{"order of ids", []string{good, link("CVE-2099-0001", "TT-20990101-1")}, "ascending order"},
		{"order of reports", []string{link("CVE-2099-0002", "TT-20990101-2"), good}, "ascending order"},
		{"twice", []string{good, good}, "ascending order"},
		{"no id", with("id", ""), "no id"},
		{"id without prefix", with("id", `"2099-0002"`), "not a CVE id"},
		{"another key", with("summary", `"text"`), "unknown"},
		{"http", with("url", `"http://tti.example.org/reports/a.html"`), "not an https address on"},
		{"another site", with("url", `"https://example.org/reports/a.html"`), "not an https address on"},
		{"a site that begins the same", with("url", `"https://tti.example.org.evil.example/a.html"`), "not an https address on"},
		{"a user name", with("url", `"https://tti.example.org@evil.example/a.html"`), "not an https address on"},
		{"the site alone", with("url", `"`+site+`"`), "not an https address on"},
		{"up", with("url", `"`+site+`reports/../x.html"`), "not an https address on"},
		{"a query", with("url", `"`+site+`reports/a.html?next=//evil.example"`), "not an https address on"},
		{"script", with("url", `"javascript:alert(1)"`), "not an https address on"},
		{"markup", with("url", `"`+site+`\u003cb\u003e"`), "not an https address on"},
		{"no proof", with("proofs", `[]`), "1 to 10 proofs"},
		{"too many proofs", with("proofs", `["https://a.example/"`+strings.Repeat(`,"https://a.example/"`, 10)+`]`), "1 to 10 proofs"},
		{"proof with script", with("proofs", `["javascript:alert(1)"]`), "a proof is not"},
		{"proof with a user", with("proofs", `["https://a@b.example/"]`), "a proof is not"},
		{"proof with a quote", with("proofs", `["https://a.example/\""]`), "a proof is not"},
		{"observed by rule", with("activity", `"observed in the wild"`), "no proof of an exploitation"},
		{"other words", with("activity", `"no in-the-wild use reported"`), "no proof of an exploitation"},
		{"other words of a person", with(append(person, "activity", `"mentioned"`)...), "no proof of an exploitation"},
		{"made by nobody", with("made_by", `"model"`), "made_by"},
		{"person without a name", with("made_by", `"person"`), "confirmed_by"},
		{"rule with a name", with("confirmed_by", `"Jane Example"`), "confirmed_by"},
		{"name on two lines", with(append(person, "confirmed_by", `"A\nB"`)...), "confirmed_by"},
		{"title on two lines", with("title", `"A\nB"`), "title"},
		{"title that turns around", with("title", `"A\u202eB"`), "title"},
		{"long title", with("title", `"`+strings.Repeat("x", 301)+`"`), "title"},
		{"no day", with("as_of", `"2026-02-30"`), "as_of"},
		{"no month", with("last_reported", `"2026-13"`), "last_reported"},
		{"later than the statement", with("last_reported", `"2026-12-23"`), "later than as_of"},
		{"no time", with("read_at", ""), "read_at"},
		{"report id", with("report", `"TT 1"`), "id of a report"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := Parse(intelEntry(len(c.links)), []byte(intelText(c.links...)))
			if err == nil {
				t.Fatalf("accepted: %+v", f.threats)
			}
			contains(t, "error", err.Error(), c.want)
		})
	}
	text := intelText(good)
	for name, c := range map[string][3]string{
		"publisher":      {`"TRUV.IS"`, `""`, "publisher"},
		"site over http": {site + `","licence`, "http://tti.example.org/" + `","licence`, "url is"},
		"another feed":   {`"feed":"tti"`, `"feed":"other"`, "feed is"},
		"another time":   {"18:00:00Z\",\"url", "19:00:00Z\",\"url", "feed_time is"},
		"key twice":      {`"reports":3`, `"reports":3,"reports":3`, "duplicate"},
		"no reports":     {`"reports":3`, `"reports":0`, "reports is not"},
		"rows in it":     {`"reports":3`, `"reports":3,"ecosystem":"deb"`, "links have no"},
		"half":           {`"links":[`, `"links":`, ""},
	} {
		if _, err := Parse(intelEntry(1), []byte(strings.Replace(text, c[0], c[1], 1))); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			contains(t, name, err.Error(), c[2])
		}
	}
	if _, err := Parse(intelEntry(2), []byte(text)); err == nil {
		t.Error("another number of links than in the index was accepted")
	}
	entry := intelEntry(1)
	entry.URL = "https://tti.example.org/reports"
	if _, err := Parse(entry, []byte(strings.Replace(text, site+`","licence`, entry.URL+`","licence`, 1))); err == nil {
		t.Error("an address that is no site was accepted as one")
	}
	if _, err := Parse(intelEntry(1), []byte(strings.Repeat(" ", model.MaxIntelBytes)+text)); err == nil {
		t.Error("a file over the cap was accepted")
	}
}

// The parser and the schema agree on the fixtures of the schema and on the file
// of this repository.
func TestThreatReportsAgreeWithTheSchema(t *testing.T) {
	root := spectest.RepoRoot(t)
	entryOf := func(raw []byte) model.Bundle {
		var doc struct {
			Feed     string            `json:"feed"`
			FeedTime time.Time         `json:"feed_time"`
			URL      string            `json:"url"`
			Licence  string            `json:"licence"`
			Links    []json.RawMessage `json:"links"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return model.Bundle{Kind: model.BundleIntel, Feed: doc.Feed, FeedTime: doc.FeedTime, URL: doc.URL, Licence: doc.Licence, Records: len(doc.Links)}
	}
	n := 0
	for _, f := range spectest.Fixtures(t) {
		if f.Kind != "intel" {
			continue
		}
		n++
		if _, err := Parse(entryOf(f.Data), f.Data); (err == nil) != f.Valid {
			t.Errorf("%s: valid %v, the parser says %v", f.Name, f.Valid, err)
		}
	}
	if n < 5 {
		t.Errorf("only %d fixtures", n)
	}
	raw, err := os.ReadFile(filepath.Join(root, "content", "intel", "tti.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.IntelID, raw); err != nil {
		t.Error(err)
	}
	if _, err := Parse(entryOf(raw), raw); err != nil {
		t.Error(err)
	}
}
