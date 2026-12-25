package scan

import (
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/report"
	"provaset/internal/rows"
)

// withReports adds a threat report per CVE to the feed data of a set.
func withReports(t *testing.T, set *content.Set, files map[string][]string, cves ...string) *content.Set {
	t.Helper()
	const site = "https://tti.example.org/"
	var links []string
	for _, cve := range cves {
		links = append(links, fmt.Sprintf(`{"id":%q,"report":"TT-20990101-1","title":"A report","url":"%sreports/TT-20990101-1-a.html","activity":"exploited in the wild","last_reported":"2026-11-02","as_of":"2026-12-22","proofs":["https://example.org/proof"],"made_by":"rule","read_at":"2026-12-22T10:00:00Z"}`, cve, site))
	}
	raw := fmt.Sprintf(`{"kind":"intel","schema_version":"1.0","feed":"tti","feed_time":"2026-12-23T18:00:00Z","url":%q,"licence":"Cite and link","publisher":"TRUV.IS","reports":3,"links":[%s]}`, site, strings.Join(links, ","))
	e := model.Bundle{Kind: model.BundleIntel, Path: "intel/tti.json", Records: len(cves), Feed: "tti", FeedTime: rowsTime, URL: site, Licence: "Cite and link"}
	f, err := rows.Parse(e, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	loaded := []rows.Loaded{{Entry: e, File: f, Status: model.BundleCurrent}}
	for release, lines := range files {
		complete := true
		e := model.Bundle{Kind: model.BundleRows, Path: "rows/debian-" + release + ".jsonl.gz", Distro: "debian", Release: release, Complete: &complete, Records: len(lines),
			Feed: "test-feed", FeedTime: rowsTime, URL: "https://feed.example/{id}", Licence: "CC0-1.0"}
		head := fmt.Sprintf(`{"kind":"rows","schema_version":"1.0","distro":"debian","release":%q,"ecosystem":"deb","package_kind":"source","feed":"test-feed","feed_time":"2026-12-23T18:00:00Z","url":"https://feed.example/{id}","licence":"CC0-1.0"}`, release)
		f, err := rows.Parse(e, []byte(head+"\n"+strings.Join(lines, "\n")+"\n"))
		if err != nil {
			t.Fatal(err)
		}
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	set.Rows = rows.New(loaded, nil)
	return set
}

func TestThreatReportsOnFindings(t *testing.T) {
	const own, feed, other, absent = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0999"
	set := func() *content.Set {
		return withReports(t, contentSet(t, detection(t, own)), map[string][]string{"12": {`{"package":"demo","unfixed":["2099-0002","2099-0003"]}`}}, own, feed, absent)
	}
	host := func() *fakeHost { return hostWith(debian12, [3]string{"demo", "1.0-1", ""}) }
	tr := scanOne(t, set(), host())
	var ids []string
	for _, f := range tr.Findings {
		ids = append(ids, f.ID)
	}
	if !slices.Equal(ids, []string{own, feed, other}) {
		t.Fatalf("a CVE without a finding did something: %v", ids)
	}
	for _, id := range []string{own, feed} {
		f := findingOf(tr, id)
		if len(f.ThreatReports) != 1 || f.ThreatReports[0].Report != "TT-20990101-1" || f.ThreatReports[0].Publisher != "TRUV.IS" || !f.KnownExploited() {
			t.Errorf("%s: %+v", id, f.ThreatReports)
		}
		if f.KEV || f.Exploited != nil {
			t.Errorf("%s: a threat report made an entry of the CISA catalogue", id)
		}
	}
	if f := findingOf(tr, other); f.ThreatReports != nil || f.KnownExploited() {
		t.Errorf("%s: %+v", other, f.ThreatReports)
	}
	// The report raises the finding among those of the same priority. The
	// verdict and the counts do not depend on it.
	updates := report.Updates(tr.Findings)
	if got := updates[len(updates)-1]; got.Findings[0].ID != feed || got.Exploited != 1 || got.KEV != 0 {
		t.Errorf("order of work: %s first, %d exploited, %d of them in the catalogue", got.Findings[0].ID, got.Exploited, got.KEV)
	}
	off := scanOne(t, set(), host(), func(o *Options) { o.NoThreatReports = true })
	if off.Counts != tr.Counts || len(off.Findings) != 3 {
		t.Errorf("switched off: counts %+v, were %+v", off.Counts, tr.Counts)
	}
	for _, f := range off.Findings {
		if f.KnownExploited() {
			t.Errorf("switched off, and %s has %+v", f.ID, f.ThreatReports)
		}
	}
}

// Findings of probes get the same marks.
func TestThreatReportsOnWebFindings(t *testing.T) {
	const id = "CVE-2099-0002"
	var requests atomic.Int64
	server := httptest.NewServer(demoServer("1.5", &requests))
	defer server.Close()
	set := withReports(t, contentSet(t, detection(t, id, withProbe("/"))), nil, id)
	rep := run(t, set, &lab{}, []string{server.URL})
	if f := findingOf(rep.Targets[0], id); f == nil || len(f.ThreatReports) != 1 {
		t.Errorf("%+v", f)
	}
}
