package content

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

const ttiPath = "intel/tti.json"

// intelBundle is a file with links to threat reports, one per CVE number.
func intelBundle(t testing.TB, at time.Time, title string, cves ...string) testBundle {
	t.Helper()
	const site = "https://tti.example.org/"
	var links []string
	for _, cve := range cves {
		links = append(links, fmt.Sprintf(`{"id":"CVE-2099-%s","report":"TT-20990101-1","title":%q,"url":"%sreports/TT-20990101-1-a.html","activity":"exploited in the wild","as_of":"2026-12-22","proofs":["https://example.org/proof"],"made_by":"rule","read_at":"2026-12-22T10:00:00Z"}`, cve, title, site))
	}
	stamp := at.UTC().Format(time.RFC3339)
	raw := fmt.Sprintf(`{"kind":"intel","schema_version":"1.0","feed":"tti","feed_time":%q,"url":%q,"licence":"Cite and link","publisher":"TRUV.IS","reports":3,"links":[%s]}`, stamp, site, strings.Join(links, ","))
	e := model.Bundle{Kind: model.BundleIntel, Records: len(cves), Feed: "tti", FeedTime: at, URL: site, Licence: "Cite and link", RawSize: int64(len(raw))}
	e.Path = model.BundlePath(e)
	return testBundle{entry: e, data: []byte(raw)}.sealed()
}

// publishLinks publishes an index of schema version 1.3.
func (f *fixture) publishLinks(version int64, list ...testBundle) {
	f.t.Helper()
	f.publish(version, threeDetections(f.t), f.withBundles(list...), func(idx *model.Index) {
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema13, model.IndexMinEngine13
	})
}

func titleOf(set *Set, cve string) string {
	if r := set.Rows.ThreatReports(cve); len(r) == 1 {
		return r[0].Title
	}
	return ""
}

func TestPullThreatReports(t *testing.T) {
	f := newFixture(t)
	b := intelBundle(t, feedTime, "One", "0001", "0002")
	f.publishLinks(1, rowsBundle(t, "12", feedTime, opensslLine), b)
	set := f.mustPull()
	for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
		if titleOf(set, "CVE-2099-0001") != "One" || titleOf(set, "CVE-2099-0002") != "One" || titleOf(set, "CVE-2099-0003") != "" {
			t.Errorf("%s: %+v", name, set.Rows.ThreatReports("CVE-2099-0001"))
		}
		if info := bundleInfo(t, set, ttiPath); info.Status != model.BundleCurrent || info.Records != 2 || info.Feed != "tti" || info.Licence != "Cite and link" {
			t.Errorf("%s: %+v", name, info)
		}
		if affected(set, "12") != "CVE-2099-0001" {
			t.Errorf("%s: the rows are gone", name)
		}
		validateContentInfo(t, set.Info(testNow))
	}
	// A directory without a state works the same.
	dir, err := loadDir(f.source, f.trust, false, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if titleOf(dir, "CVE-2099-0001") != "One" {
		t.Error("LoadDir has no links")
	}
	// Links and no rows are no content to scan with.
	f.publish(2, nil, f.withBundles(b), func(idx *model.Index) {
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema13, model.IndexMinEngine13
	})
	if set := f.mustPull(); !set.Empty() {
		t.Error("a set with nothing but links counts as content")
	}
	// Taking the file out of the index takes it out of the scanner.
	f.publishBundles(3)
	if set := f.mustPull(); set.Rows.ThreatReports("CVE-2099-0001") != nil {
		t.Error("the links stayed")
	}
}

// Every loader rule of SPEC section 7.1 holds for the links. A bad file never
// replaces a good one, and the rest of the set is not touched.
func TestNegativeThreatReports(t *testing.T) {
	later := feedTime.Add(time.Hour)
	next := func() testBundle { return intelBundle(t, later, "Two", "0001") }
	for _, c := range []struct {
		name  string
		make  func() testBundle
		after func(path string)
		want  string
	}{
		{"changed bytes", next, func(path string) {
			mustWrite(t, path, []byte(strings.Replace(string(mustRead(t, path)), "Two", "Bad", 1)))
		}, "sha256 mismatch"},
		{"other length", next, func(path string) { mustWrite(t, path, append(mustRead(t, path), ' ')) }, "size mismatch"},
		{"not there", next, func(path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, "not found at the source"},
		{"packed", func() testBundle {
			b := next()
			b.data = packed(t, string(b.data))
			b = b.sealed()
			b.entry.RawSize = b.entry.Size
			return b
		}, nil, "invalid"},
		{"other number of links", func() testBundle { b := next(); b.entry.Records = 2; return b }, nil, "the index says 2"},
		{"a page on another site", func() testBundle {
			b := next()
			b.data = []byte(strings.Replace(string(b.data), "https://tti.example.org/reports", "https://ttj.example.org/reports", 1))
			return b.sealed()
		}, nil, "not an https address on"},
		{"a page over http", func() testBundle {
			b := next()
			b.data = []byte(strings.Replace(string(b.data), "https://tti.example.org/reports", "http://tti.example.org/reports", 1))
			b = b.sealed()
			b.entry.RawSize = b.entry.Size
			return b
		}, nil, "not an https address on"},
		{"another feed time than in the index", func() testBundle { b := next(); b.entry.FeedTime = later.Add(time.Minute); return b }, nil, "feed_time is"},
		{"feed_time goes back", func() testBundle { return intelBundle(t, feedTime.Add(-time.Hour), "Old", "0001") }, nil, "feed_time goes back"},
		{"from the future", func() testBundle { return intelBundle(t, testNow.Add(48*time.Hour), "Two", "0001") }, nil, "later than the index"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.publishLinks(1, rowsBundle(t, "12", feedTime, opensslLine), intelBundle(t, feedTime, "One", "0001"))
			f.mustPull()
			f.publishLinks(2, rowsBundle(t, "12", feedTime, opensslLine), c.make())
			if c.after != nil {
				c.after(filepath.Join(f.source, filepath.FromSlash(ttiPath)))
			}
			set := f.mustPull()
			for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
				info := bundleInfo(t, set, ttiPath)
				if info.Status != model.BundleLastGood || !strings.Contains(info.Reason, c.want) || titleOf(set, "CVE-2099-0001") != "One" {
					t.Errorf("%s: %+v, title %q, want the last good copy and a reason with %q", name, info, titleOf(set, "CVE-2099-0001"), c.want)
				}
				if set.Index.ContentVersion != 2 || affected(set, "12") != "CVE-2099-0001" || len(set.Detections) != 3 {
					t.Errorf("%s: the rest of the set suffered", name)
				}
				validateContentInfo(t, set.Info(testNow))
			}
			// Without a last good copy there are no links, and the report says why.
			g := newFixture(t)
			g.publishLinks(1, c.make())
			if c.after != nil {
				c.after(filepath.Join(g.source, filepath.FromSlash(ttiPath)))
			}
			if c.name == "feed_time goes back" {
				return
			}
			set = g.mustPull()
			if info := bundleInfo(t, set, ttiPath); info.Status != model.BundleMissing || set.Rows.ThreatReports("CVE-2099-0001") != nil || len(set.Detections) != 3 {
				t.Errorf("without a last good copy: %+v", info)
			}
		})
	}
}

// What an index may not say about the links.
func TestNegativeThreatReportsIndex(t *testing.T) {
	for name, change := range map[string]func(*model.Index){
		"schema version 1.2":       func(idx *model.Index) { idx.SchemaVersion = model.IndexSchema12 },
		"schema version 1.1":       func(idx *model.Index) { idx.SchemaVersion = model.IndexSchema11 },
		"schema version 1.0":       func(idx *model.Index) { idx.SchemaVersion = model.IndexSchema10 },
		"an engine too low":        func(idx *model.Index) { idx.MinEngine = model.IndexMinEngine12 },
		"another path":             func(idx *model.Index) { idx.Bundles[0].Path = "intel/other.json" },
		"a path that leaves":       func(idx *model.Index) { idx.Bundles[0].Path = "intel/../../tti.json" },
		"raw_size is another size": func(idx *model.Index) { idx.Bundles[0].RawSize++ },
		"over the cap": func(idx *model.Index) {
			idx.Bundles[0].Size, idx.Bundles[0].RawSize = model.MaxIntelBytes+1, model.MaxIntelBytes+1
		},
		"a batch": func(idx *model.Index) {
			idx.Bundles[0].Batch = &model.BatchApproval{ApprovedBy: "Jane Example", ReportSHA256: strings.Repeat("ab", 32)}
		},
		"twice": func(idx *model.Index) { idx.Bundles = append(idx.Bundles, idx.Bundles[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.publish(1, threeDetections(t), f.withBundles(intelBundle(t, feedTime, "One", "0001")), func(idx *model.Index) {
				idx.SchemaVersion, idx.MinEngine = model.IndexSchema13, model.IndexMinEngine13
			}, change)
			f.rejectedPull(ErrInvalidIndex)
		})
	}
}

// An engine from before the links, such as 0.4.0 of version 1, says that it is too
// old, and not that the index is damaged.
func TestOlderEngineAndThreatReports(t *testing.T) {
	f := newFixture(t)
	f.publishLinks(1, intelBundle(t, feedTime, "One", "0001"))
	for _, version := range []string{"0.3.0", "0.4.0"} {
		if err := f.rejectedPull(ErrEngineTooOld, func(o *PullOptions) { o.EngineVersion = version }); !strings.Contains(err.Error(), model.IndexMinEngine13) || !strings.Contains(err.Error(), version) {
			t.Errorf("engine %s does not name both versions: %v", version, err)
		}
	}
}
