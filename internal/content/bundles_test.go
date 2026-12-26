package content

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/rows"
)

var feedTime = testNow.Add(-24 * time.Hour)

func packed(t testing.TB, raw string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// testBundle is one rows file with its index entry.
type testBundle struct {
	entry model.Bundle
	data  []byte
}

// rowsBundle builds a rows file with invented statements about Debian.
func rowsBundle(t testing.TB, release string, at time.Time, lines ...string) testBundle {
	t.Helper()
	return rowsBundleOf(t, "test-feed", release, at, lines...)
}

func rowsBundleOf(t testing.TB, feed, release string, at time.Time, lines ...string) testBundle {
	t.Helper()
	yes := true
	e := model.Bundle{
		Kind: model.BundleRows, Distro: "debian", Release: release, Complete: &yes, Records: len(lines),
		Feed: feed, FeedTime: at, URL: "https://feed.example/{id}", Licence: "CC0-1.0",
	}
	e.Path = model.BundlePath(e)
	raw := fmt.Sprintf(`{"kind":"rows","schema_version":"1.0","distro":"debian","release":%q,"ecosystem":"deb","package_kind":"source","feed":%q,"feed_time":%q,"url":"https://feed.example/{id}","licence":"CC0-1.0"}`,
		release, feed, at.UTC().Format(time.RFC3339)) + "\n" + strings.Join(lines, "\n") + "\n"
	b := testBundle{entry: e, data: packed(t, raw)}
	b.entry.RawSize = int64(len(raw))
	return b.sealed()
}

// sealed sets size and digest of the packed bytes.
func (b testBundle) sealed() testBundle {
	b.entry.Size, b.entry.SHA256 = int64(len(b.data)), sha256Hex(b.data)
	return b
}

const opensslLine = `{"package":"openssl","unfixed":["2099-0001"]}`

func opensslFixed(version string) string {
	return `{"package":"openssl","fixed":{"` + version + `":["2099-0001"]}}`
}

// publishBundles publishes three detections and the given bundles.
func (f *fixture) publishBundles(version int64, list ...testBundle) []byte {
	f.t.Helper()
	return f.publish(version, threeDetections(f.t), f.withBundles(list...))
}

func (f *fixture) withBundles(list ...testBundle) func(*model.Index) {
	return func(idx *model.Index) {
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema11, model.IndexMinEngine11
		for _, b := range list {
			idx.Bundles = append(idx.Bundles, b.entry)
			mustWrite(f.t, filepath.Join(f.source, filepath.FromSlash(b.entry.Path)), b.data)
		}
	}
}

func debian(version string) *model.Facts {
	return &model.Facts{
		OS:  &model.OSFact{ID: "debian", VersionID: version},
		Pkg: map[string]model.PkgFact{"libssl3": {Version: "3.0-1", Source: "openssl", Manager: model.ManagerDpkg}},
	}
}

func affected(set *Set, version string) string {
	return strings.Join(set.Rows.Host(debian(version)).IDs(), " ")
}

func bundleInfo(t testing.TB, set *Set, path string) model.BundleInfo {
	t.Helper()
	for _, b := range set.Info(testNow).Bundles {
		if b.Path == path {
			return b
		}
	}
	t.Fatalf("the report does not mention %s", path)
	return model.BundleInfo{}
}

const deb12 = "rows/debian-12.jsonl.gz"

func TestPullBundles(t *testing.T) {
	f := newFixture(t)
	b := rowsBundle(t, "12", feedTime, opensslLine)
	b.entry.Batch = &model.BatchApproval{ApprovedBy: "Jane Example", ReportSHA256: strings.Repeat("ab", 32)}
	f.publishBundles(1, b, rowsBundle(t, "13", feedTime, opensslFixed("2.0-1")))
	set := f.mustPull()
	for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
		if got := affected(set, "12"); got != "CVE-2099-0001" {
			t.Errorf("%s: debian 12 affected by %q", name, got)
		}
		if got := affected(set, "13"); got != "" {
			t.Errorf("%s: debian 13 affected by %q", name, got)
		}
		info := bundleInfo(t, set, deb12)
		if info.Status != model.BundleCurrent || info.Reason != "" || info.ApprovedBy != "Jane Example" || info.Rows != 1 || info.Records != 1 || !info.FeedTime.Equal(feedTime) {
			t.Errorf("%s: %+v", name, info)
		}
		validateContentInfo(t, set.Info(testNow))
	}
	st, err := status(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Active.Bundles) != 2 || st.Active.Bundles[0].Path != deb12 || st.Active.Bundles[0].Records != 1 || st.Active.Bundles[0].ApprovedBy != "Jane Example" {
		t.Errorf("status shows %+v", st.Active.Bundles)
	}
	// The same index again changes nothing on disk.
	before := f.snapshot()
	f.mustPull()
	if f.snapshot() != before {
		t.Error("a second pull of the same index changed the state directory")
	}
}

func mustLoad(t testing.TB, f *fixture) *Set {
	t.Helper()
	set, err := loadActive(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// Every way in which a file can be bad, with a last good copy and without.
// The set is activated in both cases, and the bad file never replaces
// anything.
func TestNegativeBadBundle(t *testing.T) {
	good := func(t *testing.T) testBundle {
		return rowsBundle(t, "12", feedTime.Add(time.Hour), opensslFixed("9.0-1"))
	}
	cases := []struct {
		name string
		make func(t *testing.T) testBundle
		// after changes the published file.
		after func(t *testing.T, path string)
		want  string
	}{
		{"changed bytes", good, func(t *testing.T, path string) {
			data := mustRead(t, path)
			data[len(data)/2] ^= 1
			mustWrite(t, path, data)
		}, "sha256 mismatch"},
		{"other length", good, func(t *testing.T, path string) { mustWrite(t, path, append(mustRead(t, path), 'x')) }, "size mismatch"},
		{"not there", good, func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, "not found at the source"},
		{"unpacks to more than raw_size", func(t *testing.T) testBundle {
			b := good(t)
			b.entry.RawSize--
			return b
		}, nil, "unpacks to more than"},
		{"unpacks to less than raw_size", func(t *testing.T) testBundle {
			b := good(t)
			b.entry.RawSize++
			return b
		}, nil, "the index says"},
		{"a bomb", func(t *testing.T) testBundle {
			b := good(t)
			b.data = packed(t, strings.Repeat("\n", 100<<20))
			return b.sealed()
		}, nil, "unpacks to more than"},
		{"not gzip", func(t *testing.T) testBundle {
			b := good(t)
			b.data = []byte("plain text")
			return b.sealed()
		}, nil, "not a gzip file"},
		{"other number of records", func(t *testing.T) testBundle {
			b := good(t)
			b.entry.Records = 7
			return b
		}, nil, "the index says 7"},
		{"header of another release", func(t *testing.T) testBundle {
			b := good(t)
			other := rowsBundle(t, "13", feedTime.Add(time.Hour), opensslFixed("9.0-1"))
			b.data, b.entry.RawSize = other.data, other.entry.RawSize
			return b.sealed()
		}, nil, "release is"},
		{"no usable line", func(t *testing.T) testBundle {
			return rowsBundle(t, "12", feedTime.Add(time.Hour), `{"package":"openssl","exec":"id"}`)
		}, nil, "no line is usable"},
		{"package twice", func(t *testing.T) testBundle {
			return rowsBundle(t, "12", feedTime.Add(time.Hour), opensslLine, opensslLine)
		}, nil, "not repeated"},
		{"feed_time goes back", func(t *testing.T) testBundle {
			return rowsBundle(t, "12", feedTime.Add(-time.Second), opensslFixed("9.0-1"))
		}, nil, "feed_time goes back"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			publish := func(f *fixture, version int64) {
				b := c.make(t)
				f.publishBundles(version, b, rowsBundle(t, "13", feedTime, opensslLine))
				if c.after != nil {
					c.after(t, filepath.Join(f.source, filepath.FromSlash(b.entry.Path)))
				}
			}

			t.Run("with a last good copy", func(t *testing.T) {
				f := newFixture(t)
				f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine))
				f.mustPull()
				publish(f, 2)
				set := f.mustPull()
				for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
					if set.Index.ContentVersion != 2 || len(set.Detections) != 3 {
						t.Errorf("%s: version %d with %d detections", name, set.Index.ContentVersion, len(set.Detections))
					}
					info := bundleInfo(t, set, deb12)
					if info.Status != model.BundleLastGood || !strings.Contains(info.Reason, c.want) || !info.FeedTime.Equal(feedTime) {
						t.Errorf("%s: %+v, want the last good copy and a reason with %q", name, info, c.want)
					}
					// The good copy has no fix. The bad file says 9.0-1.
					r := set.Rows.Host(debian("12"))
					if f := set.Rows.Finding(r, "CVE-2099-0001", nil); f == nil || f.FixedVersion != "" {
						t.Errorf("%s: finding %+v", name, f)
					}
					if len(r.Incomplete) != 1 || !strings.Contains(r.Incomplete[0], feedTime.Format(time.RFC3339)) || !strings.Contains(r.Incomplete[0], c.want) {
						t.Errorf("%s: a host is told %q", name, r.Incomplete)
					}
					if affected(set, "13") == "" {
						t.Errorf("%s: the other file is gone", name)
					}
					validateContentInfo(t, set.Info(testNow))
				}
				// A correct file ends it, also with the feed_time of the one
				// that was refused.
				if c.name != "feed_time goes back" {
					f.publishBundles(3, good(t))
					set = f.mustPull()
					if info := bundleInfo(t, set, deb12); info.Status != model.BundleCurrent || info.Reason != "" {
						t.Errorf("after the repair: %+v", info)
					}
				}
			})

			t.Run("without one", func(t *testing.T) {
				f := newFixture(t)
				publish(f, 1)
				set := f.mustPull()
				if c.name == "feed_time goes back" {
					if info := bundleInfo(t, set, deb12); info.Status != model.BundleCurrent {
						t.Errorf("the first copy of a file has nothing to go back from: %+v", info)
					}
					return
				}
				for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
					info := bundleInfo(t, set, deb12)
					if info.Status != model.BundleMissing || !strings.Contains(info.Reason, c.want) || info.Rows != 0 {
						t.Errorf("%s: %+v, want missing and a reason with %q", name, info, c.want)
					}
					r := set.Rows.Host(debian("12"))
					if len(r.IDs()) != 0 || len(r.Incomplete) != 2 || !strings.Contains(r.Incomplete[1], "no version data for debian 12") {
						t.Errorf("%s: a host is told %q", name, r.Incomplete)
					}
					if affected(set, "13") == "" || len(set.Detections) != 3 {
						t.Errorf("%s: the rest of the set is gone", name)
					}
					validateContentInfo(t, set.Info(testNow))
				}
			})
		})
	}
}

// The last good copy survives any number of bad files, and restarts.
func TestLastGoodCopyStays(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine))
	f.mustPull()
	for version := int64(2); version < 6; version++ {
		b := rowsBundle(t, "12", feedTime.Add(time.Duration(version)*time.Hour), opensslFixed("9.0-1"))
		b.entry.Records = 9
		f.publishBundles(version, b)
		set := f.mustPull()
		if info := bundleInfo(t, set, deb12); info.Status != model.BundleLastGood || !info.FeedTime.Equal(feedTime) {
			t.Fatalf("version %d: %+v", version, info)
		}
		before := f.snapshot()
		f.mustPull()
		if f.snapshot() != before {
			t.Fatalf("version %d: pulling the same index again changed the state", version)
		}
	}
	// The refused files had newer times. Only the copy in use counts.
	f.publishBundles(6, rowsBundle(t, "12", feedTime.Add(time.Hour), opensslFixed("9.0-1")))
	if info := bundleInfo(t, f.mustPull(), deb12); info.Status != model.BundleCurrent {
		t.Errorf("%+v", info)
	}
}

// The reason in a report is that of the latest pull, also when the index did
// not change in between.
func TestReasonIsRenewed(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine))
	path := filepath.Join(f.source, filepath.FromSlash(deb12))
	good := mustRead(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.mustPull()
	if info := bundleInfo(t, mustLoad(t, f), deb12); !strings.Contains(info.Reason, "not found") {
		t.Errorf("%+v", info)
	}
	mustWrite(t, path, []byte("cut"))
	f.mustPull()
	if info := bundleInfo(t, mustLoad(t, f), deb12); !strings.Contains(info.Reason, "size mismatch") {
		t.Errorf("%+v", info)
	}
	mustWrite(t, path, good)
	f.mustPull()
	if info := bundleInfo(t, mustLoad(t, f), deb12); info.Status != model.BundleCurrent {
		t.Errorf("%+v", info)
	}
}

// Taking a feed out of the index takes it out of the scanner, last good copy
// included. A file of another feed under the same path does not bring the old
// one back either.
func TestRemovedFeedIsGone(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine), rowsBundle(t, "13", feedTime, opensslLine))
	f.mustPull()
	bad := rowsBundle(t, "13", feedTime, opensslLine)
	bad.entry.Feed, bad.entry.Records = "other-feed", 5
	f.publishBundles(2, bad)
	set := f.mustPull()
	if info := bundleInfo(t, set, "rows/debian-13.jsonl.gz"); info.Status != model.BundleMissing || info.Feed != "other-feed" {
		t.Errorf("%+v", info)
	}
	if got := affected(set, "12") + affected(set, "13"); got != "" {
		t.Errorf("rows of a removed feed: %q", got)
	}
	f.publishBundles(3)
	set = f.mustPull()
	if set.Rows.Bundles() != nil {
		t.Errorf("bundles %+v", set.Rows.Bundles())
	}
	// The set before stays as last known good. The one before that is gone.
	matches, err := filepath.Glob(filepath.Join(f.state, setsDirName, "*", "rows", "*"))
	if err != nil || len(matches) != 0 {
		t.Errorf("files of a removed feed are left: %v %v", matches, err)
	}
}

// Data that an index took out does not come back, whatever happens to the file
// that replaces it. The set with it is still there as the last known good one.
func TestRemovedCopyStaysGone(t *testing.T) {
	for name, next := range map[string]func() testBundle{
		"the new file arrives damaged": func() testBundle {
			b := rowsBundle(t, "12", feedTime.Add(time.Hour), opensslLine)
			b.data = append(bytes.Clone(b.data), 0)
			return b
		},
		"the new file is older": func() testBundle { return rowsBundle(t, "12", feedTime.Add(-time.Hour), opensslLine) },
	} {
		f := newFixture(t)
		f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslFixed("0.5-1"))) // wrong: the host counts as clean
		f.mustPull()
		f.publishBundles(2)
		if set := f.mustPull(); set.Rows.Covers(debian("12").OS) {
			t.Fatalf("%s: the path is not gone", name)
		}
		b := next()
		f.publishBundles(3, b)
		info, set := bundleInfo(t, f.mustPull(), deb12), mustLoad(t, f)
		if name == "the new file is older" {
			// Nothing is in use that it could be older than.
			if info.Status != model.BundleCurrent || affected(set, "12") == "" {
				t.Errorf("%s: %+v", name, info)
			}
			continue
		}
		if info.Status != model.BundleMissing || set.Rows.Covers(debian("12").OS) {
			t.Errorf("%s: %+v", name, info)
		}
	}
}

// A time after the one of the index is wrong. It must not keep the correct
// files out that follow.
func TestFeedTimeInTheFuture(t *testing.T) {
	far := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", far, opensslFixed("0.5-1")), rowsBundle(t, "13", feedTime, opensslLine))
	set := f.mustPull()
	if info := bundleInfo(t, set, deb12); info.Status != model.BundleMissing || !strings.Contains(info.Reason, "later than the index") {
		t.Errorf("%+v", info)
	}
	if affected(set, "13") == "" {
		t.Error("the other file is not in use")
	}
	f.publishBundles(2, rowsBundle(t, "12", feedTime, opensslLine))
	if set := f.mustPull(); bundleInfo(t, set, deb12).Status != model.BundleCurrent || affected(set, "12") == "" {
		t.Errorf("the correct file: %+v", bundleInfo(t, set, deb12))
	}

	// An engine without this rule has stored such a copy.
	entry := rowsBundle(t, "12", far, opensslFixed("0.5-1"))
	want := rowsBundle(t, "12", feedTime, opensslLine)
	l := &bundleLoader{idx: &model.Index{GeneratedAt: feedTime.Add(time.Hour)}, previous: func(string) []held {
		return []held{{entry: entry.entry, read: func() ([]byte, error) { return entry.data, nil }}}
	}}
	w := &bundleWork{want: want.entry, packed: want.data}
	if l.open(w); w.err != nil || w.file == nil {
		t.Errorf("next to a stored copy from 2099: %v", w.err)
	}
	w = &bundleWork{want: want.entry, packed: want.data[1:]}
	if l.open(w); w.err == nil || w.file != nil {
		t.Errorf("a damaged file next to it: %v, in use %v", w.err, w.file != nil)
	}
}

// The clocks of two publishers have nothing to do with each other.
func TestPathMovesToAnotherFeed(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslFixed("9-1")))
	f.mustPull()
	f.publishBundles(2, rowsBundleOf(t, "other-feed", "12", feedTime.Add(-time.Second), opensslLine))
	set := f.mustPull()
	if info := bundleInfo(t, set, deb12); info.Status != model.BundleCurrent || info.Feed != "other-feed" || affected(set, "12") == "" {
		t.Errorf("%+v", info)
	}
}

// Two members with one name: a person who reads the index sees both, and only
// one is in force.
func TestNegativeRepeatedNameInIndex(t *testing.T) {
	f := newFixture(t)
	raw := f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine))
	for name, twice := range map[string]string{"bundles": `"bundles": [], "revoked":`, "revoked": `"revoked": ["CVE-2099-0001"], "revoked":`} {
		changed := bytes.Replace(raw, []byte(`"revoked":`), []byte(twice), 1)
		if bytes.Equal(raw, changed) {
			t.Fatal("nothing was changed")
		}
		if _, err := parseIndex(changed, model.EngineVersion); !errors.Is(err, ErrInvalidIndex) || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("%s twice: %v", name, err)
		}
	}
}

// A revocation reaches the last good copy too.
func TestRevocationInLastGoodCopy(t *testing.T) {
	f := newFixture(t)
	line := `{"package":"openssl","unfixed":["2099-0001","2099-0002","2099-0003"]}`
	f.publishBundles(1, rowsBundle(t, "12", feedTime, line))
	f.mustPull()
	bad := rowsBundle(t, "12", feedTime.Add(time.Hour), line)
	bad.entry.Records = 5
	f.publish(2, threeDetections(t), f.withBundles(bad), func(idx *model.Index) {
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema12, model.IndexMinEngine12
		idx.Revoked = append(idx.Revoked, "CVE-2099-0003") // the check only, and its row stays
		idx.Withdrawn = []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}}
		idx.RevokedRows = []model.RevokedRow{{ID: "CVE-2099-0002", Distro: "debian", Release: "12", Package: "openssl"}}
	})
	set := f.mustPull()
	for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
		if got := affected(set, "12"); got != "CVE-2099-0003" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A line that is bad on its own costs one package, and the report names it.
func TestSkippedLineIsReported(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine, `{"package":"zlib","unfixed":["2099-0002"],"run":"id"}`))
	set := f.mustPull()
	info := bundleInfo(t, set, deb12)
	if info.Status != model.BundleCurrent || info.Records != 1 || len(info.Skipped) != 1 || info.Skipped[0].Name != "zlib" || info.Skipped[0].Line != 3 {
		t.Errorf("%+v", info)
	}
	if affected(set, "12") == "" {
		t.Error("the good line is gone")
	}
	validateContentInfo(t, set.Info(testNow))
	// "content status" reads the state only. It names the line too, so that a release with such a file is not delivered.
	state, err := Status(f.state)
	if err != nil {
		t.Fatal(err)
	}
	stored := state.Active.Bundles[0]
	if stored.Status != model.BundleCurrent || stored.Records != 1 || len(stored.Skipped) != 1 || stored.Skipped[0] != info.Skipped[0] {
		t.Errorf("status: %+v", stored)
	}
}

// Damage in the state directory is found, and the previous set takes over.
func TestDamagedStoredBundle(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine))
	f.mustPull()
	f.publishBundles(2, rowsBundle(t, "12", feedTime.Add(time.Hour), opensslFixed("9.0-1")))
	f.mustPull()
	doc, _, err := readState(f.state)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.state, setsDirName, doc.Active.Dir, filepath.FromSlash(deb12))
	data := mustRead(t, path)
	data[len(data)-1] ^= 1
	mustWrite(t, path, data)
	set := mustLoad(t, f)
	if !set.LastKnownGood || set.Index.ContentVersion != 1 {
		t.Errorf("version %d, last known good %v", set.Index.ContentVersion, set.LastKnownGood)
	}
	// The next pull writes the set again.
	if set := f.mustPull(); set.Index.ContentVersion != 2 || mustLoad(t, f).LastKnownGood {
		t.Error("the pull did not repair the set")
	}
}

// What is staged is read back before it becomes active, bundles included.
func TestStagedBundleIsReadBack(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine))
	f.mustPull()
	before := f.snapshot()
	f.publishBundles(2, rowsBundle(t, "12", feedTime.Add(time.Hour), opensslFixed("9.0-1")))
	set, err := f.pull(func(o *PullOptions) {
		o.hooks = &pullHooks{afterStage: func(dir string) {
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(deb12))); err != nil {
				t.Error(err)
			}
		}}
	})
	if !errors.Is(err, ErrActivation) || set == nil || !set.LastKnownGood || affected(set, "12") == "" {
		t.Errorf("set %v, error %v", set, err)
	}
	if f.snapshot() != before {
		t.Error("the state directory changed")
	}
}

func TestNegativeIndexWithBundles(t *testing.T) {
	platform := model.PlatformSupport{Distro: "debian", Release: "11", EndOfSupport: "2026-08-31", URL: "https://a.example/"}
	for _, c := range []struct {
		name string
		edit func(idx *model.Index)
	}{
		{"bundles in an index of version 1.0", func(idx *model.Index) { idx.SchemaVersion = model.IndexSchema10 }},
		{"platforms in an index of version 1.0", func(idx *model.Index) {
			idx.SchemaVersion, idx.Bundles, idx.Platforms = model.IndexSchema10, nil, []model.PlatformSupport{platform}
		}},
		{"min_engine that cannot read bundles", func(idx *model.Index) { idx.MinEngine = "0.1.0" }},
		{"unknown version", func(idx *model.Index) { idx.SchemaVersion = "1.2" }},
		{"path out of the content base", func(idx *model.Index) { idx.Bundles[0].Path = "rows/../../debian-12.jsonl.gz" }},
		{"absolute path", func(idx *model.Index) { idx.Bundles[0].Path = "/etc/passwd" }},
		{"path of another release", func(idx *model.Index) { idx.Bundles[0].Path = "rows/debian-13.jsonl.gz" }},
		{"path twice", func(idx *model.Index) { idx.Bundles = append(idx.Bundles, idx.Bundles[0]) }},
		{"too large packed", func(idx *model.Index) { idx.Bundles[0].Size = model.MaxBundleBytes + 1 }},
		{"too large unpacked", func(idx *model.Index) { idx.Bundles[0].RawSize = model.MaxBundleRawBytes + 1 }},
		{"too large together", func(idx *model.Index) {
			for i := range 9 {
				b := idx.Bundles[0]
				b.Release, b.RawSize = fmt.Sprint(20+i), model.MaxBundleRawBytes
				b.Path = model.BundlePath(b)
				idx.Bundles = append(idx.Bundles, b)
			}
		}},
		{"rows without complete", func(idx *model.Index) { idx.Bundles[0].Complete = nil }},
		{"no licence", func(idx *model.Index) { idx.Bundles[0].Licence = "" }},
		{"batch without a name", func(idx *model.Index) {
			idx.Bundles[0].Batch = &model.BatchApproval{ReportSHA256: strings.Repeat("ab", 32)}
		}},
		{"batch with a hostile name", func(idx *model.Index) {
			idx.Bundles[0].Batch = &model.BatchApproval{ApprovedBy: "Jane\u202e", ReportSHA256: strings.Repeat("ab", 32)}
		}},
		{"release twice", func(idx *model.Index) { idx.Platforms = []model.PlatformSupport{platform, platform} }},
		{"day that does not exist", func(idx *model.Index) {
			p := platform
			p.EndOfSupport = "2026-02-31"
			idx.Platforms = []model.PlatformSupport{p}
		}},
		{"revoked row without a package", func(idx *model.Index) {
			idx.RevokedRows = []model.RevokedRow{{ID: "CVE-2099-0001", Distro: "debian", Release: "12"}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine))
			f.mustPull()
			f.publish(2, threeDetections(t), f.withBundles(rowsBundle(t, "12", feedTime, opensslLine)), c.edit)
			f.rejectedPull(ErrInvalidIndex)
		})
	}
}

// An index for a newer engine says so, also when it has fields that this
// engine does not know.
func TestNewerIndexNamesTheEngine(t *testing.T) {
	f := newFixture(t)
	raw := f.publish(1, threeDetections(t), func(idx *model.Index) { idx.MinEngine = "9.0.0" })
	raw = bytes.Replace(raw, []byte(`"schema_version": "1.0"`), []byte(`"schema_version": "2.0", "wonders": []`), 1)
	f.publishIndex(raw, f.priv)
	if _, err := f.pull(); !errors.Is(err, ErrEngineTooOld) || errors.Is(err, ErrInvalidIndex) {
		t.Errorf("error %v", err)
	}
}

// A state directory of the engine before bundles is still read, and its
// rollback floor holds.
func TestOldStateFormat(t *testing.T) {
	f := newFixture(t)
	f.publish(5, threeDetections(t))
	f.mustPull()
	path := filepath.Join(f.state, stateFileName)
	old := bytes.Replace(mustRead(t, path), []byte(`"format": 2`), []byte(`"format": 1`), 1)
	if !bytes.Contains(old, []byte(`"format": 1`)) {
		t.Fatal("the state file has another format than 2")
	}
	mustWrite(t, path, old)
	if set := mustLoad(t, f); set.Index.ContentVersion != 5 {
		t.Errorf("version %d", set.Index.ContentVersion)
	}
	f.publishBundles(4, rowsBundle(t, "12", feedTime, opensslLine))
	f.rejectedPull(ErrRollback)
	f.publishBundles(6, rowsBundle(t, "12", feedTime, opensslLine))
	if affected(f.mustPull(), "12") == "" {
		t.Error("no rows after the update")
	}
}

func TestLoadDirWithBundles(t *testing.T) {
	f := newFixture(t)
	bad := rowsBundle(t, "13", feedTime, opensslLine)
	bad.entry.Records = 4
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine), bad)
	set, err := loadDir(f.source, f.trust, false, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if affected(set, "12") == "" || bundleInfo(t, set, "rows/debian-13.jsonl.gz").Status != model.BundleMissing {
		t.Errorf("%+v", set.Rows.Bundles())
	}
	// Without an index there is nobody who says what a bundle is.
	for _, name := range []string{IndexFile, SignatureFile} {
		if err := os.Remove(filepath.Join(f.source, name)); err != nil {
			t.Fatal(err)
		}
	}
	set, err = loadDir(f.source, "", true, f.now)
	if err != nil {
		t.Fatal(err)
	}
	r := set.Rows.Host(debian("12"))
	if set.Rows != nil || len(r.Incomplete) != 1 || !strings.Contains(r.Incomplete[0], "no version data") {
		t.Errorf("rows %v, a host is told %q", set.Rows, r.Incomplete)
	}
	if r.State("CVE-2099-0001", nil) != rows.NoRow {
		t.Error("a statement without data")
	}
}

// Bundles count for the rule that a source which stops answering ends the
// pull. A single one that cannot be fetched does not.
func TestBundlesAndOutage(t *testing.T) {
	var old, next []testBundle
	for i := range maxUnavailableStreak {
		release := fmt.Sprint(10 + i)
		old = append(old, rowsBundle(t, release, feedTime, opensslLine))
		next = append(next, rowsBundle(t, release, feedTime.Add(time.Hour), opensslFixed("9.0-1")))
	}
	f := newFixture(t)
	f.publishBundles(1, old...)
	f.mustPull()
	f.publishBundles(2, next...)
	before := f.snapshot()
	cs := newContentServer(t, f.source)
	down := func(path string) bool { return strings.HasPrefix(path, "/content/rows/") }
	cs.override = func(w http.ResponseWriter, r *http.Request) bool {
		if !down(r.URL.Path) {
			return false
		}
		http.Error(w, "synthetic outage", http.StatusServiceUnavailable)
		return true
	}
	if set, err := f.pull(viaHTTPS(cs)); !errors.Is(err, errSourceDown) || set != nil {
		t.Fatalf("set %v, error %v", set, err)
	}
	if f.snapshot() != before {
		t.Error("the interrupted pull changed the state directory")
	}
	down = func(path string) bool { return path == "/content/rows/debian-12.jsonl.gz" }
	set := f.mustPull(viaHTTPS(cs))
	if info := bundleInfo(t, set, deb12); info.Status != model.BundleLastGood || !strings.Contains(info.Reason, "HTTP 503") {
		t.Errorf("%+v", info)
	}
	if info := bundleInfo(t, set, "rows/debian-13.jsonl.gz"); info.Status != model.BundleCurrent {
		t.Errorf("%+v", info)
	}
	// What the state directory has is not fetched again.
	down = func(string) bool { return false }
	set = f.mustPull(viaHTTPS(cs))
	if info := bundleInfo(t, set, deb12); info.Status != model.BundleCurrent {
		t.Errorf("%+v", info)
	}
	// Three tries in the outage and one after it.
	if n := cs.count("/content/rows/debian-13.jsonl.gz"); n != httpAttempts+1 {
		t.Errorf("%d requests for debian 13, want %d", n, httpAttempts+1)
	}
}

// Raw addresses of a repository are cached file by file for some minutes. So a
// scanner can see the new index together with files of the release before.
// None of these mixtures may make a host look clean, and the next pull repairs
// what is missing.
func TestHalfNewState(t *testing.T) {
	f := newFixture(t)
	f.publishBundles(1, rowsBundle(t, "12", feedTime, opensslLine), rowsBundle(t, "13", feedTime, opensslLine))
	cs := newContentServer(t, f.source)
	f.mustPull(viaHTTPS(cs))
	old := map[string][]byte{}
	for _, name := range []string{IndexFile, SignatureFile, deb12} {
		data, err := os.ReadFile(filepath.Join(f.source, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		old["/content/"+name] = data
	}
	// The next release has a fix, and the installed version has it.
	f.publishBundles(2, rowsBundle(t, "12", feedTime.Add(time.Hour), opensslFixed("2.0-1")), rowsBundle(t, "13", feedTime.Add(time.Hour), opensslFixed("2.0-1")))
	var stale string
	cs.override = func(w http.ResponseWriter, r *http.Request) bool {
		if data := old[r.URL.Path]; data != nil && strings.HasSuffix(r.URL.Path, stale) {
			_, _ = w.Write(data)
			return true
		}
		return false
	}
	before := f.snapshot()
	for _, name := range []string{IndexFile, SignatureFile} {
		// One of the two is old: the signature does not fit, and nothing is taken.
		stale = "/" + name
		if set, err := f.pull(viaHTTPS(cs)); !errors.Is(err, ErrVerification) || set != nil {
			t.Fatalf("old %s: set %v, error %v", name, set, err)
		}
		if f.snapshot() != before {
			t.Errorf("old %s changed the state directory", name)
		}
	}
	stale = "/" + deb12
	set := f.mustPull(viaHTTPS(cs))
	if info := bundleInfo(t, set, deb12); info.Status != model.BundleLastGood || !info.FeedTime.Equal(feedTime) || !strings.Contains(info.Reason, "mismatch") {
		t.Errorf("%+v", info)
	}
	if got := affected(set, "12"); set.Index.ContentVersion != 2 || got != "CVE-2099-0001" {
		t.Errorf("version %d, debian 12 affected by %q, want the older data", set.Index.ContentVersion, got)
	}
	if info := bundleInfo(t, set, "rows/debian-13.jsonl.gz"); info.Status != model.BundleCurrent {
		t.Errorf("%+v", info)
	}
	// A scanner that has never pulled has no older copy. It says that it knows
	// nothing about the release.
	fresh := f.mustPull(viaHTTPS(cs), func(o *PullOptions) { o.StateDir = filepath.Join(t.TempDir(), "state") })
	if info := bundleInfo(t, fresh, deb12); info.Status != model.BundleMissing || info.Reason == "" {
		t.Errorf("%+v", info)
	}
	stale = "nothing"
	set = f.mustPull(viaHTTPS(cs))
	if info := bundleInfo(t, set, deb12); info.Status != model.BundleCurrent || affected(set, "12") != "" {
		t.Errorf("after the next pull: %+v", info)
	}
}
