package content

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/model"
)

// The attacks on the key that may only add (docs/SPEC.md section 7.7). Whoever has
// that key, or talks the program that uses it into something, must not get further
// than this.

// adder publishes the added part beside the content of a fixture.
type adder struct {
	*fixture
	pub  model.PublicKey
	priv model.PrivateKey
}

func withAdder(t *testing.T) *adder {
	t.Helper()
	a := &adder{fixture: newFixture(t)}
	a.pub, a.priv = testKey("add-1", "adder")
	writeJSON(t, filepath.Join(a.trust, OnlyAddDir, "add-1.json"), a.pub)
	return a
}

// add publishes detections as the added part, made hoursAgo.
func (a *adder) add(hoursAgo int, dets map[string][]byte, edit ...func(*model.Index)) {
	a.t.Helper()
	made := a.now.Add(-time.Duration(hoursAgo) * time.Hour)
	part := *a.fixture
	part.source, part.priv = filepath.Join(a.source, AddedDir), a.priv
	part.publish(AddedVersion(made), dets, append([]func(*model.Index){func(idx *model.Index) {
		idx.GeneratedAt, idx.ExpiresAt = made, made.Add(14*24*time.Hour)
	}}, edit...)...)
}

// automatic makes a detection look like one that a program wrote.
func automatic(edit func(map[string]any)) func(map[string]any) {
	return func(doc map[string]any) {
		p := doc["provenance"].(map[string]any)
		p["authored_by"] = "ai-assisted"
		delete(p, "reviewed_by")
		if edit != nil {
			edit(doc)
		}
	}
}

func own(t *testing.T, id string) map[string][]byte {
	return map[string][]byte{id: detectionBytes(t, id, automatic(nil))}
}

func merged(sets ...map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for _, s := range sets {
		for k, v := range s {
			out[k] = v
		}
	}
	return out
}

// state says in short what became of the added part.
func state(set *Set) string {
	if set.AddedInfo == nil {
		return "off"
	}
	s := string(set.AddedInfo.Status)
	if set.Added != nil {
		s += " " + strings.Join(detectionIDs(set.Added), ",")
	}
	return s
}

func TestAddedIsRead(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(1, own(t, "CVE-2099-0002"))
	for _, set := range []*Set{a.mustPull(), a.mustPull()} { // the second one finds everything there
		if state(set) != "current CVE-2099-0002" || strings.Join(detectionIDs(set), ",") != "CVE-2099-0001" || set.Index.ContentVersion != 5 {
			t.Errorf("%s, %v", state(set), detectionIDs(set))
		}
		info := set.Info(a.now)
		if x := info.Added; x == nil || x.KeyID != "add-1" || x.DetectionsLoaded != 1 || x.Reason != "" || x.Stale {
			t.Errorf("%+v", x)
		}
		validateContentInfo(t, info)
	}
	set, err := loadActive(a.state, a.now)
	if err != nil || state(set) != "current CVE-2099-0002" {
		t.Fatalf("%v, %s", err, state(set))
	}
	if set, err = LoadDirTrusted(a.source, a.trust); err != nil || state(set) != "current CVE-2099-0002" {
		t.Errorf("%v, %s", err, state(set))
	}
}

// One wrong copy of a file must not give the key of a program all rights.
func TestKeysThatMayOnlyAddStandApart(t *testing.T) {
	otherPub, _ := testKey("add-2", "other")
	for _, c := range []struct {
		name        string
		put         func(a *adder)
		main, added string // part of the error, or "" when it works
	}{
		{"as it should be", func(a *adder) {}, "", ""},
		{"the key of the program among those that may do everything", func(a *adder) { writeJSON(t, filepath.Join(a.trust, "add-2.json"), otherPub) },
			`key id "add-2" begins with "add-"`, ""},
		{"the same file in both places", func(a *adder) { writeJSON(t, filepath.Join(a.trust, "add-1.json"), a.pub) }, `key id "add-1" begins with "add-"`, `is the key "add-1"`},
		{"the same key under another name", func(a *adder) {
			p := a.pub
			p.KeyID = "release-9"
			writeJSON(t, filepath.Join(a.trust, "release-9.json"), p)
		}, `is the key "add-1" of only-add`, `is the key "release-9"`},
		{"a key that may do everything among those that may only add", func(a *adder) { writeJSON(t, filepath.Join(a.trust, OnlyAddDir, "test-1.json"), a.fixture.pub) },
			`is the key "test-1" of only-add`, `key id "test-1" does not begin with "add-"`},
		{"a private key", func(a *adder) { writeJSON(t, filepath.Join(a.trust, OnlyAddDir, "add-9.json"), a.priv) }, "", "private key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := withAdder(t)
			c.put(a)
			for _, x := range []struct {
				what, want string
				load       func(string) ([]model.PublicKey, error)
			}{{"trust", c.main, LoadTrust}, {"trust that only adds", c.added, LoadTrustAdded}} {
				_, err := x.load(a.trust)
				if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
					t.Errorf("%s: %v, want %q", x.what, err, x.want)
				}
			}
		})
	}
}

// Neither part can stand in the place of the other.
func TestTheKeyThatAddsSignsNothingElse(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	before := a.mustPull()
	idx := encodeJSON(t, a.buildIndex(6, map[string][]byte{}))
	a.publishIndex(idx, a.priv)
	if _, err := a.pull(); err == nil || !strings.Contains(err.Error(), ErrUnknownKey.Error()) {
		t.Errorf("an index of the adding key replaced the content: %v", err)
	}
	if a.activeVersion() != before.Index.ContentVersion {
		t.Error("the content in use changed")
	}

	a.publish(6, own(t, "CVE-2099-0001"))
	part := *a.fixture // the key that may do everything
	part.source = filepath.Join(a.source, AddedDir)
	part.publish(AddedVersion(a.now), own(t, "CVE-2099-0002"))
	set := a.mustPull()
	if state(set) != "missing" || !strings.Contains(set.AddedInfo.Reason, ErrUnknownKey.Error()) {
		t.Errorf("%s: %+v", state(set), set.AddedInfo)
	}
}

// What takes something away is refused as a whole, and the last good copy stays.
func TestTheAddedIndexTakesNothingAway(t *testing.T) {
	yes := true
	for name, edit := range map[string]func(*model.Index){
		"revoked":   func(i *model.Index) { i.Revoked = []string{"CVE-2099-0001"} },
		"withdrawn": func(i *model.Index) { i.Withdrawn = []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}} },
		"revoked_rows": func(i *model.Index) {
			i.RevokedRows = []model.RevokedRow{{ID: "CVE-2099-0001", Distro: "debian", Release: "12", Package: "demo"}}
		},
		"bundles": func(i *model.Index) {
			i.Bundles = []model.Bundle{{Path: "rows/debian-12.jsonl.gz", Kind: model.BundleRows, Distro: "debian", Release: "12", Feed: "test-feed", FeedTime: testNow.Add(-5 * time.Hour),
				URL: "https://feed.example/{id}", Licence: "CC0-1.0", Complete: &yes, SHA256: strings.Repeat("a", 64), Size: 10, RawSize: 20, Records: 1}}
		},
		"platforms": func(i *model.Index) {
			i.Platforms = []model.PlatformSupport{{Distro: "debian", Release: "12", EndOfSupport: "2030-01-01", URL: "https://example.org"}}
		},
		"retired": func(i *model.Index) {
			i.Retired = []model.Retired{{ID: "demo", Kind: model.RetiredProgram, Name: "Demo", Matches: []string{"demo"}, URL: "https://example.org"}}
			i.SchemaVersion, i.MinEngine = model.IndexSchema14, model.IndexMinEngine14
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := withAdder(t)
			a.publish(5, own(t, "CVE-2099-0001"))
			a.add(9, own(t, "CVE-2099-0002"))
			a.mustPull()
			a.add(1, own(t, "CVE-2099-0003"), func(i *model.Index) { i.SchemaVersion, i.MinEngine = model.IndexSchema12, model.IndexMinEngine12 }, edit)
			set := a.mustPull()
			if state(set) != "last_good CVE-2099-0002" || !strings.Contains(set.AddedInfo.Reason, "may only add") || !strings.Contains(set.AddedInfo.Reason, name) {
				t.Errorf("%s: %+v", state(set), set.AddedInfo)
			}
			if strings.Join(detectionIDs(set), ",") != "CVE-2099-0001" {
				t.Errorf("the first part has %v", detectionIDs(set))
			}
			validateContentInfo(t, set.Info(a.now))
		})
	}
}

// A thief could sign an index with the highest version there is, and no later one would ever count again.
func TestTheVersionOfTheAddedPartIsItsMinute(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(9, own(t, "CVE-2099-0002"))
	a.mustPull()
	for name, c := range map[string]struct {
		hours int
		edit  func(*model.Index)
		want  string
	}{
		"a version of its own":    {1, func(i *model.Index) { i.ContentVersion = 9007199254740991 }, "the version has to be the minute in which it was made"},
		"made in the future":      {-25, nil, "was made in the future"},
		"older than the one used": {20, nil, ErrRollback.Error()},
		"valid for ever":          {1, func(i *model.Index) { i.ExpiresAt = i.GeneratedAt.AddDate(1, 0, 0) }, "longer than 31 days"},
	} {
		t.Run(name, func(t *testing.T) {
			var edit []func(*model.Index)
			if c.edit != nil {
				edit = append(edit, c.edit)
			}
			a.add(c.hours, own(t, "CVE-2099-0003"), edit...)
			if set := a.mustPull(); state(set) != "last_good CVE-2099-0002" || !strings.Contains(set.AddedInfo.Reason, c.want) {
				t.Errorf("%s: %+v", state(set), set.AddedInfo)
			}
		})
	}
	a.add(0, own(t, "CVE-2099-0004")) // the right owner goes on
	if set := a.mustPull(); state(set) != "current CVE-2099-0004" {
		t.Errorf("%s: %+v", state(set), set.AddedInfo)
	}
}

// A file that claims more than a program may say is not loaded.
func TestFilesThatClaimTooMuchAreRefused(t *testing.T) {
	prov := func(doc map[string]any) map[string]any { return doc["provenance"].(map[string]any) }
	val := func(doc map[string]any) map[string]any { return doc["validation"].(map[string]any) }
	for name, c := range map[string]struct {
		id   string
		edit func(map[string]any)
		want string
	}{
		"reviewed by a person":    {"CVE-2099-0002", func(d map[string]any) { prov(d)["reviewed_by"] = []any{"Jane Example"} }, "names a person who has read it"},
		"reviewed by a space":     {"CVE-2099-0002", func(d map[string]any) { prov(d)["reviewed_by"] = []any{" "} }, "names a person who has read it"},
		"approved":                {"CVE-2099-0002", func(d map[string]any) { val(d)["approved_by"] = []any{"Jane Example"} }, "names a person who approved it"},
		"written by a person":     {"CVE-2099-0002", func(d map[string]any) { prov(d)["authored_by"] = "human" }, "says that a person wrote it"},
		"the highest tier":        {"CVE-2099-0002", func(d map[string]any) { val(d)["tier"], val(d)["fixtures"] = "T1", []any{"debian-12"} }, "tier T1"},
		"about the release":       {model.PlatformEOLID, nil, "is no CVE"},
		"about something of ours": {"PROVASET-TEST-0001", nil, "is no CVE"},
		"a link without https": {"CVE-2099-0002", func(d map[string]any) {
			d["references"] = []any{map[string]any{"url": "http://example.org/fix.sh", "kind": "patch"}}
		}, "is no address with https"},
		"sends a request by itself":              {"CVE-2099-0002", withProbes, "sends requests"},
		"reads a file of passwords":              {"CVE-2099-0002", asksFor("/etc/ipsec.secrets"), "/requires/"},
		"reads a file that nobody has looked at": {"CVE-2099-0002", asksFor("/etc/myapp.conf"), "not one of the files that the engine knows"},
		"asks for too much": {"CVE-2099-0002", func(d map[string]any) {
			list := d["requires"].([]any)
			for i := range model.MaxAddedRequests + 1 {
				list = append(list, map[string]any{"fact": "file", "path": fmt.Sprintf("/etc/%d", i)})
			}
			d["requires"] = list
		}, "may ask for 16"},
	} {
		t.Run(name, func(t *testing.T) {
			a := withAdder(t)
			a.publish(5, own(t, "CVE-2099-0001"))
			a.add(1, merged(map[string][]byte{c.id: detectionBytes(t, c.id, automatic(c.edit))}, own(t, "CVE-2099-0009")))
			set := a.mustPull()
			if state(set) != "current CVE-2099-0009" || !strings.Contains(skippedReason(set.Added, c.id), c.want) {
				t.Errorf("%s, skipped %+v", state(set), set.Added.Skipped)
			}
			if set, err := loadActive(a.state, a.now); err != nil || state(set) != "current CVE-2099-0009" {
				t.Errorf("after a restart: %v, %s", err, state(set))
			}
			if set, err := LoadDirTrusted(a.source, a.trust); err != nil || state(set) != "current CVE-2099-0009" {
				t.Errorf("from the directory: %v, %s", err, state(set))
			}
		})
	}
}

// asksFor adds the content of one more file to what a detection asks for.
func asksFor(path string) func(map[string]any) {
	return func(d map[string]any) {
		d["requires"] = append(d["requires"].([]any), map[string]any{"fact": "kv", "path": path, "format": "space"})
	}
}

func withProbes(doc map[string]any) {
	doc["probes"] = []any{map[string]any{"id": "p1", "protocol": "http", "request": map[string]any{"method": "GET", "path": "/"},
		"match": map[string]any{"header": "Server", "regex": "^demo/([0-9.]+)", "version_group": 1}, "result": "potential"}}
}

// An id that the first part answers for is its own, also when it was taken back, could
// not be loaded, or is only an alias there.
func TestTheFirstPartCountsForItsOwnFlaws(t *testing.T) {
	a := withAdder(t)
	first := merged(own(t, "CVE-2099-0001"),
		map[string][]byte{"CVE-2099-0002": detectionBytes(t, "CVE-2099-0002", func(d map[string]any) { d["aliases"] = []any{"CVE-2099-0003"} })},
		map[string][]byte{"CVE-2099-0004": detectionBytes(t, "CVE-2099-0004", setTitle("LINT-ERROR"))})
	a.publish(5, first, func(i *model.Index) {
		i.SchemaVersion, i.MinEngine = model.IndexSchema12, model.IndexMinEngine12
		i.Revoked, i.Withdrawn = []string{"CVE-2099-0005"}, []model.Withdrawn{{ID: "CVE-2099-0006", Reason: "rejected"}}
	})
	all := map[string][]byte{}
	for _, n := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		all = merged(all, own(t, "CVE-2099-000"+n))
	}
	a.add(1, all)
	check := func(where string, set *Set) {
		t.Helper()
		if state(set) != "current CVE-2099-0007" {
			t.Errorf("%s: %s", where, state(set))
		}
		for _, n := range []string{"1", "2", "3", "4"} {
			if why := skippedReason(set.Added, "CVE-2099-000"+n); !strings.Contains(why, "the part that persons have read answers for it") {
				t.Errorf("%s: %s: %q", where, n, why)
			}
		}
		for _, n := range []string{"5", "6"} {
			if why := skippedReason(set.Added, "CVE-2099-000"+n); !strings.Contains(why, "the part that persons have read takes it back") {
				t.Errorf("%s: %s: %q", where, n, why)
			}
		}
	}
	check("pulled", a.mustPull())
	set, err := loadActive(a.state, a.now)
	if err != nil {
		t.Fatal(err)
	}
	check("loaded", set)
}

// The switch of the owner of a scanner is the key. Without it nothing is asked for,
// and what was there before does not count any more.
func TestWithoutTheKeyNothingIsAdded(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(1, own(t, "CVE-2099-0002"))
	var mu sync.Mutex
	var asked []string
	files := http.FileServer(http.Dir(a.source))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		files.ServeHTTP(w, r)
	}))
	defer srv.Close()
	web := func(o *PullOptions) { o.Source, o.HTTPClient = srv.URL, srv.Client() }
	if set := a.mustPull(web); state(set) != "current CVE-2099-0002" {
		t.Fatalf("%s: %+v", state(set), set.AddedInfo)
	}
	if err := os.RemoveAll(filepath.Join(a.trust, OnlyAddDir)); err != nil {
		t.Fatal(err)
	}
	asked = nil
	set := a.mustPull(web)
	if state(set) != "off" || set.Info(a.now).Added != nil {
		t.Errorf("%s", state(set))
	}
	for _, path := range asked {
		if strings.Contains(path, AddedDir) {
			t.Errorf("asked for %s without a key", path)
		}
	}
	if set, err := loadActive(a.state, a.now); err != nil || state(set) != "off" {
		t.Errorf("after a restart: %v, %s", err, state(set))
	}
	// Another key than the one that signed what is stored: the old one may be stolen.
	pub, _ := testKey("add-2", "next")
	writeJSON(t, filepath.Join(a.trust, OnlyAddDir, "add-2.json"), pub)
	if set := a.mustPull(web); set.Added != nil || set.AddedInfo == nil || set.AddedInfo.Status != model.BundleMissing {
		t.Errorf("%s: %+v", state(set), set.AddedInfo)
	}
}

// A key that is taken out after a theft counts for nothing from the next start on, also while the
// source of the first part does not answer. So does a copy of another key, and one that runs
// already goes with the pull that fails.
func TestAStolenKeyWaitsForNoPull(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(1, own(t, "CVE-2099-0002"))
	running := a.mustPull()
	pass := func(raw []byte) (*model.Detection, []model.Issue) {
		d, err := model.ParseDetection(raw)
		return d, map[bool][]model.Issue{true: {{Severity: model.SeverityError}}}[err != nil]
	}
	start := func(want string) {
		t.Helper()
		set, err := LoadActiveChecked(a.state, a.trust, pass, "engine one")
		if err != nil || state(set) != want || strings.Join(detectionIDs(set), ",") != "CVE-2099-0001" {
			t.Errorf("after a start: %v, %s, want %s", err, state(set), want)
		}
	}
	runs := func(want string) {
		t.Helper()
		set := running.WithoutUntrusted(a.trust)
		if got := "as before"; set != nil {
			if got = state(set); got != want || strings.Join(detectionIDs(set), ",") != "CVE-2099-0001" {
				t.Errorf("while it runs: %s, want %s", got, want)
			}
		} else if got != want {
			t.Errorf("while it runs: %s, want %s", got, want)
		}
	}
	start("current CVE-2099-0002")
	runs("as before")
	if set, err := LoadActiveChecked(a.state, "", pass, "engine one"); err != nil || state(set) != "current CVE-2099-0002" {
		t.Errorf("nobody has named a directory: %v, %s", err, state(set))
	}
	key := filepath.Join(a.trust, OnlyAddDir, "add-1.json")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	pub, _ := testKey("add-2", "next")
	writeJSON(t, filepath.Join(a.trust, OnlyAddDir, "add-2.json"), pub)
	start("missing")
	runs("missing")
	if err := os.RemoveAll(filepath.Join(a.trust, OnlyAddDir)); err != nil {
		t.Fatal(err)
	}
	start("off")
	runs("off")
}

// Whatever is wrong with the added part, the first one is as good as without it.
func TestABadAddedPartCostsNothingElse(t *testing.T) {
	for name, spoil := range map[string]func(a *adder, dir string){
		"not there":    func(a *adder, dir string) { os.RemoveAll(dir) },
		"no signature": func(a *adder, dir string) { os.Remove(filepath.Join(dir, SignatureFile)) },
		"changed":      func(a *adder, dir string) { mustWrite(t, filepath.Join(dir, IndexFile), []byte("{}")) },
		"too large": func(a *adder, dir string) {
			mustWrite(t, filepath.Join(dir, IndexFile), make([]byte, model.MaxIndexBytes+1))
		},
		"a newer engine": func(a *adder, dir string) {
			a.add(0, own(t, "CVE-2099-0002"), func(i *model.Index) { i.MinEngine = "99.0.0" })
		},
		"a key is damaged": func(a *adder, dir string) {
			mustWrite(t, filepath.Join(a.trust, OnlyAddDir, "add-3.json"), []byte("x"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := withAdder(t)
			a.publish(5, own(t, "CVE-2099-0001"))
			a.add(1, own(t, "CVE-2099-0002"))
			spoil(a, filepath.Join(a.source, AddedDir))
			set := a.mustPull()
			if strings.Join(detectionIDs(set), ",") != "CVE-2099-0001" || set.Added != nil || set.AddedInfo == nil || set.AddedInfo.Status != model.BundleMissing || set.AddedInfo.Reason == "" {
				t.Errorf("%s: %+v", state(set), set.AddedInfo)
			}
			validateContentInfo(t, set.Info(a.now))
			if set, err := LoadDirTrusted(a.source, a.trust); err != nil || strings.Join(detectionIDs(set), ",") != "CVE-2099-0001" || set.Added != nil {
				t.Errorf("from the directory: %v", err)
			}
		})
	}
}

// The added part can come from somewhere else than the first one: a scanner whose
// version data is made on its own machine takes the checks from GitHub.
func TestAddedFromAnotherPlace(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(1, own(t, "CVE-2099-0002"))
	there := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Rename(filepath.Join(a.source, AddedDir), there); err != nil {
		t.Fatal(err)
	}
	if set := a.mustPull(func(o *PullOptions) { o.AddedSource = there }); state(set) != "current CVE-2099-0002" || set.Added.Source != there {
		t.Errorf("%s: %+v", state(set), set.AddedInfo)
	}
	// The first part cannot be pulled at all. The checks still arrive for the next scan.
	a.now = a.now.Add(time.Hour)
	part := *a
	part.source = filepath.Dir(there)
	if err := os.Rename(there, filepath.Join(filepath.Dir(there), AddedDir)); err != nil {
		t.Fatal(err)
	}
	part.add(0, own(t, "CVE-2099-0003"))
	if _, err := a.pull(func(o *PullOptions) {
		o.Source, o.AddedSource = filepath.Join(a.source, "nothing"), filepath.Join(filepath.Dir(there), AddedDir)
	}); err == nil {
		t.Error("a source without content was pulled")
	}
	if set, err := loadActive(a.state, a.now); err != nil || state(set) != "current CVE-2099-0003" {
		t.Errorf("%v, %s", err, state(set))
	}
}

// Past its date the added part is not taken: whoever shows a scanner an old copy would bring
// back each false check that was taken out since. What is in use stays in use, with a word.
func TestAnExpiredAddedPartIsNotTaken(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(1, own(t, "CVE-2099-0002"))
	a.mustPull()
	a.now = a.now.Add(20 * 24 * time.Hour)
	set := a.mustPull()
	if x := set.Info(a.now).Added; state(set) != "last_good CVE-2099-0002" || !x.Stale || !strings.Contains(x.Reason, "it was good until") {
		t.Errorf("%s, %+v", state(set), x)
	}
	if loaded, err := loadActive(a.state, a.now); err != nil || state(loaded) != "last_good CVE-2099-0002" {
		t.Errorf("%v, %s", err, state(loaded))
	}
	a.state = filepath.Join(t.TempDir(), "state")
	if set := a.mustPull(); state(set) != "missing" || !strings.Contains(set.AddedInfo.Reason, "expired") {
		t.Errorf("a new scanner: %s, %+v", state(set), set.AddedInfo)
	}
}

// More new checks than a program makes in the time since the last copy are not taken unseen.
func TestAJumpOfAddedDetectionsNeedsAPerson(t *testing.T) {
	many := func(from, n int) map[string][]byte {
		out := map[string][]byte{}
		for i := range n {
			id := fmt.Sprintf("CVE-2098-%04d", from+i)
			out[id] = detectionBytes(t, id, automatic(nil))
		}
		return out
	}
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(50, many(1, 80)) // the first copy can have any number
	if set := a.mustPull(); len(set.Added.Detections) != 80 {
		t.Fatalf("%s", state(set))
	}
	a.add(2, merged(many(1, 80), many(101, addedOnce+3*addedDaily))) // two days later
	if set := a.mustPull(); set.AddedInfo.Status != model.BundleCurrent || len(set.Added.Detections) != 80+addedOnce+3*addedDaily {
		t.Fatalf("what a program can make is refused: %+v", set.AddedInfo)
	}
	a.add(1, merged(many(1, 80), many(101, addedOnce+3*addedDaily), many(201, addedOnce+addedDaily+1)))
	set := a.mustPull()
	if set.AddedInfo.Status != model.BundleLastGood || !strings.Contains(set.AddedInfo.Reason, "a program makes at most 36 in that time. docs/RUNBOOK.md, section 7.3,") || len(set.Added.Detections) != 80+addedOnce+3*addedDaily {
		t.Fatalf("%+v", set.AddedInfo)
	}
	// A person takes the key out, pulls, and puts it back.
	key := filepath.Join(a.trust, OnlyAddDir, "add-1.json")
	if err := os.Rename(key, key+".away"); err != nil {
		t.Fatal(err)
	}
	if set := a.mustPull(); state(set) != "off" {
		t.Fatal(state(set))
	}
	if err := os.Rename(key+".away", key); err != nil {
		t.Fatal(err)
	}
	if set := a.mustPull(); set.AddedInfo.Status != model.BundleCurrent {
		t.Errorf("%+v", set.AddedInfo)
	}
}

// A file that holds up the checks costs itself, and a part of them costs the added part. What
// persons have released is handed over before either of them.
func TestASlowAddedPartHoldsUpNothing(t *testing.T) {
	fileLimit, allLimit := addedFile, addedChecks
	defer func() { addedFile, addedChecks = fileLimit, allLimit }()
	addedFile = 200 * time.Millisecond
	a := withAdder(t)
	opts := func(slow ...string) PullOptions {
		o := a.options()
		o.Checks = "these checks"
		o.ValidateWithin = func(ctx context.Context, raw []byte) (*model.Detection, []model.Issue) {
			det, issues := o.Validate(raw)
			if det != nil && slices.Contains(slow, det.ID) {
				<-ctx.Done()
				return det, []model.Issue{{Severity: model.SeverityError, Code: model.IssueTestFailed, Message: "not done"}}
			}
			return det, issues
		}
		return o
	}
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(30, own(t, "CVE-2099-0002"))
	if _, err := Pull(t.Context(), opts()); err != nil {
		t.Fatal(err)
	}

	a.publish(6, own(t, "CVE-2099-0001"))
	a.add(2, merged(own(t, "CVE-2099-0002"), own(t, "CVE-2099-0003"), own(t, "CVE-2099-0004")))
	o, began, first := opts("CVE-2099-0003"), time.Now(), time.Duration(0)
	o.First = func(set *Set) {
		first = time.Since(began)
		if set.Index.ContentVersion != 6 || set.Added != nil || set.AddedInfo == nil || set.AddedInfo.Status != model.BundleMissing {
			t.Errorf("handed over: %s, %+v", state(set), set.AddedInfo)
		}
	}
	set, err := Pull(t.Context(), o)
	if err != nil || state(set) != "current CVE-2099-0002,CVE-2099-0004" || len(set.Added.Skipped) != 1 || !strings.Contains(set.Added.Skipped[0].Reason, "its checks take longer than") {
		t.Fatalf("%v, %s, %+v", err, state(set), set.Added.Skipped)
	}
	if all := time.Since(began); first == 0 || all-first < addedFile {
		t.Errorf("the first part came after %s of %s", first, all)
	}

	// Many such files: the copy before stays, what passed is remembered, and the next pull
	// goes on there.
	addedChecks = 300 * time.Millisecond
	a.add(1, merged(own(t, "CVE-2099-0002"), own(t, "CVE-2099-0005"), own(t, "CVE-2099-0006"), own(t, "CVE-2099-0007"), own(t, "CVE-2099-0008")))
	set, err = Pull(t.Context(), opts("CVE-2099-0006", "CVE-2099-0007"))
	if err != nil || state(set) != "last_good CVE-2099-0002,CVE-2099-0004" || !strings.Contains(set.AddedInfo.Reason, "the next pull goes on") {
		t.Fatalf("%v, %s, %+v", err, state(set), set.AddedInfo)
	}
	raw, err := os.ReadFile(filepath.Join(a.state, AddedDir, checksFileName))
	if sum := sha256.Sum256(own(t, "CVE-2099-0005")["CVE-2099-0005"]); err != nil || !strings.Contains(string(raw), hex.EncodeToString(sum[:])) {
		t.Errorf("%v: what passed is forgotten: %s", err, raw)
	}
	if set, err = Pull(t.Context(), opts()); err != nil || set.AddedInfo.Status != model.BundleCurrent || len(set.Added.Detections) != 5 {
		t.Errorf("%v, %+v", err, set.AddedInfo)
	}
}

// What is over the size is left out, the oldest flaws first.
func TestTheSizeOfTheAddedPart(t *testing.T) {
	idx := &model.Index{}
	for _, id := range []string{"CVE-2026-0002", "CVE-2025-99999", "CVE-2026-10001", "CVE-2026-0001"} {
		idx.Entries = append(idx.Entries, model.IndexEntry{ID: id, Size: addedBytes / 2})
	}
	if got := slices.Sorted(maps.Keys(overAdded(idx))); !slices.Equal(got, []string{"CVE-2025-99999", "CVE-2026-0001"}) {
		t.Errorf("%v", got)
	}
}

// The part that is in use goes along with a new first part, and neither set changes.
func TestTheAddedPartOfAnotherSet(t *testing.T) {
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(1, merged(own(t, "CVE-2099-0002"), own(t, "CVE-2099-0003")))
	before := a.mustPull()
	a.publish(6, merged(own(t, "CVE-2099-0001"), own(t, "CVE-2099-0002"))) // a person has read one of them
	next := a.mustPull()
	early := next.WithAdded(before)
	if state(early) != "current CVE-2099-0003" || !early.Settles("CVE-2099-0002") || state(before) != "current CVE-2099-0002,CVE-2099-0003" || len(before.Added.Raw) != 2 {
		t.Errorf("%s, before %s", state(early), state(before))
	}
}
