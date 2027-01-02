package content

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// attacksBundle is the assessment of CISA for some flaws of 2099.
func attacksBundle(t testing.TB, at time.Time, lines ...string) testBundle {
	t.Helper()
	const page = "https://www.cve.org/CVERecord?id={id}"
	e := model.Bundle{Kind: model.BundleAttacks, Records: len(lines), Feed: string(model.FeedSSVC), FeedTime: at, URL: page, Licence: "CC0-1.0"}
	e.Path = model.BundlePath(e)
	raw := fmt.Sprintf(`{"kind":"attacks","schema_version":"1.0","feed":"cisa-ssvc","feed_time":%q,"url":%q,"licence":"CC0-1.0","read_on":%q}`, at.UTC().Format(time.RFC3339), page, at.UTC().Format(time.DateOnly)) + "\n" + strings.Join(lines, "\n") + "\n"
	b := testBundle{entry: e, data: packed(t, raw)}
	b.entry.RawSize = int64(len(raw))
	return b.sealed()
}

const (
	activeLine = `{"id":"2099-0001","exploitation":"active","automatable":false,"impact":"total","on":"2026-12-01"}`
	noneLine   = `{"id":"2099-0001","exploitation":"none","automatable":false,"impact":"total","on":"2026-12-01"}`
)

// The data about attacks travels like every bundle: a bad file keeps the last
// good copy, one list goes when its entry goes, and an engine of version 1 is
// told that it is too old.
func TestPullAttacks(t *testing.T) {
	f := newFixture(t)
	f.publishLinks(1, rowsBundle(t, "12", feedTime, opensslLine), attacksBundle(t, feedTime, activeLine))
	for name, set := range map[string]*Set{"pulled": f.mustPull(), "stored": mustLoad(t, f)} {
		if r := set.Rows.Attack("CVE-2099-0001", testNow, true); r.Answer != model.AttackUsed || len(r.Statements) != 1 {
			t.Errorf("%s: %+v", name, r)
		}
		if info := bundleInfo(t, set, "attacks/cisa-ssvc.jsonl.gz"); info.Status != model.BundleCurrent || info.Records != 1 {
			t.Errorf("%s: %+v", name, info)
		}
		validateContentInfo(t, set.Info(testNow))
	}
	bad := attacksBundle(t, feedTime.Add(time.Hour), noneLine)
	bad.entry.Records = 2
	f.publishLinks(2, rowsBundle(t, "12", feedTime, opensslLine), bad.sealed())
	set := f.mustPull()
	if info := bundleInfo(t, set, "attacks/cisa-ssvc.jsonl.gz"); info.Status != model.BundleLastGood || !strings.Contains(info.Reason, "the index says 2") {
		t.Errorf("%+v", info)
	}
	if r := set.Rows.Attack("CVE-2099-0001", testNow, true); r.Answer != model.AttackUsed || r.Read[0].Problem == "" {
		t.Errorf("the last good copy is not in use, or nobody says so: %+v", r)
	}
	f.publishBundles(3, rowsBundle(t, "12", feedTime, opensslLine))
	if r := f.mustPull().Rows.Attack("CVE-2099-0001", testNow, true); r.Answer != model.AttackNotKnown || r.Missing != model.AttackNoData {
		t.Errorf("the list is gone and still speaks: %+v", r)
	}
	f.publish(4, threeDetections(t), f.withBundles(attacksBundle(t, feedTime, activeLine)), func(idx *model.Index) {
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema12, model.IndexMinEngine12
	})
	if _, err := f.pull(); err == nil || !strings.Contains(err.Error(), "index is not valid") {
		t.Errorf("an index of version 1.2 with data about attacks: %v", err)
	}
}
