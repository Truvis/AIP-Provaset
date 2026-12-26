package windows

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// The updates of Server 2019 around two flaws that came after the update of their
// month, with their days as Microsoft's page of release health has them:
// CVE-2018-8653 (19 December 2018) and CVE-2019-1367 (23 September 2019). The rows say
// that nobody knows the build. The real files know it, see the test below.
const (
	dayHead = `{"kind":"rows","schema_version":"1.3","distro":"windows-server","release":"2019","ecosystem":"windows","package_kind":"binary","feed":"msrc-cvrf","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"none","completed_from":["windows-release-health"],"line":"10.0.17763",` +
		`"months":{"10.0.17763.134":"2018-11","10.0.17763.194":"2018-12","10.0.17763.253":"2019-01","10.0.17763.678":"2019-08","10.0.17763.737":"2019-09","10.0.17763.805":"2019-10"},` +
		`"updates":[134,194,195,253,678,737,740,805],` +
		`"days":{"10.0.17763.134":"2018-11-13","10.0.17763.194":"2018-12-11","10.0.17763.195":"2018-12-19","10.0.17763.253":"2019-01-08","10.0.17763.678":"2019-08-13","10.0.17763.737":"2019-09-10","10.0.17763.740":"2019-09-23","10.0.17763.805":"2019-10-08"}}` + "\n"
	dayBody = `{"package":"windows-x64","fixed":{"10.0.17763.134":["2099-0001"]},"day":{"2018-12-19":["2018-8653"],"2019-09-23":["2019-1367"],"2019-06-25":["2099-0002"]},"undetermined":["2018-8653","2019-1367","2099-0002","2099-0003"]}` + "\n"
)

func old(update string) *model.Facts {
	f := server(update)
	f.OS.VersionID, f.OS.PrettyName, f.OS.Build = "2019", "Windows Server 2019", "10.0.17763."+update
	f.WinUpdate.LCUVersion = f.OS.Build
	return f
}

func TestTheDayOfTheFlaw(t *testing.T) {
	f := parse(t, dayHead+dayBody)
	rules := Rules{NumberFollowsRestart: []string{"windows-server 2019"}}
	for _, c := range []struct{ name, update, december, september string }{
		{"the update of November", "134", "affected", "affected"},
		{"the update of December, eight days before the flaw", "194", "unknown", "affected"},
		{"the update of the very day", "195", "unknown", "affected"},
		{"a number between two updates counts as the lower one", "200", "unknown", "affected"},
		{"the update of January", "253", "repaired", "affected"},
		{"the update of August", "678", "repaired", "affected"},
		{"the update of September, thirteen days before the flaw", "737", "repaired", "unknown"},
		{"the update of October", "805", "repaired", "repaired"},
		{"newer than the file", "9999", "repaired", "repaired"},
		{"older than the file", "1", "unknown", "unknown"},
	} {
		r := Decide(f, old(c.update), rules)
		said := map[string]string{}
		for _, part := range strings.Split(say(r), ", ") {
			id, answer, _ := strings.Cut(part, " ")
			said[id] = answer
		}
		if said["CVE-2018-8653"] != c.december || said["CVE-2019-1367"] != c.september {
			t.Errorf("%s: %s", c.name, say(r))
		}
		// A flaw that came out when no update did, as CVE-2017-0037: nobody knows, whatever the machine has.
		if said["2"] != "unknown" || said["3"] != "unknown" {
			t.Errorf("%s: a flaw without an update of its day, or without a day, has an answer: %s", c.name, say(r))
		}
	}

	// Before test W5 no day makes a flaw "not affected" either.
	if r := Decide(f, old("805"), Proven); len(r.NotAffected) != 0 || r.Held != 3 {
		t.Errorf("held %d, %s", r.Held, say(r))
	}
	// One witness is not enough: an update that failed can leave its number.
	alone := old("805")
	alone.WinUpdate.LCUVersion = ""
	if r := Decide(f, alone, rules); len(r.NotAffected) != 0 {
		t.Errorf("without a second witness: %s", say(r))
	}
	// The store knows none above September.
	torn := old("805")
	torn.WinUpdate.NewestRollup = "10.0.17763.737"
	if r := Decide(f, torn, rules); !strings.Contains(say(r), "CVE-2019-1367 unknown") {
		t.Errorf("against the store: %s", say(r))
	}

	r := Decide(f, old("134"), Proven)
	list := f.Findings(r, old("134").OS)
	for _, x := range list {
		if x.ID == "CVE-2018-8653" && (x.Verdict != model.VerdictExposed || x.FixedVersion != "" || !strings.Contains(strings.Join(x.Notes, " "), "of 2018-11-13") || !strings.Contains(strings.Join(x.Notes, " "), "newest cumulative update")) {
			t.Errorf("%+v", x)
		}
	}
}

func TestDaysThatCannotBeUsed(t *testing.T) {
	for name, change := range map[string][2]string{
		"no days in the header":     {`,"days":{"10.0.17763.134":"2018-11-13","10.0.17763.194":"2018-12-11","10.0.17763.195":"2018-12-19","10.0.17763.253":"2019-01-08","10.0.17763.678":"2019-08-13","10.0.17763.737":"2019-09-10","10.0.17763.740":"2019-09-23","10.0.17763.805":"2019-10-08"}`, ""},
		"another line":              {`"10.0.17763.134":"2018-11-13"`, `"10.0.14393.134":"2018-11-13"`},
		"no day":                    {`"2018-11-13"`, `"publication"`},
		"a flaw with a build":       {`"2099-0002"],"2099`, `"2099-0001"],"2099`},
		"a flaw with two days":      {`"2019-09-23":["2019-1367"]`, `"2019-09-23":["2018-8653"]`},
		"the day of a flaw is none": {`"2018-12-19":["2018-8653"]`, `"2018-13-19":["2018-8653"]`},
		"a flaw without a day":      {`"2099-0002"]},"undetermined"`, `"2099-0004"]},"undetermined"`},
	} {
		text := strings.Replace(dayHead+dayBody, change[0], change[1], 1)
		if text == dayHead+dayBody {
			if name != "a flaw with a build" {
				t.Fatalf("%s: nothing was changed", name)
			}
			text = strings.Replace(dayHead+dayBody, `"2019-06-25":["2099-0002"]`, `"2019-06-25":["2099-0001"]`, 1)
		}
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

// Microsoft's own list has a build for the traps that docs/ATTACKED_FIRST.md 4.1 names,
// so the day is not asked for them. CVE-2020-1040 has no update, and no day either.
func TestTheTrapsInTheRealFiles(t *testing.T) {
	seen, lists := 0, 0
	for _, f := range realFiles(t) {
		if len(f.history.full) == 0 {
			continue // made from the CVE List alone, or a release without a page
		}
		lists++
		for kind, s := range f.lines {
			at := func(id string) int {
				for update, ids := range s.fixed {
					for _, x := range ids {
						if x.String() == id {
							return update
						}
					}
				}
				return 0
			}
			for id, want := range map[string]map[string]int{
				"CVE-2018-8653": {"2016": 2670, "2019": 195}, "CVE-2019-1367": {"2016": 3274, "2019": 805},
				"CVE-2017-0037": {"2016": 953}, "CVE-2021-26411": {"2016": 4283, "2019": 1817}, "CVE-2021-27085": {"2019": 1817},
				"CVE-2025-59287": {"2016": 8524, "2019": 7922}, "CVE-2021-34527": {"2016": 4470, "2019": 2029}, "CVE-2026-105519": {"2016": 9784, "2019": 9625},
			} {
				if n := want[f.Release]; n > 0 && f.Distro == model.WindowsServer && kind == "windows-x64" {
					seen++
					if got := at(id); got != n {
						t.Errorf("%s, %s: the build of %s is %d and not %d", f.Path(), kind, id, got, n)
					}
				}
			}
			for id := range s.more.day {
				if id.String() == "CVE-2020-1040" {
					t.Errorf("%s has a day for CVE-2020-1040, for which there is no update", f.Path())
				}
			}
		}
	}
	if lists > 0 && seen < 14 {
		t.Errorf("only %d of the traps were looked at", seen)
	}
}
