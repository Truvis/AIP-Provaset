package windows

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"provaset/internal/rows"
)

// The builds and KB numbers are those of Server 2025 at the end of 2026: the
// baseline of October, an update outside of the cycle, the hotpatch of
// November, its monthly update, the hotpatch of December and its monthly update.
// The ids are invented.
var (
	fullHead = strings.Replace(strings.Replace(head, `"months":{`, `"completed_from":["cve-list","windows-release-health"],"updates":[33650,33674,33822,33950,34029],"hotpatches":{"33730":33650,"33917":33650},"months":{"10.0.26100.33650":"2026-10","10.0.26100.33822":"2026-11","10.0.26100.34029":"2026-12",`, 1),
		`"feed":"cve-list"`, `"feed":"msrc-cvrf"`, 1)
	fullBody = `{"package":"windows-x64","fixed":{"10.0.26100.33650":["2099-0001"],"10.0.26100.33822":["2099-0002","2099-0003","2099-0004"],"10.0.26100.34029":["2099-0005","2099-0006"]},` +
		`"hotpatch":{"10.0.26100.33730":["2099-0002"],"10.0.26100.33917":["2099-0005"]},"hotpatch_kb":{"5135386":["2099-0004"]},"package_kb":{"5012170":["2099-0007"]},"step":["2099-0001"],"undetermined":["2099-0007","2099-0008"]}` + "\n"
)

func TestExactly(t *testing.T) {
	f := parse(t, fullHead+fullBody)
	s := f.lines["windows-x64"]
	for _, c := range []struct {
		name string
		host int
		hot  bool
		kbs  []string
		want string // the flaws 1 to 6: repaired, affected, unknown, or not placed
	}{
		{"baseline", 33650, true, nil, "raaaaa"},
		{"outside of the cycle", 33674, true, nil, "raaaaa"},
		{"hotpatch of November: 3 came only with the full update, 4 needs a package", 33730, true, nil, "rrauaa"},
		{"the same with the package", 33730, true, []string{"5131077", "5135386"}, "rraraa"},
		{"monthly update of November", 33822, true, nil, "rrrraa"},
		// 33917 is above 33822, the number of the repair of flaw 3, and lacks it.
		{"hotpatch of December", 33917, true, nil, "rraura"},
		// The machine can run the hotpatch of December, and this update failed.
		{"invented: an update between that hotpatch and its month", 33950, true, nil, "rrrrua"},
		{"the same on a machine that cannot get hotpatches", 33950, false, nil, "rrrraa"},
		{"monthly update of December", 34029, true, nil, "rrrrrr"},
		{"newer than the list", 34100, true, nil, "------"},
		{"a number that Microsoft does not list", 33700, true, nil, "------"},
		{"the number of a hotpatch on a machine that cannot get one", 33730, false, nil, "------"},
	} {
		got := ""
		for i := 1; i <= 6; i++ {
			id, _ := rows.ParseCVE(fmt.Sprintf("CVE-2099-%04d", i))
			bound := 0
			for update, ids := range s.fixed {
				if slices.Contains(ids, id) {
					bound = update
				}
			}
			a, ok := f.exactly(s, id, bound, c.host, c.hot, c.kbs)
			switch {
			case !ok:
				got += "-"
			case a == repaired:
				got += "r"
			case a == affected:
				got += "a"
			default:
				got += "u"
			}
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	step, _ := rows.ParseCVE("CVE-2099-0001")
	alone, _ := rows.ParseCVE("CVE-2099-0007")
	if !s.more.step[step] || !slices.Equal(s.more.packages[alone], []string{"5012170"}) {
		t.Error("the flaw that needs more than the update, or the package of its own, is lost")
	}
}

// A file from the CVE List alone has no list of updates, and nothing is placed.
func TestAnOldFileIsNotPlaced(t *testing.T) {
	f := parse(t, head+body)
	if _, ok := f.exactly(f.lines["windows-x64"], rows.ID(0), 32370, 32370, true, nil); ok {
		t.Error("a number was placed without a list")
	}
}

func TestParseRefusesAnUnusableHistory(t *testing.T) {
	for name, change := range map[string][2]string{
		"updates out of order":              {`[33650,33674`, `[33674,33650`},
		"a baseline that is not listed":     {`"33730":33650`, `"33730":33651`},
		"a baseline above its hotpatch":     {`"33730":33650`, `"33730":33822`},
		"a hotpatch that is no number":      {`"33730":33650`, `"033730":33650`},
		"a hotpatch of another line":        {`{"10.0.26100.33730":["2099-0002"]`, `{"10.0.26200.33730":["2099-0002"]`},
		"a hotpatch for an unknown flaw":    {`{"10.0.26100.33730":["2099-0002"]`, `{"10.0.26100.33730":["2099-0009"]`},
		"a flaw with two hotpatches":        {`"10.0.26100.33917":["2099-0005"]`, `"10.0.26100.33917":["2099-0002"]`},
		"a package that is no KB number":    {`"5012170"`, `"KB5012170"`},
		"a package for a flaw with a build": {`"5012170":["2099-0007"]`, `"5012170":["2099-0001"]`},
		"a step for an open flaw":           {`"step":["2099-0001"]`, `"step":["2099-0008"]`},
	} {
		text := strings.Replace(fullHead+fullBody, change[0], change[1], 1)
		if text == fullHead+fullBody {
			t.Fatalf("%s: nothing was changed", name)
		}
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Decide does not know yet which flaws need more than the update. That is right
// as long as nothing is proven. Whoever adds the first release to Proven has to
// apply docs/research/platforms/tools/started-build-and-microsofts-list.patch.
func TestAFlawThatNeedsAStepIsNeverNotAffected(t *testing.T) {
	r := Decide(parse(t, fullHead+fullBody), server("34029"), Proven)
	step, _ := rows.ParseCVE("CVE-2099-0001")
	if slices.Contains(r.NotAffected, step) {
		t.Error("a flaw that the update alone does not end is called not affected")
	}
}
