package makers

import (
	"strings"
	"testing"
)

// Cisco names versions one by one. One that is not in its list is unknown, and the
// report says why.
func TestAVersionThatCiscoDoesNotName(t *testing.T) {
	f, err := Parse([]byte(`{"kind":"rows","schema_version":"1.2","distro":"ios","release":"all","ecosystem":"device","package_kind":"binary","scheme":"ios","feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use"}` + "\n" +
		`{"package":"ios","listed":{"15.2(7)E3":["2099-0001"]}}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]Answer{"15.2(7)E3": Affected, "15.2(7)E4": Unknown, "15.9(3)M": Unknown} {
		said, _, err := f.Judge("ios", Question{Version: version})
		if err != nil || len(said) != 1 || said[0].Answer != want || (want == Unknown) != strings.Contains(said[0].Why, "lists affected versions only") {
			t.Errorf("%s: %+v, %v", version, said, err)
		}
	}
}

// The update of March 2021 for old cumulative updates of Exchange holds four repairs and
// no others. Its build has a line of its own behind the one of its branch.
func TestOneBuildInsideOfABranch(t *testing.T) {
	const head = `{"kind":"rows","schema_version":"1.2","distro":"exchange-15.2","release":"all","ecosystem":"program","package_kind":"binary","scheme":"numbers","name":"Exchange Server 2019","feed":"exchange-builds","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"x"}` + "\n"
	const branch = `{"package":"15.2.464","name":"CU3","line":"15.2.464","fixed":{"15.2.464.11":["2099-0001"],"15.2.464.15":["2099-0002"]}}` + "\n"
	const build = `{"package":"15.2.464.15","name":"CU3 with the update of March 2021","line":"15.2.464.15","fixed":{"15.2.464.15":["2099-0002"]},"undetermined":["2099-0001"]}` + "\n"
	f, err := Parse([]byte(head + branch + build))
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string][2]Answer{
		"15.2.464.5": {Affected, Affected}, "15.2.464.11": {Good, Affected}, "15.2.464.15": {Unknown, Good},
	} {
		said, _, err := f.Judge("exchange-15.2", Question{Version: version})
		if err != nil || len(said) != 2 || said[0].Answer != want[0] || said[1].Answer != want[1] {
			t.Errorf("%s: %+v, %v", version, said, err)
		}
	}
	for name, lines := range map[string]string{
		"the build in front of its branch": build + branch,
		"the same beginning twice":         branch + strings.Replace(branch, `"package":"15.2.464"`, `"package":"other"`, 1),
		"a branch inside of a branch":      strings.ReplaceAll(branch, "15.2.464", "15.2") + branch,
	} {
		if _, err := Parse([]byte(head + lines)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// "Up to 7.4.3 affected" ends in front of 7.4.4, and nobody has said that 7.4.4 has the
// repair. It is no version to update to. 7.6.1 is one.
func TestTheVersionBehindTheLastAffectedOneIsNoRepair(t *testing.T) {
	f, err := Parse([]byte(`{"kind":"rows","schema_version":"1.2","distro":"programs","release":"all","ecosystem":"program","package_kind":"binary","scheme":"early2","feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"x"}` + "\n" +
		`{"package":"x","name":"X","ranges":[{"introduced":"7.4.0","fixed":"7.4.4","ids":["2099-0001","2099-0002"]},{"introduced":"7.6.0","fixed":"7.6.1","ids":["2099-0002"]}],"repaired":[{"from":"7.6.1","ids":["2099-0002"]}],"unknown":[{"from":"7.4.4","ids":["2099-0001","2099-0002"]}]}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	said, _, err := f.Judge("x", Question{Version: "7.4.1"})
	if err != nil || len(said) != 2 || said[0].Answer != Affected || said[1].Answer != Affected {
		t.Fatalf("%+v, %v", said, err)
	}
	if said[0].Fixed+said[0].Later != "" || said[1].Fixed != "" || said[1].Later != "7.6.1" {
		t.Errorf("%+v", said)
	}
}

// A NetScaler of the ordinary line gets no FIPS build as the version to update to.
func TestAnotherLineOfBuildsIsNoUpdate(t *testing.T) {
	f, err := Parse([]byte(`{"kind":"rows","schema_version":"1.2","distro":"netscaler","release":"all","ecosystem":"device","package_kind":"binary","scheme":"netscaler","feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"x"}` + "\n" +
		`{"package":"netscaler","ranges":[{"introduced":"12.1-0.0","ids":["2099-0001"]},{"introduced":"12.1-0.0 FIPS","fixed":"12.1-55.300 FIPS","ids":["2099-0001"]},{"introduced":"13.1-0.0","fixed":"13.1-49.15","ids":["2099-0001"]}]}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]string{"12.1-65.35": "13.1-49.15", "12.1-55.290 FIPS": "12.1-55.300 FIPS"} {
		said, _, err := f.Judge("netscaler", Question{Version: version})
		if err != nil || len(said) != 1 || said[0].Fixed+said[0].Later != want {
			t.Errorf("%s: %+v, %v", version, said, err)
		}
	}
}
