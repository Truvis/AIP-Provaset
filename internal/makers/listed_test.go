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
