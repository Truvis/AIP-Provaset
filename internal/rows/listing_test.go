package rows

import (
	"fmt"
	"strings"
	"testing"
)

func TestListing(t *testing.T) {
	d := data(nil,
		parseRows(t, "debian", "12", `{"package":"a","fixed":{"1-1":["2099-0001","2099-0002"]}}`, `{"package":"b","fixed":{"1-1":["2099-0003"]},"unfixed":["2099-0001"],"not_affected":["2099-0009"]}`, `{"package":"c","not_affected":["2099-0002"]}`),
		parseRows(t, "alpine", "3.22", `{"package":"a","fixed":{"1.2-r0":["2099-0002"]}}`, `{"package":"d","undetermined":["2099-0004"]}`))
	l := d.Listing()
	var got []string
	for _, c := range l.CVEs {
		s := strings.TrimPrefix(c.ID.String(), "CVE-2099-")
		for _, f := range c.Files {
			s += " " + l.Files[f].Distro
		}
		for _, p := range c.Packages {
			s += " " + l.Packages[p]
		}
		got = append(got, s)
	}
	// What a feed calls not affected can never become a finding.
	if want := "0001 debian a b, 0002 alpine debian a, 0003 debian b, 0004 alpine d"; strings.Join(got, ", ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, ", "), want)
	}
	for i, want := range []string{"alpine 3.22: 1 fixed, 1 unfixed, 2 packages, lists false", "debian 12: 2 fixed, 1 unfixed, 2 packages, lists true"} {
		f := l.Files[i]
		if s := fmt.Sprintf("%s %s: %d fixed, %d unfixed, %d packages, lists %v", f.Distro, f.Release, f.Fixed, f.Unfixed, f.Packages, f.Lists); s != want {
			t.Errorf("got %s, want %s", s, want)
		}
	}
	if l := (*Data)(nil).Listing(); len(l.CVEs) != 0 {
		t.Error("without data")
	}
}
