package core

import (
	"slices"
	"testing"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// The version that an update has to reach comes from makers and from checks that a person has read.
// What only an unread check names counts while there is no other, and is beyond the update otherwise.
func TestFixVersions(t *testing.T) {
	type said struct {
		version string
		unread  bool
		flaws   int
	}
	for name, c := range map[string]struct {
		all  []said
		want FixReach
	}{
		"nothing":                         {nil, FixReach{}},
		"makers alone":                    {[]said{{"1.0-1", false, 0}, {"1.2-1", false, 0}, {"", false, 0}}, FixReach{Version: "1.2-1"}},
		"two that nobody can compare":     {[]said{{"1.0", false, 0}, {"not a version", false, 0}}, FixReach{Versions: []string{"1.0", "not a version"}}},
		"an unread one alone":             {[]said{{"999-1", true, 1}}, FixReach{Version: "999-1", Unread: true}},
		"an unread one without version":   {[]said{{"", true, 2}}, FixReach{Unread: true}},
		"a maker who has no repair":       {[]said{{"", false, 0}, {"1.3-1", true, 1}}, FixReach{Version: "1.3-1", Unread: true}},
		"both without a version":          {[]said{{"", false, 0}, {"", true, 1}}, FixReach{}},
		"a later one that nobody read":    {[]said{{"1.2-1", false, 0}, {"999-1", true, 2}, {"1.1-1", true, 4}, {"", true, 8}}, FixReach{Version: "1.2-1", Beyond: 2}},
		"the same one":                    {[]said{{"1.2-1", false, 0}, {"1.2-1", true, 1}}, FixReach{Version: "1.2-1"}},
		"an unread one that is no number": {[]said{{"1.2-1", false, 0}, {"not a version", true, 1}}, FixReach{Version: "1.2-1", Beyond: 1}},
	} {
		var parts [2]FixVersions // as a thing that has several
		for i, s := range c.all {
			parts[i%2].Add(s.version, s.unread, s.flaws)
		}
		v := &parts[0]
		v.AddAll(&parts[1])
		got := v.Reach(model.EcosystemDeb, vercmp.Compare)
		if got.Version != c.want.Version || !slices.Equal(got.Versions, c.want.Versions) || got.Unread != c.want.Unread || got.Beyond != c.want.Beyond {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}
