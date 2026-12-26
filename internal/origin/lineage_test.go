package origin

import (
	"slices"
	"testing"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Which versions show that a build came after a fix.
func TestFollows(t *testing.T) {
	bounds := func(list ...string) func() []string { return func() []string { return list } }
	haproxy := New("debian", []Release{latest("13", "3.0.11-1+deb13u6"), {Name: "sid", Versions: []string{"3.4.11-1"}, Bounds: bounds("2.8.1-1", "3.0.2-1", "3.2.4-1", "3.2.11-2", "3.4.7-1", "")}})
	none := World{Distro: "debian"}
	line := New("debian", []Release{{Name: "sid", Bounds: bounds("2.6.1-1", "2.8.1-1", "3.0.2-1", "1:9.9.9-1", "unknown")}})
	trixie := New("debian", []Release{latest("13", "5.40.1-6+deb13u2")})
	own := New("debian", []Release{latest("13", "5.40.1-0+deb13u2")})
	xz := New("debian", []Release{{Name: "12", Versions: []string{"5.4.1-1+deb12u1"}, Bounds: bounds("5.2.5-2.1", "5.4.1-1")}, latest("13", "5.8.1-1+deb13u1")})
	for _, c := range []struct {
		name       string
		w          World
		build, fix string
		want       bool
	}{
		{name: "an upload by somebody else than the maintainer, before 5.4.1-1", w: xz, build: "5.4.1-0.2", fix: "5.2.5-2.1", want: true},
		{name: "built again", w: xz, build: "5.4.1-0.2+b1", fix: "5.2.5-2.1", want: true},
		{name: "a version that the line never had", w: xz, build: "5.3.1-0.2", fix: "5.2.5-2.1"},
		{name: "a number that others use too", w: xz, build: "5.4.1-0", fix: "5.2.5-2.1"},
		{name: "one with a word behind it", w: xz, build: "5.4.1-0.2vendor1", fix: "5.2.5-2.1"},
		{name: "the highest series between the two counts", w: line, build: "3.1.9-1", fix: "2.8.4-2", want: true},
		{name: "one of another epoch does not", w: line, build: "9.9.9-1", fix: "3.0.4-2"},
		{name: "a version that Debian 13 took from the line and has updated", w: trixie, build: "5.40.1-6", fix: "5.38.2-4", want: true},
		{name: "one that Debian 13 made itself", w: own, build: "5.40.1-1", fix: "5.38.2-4"},
		{name: "a patch of a version with two numbers", w: haproxy, build: "3.3.2-1", fix: "3.2-4"},
		{name: "the version that the line has now", w: haproxy, build: "3.4.11-1", fix: "3.2.26-1", want: true},
		{name: "one that a row names", w: haproxy, build: "3.4.7-1", fix: "3.2.26-1", want: true},
		{name: "a new build of it", w: haproxy, build: "3.4.7-1+b2", fix: "3.2.26-1", want: true},
		{name: "a backport of it", w: haproxy, build: "3.4.7-1~bpo13+1", fix: "3.2.26-1", want: true},
		{name: "the same series", w: haproxy, build: "3.6.4-1", fix: "3.6.2-3", want: true},
		{name: "a fix of a higher series than the build", w: haproxy, build: "3.6.4-1", fix: "3.8.1-1", want: true}, // it sorts above: another reason decides
		{name: "a version of the series of the build between the two", w: haproxy, build: "3.4.8-1", fix: "3.2.26-1", want: true},
		{name: "the line had a later version of the series only", w: haproxy, build: "3.4.5-1", fix: "3.2.26-1"},
		{name: "a series between the two", w: haproxy, build: "3.1.9-1", fix: "2.9.3-1", want: true},
		{name: "one that is the series of the fix", w: haproxy, build: "3.1.9-1", fix: "3.0.4-1"},
		{name: "a series that nobody has seen", w: haproxy, build: "3.3.2-1", fix: "3.2.11-2"},
		{name: "the first version of a series", w: haproxy, build: "3.3.2-1", fix: "3.2.0-1", want: true},
		{name: "a patch of the first version", w: haproxy, build: "3.3.2-1", fix: "3.2.0-2"},
		{name: "a version with fewer numbers is one with a zero", w: haproxy, build: "3.3.2-1", fix: "3.2-1", want: true},
		{name: "a new epoch", w: haproxy, build: "1:1.0.3-1", fix: "3.2.11-2", want: true},
		{name: "nothing is known, three numbers", w: none, build: "3.3.2-1", fix: "3.2.11-2"},
		{name: "nothing is known, two numbers", w: none, build: "10.2p1-2", fix: "9.6p1-1", want: true},
		{name: "a version without numbers", w: none, build: "r12-1", fix: "3.2.11-2", want: true},
		{name: "a fix without numbers", w: none, build: "3.2.11-2", fix: "r12-1", want: true},
	} {
		for range 2 { // the second answer comes from memory
			if got := c.w.follows(deb("haproxy", c.build), c.fix); got != c.want {
				t.Errorf("%s: %v", c.name, got)
			}
		}
	}
	for _, c := range []struct {
		eco     model.Ecosystem
		version string
		want    []int
	}{
		{model.EcosystemDeb, "1:9.4p1-1", []int{9, 4}}, {model.EcosystemDeb, "3.5.0+ds1-1", []int{3, 5, 0}}, {model.EcosystemDeb, "3.20250512.1~deb12u1", []int{3, 20250512}},
		{model.EcosystemAPK, "10.3_p1-r2", []int{10, 3}}, {model.EcosystemDeb, "r12-1", nil}, {model.EcosystemDeb, "1..2-1", []int{1}}, {model.EcosystemDeb, "1.2.3.4.5.6.7-1", []int{1, 2, 3, 4, 5, 6}},
	} {
		if got := upstreamNumbers(c.eco, c.version); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", c.version, got)
		}
	}
}

func TestMarkForm(t *testing.T) {
	for v, want := range map[string]string{
		"2.14.2-1+ubuntu22.04": "+ubuntu", "1.7.28-0ubuntu1~22.04.1": "ubuntuN~", "1.10.3-0ubuntu0.16.04.5": "ubuntuN.", "5:29.9.3-1~ubuntu.22.04~jammy": "~ubuntu.",
		"2.63+22.04": "+", "6.8.0-40.40~22.04.3": "~", "5.15-1build1~22.04.1": "buildN~", "1.18.0-6ubuntu14.24": "",
	} {
		if got := markForm(v); got != want {
			t.Errorf("%s: %q, want %q", v, got, want)
		}
	}
	known := World{Distro: "ubuntu", Releases: []Release{all("22.04", "2.55.3+22.04", "2.60-1"), all("24.04", "2.63+24.04", "3.1-1ubuntu1")}}
	for _, c := range []struct {
		w               World
		source, version string
		want            bool
	}{
		{known, "x", "2.70+22.04", true}, {known, "x", "2.70+ubuntu22.04", false}, {known, "x", "2.60-1ubuntu0.22.04.1", true}, {known, "x", "3.1-1ubuntu1.22.04.1", false},
		{World{Distro: "ubuntu"}, "x", "2.60-1ubuntu0.22.04.1", true}, {World{Distro: "ubuntu"}, "x", "2.60-1~22.04.1", false}, {World{Distro: "ubuntu"}, "linux-hwe-6.8", "6.8.0-40.40~22.04.3", true},
	} {
		if got := c.w.marksItself(c.source, c.version, "22.04"); got != c.want {
			t.Errorf("%s of %s: %v", c.version, c.source, got)
		}
	}
	if !kernels.IsSource(model.EcosystemDeb, "linux-hwe-6.8") {
		t.Error("the name of a kernel")
	}
}

// When an update that brought a new version of the software proves nothing about
// other builders.
func TestFixesFromUpstream(t *testing.T) {
	w := World{Distro: "debian"}
	bound := fixed(latest("13", "11.8.9-0+deb13u1"), Clean, "11.8.8-0+deb13u1")
	build := func(v string) Package { return deb("mariadb", v+"+maria~deb13") }
	for _, c := range []struct {
		name   string
		p      Package
		c      Claim
		others []Claim
		want   bool
	}{
		{"nobody says anything else", build("11.8.8"), bound, nil, true},
		{"another release had the same version", build("11.8.8"), bound, []Claim{fixed(latest("12", "11.8.8-0+deb12u1"), Clean, "11.8.8-0+deb12u1")}, true},
		{"it had a lower one", build("11.8.8"), bound, []Claim{fixed(latest("12"), Clean, "11.8.7-0+deb12u1")}, true},
		{"a later version has it", build("11.8.8"), bound, []Claim{fixed(latest("sid"), Clean, "11.8.9-1")}, false},
		{"and the build is that one", build("11.8.9"), bound, []Claim{fixed(latest("sid"), Clean, "11.8.9-1")}, true},
		{"a patch of a later version", build("11.8.9"), bound, []Claim{fixed(latest("sid"), Clean, "11.8.9-3")}, false},
		{"a patch of the same version", build("11.8.9"), bound, []Claim{fixed(latest("sid"), Clean, "11.8.8-2")}, false},
		{"another series", build("11.8.8"), bound, []Claim{fixed(latest("sid"), Clean, "12.1.3-4")}, true},
		{"another epoch", build("11.8.8"), bound, []Claim{fixed(latest("sid"), Clean, "1:11.8.9-3")}, true},
		{"a release has the version and no fix", build("11.8.8"), bound, []Claim{fixed(latest("sid", "11.8.10-1"), Affected, "")}, false},
		{"a release with an older version has no fix", build("11.8.8"), bound, []Claim{fixed(latest("12", "11.8.7-1"), Affected, "")}, true},
		{"the release has patched this version before", build("11.8.9"), fixed(latest("13", "11.8.8-0+deb13u2"), Clean, "11.8.8-0+deb13u1"), nil, false},
		{"it has patched another one", build("11.8.9"), fixed(latest("13", "11.8.7-0+deb13u2"), Clean, "11.8.8-0+deb13u1"), nil, true},
		{"an older version of the software", build("11.8.7"), bound, nil, false},
		{"the row says affected", build("11.8.8"), fixed(latest("13"), Affected, "11.8.8-0+deb13u1"), nil, false},
	} {
		if got := w.fromUpstream(c.p, c.c, append(c.others, c.c)); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	rows := bound
	rows.Release = Release{Name: "13", Bounds: func() []string { return []string{"11.8.8-0+deb13u3"} }}
	if w.fromUpstream(build("11.8.9"), rows, []Claim{rows}) {
		t.Error("a patch that only a row names")
	}
}
