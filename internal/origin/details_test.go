package origin

import (
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// Which row decides when several have something to say.
func TestWhoDecides(t *testing.T) {
	const redhat = "Red Hat, Inc."
	d12 := latest("12", "8.0.1-1+deb12u9")
	d13 := latest("13", "8.14.1-2+deb13u2")
	d14 := latest("14", "8.15.0-1")
	sid := latest("sid", "8.17.0-3")
	undecided := Claim{Release: d13, State: Undetermined}
	for _, c := range []struct {
		name    string
		distro  string
		release string
		p       Package
		here    Claim
		others  []Claim
		want    State
		by      int
	}{
		{"the release that the build can be from, although the development line has a fix", "debian", "12", deb("curl", "8.14.1-1"),
			fixed(d12, Clean, "8.0.1-1+deb12u4"), []Claim{fixed(sid, Clean, "8.14.0-1"), fixed(d13, Affected, "")}, Affected, 1},
		{"its own release and not one between", "debian", "12", deb("curl", "8.15.0-1+deb14u1"),
			fixed(d12, Clean, "8.0.1-1+deb12u4"), []Claim{fixed(d13, Clean, "8.14.1-2+deb13u1"), fixed(d14, Affected, "8.15.0-1+deb14u2")}, Affected, 1},
		{"no row of its own release, and the development line does not speak for it", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Clean, "8.0.1-1+deb12u4"), []Claim{fixed(sid, Affected, "8.16.0-1")}, Undetermined, -1},
		{"its own release has not decided", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Clean, "8.0.1-1+deb12u4"), []Claim{undecided}, Undetermined, 0},
		{"the same, and the fix is from before both", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Clean, "7.88.1-1"), []Claim{undecided}, Undetermined, 0},
		{"newer than every release, none of which has a fix", "debian", "12", deb("curl", "8.16.0-1"),
			fixed(d12, Clean, "8.0.1-1+deb12u4"), []Claim{fixed(d13, Affected, ""), fixed(d14, Affected, "")}, Affected, 0},
		{"no release has a fix for a build of a later one", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Affected, ""), []Claim{fixed(d13, Affected, "")}, Affected, -1},
		{"the release that a build is from has the fix", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Affected, ""), []Claim{fixed(d13, Clean, "8.14.1-2+deb13u1")}, Clean, 0},
		{"and nobody knows what it says", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Affected, ""), nil, Affected, -1},
		{"a later minor release has the fix under a lower number", "rhel", "9.4", rpm("openssh", "8.7p1-43.el9_5.2", redhat),
			fixed(Release{Name: "9.4"}, Affected, "8.7p1-44.el9_4.1"), []Claim{fixed(Release{Name: "9.5"}, Clean, "8.7p1-43.el9_5.2")}, Clean, 0},
		{"the same, and nobody knows what it says", "rhel", "9.4", rpm("openssh", "8.7p1-43.el9_5.2", redhat),
			fixed(Release{Name: "9.4"}, Affected, "8.7p1-44.el9_4.1"), nil, Undetermined, -1},
		{"the row of the minor release goes before that of the major one", "rhel", "9.4", rpm("openssh", "8.7p1-43.el9_5", redhat),
			fixed(Release{Name: "9.4"}, Clean, "8.7p1-38.el9_4.4"), []Claim{fixed(Release{Name: "9"}, Clean, "8.7p1-43.el9"), fixed(Release{Name: "9.5"}, Affected, "8.7p1-43.el9_5.2")}, Affected, 1},
		{"an older minor release keeps its own row", "rhel", "9.6", rpm("openssh", "8.7p1-38.el9_4.1", redhat),
			fixed(Release{Name: "9"}, Affected, "8.7p1-45.el9"), []Claim{fixed(Release{Name: "9.4"}, Clean, "8.7p1-38.el9_4.1")}, Affected, -1},
		{"a build of another vendor, which no release speaks for", "debian", "12", deb("nginx", "1.28.0-1~bookworm"),
			fixed(d12, Clean, "7.0-1"), []Claim{fixed(d13, Clean, "1.26.3-3"), fixed(d14, Affected, "1.30.1-2")}, Undetermined, -1},
		{"its release has no row, and one after it does not speak for it", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Clean, "8.0.1-1+deb12u4"), []Claim{fixed(d14, Affected, "8.15.0-1+deb14u2")}, Undetermined, -1},
		{"the same, and another release shows that the fix was made before", "debian", "12", deb("curl", "8.14.1-2+deb13u1"),
			fixed(d12, Clean, "8.0.1-1+deb12u4"), []Claim{fixed(d14, Clean, "8.13.0-1")}, Clean, -1},
		{"nor does an older release", "debian", "13", deb("curl", "8.16.0-1"), fixed(d13, Clean, "8.14.1-2+deb13u1"), []Claim{fixed(d12, Affected, "")}, Undetermined, -1},
		{"a version that was never published, below the fix", "ubuntu", "22.04", deb("containerd", "1.6.0-0ubuntu1"),
			fixed(all("22.04", "1.5.9-0ubuntu3", "1.7.2-0ubuntu1~22.04.1"), Affected, "1.6.12-0ubuntu1~22.04.1"), []Claim{fixed(all("24.04", "1.7.12-0ubuntu4"), Clean, "1.5.9-0ubuntu4")}, Affected, -1},
		{"older than the flaw", "debian", "12", deb("curl", "8.14.1-2+deb13u1"), Claim{Release: d12, State: Clean, Bound: "9.1-1+deb12u1", Before: true}, nil, Clean, -1},
		{"two versions from backports", "debian", "12", deb("systemd", "254.26-1~bpo12+2"), fixed(Release{Name: "12"}, Clean, "254.26-1~bpo12+1"), nil, Clean, -1},
		{"backports below a fix in backports", "debian", "12", deb("systemd", "254.22-1~bpo12+1"), fixed(Release{Name: "12"}, Affected, "254.26-1~bpo12+1"),
			[]Claim{fixed(Release{Name: "13"}, Clean, "254.20-1")}, Affected, -1},
		{"the same, made of an update of Debian 13", "debian", "12", deb("systemd", "254.22-1~deb13u1~bpo12+1"), fixed(Release{Name: "12"}, Affected, "254.26-1~bpo12+1"),
			[]Claim{fixed(Release{Name: "13"}, Clean, "254.20-1")}, Affected, -1},
		{"backports below a fix of the release, which Debian 13 has", "debian", "12", deb("systemd", "252.30-1~bpo12+1"), fixed(Release{Name: "12"}, Affected, "252.38-1~deb12u1"),
			[]Claim{fixed(Release{Name: "13"}, Clean, "252.20-1")}, Clean, 0},
		{"backports against a fix of the release", "debian", "12", deb("systemd", "254.26-1~bpo12+2"), fixed(Release{Name: "12"}, Clean, "252.38-2+deb12u3"), nil, Undetermined, -1},
		{"a build of the release against a fix in backports", "debian", "12", deb("systemd", "255.1-1"), fixed(Release{Name: "12"}, Clean, "254.26-1~bpo12+1"), nil, Undetermined, -1},
		{"Alpine without versions: a release without the flaw has no say in how close a build is", "alpine", "3.22.2", apk("nginx", "1.28.2-r0", ""),
			fixed(Release{Name: "3.22"}, Clean, "1.26.0-r0"), []Claim{fixed(Release{Name: "3.23"}, Clean, "1.28.1-r0"), fixed(Release{Name: "3.24"}, Affected, "2.0.1-r0")}, Clean, -1},
		{"Alpine without versions: an update of the series", "alpine", "3.22.2", apk("nodejs", "22.24.0-r0", ""),
			fixed(Release{Name: "3.22"}, Clean, "22.22.1-r0"), []Claim{fixed(Release{Name: "3.23"}, Affected, "24.14.1-r0")}, Clean, -1},
		{"the same, as close to the next release", "alpine", "3.22.2", apk("nginx", "1.28.2-r0", ""),
			fixed(Release{Name: "3.22"}, Clean, "1.28.0-r1"), []Claim{fixed(Release{Name: "3.23"}, Affected, "1.28.3-r1")}, Affected, 0},
		{"the same, closer to one release and not to the other", "alpine", "3.22.2", apk("nginx", "1.28.2-r0", ""),
			fixed(Release{Name: "3.22"}, Clean, "1.28.0-r1"), []Claim{fixed(Release{Name: "3.23"}, Affected, "1.28.3-r1"), fixed(Release{Name: "3.24"}, Affected, "2.0.1-r1")}, Affected, 0},
		{"the same, and no other release has a row", "alpine", "3.22.2", apk("nginx", "1.28.2-r0", ""), fixed(Release{Name: "3.22"}, Clean, "1.28.0-r1"), nil, Clean, -1},
		{"the same, another series", "alpine", "3.22.2", apk("nginx", "1.30.2-r0", ""), fixed(Release{Name: "3.22"}, Clean, "1.28.0-r1"), nil, Undetermined, -1},
		{"Alpine, a series that a newer release has", "alpine", "3.23.8", apk("nginx", "1.28.4-r0", ""),
			fixed(latest("3.23", "1.28.3-r1"), Clean, "1.28.3-r1"), []Claim{fixed(latest("3.24", "1.28.5-r0"), Affected, "1.28.5-r0")}, Affected, 0},
	} {
		w := World{Distro: c.distro}
		if got := w.Judge(c.p, c.release, c.here, c.others); got.State != c.want || got.By != c.by {
			t.Errorf("%s: %v by %d, want %v by %d (%s)", c.name, got.State, got.By, c.want, c.by, got.Why)
		}
	}
}

func TestWhereABuildIsFrom(t *testing.T) {
	from := func(vendor string, p Package) Package { p.Vendor = vendor; return p }
	jammy := all("22.04", "1.5.9-0ubuntu3", "1.7.2-0ubuntu1~22.04.1", "1.7.28-0ubuntu1~22.04.2")
	d12 := latest("12", "1.2-3+deb12u4")
	for _, c := range []struct {
		name    string
		distro  string
		release Release
		p       Package
		kind    Kind
		home    string
	}{
		{"an old version of the release that a newer one has now", "debian", latest("12", "1.2-5+deb12u1"), deb("x", "1.2-5"), Own, ""},
		{"a stream that the release has versions of", "ubuntu", all("22.04", "1.0-1ubuntu0.fips.1"), deb("x", "1.0-1ubuntu0.fips.2"), Elsewhere, ""},
		{"with the mark of the release, and never published", "ubuntu", jammy, deb("containerd", "1.7.28-0ubuntu1~22.04.1"), Elsewhere, ""},
		{"with the mark, newer than the feed", "ubuntu", jammy, deb("containerd", "1.7.30-0ubuntu1~22.04.1"), Own, ""},
		{"newer than the feed, and no update", "ubuntu", jammy, deb("containerd", "1.7.31-0ubuntu1"), Elsewhere, ""},
		{"from before the list", "ubuntu", jammy, deb("containerd", "1.5.5-0ubuntu1"), Open, ""},
		{"a hole in the list", "ubuntu", jammy, deb("containerd", "1.6.0-0ubuntu1"), Elsewhere, ""},
		{"a version that ends like a rebuild", "debian", latest("12", "1.0+b1"), deb("x", "1.0+b1"), Own, ""},
		{"the vendor is the distribution", "ubuntu", jammy, from("Ubuntu", deb("containerd", "1.7.2-0ubuntu1~22.04.1")), Own, ""},
		{"it is, and the version is not known", "ubuntu", jammy, from("Ubuntu", deb("containerd", "1.7.30-0ubuntu1~22.04.1")), Own, ""},
		{"the vendor is another one", "ubuntu", jammy, from("Docker", deb("containerd", "1.7.30-0ubuntu1~22.04.1")), Foreign, ""},
		{"a package without a revision", "debian", latest("12", "248"), deb("postgresql-common", "297.pgdg12+1"), Foreign, ""},
		{"an epoch that nobody has", "ubuntu", jammy, deb("containerd", "5:1.7.31-1"), Foreign, ""},
		{"something behind the mark of Debian", "debian", d12, deb("x", "1.2-3+deb12u5+1"), Foreign, ""},
		{"something that Debian has there too", "debian", latest("12", "1.0-1+deb12u1+1", "1.2-3+deb12u4"), deb("x", "1.2-3+deb12u5+1"), Own, ""},
		{"a build of Debian that Ubuntu took over", "ubuntu", all("24.04", "1.2-3+deb12u1build1", "1.2-3+deb12u4build2"), deb("x", "1.2-3+deb12u4build1"), Elsewhere, ""},
		{"backports of the release", "debian", d12, deb("x", "2.0-1~bpo12+1"), Elsewhere, ""},
		{"backports made of an update of Debian 13", "debian", d12, deb("x", "2.0-1+deb13u1~bpo12+1"), Elsewhere, "13"},
		{"a distribution whose vendor nobody wrote down", "fedora", Release{Name: "44"}, rpm("x", "1.2-3.fc44", "Fedora Project"), Own, ""},
		{"Red Hat, a later minor release", "rhel", Release{Name: "9"}, rpm("x", "1.2-3.el9_7.1", "Red Hat, Inc."), Elsewhere, "9.7"},
		{"Red Hat, an earlier one", "rhel", Release{Name: "9"}, rpm("x", "1.2-3.el9_4.1", "Red Hat, Inc."), Own, ""},
		{"Rocky's own", "rocky", Release{Name: "9"}, rpm("x", "1.2-3.el9", "Rocky Enterprise Software Foundation"), Own, ""},
		{"a package of Remi on Rocky", "rocky", Release{Name: "9"}, rpm("php", "8.3.1-1.el9.remi", "Remi's RPM repository"), Foreign, ""},
	} {
		w := World{Distro: c.distro, Releases: []Release{c.release}}
		release := map[string]string{"9": "9.6"}[c.release.Name]
		if release == "" {
			release = c.release.Name
		}
		if o := w.Origin(c.p, release, c.release); o.Kind != c.kind || o.Home != c.home || (o.Kind >= Elsewhere) != (o.Why != "") {
			t.Errorf("%s: kind %d, home %q, %q; want kind %d, home %q", c.name, o.Kind, o.Home, o.Why, c.kind, c.home)
		}
	}
}

// Only a build of somebody else is the software as it was published. One of the
// distribution that somebody built again has its fixes.
func TestWhoBuiltAForeignPackage(t *testing.T) {
	for v, want := range map[string]bool{"1.28.0-1~bookworm": true, "15.14-1.pgdg12+1": true, "6.14-0ubuntu0.24.04.5+ssl": false, "1.2-3+deb12u1+local1": false, "1.2-3ubuntu4+local1": false} {
		w := World{Distro: "debian"}
		if strings.Contains(v, "ubuntu") {
			w.Distro = "ubuntu"
		}
		if o := w.Origin(deb("x", v), "12", Release{Name: "12"}); o.Kind != Foreign || o.Vendor != want {
			t.Errorf("%s: kind %d, vendor %v, %s", v, o.Kind, o.Vendor, o.Why)
		}
	}
	// A release whose versions nobody told may have published it too.
	w := World{Distro: "ubuntu", Releases: []Release{all("24.04", "1.2-3")}}
	if o := w.Origin(deb("x", "1.2-3"), "22.04", Release{Name: "22.04"}); o.Kind != Open {
		t.Errorf("a version of 24.04, and nothing is known of 22.04: kind %d, %s", o.Kind, o.Why)
	}
	w.Releases = append(w.Releases, latest("13", "1.2-5"))
	if o := w.Origin(deb("x", "1.2-5"), "12", latest("12", "1.2-5+deb12u1")); o.Kind != Own {
		t.Errorf("a version that Debian 12 had before its update: kind %d, %s", o.Kind, o.Why)
	}
	if n := common("1.28.0-r1", "1.28.0-r0"); n != 3 {
		t.Errorf("%d numbers in common", n)
	}
}

func TestReleases(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"13", "12", true}, {"12", "13", false}, {"12", "12", false}, {"9.10", "9.4", true}, {"10", "9.9", true}, {"9", "9.4", false}, {"9.4", "9", false},
		{"24.04", "22.04", true}, {"3.10", "3.9", true}, {"sid", "13", true}, {"13", "sid", false}, {"sid", "sid", false}, {"edge", "3.25", true}, {"", "12", false}} {
		if Later(c.a, c.b) != c.want {
			t.Errorf("Later(%q, %q) is %v", c.a, c.b, !c.want)
		}
	}
	for name, want := range map[string]bool{"": false, "0": false, "9": false, "12": false, "3.20": false, "sid": true, "edge": true} {
		if Developing(name) != want {
			t.Errorf("Developing(%q) is %v", name, !want)
		}
	}
	for s, want := range map[string]int{"90": 90, "09": 9, "4a": 4, "4.1": 4, "": 0, "x": 0} {
		if got := number(s); got != want {
			t.Errorf("number(%q) = %d", s, got)
		}
	}
}

func TestPartsOfAVersion(t *testing.T) {
	for _, c := range []struct {
		name string
		f    func(string) string
		want map[string]string
	}{
		{"plain", plain, map[string]string{"3.6-4+deb12u4": "3.6-4", "3.0.17-1~deb12u3": "3.0.17-1", "1.2-3+b2": "1.2-3", "5.7deb1-2": "5.7deb1-2", "1.2-3": "1.2-3"}},
		{"debMark", debMark, map[string]string{"3.6-4+deb12u4": "12", "2.0-1+deb13u1~bpo12+1": "13", "5.7deb1-2": "", "1.2-3": ""}},
		{"ubuntuStem", ubuntuStem, map[string]string{"1:8.9p1-3ubuntu0.18": "1:8.9p1-3", "1.18.0-6ubuntu14.24": "1.18.0-6ubuntu14", "1.2-3build1": "1.2-3", "1.2-3+esm1": "1.2-3",
			"1.14.0-0ubuntu1.11+esm2": "1.14.0-0ubuntu1", "1.2-3": "1.2-3"}},
		{"rpmStem", rpmStem, map[string]string{"8.7p1-30.el9_2.3": "8.7p1-30", "8.7p1-34.el9": "8.7p1-34", "2024a-1": "2024a-1"}},
		{"WithoutBackport", WithoutBackport, map[string]string{"3.7-3~bpo12+1": "3.7-3", "2.0-1+deb13u1~bpo12+1": "2.0-1+deb13u1", "3.7-3~bpo1": "3.7-3", "3.7~bpo-3": "3.7~bpo-3", "3.7-3": "3.7-3"}},
	} {
		for in, want := range c.want {
			if got := c.f(in); got != want {
				t.Errorf("%s(%q) = %q, want %q", c.name, in, got, want)
			}
		}
	}
	for v, want := range map[string][]int{"1.2.3": {1, 2, 3}, "1:2.3+dfsg": {2, 3}, "20250101.1": {20250101, 1}, "202501011.1": nil, "17.6~rc1": nil, "": nil, "1..2": nil, "1.2p1": nil} {
		if got := numbers(v); !slices.Equal(got, want) {
			t.Errorf("numbers(%q) = %v", v, got)
		}
	}
	list := []string{"1.10-1", "1.9-1", "1.9-2"}
	if newest(model.SchemeDeb, list) != "1.10-1" || oldest(model.SchemeDeb, list) != "1.9-1" || newest(model.SchemeDeb, nil) != "" || oldest(model.SchemeDeb, nil) != "" {
		t.Error("the newest or oldest version is another one")
	}
	if less(model.SchemeDeb, "1-1", "1-1") || !atMost(model.SchemeDeb, "1-1", "1-1") {
		t.Error("a version is below itself")
	}
	for _, c := range []struct {
		manager, version, want string
	}{{model.ManagerDpkg, "1:1.30.9-1~bookworm", "1.30.9"}, {model.ManagerDpkg, "7.3.11+dfsg-1", "7.3.11"}, {model.ManagerRPM, "2:1.28.0-1.el9.ngx", "1.28.0"}, {model.ManagerAPK, "9.6_p1-r1", "9.6p1"}, {model.ManagerDpkg, "1.30.9", "1.30.9"}} {
		if got := Upstream(model.PkgFact{Manager: c.manager, Version: c.version}); got != c.want {
			t.Errorf("Upstream(%s) = %q, want %q", c.version, got, c.want)
		}
	}
}

// The single reasons why a build has a fix.
func TestReasons(t *testing.T) {
	debian, ubuntu, rhel, alpine := World{Distro: "debian"}, World{Distro: "ubuntu"}, World{Distro: "rhel"}, World{Distro: "alpine"}
	name := func(s string) Release { return Release{Name: s} }
	const redhat = "Red Hat, Inc."
	for what, c := range map[string]struct{ got, want bool }{
		"main line: no mark":                             {debian.mainLine(deb("x", "2-1"), name("12"), "1.2-3"), true},
		"main line: the mark of the release":             {debian.mainLine(deb("x", "2-1"), name("12"), "1.2-3+deb12u1"), false},
		"main line: the mark of an older release":        {debian.mainLine(deb("x", "2-1"), name("13"), "1.2-3+deb12u1"), true},
		"main line: the mark of a newer release":         {debian.mainLine(deb("x", "2-1"), name("12"), "1.2-3+deb13u1"), false},
		"main line: backports":                           {debian.mainLine(deb("x", "2-1"), name("12"), "1.2-3~bpo12+1"), false},
		"main line: sid":                                 {debian.mainLine(deb("x", "2-1"), name("sid"), "1.2-3+deb12u1"), true},
		"main line: a kernel":                            {debian.mainLine(deb("linux", "6.16.3-1"), name("12"), "6.1.90-1"), false},
		"main line: another epoch":                       {debian.mainLine(deb("x", "1:2-1"), name("12"), "1.2-3"), false},
		"main line: Ubuntu":                              {ubuntu.mainLine(deb("x", "2-1"), name("22.04"), "1.2-3ubuntu1"), true},
		"main line: an update of Ubuntu":                 {ubuntu.mainLine(deb("x", "2-1"), name("22.04"), "1.2-3ubuntu0.1"), false},
		"main line: Red Hat, minor row":                  {rhel.mainLine(rpm("x", "1-3.el9", redhat), name("9.4"), "1-2.el9"), true},
		"main line: Red Hat, fix for the minor release":  {rhel.mainLine(rpm("x", "1-3.el9", redhat), name("9.4"), "1-2.el9_4"), false},
		"main line: Red Hat, major row":                  {rhel.mainLine(rpm("x", "1-3.el9", redhat), name("9"), "1-2.el9"), false},
		"main line: Red Hat, another major release":      {rhel.mainLine(rpm("x", "1-3.el10", redhat), name("9.4"), "1-2.el9"), false},
		"main line: Red Hat, no tag":                     {rhel.mainLine(rpm("x", "1-3", redhat), name("9.4"), "1-2"), false},
		"main line: edge":                                {alpine.mainLine(apk("x", "2-r0", ""), name("edge"), "1-r0"), true},
		"main line: a release of Alpine":                 {alpine.mainLine(apk("x", "2-r0", ""), name("3.23"), "1-r0"), false},
		"main line: a product":                           {debian.mainLine(Package{Ecosystem: model.EcosystemProduct, Version: "2"}, name("12"), "1"), false},
		"carries on: a new build of the fix":             {debian.carriesOn(deb("x", "1.2-3+b1"), "12", "1.2-3"), true},
		"carries on: the next revision":                  {debian.carriesOn(deb("x", "1.2-4"), "12", "1.2-3"), false},
		"carries on: the release without its update":     {debian.carriesOn(deb("x", "1.2-3"), "12", "1.2-3+deb12u1"), false},
		"carries on: two updates of two releases":        {debian.carriesOn(deb("x", "1.2-3+deb13u1"), "12", "1.2-3+deb12u1"), false},
		"carries on: another epoch":                      {debian.carriesOn(deb("x", "1:1.2-3"), "12", "1.2-3"), false},
		"carries on: a kernel of the series":             {debian.carriesOn(deb("linux", "6.1.140-1"), "12", "6.1.90-1"), true},
		"carries on: a program that is no kernel":        {debian.carriesOn(deb("x", "6.1.140-1"), "12", "6.1.90-1"), false},
		"carries on: Ubuntu":                             {ubuntu.carriesOn(deb("x", "1.2-3ubuntu0.5"), "22.04", "1.2-3ubuntu0.1"), true},
		"carries on: Red Hat":                            {rhel.carriesOn(rpm("x", "1-3.el9", ""), "9", "1-3.el9"), false},
		"upstream bound: a deb":                          {upstreamOnly(deb("x", "1.30.9-1~bookworm"), "1.30.1"), true},
		"upstream bound: a deb with an epoch":            {upstreamOnly(deb("x", "1:1.30.9-1~bookworm"), "1.30.1"), false},
		"upstream bound: an rpm with an epoch":           {upstreamOnly(rpm("x", "1:1.30.9-1.el9", ""), "1.30.1"), true},
		"upstream bound: an epoch is no later version":   {upstreamOnly(rpm("x", "8:5.5-22.el9", ""), "7:7.2"), false},
		"upstream bound: the epoch is left out":          {upstreamOnly(rpm("x", "1:1.29.9-1.el9", ""), "1.30.1"), false},
		"upstream bound: a revision":                     {upstreamOnly(deb("x", "1.30.9-1~bookworm"), "1.30.1-1"), false},
		"upstream bound: a build without a revision":     {upstreamOnly(deb("x", "1.30.9"), "1.30.1"), false},
		"taken from upstream: the same version":          {upstreamHas(deb("x", "17.11-1.pgdg13+1"), "17.11-0+deb13u1"), true},
		"taken from upstream: a later one":               {upstreamHas(deb("x", "17.12-1.pgdg13+1"), "17.11-0+deb13u1"), true},
		"taken from upstream: an earlier one":            {upstreamHas(deb("x", "17.10-1.pgdg13+1"), "17.11-0+deb13u1"), false},
		"taken from upstream: an earlier series":         {upstreamHas(deb("x", "16.13-1.pgdg13+1"), "17.11-0+deb13u1"), false},
		"taken from upstream: a later series":            {upstreamHas(deb("x", "18.12-1.pgdg13+1"), "17.11-0+deb13u1"), false},
		"taken from upstream: more numbers":              {upstreamHas(deb("x", "17.12.1-1"), "17.11-0+deb13u1"), false},
		"taken from upstream: one number":                {upstreamHas(deb("x", "18-1"), "17-0+deb13u1"), false},
		"taken from upstream: another epoch":             {upstreamHas(deb("x", "1:17.12-1"), "17.11-0+deb13u1"), false},
		"taken from upstream: a second update":           {upstreamHas(deb("x", "17.12-1"), "17.11-0+deb13u2"), false},
		"taken from upstream: Ubuntu":                    {upstreamHas(deb("x", "10.11.14+maria~deb12"), "10.11.13-0ubuntu0.24.04.1"), true},
		"taken from upstream: a second update of Ubuntu": {upstreamHas(deb("x", "10.11.14-1"), "10.11.13-0ubuntu0.24.04.2"), false},
		"epoch: Red Hat raises it":                       {rhel.sameEpoch(rpm("x", "1:1-1.el9", redhat), "1-1.el9"), true},
		"epoch: somebody else raises it":                 {rhel.sameEpoch(rpm("x", "1:1-1.el9", "Another builder"), "1-1.el9"), false},
		"epoch: a distribution without a known vendor":   {World{Distro: "centos"}.sameEpoch(rpm("x", "1:1-1.el7", "Another builder"), "1-1.el7"), false},
		"epoch: nobody knows who did":                    {rhel.sameEpoch(rpm("x", "1:1-1.el9", ""), "1-1.el9"), false},
		"epoch: a deb":                                   {debian.sameEpoch(Package{Ecosystem: model.EcosystemDeb, Version: "1:1-1", Vendor: "Debian"}, "1-1"), false},
		"epoch: Debian has published it":                 {World{Distro: "debian", Releases: []Release{latest("13", "1:0.9-1")}}.sameEpoch(deb("x", "1:1-1"), "1-1"), true},
	} {
		if c.got != c.want {
			t.Errorf("%s: %v", what, c.got)
		}
	}
	if s := Undetermined.String() + ", " + Clean.String() + ", " + Affected.String(); !strings.HasSuffix(s, "not affected, affected") {
		t.Error(s)
	}
}
