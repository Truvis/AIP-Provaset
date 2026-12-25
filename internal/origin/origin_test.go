package origin

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func deb(source, version string) Package {
	return Package{Ecosystem: model.EcosystemDeb, Name: source, Source: source, Version: version}
}

func rpm(source, version, vendor string) Package {
	return Package{Ecosystem: model.EcosystemRPM, Name: source, Source: source, Version: version, Vendor: vendor}
}

func apk(source, version, vendor string) Package {
	return Package{Ecosystem: model.EcosystemAPK, Name: source, Source: source, Version: version, Vendor: vendor}
}

// all is a release whose feed names every version, latest one whose feed
// names what is in the archive now.
func all(name string, versions ...string) Release {
	return Release{Name: name, Versions: versions, All: true}
}
func latest(name string, versions ...string) Release { return Release{Name: name, Versions: versions} }

func fixed(r Release, state State, bound string) Claim {
	return Claim{Release: r, State: state, Bound: bound}
}

// TestCounterexamples holds the builds that breakers used to get a wrong "not
// affected", with the rows of the feeds of December 2026. Each of them sorts
// above the fixed version of the release that the host says it is.
func TestCounterexamples(t *testing.T) {
	const redhat, hyperscale = "Red Hat, Inc.", "CentOS Hyperscale SIG"
	d12 := latest("12", "3.6-4+deb12u3", "3.6-4+deb12u4")
	d13 := latest("13", "3.11-1", "3.11-1.1~deb13u2")
	jammy := all("22.04", "3.5-5ubuntu2", "3.5-5ubuntu2.1", "3.5-5ubuntu2.2", "3.5-5ubuntu2.5")
	noble := all("24.04", "3.6-7", "3.6-7ubuntu3", "3.6-7ubuntu4", "3.6-7ubuntu4.1", "3.6-7ubuntu4.3")
	for _, c := range []struct {
		name    string
		distro  string
		release string
		p       Package
		here    Claim
		others  []Claim
		want    State
		why     string
	}{
		{"needrestart of testing on Debian 12 (CVE-2024-48990)", "debian", "12", deb("needrestart", "3.7-3"),
			fixed(d12, Clean, "3.6-4+deb12u2"), []Claim{fixed(d13, Affected, "3.7-3.1")}, Affected, "newer than 3.6-4+deb12u4"},
		{"the same, and the content has no row for a newer release", "debian", "12", deb("needrestart", "3.7-3"),
			fixed(d12, Clean, "3.6-4+deb12u2"), nil, Undetermined, "newer than 3.6-4+deb12u4"},
		{"the same without any feed data", "debian", "12", deb("needrestart", "3.7-3"),
			fixed(Release{Name: "12"}, Clean, "3.6-4+deb12u2"), nil, Undetermined, "deb12u"},
		{"needrestart of Ubuntu 24.04 on 22.04", "ubuntu", "22.04", deb("needrestart", "3.6-7ubuntu4"),
			fixed(jammy, Clean, "3.5-5ubuntu2.2"), []Claim{fixed(noble, Affected, "3.6-7ubuntu4.3")}, Affected, "Ubuntu 24.04"},
		{"openssh of trixie on Debian 12 (CVE-2023-48795)", "debian", "12", deb("openssh", "1:9.4p1-1"),
			fixed(latest("12", "1:9.2p1-2+deb12u7"), Clean, "1:9.2p1-2+deb12u2"), []Claim{fixed(latest("13", "1:10.0p1-7+deb13u1"), Affected, "1:9.6p1-1")}, Affected, "newer than"},
		{"a deb12 build on Debian 11", "debian", "11", deb("openssh", "1:9.2p1-2+deb12u1"),
			fixed(Release{Name: "11"}, Clean, "1:8.4p1-5+deb11u3"), []Claim{fixed(latest("12", "1:9.2p1-2+deb12u7"), Affected, "1:9.2p1-2+deb12u2")}, Affected, "Debian 12"},
		{"Ubuntu's FIPS build of openssh", "ubuntu", "20.04", deb("openssh", "1:8.2p1-4ubuntu0.fips.0.2.1"),
			fixed(Release{Name: "20.04"}, Clean, "1:8.2p1-4ubuntu0.10"), nil, Undetermined, "fips"},
		{"the same with the versions that Ubuntu published", "ubuntu", "20.04", deb("openssh", "1:8.2p1-4ubuntu0.fips.0.2.1"),
			fixed(all("20.04", "1:8.2p1-4", "1:8.2p1-4ubuntu0.10", "1:8.2p1-4ubuntu0.13"), Clean, "1:8.2p1-4ubuntu0.10"), nil, Undetermined, "fips"},
		{"Ubuntu's FIPS build of openssl", "ubuntu", "22.04", deb("openssl", "3.0.2-0ubuntu1.10+Fips1"),
			fixed(all("22.04", "3.0.2-0ubuntu1", "3.0.2-0ubuntu1.8", "3.0.2-0ubuntu1.31"), Clean, "3.0.2-0ubuntu1.8"), nil, Undetermined, "Fips"},
		{"nginx of Ubuntu 18.10 on 18.04 (CVE-2026-9256)", "ubuntu", "18.04", deb("nginx", "1.14.0-0ubuntu2"),
			fixed(Release{Name: "18.04"}, Clean, "1.14.0-0ubuntu1.11+esm2"), nil, Undetermined, "1.14.0-0ubuntu1.11+esm2"},
		{"openssh 10.3 of Alpine 3.24 on 3.23 (CVE-2026-123158)", "alpine", "3.23.8", apk("openssh", "10.3_p1-r1", ""),
			fixed(latest("3.23", "10.2_p1-r2"), Clean, "10.2_p1-r1"), []Claim{fixed(latest("3.24", "10.3_p1-r3"), Affected, "10.3_p1-r2")}, Affected, "newer than 10.2_p1-r2"},
		{"the same without any feed data", "alpine", "3.23.8", apk("openssh", "10.3_p1-r1", ""),
			fixed(Release{Name: "3.23"}, Clean, "10.2_p1-r1"), nil, Undetermined, "10.2_p1-r1"},
		{"openssh of RHEL 9.3 on 9.2, whose release names no minor release", "rhel", "9.2", rpm("openssh", "8.7p1-34.el9", redhat),
			fixed(Release{Name: "9.2"}, Clean, "8.7p1-30.el9_2.3"), []Claim{fixed(Release{Name: "9"}, Affected, "8.7p1-34.el9_3.3")}, Affected, "9.2"},
		{"an el8_8 build on RHEL 8.6", "rhel", "8.6", rpm("openssh", "8.0p1-19.el8_8", redhat),
			fixed(Release{Name: "8.6"}, Clean, "8.0p1-15.el8_6.3"), []Claim{fixed(Release{Name: "8.8"}, Affected, "8.0p1-19.el8_8.2"), fixed(Release{Name: "8"}, Affected, "8.0p1-19.el8_9.2")}, Affected, "8.8"},
		{"an el10 build on RHEL 9", "rhel", "9.6", rpm("systemd", "257-9.el10", redhat),
			fixed(Release{Name: "9"}, Clean, "252-51.el9_6.1"), []Claim{fixed(Release{Name: "10"}, Affected, "257-9.el10_0.1")}, Affected, "Red Hat Enterprise Linux 10"},
		{"systemd of the Hyperscale group on RHEL 10 (CVE-2025-4598)", "rhel", "10.1", rpm("systemd", "257.5-1.4.hs+fb.el10", hyperscale),
			fixed(Release{Name: "10"}, Clean, "257-23.el10"), nil, Undetermined, "CentOS Hyperscale SIG"},
		{"the same when the vendor was not collected", "rhel", "10.1", rpm("systemd", "257.5-1.4.hs+fb.el10", ""),
			fixed(Release{Name: "10"}, Clean, "257-23.el10"), nil, Undetermined, "hs+fb"},
		{"nginx of nginx.org on RHEL", "rhel", "9.6", rpm("nginx", "2:1.28.0-1.el9.ngx", "NGINX Packaging <nginx-packaging@f5.com>"),
			fixed(Release{Name: "9"}, Clean, "2:1.20.1-22.el9_6.3"), nil, Undetermined, "NGINX Packaging"},
		{"samba of Red Hat Gluster Storage", "rhel", "8.10", rpm("samba", "4.19.4-12.el8rhgs", redhat),
			fixed(Release{Name: "8"}, Clean, "4.19.4-6.el8_10"), nil, Undetermined, "el8rhgs"},
		{"nginx of nginx.org on Debian 12", "debian", "12", deb("nginx", "1.24.0-1~bookworm"),
			fixed(latest("12", "1.22.1-9+deb12u3"), Clean, "1.22.1-9"), nil, Undetermined, "bookworm"},
		{"nginx of nginx.org on Alpine", "alpine", "3.24.4", apk("nginx", "1.28.0-r1", "(none)"),
			fixed(latest("3.24", "1.28.3-r1"), Clean, "1.27.0-r0"), nil, Undetermined, "commit"},
		{"PostgreSQL of its own project, and a fix that Debian added to a version", "debian", "12", deb("postgresql-15", "15.14-1.pgdg12+1"),
			fixed(latest("12", "15.14-0+deb12u1"), Clean, "15.13-0+deb12u2"), nil, Undetermined, "pgdg"},
		{"the same, and a fix from before Debian 12 was out", "debian", "12", deb("postgresql-15", "15.14-1.pgdg12+1"),
			fixed(latest("12", "15.14-0+deb12u1"), Clean, "15.2-1"), nil, Undetermined, "pgdg"},
		{"MariaDB of its own project, of another series", "ubuntu", "24.04", deb("mariadb", "1:11.8.3+maria~ubu2404"),
			fixed(all("24.04", "1:10.11.7-2ubuntu2", "1:10.11.13-0ubuntu0.24.04.1"), Clean, "1:10.11.13-0ubuntu0.24.04.1"), nil, Undetermined, "maria"},
		{"a release candidate of the version with the fix", "debian", "13", deb("postgresql-17", "17.6~rc1-1.pgdg13+1"),
			fixed(latest("13", "17.12-0+deb13u1"), Clean, "17.6-0+deb13u1"), nil, Undetermined, "pgdg"},
		{"Docker", "ubuntu", "22.04", deb("containerd", "5:29.9.3-1~ubuntu.22.04~jammy"),
			fixed(all("22.04", "1.5.9-0ubuntu3", "1.7.28-0ubuntu1~22.04.1"), Clean, "1.6.12-0ubuntu1~22.04.1"), nil, Undetermined, "jammy"},
		{"a Debian build packed again with a higher epoch", "debian", "12", deb("nginx", "1:1.22.1-9+deb12u6"),
			fixed(latest("12", "1.22.1-9+deb12u9"), Clean, "1.22.1-9+deb12u8"), nil, Undetermined, "epoch"},
		{"the same without any feed data", "debian", "12", deb("nginx", "1:1.22.1-9+deb12u6"),
			fixed(Release{Name: "12"}, Clean, "1.22.1-9+deb12u8"), nil, Undetermined, "epoch"},
		{"a kernel of trixie on Debian 12", "debian", "12", deb("linux", "6.12.30-1"),
			fixed(latest("12", "6.1.140-1", "6.1.164-1"), Clean, "6.1.90-1"), nil, Undetermined, "newer than 6.1.164-1"},
		{"a kernel of unstable without the fix, on Debian 12", "debian", "12", deb("linux", "6.16.3-1"),
			fixed(latest("12", "6.1.164-1"), Clean, "6.1.90-1"), []Claim{fixed(latest("13", "6.12.57-1"), Clean, "6.12.41-1"), fixed(latest("sid", "6.17.8-1"), Affected, "6.16.5-1")}, Affected, "newer than 6.1.164-1"},
		{"a build of unstable below the last update of the release", "debian", "12", deb("openssl", "3.0.12-1"),
			fixed(latest("12", "3.0.17-1~deb12u3"), Clean, "3.0.11-1~deb12u2"), nil, Undetermined, "no update of 3.0.11-1~deb12u2"},
		{"a flaw that Debian 12 never had, in a build of trixie", "debian", "12", deb("sudo", "1.9.16p1-1"),
			Claim{Release: latest("12", "1.9.13p3-1+deb12u2"), State: Clean}, []Claim{fixed(latest("13", "1.9.16p2-3+deb13u1"), Affected, "1.9.16p2-3")}, Affected, "newer than"},
	} {
		w := World{Distro: c.distro}
		got := w.Judge(c.p, c.release, c.here, c.others)
		if got.State != c.want || !strings.Contains(got.Why, c.why) {
			t.Errorf("%s: %v %q, want %v with %q", c.name, got.State, got.Why, c.want, c.why)
		}
		if got.State == Affected && (got.By < 0 || c.others[got.By].State != Affected) {
			t.Errorf("%s: decided by %d", c.name, got.By)
		}
	}
}

// TestBuildsOfTheRelease holds builds that have the fix and must be told so.
func TestBuildsOfTheRelease(t *testing.T) {
	const redhat = "Red Hat, Inc."
	kernel12 := latest("12", "6.1.140-1")
	for _, c := range []struct {
		name    string
		distro  string
		release string
		p       Package
		here    Claim
		others  []Claim
	}{
		{"an update of Debian 12", "debian", "12", deb("openssh", "1:9.2p1-2+deb12u3"), fixed(latest("12", "1:9.2p1-2+deb12u7"), Clean, "1:9.2p1-2+deb12u2"), nil},
		{"the same without feed data", "debian", "12", deb("openssh", "1:9.2p1-2+deb12u3"), fixed(Release{Name: "12"}, Clean, "1:9.2p1-2+deb12u2"), nil},
		{"an update that is newer than the feed", "debian", "12", deb("openssh", "1:9.2p1-2+deb12u9"), fixed(latest("12", "1:9.2p1-2+deb12u7"), Clean, "1:9.2p1-2+deb12u2"), nil},
		{"a binary that was built again", "debian", "12", deb("openssh", "1:9.2p1-2+deb12u3+b1"), fixed(latest("12", "1:9.2p1-2+deb12u7"), Clean, "1:9.2p1-2+deb12u2"), nil},
		{"the version Debian 12 came with", "debian", "12", deb("zlib", "1:1.2.13.dfsg-1"), fixed(latest("12", "1:1.2.13.dfsg-1"), Clean, "1:1.2.11.dfsg-4"), nil},
		{"the same, with a row that says never affected", "debian", "12", deb("zlib", "1:1.2.13.dfsg-1"), Claim{Release: latest("12", "1:1.2.13.dfsg-1"), State: Clean}, nil},
		{"an update with a new upstream version", "debian", "12", deb("openssl", "3.0.17-1~deb12u2"), fixed(latest("12", "3.0.17-1~deb12u3"), Clean, "3.0.11-1~deb12u2"), nil},
		{"a testing build whose flaw was fixed in unstable before", "debian", "12", deb("curl", "8.5.0-2"), fixed(latest("12", "7.88.1-10+deb12u14"), Clean, "7.86.0-1"), nil},
		{"a backport of a version that has the fix", "debian", "12", deb("systemd", "257.7-1~bpo12+1"), fixed(latest("12", "252.39-1~deb12u1"), Clean, "252.38-1~deb12u1"), []Claim{fixed(latest("13", "257.8-1~deb13u2"), Clean, "257.6-1")}},
		{"a kernel of Debian 12", "debian", "12", deb("linux", "6.1.135-1"), fixed(kernel12, Clean, "6.1.90-1"), nil},
		{"a kernel of Debian 12 that is newer than the feed", "debian", "12", deb("linux", "6.1.147-1"), fixed(kernel12, Clean, "6.1.90-1"), nil},
		{"a kernel of unstable with the fix, on Debian 12", "debian", "12", deb("linux", "6.16.5-1"), fixed(kernel12, Clean, "6.1.90-1"),
			[]Claim{fixed(latest("13", "6.12.57-1"), Clean, "6.12.41-1"), fixed(latest("sid", "6.17.8-1"), Clean, "6.16.5-1")}},
		{"a flaw that Debian 13 has no fix for and unstable has", "debian", "12", deb("curl", "8.17.0-2"), fixed(latest("12", "7.88.1-10+deb12u14"), Clean, "7.88.1-10+deb12u12"),
			[]Claim{fixed(latest("13", "8.14.1-2+deb13u2"), Affected, ""), fixed(latest("sid", "8.17.0-3"), Clean, "8.17.0-1")}},
		{"an update of Ubuntu", "ubuntu", "22.04", deb("openssl", "3.0.2-0ubuntu1.20"), fixed(all("22.04", "3.0.2-0ubuntu1", "3.0.2-0ubuntu1.20"), Clean, "3.0.2-0ubuntu1.8"), nil},
		{"an update of Ubuntu that is newer than the feed", "ubuntu", "22.04", deb("openssl", "3.0.2-0ubuntu1.35"), fixed(all("22.04", "3.0.2-0ubuntu1", "3.0.2-0ubuntu1.31"), Clean, "3.0.2-0ubuntu1.8"), nil},
		{"the same without feed data", "ubuntu", "22.04", deb("openssl", "3.0.2-0ubuntu1.20"), fixed(Release{Name: "22.04"}, Clean, "3.0.2-0ubuntu1.8"), nil},
		{"an update for subscribers", "ubuntu", "18.04", deb("nginx", "1.14.0-0ubuntu1.11+esm3"), fixed(Release{Name: "18.04"}, Clean, "1.14.0-0ubuntu1.11+esm2"), nil},
		{"a new upstream version in Ubuntu", "ubuntu", "22.04", deb("containerd", "1.7.28-0ubuntu1~22.04.1"), fixed(all("22.04", "1.5.9-0ubuntu3", "1.7.2-0ubuntu1~22.04.1"), Clean, "1.6.12-0ubuntu1~22.04.1"), nil},
		{"the kernel of Ubuntu, newer than the feed", "ubuntu", "22.04", deb("linux", "5.15.0-219.229"), fixed(all("22.04", "5.15.0-25.25", "5.15.0-217.227"), Clean, "5.15.0-100.110"), nil},
		{"RHEL", "rhel", "9.4", rpm("openssh", "8.7p1-38.el9_4.4", redhat), fixed(Release{Name: "9.4"}, Clean, "8.7p1-38.el9_4.1"), nil},
		{"RHEL when the vendor was not collected", "rhel", "9.4", rpm("openssh", "8.7p1-38.el9_4.4", ""), fixed(Release{Name: "9.4"}, Clean, "8.7p1-38.el9_4.1"), nil},
		{"RHEL, main stream", "rhel", "9.6", rpm("openssh", "8.7p1-45.el9", redhat), fixed(Release{Name: "9"}, Clean, "8.7p1-38.el9_4.1"), nil},
		{"RHEL, fixed before the minor release", "rhel", "9.2", rpm("openssh", "8.7p1-34.el9", redhat), fixed(Release{Name: "9.2"}, Clean, "8.7p1-29.el9"), nil},
		{"a module build", "rhel", "8.10", rpm("nodejs", "1:18.20.4-1.module+el8.10.0+22195+c221878e", redhat), fixed(Release{Name: "8"}, Clean, "1:18.19.1-1.module+el8.9.0+21387+ac686a8e"), nil},
		{"an rpm without a release tag", "rhel", "8.10", rpm("tzdata", "2024a-1", redhat), fixed(Release{Name: "8"}, Clean, "2020a-1"), nil},
		{"Alpine", "alpine", "3.23.8", apk("openssh", "10.2_p1-r2", ""), fixed(latest("3.23", "10.2_p1-r2"), Clean, "10.2_p1-r1"), []Claim{fixed(latest("3.24", "10.3_p1-r3"), Affected, "10.3_p1-r2")}},
		{"Alpine, one revision newer than the feed", "alpine", "3.23.8", apk("openssh", "10.2_p1-r3", ""), fixed(latest("3.23", "10.2_p1-r2"), Clean, "10.2_p1-r1"), []Claim{fixed(latest("3.24", "10.3_p1-r3"), Affected, "10.3_p1-r2")}},
		{"Alpine, an upstream update newer than the feed", "alpine", "3.23.8", apk("nginx", "1.28.4-r0", ""), fixed(latest("3.23", "1.28.3-r1"), Clean, "1.28.3-r1"), []Claim{fixed(latest("3.24", "1.30.1-r2"), Affected, "1.30.1-r0")}},
		{"Alpine without feed data, fixed before the releases parted", "alpine", "3.23.8", apk("openssh", "10.2_p1-r2", ""), fixed(Release{Name: "3.23"}, Clean, "9.6_p1-r0"), []Claim{fixed(Release{Name: "3.24"}, Clean, "9.6_p1-r0")}},
		{"a bound that is an upstream version holds for every builder", "debian", "12", deb("nginx", "1.30.9-1~bookworm"), fixed(latest("12", "1.22.1-9+deb12u3"), Clean, "1.30.1"), nil},
		{"so does one that a stable release took from upstream", "debian", "12", deb("postgresql-15", "15.14-1.pgdg12+1"), fixed(latest("12", "15.14-0+deb12u1"), Clean, "15.13-0+deb12u1"), nil},
		{"the same in another release", "ubuntu", "24.04", deb("mariadb", "1:11.8.10+maria~ubu2404"), fixed(all("24.04", "1:10.11.13-0ubuntu0.24.04.1"), Clean, "1:10.11.13-0ubuntu0.24.04.1"),
			[]Claim{fixed(all("26.04", "1:11.8.5-4", "1:11.8.6-0ubuntu0.26.04.1"), Clean, "1:11.8.6-0ubuntu0.26.04.1")}},
		{"the same for an rpm", "rhel", "10.1", rpm("systemd", "257.6-1.1.hs+fb.el10", "CentOS Hyperscale SIG"), fixed(Release{Name: "10"}, Clean, "257.6"), nil},
		{"a build of trixie on Debian 12 with the fix of trixie", "debian", "12", deb("openssh", "1:10.0p1-7+deb13u1"), fixed(latest("12", "1:9.2p1-2+deb12u7"), Clean, "1:9.2p1-2+deb12u6"), []Claim{fixed(latest("13", "1:10.0p1-7+deb13u1"), Clean, "1:10.0p1-7+deb13u1")}},
	} {
		w := World{Distro: c.distro}
		if got := w.Judge(c.p, c.release, c.here, c.others); got.State != Clean {
			t.Errorf("%s: %v by %d: %s", c.name, got.State, got.By, got.Why)
		}
	}
}
