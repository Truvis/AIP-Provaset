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

func bounds(list ...string) func() []string { return func() []string { return list } }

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
		{"nginx of Debian 10 packed again with a raised epoch, and two releases with one fix (CVE-2021-23017)", "debian", "12", deb("nginx", "1:1.14.2-2+x1"),
			fixed(Release{Name: "12"}, Clean, "1.18.0-6.1"), []Claim{fixed(Release{Name: "13"}, Clean, "1.18.0-6.1")}, Undetermined, "another epoch"},
		{"needrestart of Ubuntu 24.04 on 22.04", "ubuntu", "22.04", deb("needrestart", "3.6-7ubuntu4"),
			fixed(jammy, Clean, "3.5-5ubuntu2.2"), []Claim{fixed(noble, Affected, "3.6-7ubuntu4.3")}, Affected, "Ubuntu 24.04"},
		{"openssh of trixie on Debian 12 (CVE-2023-48795)", "debian", "12", deb("openssh", "1:9.4p1-1"),
			fixed(latest("12", "1:9.2p1-2+deb12u7"), Clean, "1:9.2p1-2+deb12u2"), []Claim{fixed(latest("13", "1:10.0p1-7+deb13u1"), Affected, "1:9.6p1-1")}, Affected, "newer than"},
		{"a deb12 build on Debian 11", "debian", "11", deb("openssh", "1:9.2p1-2+deb12u1"),
			fixed(Release{Name: "11"}, Clean, "1:8.4p1-5+deb11u3"), []Claim{fixed(latest("12", "1:9.2p1-2+deb12u7"), Affected, "1:9.2p1-2+deb12u2")}, Affected, "Debian 12"},
		{"a later build that names another release than the fix is for", "ubuntu", "20.04", deb("samba", "2:4.13.17~dfsg-0ubuntu0.21.04.2"),
			fixed(Release{Name: "20.04"}, Clean, "2:4.13.17~dfsg-0ubuntu0.21.04.1"), nil, Undetermined, "21.04"},
		{"the version of the fix, built by somebody else", "ubuntu", "20.04", Package{Ecosystem: model.EcosystemDeb, Name: "samba", Source: "samba", Version: "2:4.13.17~dfsg-0ubuntu0.21.04.1", Vendor: "Somebody"},
			fixed(Release{Name: "20.04"}, Clean, "2:4.13.17~dfsg-0ubuntu0.21.04.1"), nil, Undetermined, "Somebody"},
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
		{"tomcat6 of JBoss Web Server 2 on RHEL 6 (CVE-2017-12617)", "rhel", "6.9", rpm("tomcat6", "0:6.0.41-17_patch_03.ep6.el6", redhat),
			fixed(Release{Name: "6"}, Clean, "0:6.0.24-111.el6_9"), nil, Undetermined, `"ep6" in its release`},
		{"httpd of JBoss Core Services on RHEL 7 (CVE-2021-40438)", "rhel", "7.9", rpm("httpd", "0:2.4.37-70.jbcs.el7", redhat),
			fixed(Release{Name: "7"}, Clean, "0:2.4.6-97.el7_9.1"), nil, Undetermined, `"jbcs" in its release`},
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
		// The attack on engine 0.3.0 (docs/REVIEW.md, engine). Versions and rows
		// are those of the feeds and archives of 25 December 2026.
		{"Icinga of its own project for Ubuntu 22.04 (CVE-2024-49369)", "ubuntu", "22.04", deb("icinga2", "2.14.2-1+ubuntu22.04"),
			fixed(all("22.04", "2.12.3-1", "2.13.1-1", "2.13.2-1", "2.13.2-1build2", "2.13.2-1ubuntu0.1~esm1"), Clean, "2.13.2-1ubuntu0.1~esm1"), nil, Undetermined, `names Ubuntu 22.04 as "+ubuntu22.04" does`},
		{"the same for Ubuntu 24.04, which has this version of the software", "ubuntu", "24.04", deb("icinga2", "2.14.2-1+ubuntu24.04"),
			fixed(all("24.04", "2.14.1-1", "2.14.2-1", "2.14.2-1build2", "2.14.2-1ubuntu0.1~esm1"), Clean, "2.14.2-1ubuntu0.1~esm1"), nil, Undetermined, `names Ubuntu 24.04`},
		{"the one for 22.04 on 24.04", "ubuntu", "24.04", deb("icinga2", "2.14.2-1+ubuntu22.04"),
			fixed(all("24.04", "2.14.2-1", "2.14.2-1ubuntu0.1~esm1"), Clean, "2.14.2-1ubuntu0.1~esm1"), []Claim{fixed(all("22.04", "2.13.2-1"), Clean, "2.13.2-1ubuntu0.1~esm1")}, Undetermined, `names Ubuntu 22.04`},
		{"Zabbix of its own project", "ubuntu", "22.04", deb("zabbix", "1:6.0.49-2+ubuntu22.04"),
			fixed(all("22.04", "1:5.0.14+dfsg-1", "1:5.0.17+dfsg-1ubuntu0.1~esm1"), Clean, "1:5.0.17+dfsg-1ubuntu0.1~esm1"), nil, Undetermined, `names Ubuntu 22.04`},
		{"nginx of a private archive in the form of Ubuntu", "ubuntu", "22.04", deb("nginx", "1.26.0-0ubuntu1~22.04.1"),
			fixed(all("22.04", "1.18.0-6ubuntu14", "1.18.0-6ubuntu14.24"), Clean, "1.18.0-6ubuntu14.20"), nil, Undetermined, `names Ubuntu 22.04`},
		{"HAProxy 3.3 of haproxy.debian.net (CVE-2026-26080)", "debian", "13", deb("haproxy", "3.3.2-1~bpo13+1"),
			Claim{Release: latest("13", "3.0.11-1+deb13u4", "3.0.11-1+deb13u6"), State: Clean}, []Claim{fixed(latest("sid", "3.4.11-1"), Clean, "3.2.11-2")}, Undetermined, "comes from backports"},
		{"HAProxy 3.4.5 and a fix that sid got in 3.2 (CVE-2026-110354)", "debian", "13", deb("haproxy", "3.4.5-1~bpo13+1"),
			fixed(latest("13", "3.0.11-1+deb13u6"), Clean, "3.0.11-1+deb13u4"), []Claim{fixed(latest("sid", "3.4.11-1"), Clean, "3.2.26-1")}, Undetermined, "comes from backports"},
		{"nginx 1.27.0 and a fix of the series 1.26 (CVE-2025-23419)", "debian", "12", deb("nginx", "1.27.0-1"),
			fixed(latest("12", "1.22.1-9+deb12u12"), Clean, "1.22.1-9+deb12u1"), []Claim{fixed(latest("13", "1.26.3-3+deb13u12"), Clean, "1.26.3-2"), fixed(latest("sid", "1.30.6-8"), Clean, "1.26.3-2")}, Undetermined, "newer than 1.22.1-9+deb12u12"},
		{"MariaDB of its own project, and a fix that Debian added to the version (CVE-2026-107815)", "debian", "13", deb("mariadb", "1:11.8.8+maria~deb13"),
			fixed(latest("13", "1:11.8.9+ds-0+deb13u1"), Clean, "1:11.8.8-0+deb13u1"), []Claim{fixed(latest("sid", "1:11.8.10+ds-2"), Clean, "1:11.8.9+ds-1")}, Undetermined, "maria"},
		{"OpenVPN of its own project (CVE-2026-35058)", "debian", "12", deb("openvpn", "2.6.19-bookworm0"),
			fixed(latest("12", "2.6.14-0+deb12u2", "2.6.14-0+deb12u3"), Clean, "2.6.14-0+deb12u1"), []Claim{fixed(latest("13", "2.6.14-1+deb13u4"), Clean, "2.6.14-1+deb13u2"), fixed(latest("sid", "2.7.10-1"), Clean, "2.7.2-1")}, Undetermined, "bookworm"},
		{"the same, and the feed has the row of Debian 12 alone", "debian", "12", deb("openvpn", "2.6.19-bookworm0"),
			fixed(latest("12", "2.6.14-0+deb12u2", "2.6.14-0+deb12u3"), Clean, "2.6.14-0+deb12u1"), nil, Undetermined, "bookworm"},
		{"OpenVPN of Debian 13 on 12", "debian", "12", deb("openvpn", "2.6.14-1"),
			fixed(latest("12", "2.6.14-0+deb12u3"), Clean, "2.6.14-0+deb12u1"), []Claim{fixed(latest("13", "2.6.14-1+deb13u4"), Affected, "2.6.14-1+deb13u2"), fixed(latest("sid", "2.7.10-1"), Affected, "2.7.2-1")}, Affected, "was published for Debian 13"},
		{"rsync of unstable on Debian 12 (CVE-2026-119741)", "debian", "12", deb("rsync", "3.5.1+ds1-2"),
			fixed(latest("12", "3.5.0+ds1-0+deb12u1"), Clean, "3.5.0+ds1-0+deb12u1"), []Claim{fixed(latest("13", "3.5.0+ds1-0+deb13u2"), Clean, "3.5.0+ds1-0+deb13u2"), fixed(latest("sid", "3.5.2+ds1-2"), Affected, "3.5.2+ds1-1")}, Affected, "newer than"},
		{"PHP of another builder, and a fix in the second revision of the version", "debian", "13", deb("php8.4", "8.4.28-1+debsuryorg13.1+1"),
			fixed(latest("13", "8.4.28-1~deb13u1"), Clean, "8.4.28-1~deb13u1"), []Claim{fixed(latest("sid", "8.4.30-1"), Affected, "8.4.28-2")}, Undetermined, "debsuryorg"},
		{"the same, and unstable has no fix in a later version", "debian", "13", deb("php8.4", "8.4.29-1+debsuryorg13.1+1"),
			fixed(latest("13", "8.4.28-1~deb13u1"), Clean, "8.4.28-1~deb13u1"), []Claim{fixed(latest("sid", "8.4.30-1"), Affected, "")}, Undetermined, "debsuryorg"},
		{"podman of RHEL 9.6 kept on 9.8 (CVE-2026-94440)", "rhel", "9.8", rpm("podman", "5:5.4.0-20.el9_6.3", redhat),
			Claim{Release: Release{Name: "9"}, State: Clean}, []Claim{fixed(Release{Name: "9.4"}, Affected, "5:5.8.2-1.el9_4.1"), fixed(Release{Name: "9.6"}, Affected, "5:5.8.2-1.el9_6.1")}, Affected, "was built for Red Hat Enterprise Linux 9.6"},
		{"the same, and the release that it is from has no answer", "rhel", "9.8", rpm("podman", "5:5.4.0-20.el9_6.3", redhat),
			Claim{Release: Release{Name: "9"}, State: Clean}, []Claim{{Release: Release{Name: "9.6"}}}, Undetermined, "was built for Red Hat Enterprise Linux 9.6"},
		{"zip of Debian 12 kept on 13", "debian", "13", deb("zip", "3.0-13"),
			Claim{Release: latest("13", "3.0-15"), State: Clean}, []Claim{fixed(latest("12", "3.0-13"), Affected, "")}, Affected, "was built for Debian 12"},
		{"a package of Debian 12 without its updates, kept on 13", "debian", "13", deb("opendoas", "6.8.2-1"),
			Claim{Release: latest("13", "6.8.2+git1-2"), State: Clean}, []Claim{fixed(latest("12", "6.8.2-1+deb12u1"), Affected, "6.8.2-1+deb12u1")}, Affected, "was built for Debian 12"},
		{"curl of Alpine 3.22 kept on 3.23 (CVE-2025-13034)", "alpine", "3.23.1", apk("curl", "8.14.1-r2", ""),
			Claim{Release: latest("3.23", "8.17.0-r3"), State: Clean}, []Claim{fixed(latest("3.22", "8.14.1-r6"), Affected, "8.14.1-r4")}, Affected, "was built for Alpine 3.22"},
		{"podman of Alpine 3.23 kept on 3.24, of the same series", "alpine", "3.24.1", apk("podman", "5.7.0-r5", ""),
			Claim{Release: Release{Name: "3.24", Versions: []string{"5.8.11-r0"}, First: "5.8.2-r0"}, State: Clean}, nil, Undetermined, "is a build from before Alpine 3.24"},
		{"the first podman of Alpine 3.24", "alpine", "3.24.1", apk("podman", "5.8.2-r0", ""),
			Claim{Release: Release{Name: "3.24", Versions: []string{"5.8.11-r0"}, First: "5.8.2-r0"}, State: Clean}, []Claim{fixed(latest("3.23", "5.8.3-r0"), Affected, "5.8.3-r0")}, Clean, ""},
		{"openssh of Alpine 3.23 kept on 3.24", "alpine", "3.24.1", apk("openssh", "10.2_p1-r1", ""),
			Claim{Release: latest("3.24", "10.3_p1-r3"), State: Clean}, []Claim{fixed(latest("3.23", "10.2_p1-r2"), Affected, "10.2_p1-r2")}, Affected, "was built for Alpine 3.23"},
		{"busybox of Alpine 3.23 on 3.22 (CVE-2025-60876)", "alpine", "3.22.1", apk("busybox", "1.37.0-r31", ""),
			fixed(latest("3.22", "1.37.0-r24"), Clean, "1.37.0-r24"), []Claim{fixed(latest("3.23", "1.37.0-r34"), Affected, "1.37.0-r34"), fixed(latest("3.25", "1.38.0-r13"), Affected, "1.38.0-r11")}, Affected, "newer than 1.37.0-r24"},
		{"an apk of the development line, and a fix of an older series", "alpine", "3.24.1", apk("haproxy", "3.3.2-r0", ""),
			fixed(latest("3.24", "3.2.12-r0"), Clean, "3.2.11-r1"), []Claim{fixed(latest("edge", "3.4.11-r0"), Clean, "3.2.11-r1")}, Undetermined, "newer than 3.2.12-r0"},
		// What the first versions of a release must not let through. The lists
		// hold the version that the release came out with and the one it has now.
		{"util-linux of Debian 13 as it came out, and nobody has told that version", "debian", "13", deb("util-linux", "2.41-5"),
			fixed(latest("13", "2.41.5-0+deb13u1"), Clean, "2.39.3-11"), []Claim{fixed(latest("sid", "2.42.3-1"), Clean, "2.39.3-11")}, Undetermined, "is no update of 2.39.3-11"},
		{"a build between the two, of a series that Debian never had", "debian", "14", deb("haproxy", "3.3.2-1"),
			fixed(latest("14", "3.2.4-1", "3.4.11-1~deb14u1"), Clean, "3.2.11-2"), []Claim{fixed(latest("sid", "3.4.11-1"), Clean, "3.2.11-2")}, Undetermined, "is no update of 3.2.11-2"},
		{"the first version, built by somebody who says so", "debian", "12", Package{Ecosystem: model.EcosystemDeb, Name: "liblzma5", Source: "xz-utils", Version: "5.4.1-0.2", Vendor: "Example Corp"},
			fixed(latest("12", "5.4.1-0.2", "5.4.1-1+deb12u2"), Clean, "5.2.5-2.1"), nil, Undetermined, "was built by Example Corp"},
		{"the first version with something of another builder behind it", "debian", "12", deb("xz-utils", "5.4.1-0.2+deb12u1+acme1"),
			fixed(latest("12", "5.4.1-0.2", "5.4.1-1+deb12u2"), Clean, "5.2.5-2.1"), nil, Undetermined, `has "acme" in its version`},
		{"apache2 as Debian 12 came out with it, kept on 13", "debian", "13", deb("apache2", "2.4.57-2"),
			Claim{Release: latest("13", "2.4.65-2", "2.4.72-1~deb13u1"), State: Clean}, []Claim{fixed(latest("12", "2.4.57-2", "2.4.72-1~deb12u1"), Affected, "2.4.62-1~deb12u1")}, Affected, "was built for Debian 12"},
		{"the first version, and a fix under a number that it passes already", "debian", "12", deb("vitrage", "9.0.0-3.1"),
			fixed(latest("12", "9.0.0-3.1", "9.1.0-1~deb12u1"), Clean, "9.0.0-3+deb12u1"), []Claim{fixed(latest("13", "14.0.0-4+deb13u1"), Affected, "14.0.0-4+deb13u1")}, Affected, "is no update of 9.0.0-3+deb12u1"},
		{"the same, and no other release has the package", "debian", "12", deb("vitrage", "9.0.0-3.1"),
			fixed(latest("12", "9.0.0-3.1", "9.1.0-1~deb12u1"), Clean, "9.0.0-3+deb12u1"), nil, Undetermined, "is no update of 9.0.0-3+deb12u1"},
		{"bubblewrap as Debian 13 came out with it, on 12, which has a later one by now (CVE-2026-41163)", "debian", "12", deb("bubblewrap", "0.11.0-2"),
			Claim{Release: latest("12", "0.8.0-2", "0.8.0-2+deb12u1", "0.12.0-1~deb12u1"), State: Clean}, []Claim{fixed(latest("13", "0.11.0-2", "0.12.0-1~deb13u1"), Affected, "0.11.0-2+deb13u1")}, Affected, "was published for Debian 13"},
		{"the same, and the list of 13 shows it by an update", "debian", "12", deb("bubblewrap", "0.11.0-2"),
			Claim{Release: latest("12", "0.8.0-2", "0.12.0-1~deb12u1"), State: Clean}, []Claim{fixed(latest("13", "0.11.0-2+deb13u1"), Affected, "0.11.0-2+deb13u1")}, Affected, "was published for Debian 13"},
		{"an update of Ubuntu that no record names, in another form than those it names", "ubuntu", "24.04", deb("netplan.io", "1.1.2-2~ubuntu24.04.1"),
			fixed(all("24.04", "1.0-2ubuntu1", "1.0.1-1ubuntu2~24.04.1"), Clean, "1.0-2ubuntu1.2"), nil, Undetermined, "names Ubuntu 24.04"},
		// Ubuntu has one archive for everybody and one for subscribers.
		{"redis for everybody, above a fix for subscribers (CVE-2024-46981)", "ubuntu", "22.04", deb("redis", "5:6.0.16-1ubuntu1.2"),
			fixed(all("22.04", "5:6.0.16-1ubuntu1", "5:6.0.16-1ubuntu1+esm2", "5:6.0.16-1ubuntu1.2"), Clean, "5:6.0.16-1ubuntu1+esm2"), nil, Undetermined, "does not carry the mark of Ubuntu Pro"},
		{"the same without feed data, and another release with this fix", "ubuntu", "22.04", deb("redis", "5:6.0.16-1ubuntu1.2"),
			fixed(Release{Name: "22.04"}, Clean, "5:6.0.16-1ubuntu1+esm2"), []Claim{fixed(Release{Name: "24.04"}, Clean, "5:6.0.16-1ubuntu1+esm2")}, Undetermined, "does not carry the mark of Ubuntu Pro"},
		{"a newer version of the software for everybody, and a fix with a higher number in another release", "ubuntu", "24.04", deb("valkey", "7.2.14+dfsg1-0ubuntu0.1"),
			fixed(all("24.04", "7.2.13+dfsg1-0ubuntu0.1", "7.2.13+dfsg1-0ubuntu0.1+esm1", "7.2.14+dfsg1-0ubuntu0.1"), Clean, "7.2.13+dfsg1-0ubuntu0.1+esm1"), []Claim{fixed(all("26.04", "9.0.3-1"), Affected, "9.0.4-1")}, Undetermined, "does not carry the mark of Ubuntu Pro"},
		// Builds for a product on top of Enterprise Linux.
		{"libreswan of Fast Datapath, and a fix of Enterprise Linux itself", "rhel", "9.8", rpm("libreswan", "5.3.2-1.el9fdp", redhat),
			fixed(Release{Name: "9", Bounds: bounds("4.12-1.el9", "5.3.2-1.el9fdp")}, Clean, "4.12-1.el9"), nil, Undetermined, "el9fdp"},
		{"a build of Fast Datapath for RHEL 9 on 8", "rhel", "8.10", rpm("openvswitch3.3", "3.3.0-92.el9fdp", redhat),
			fixed(Release{Name: "8", Bounds: bounds("3.3.0-10.el8fdp")}, Clean, "3.3.0-10.el8fdp"), nil, Undetermined, "el9fdp"},
		{"one that somebody else built", "rhel", "9.8", rpm("openvswitch3.3", "3.3.0-92.el9fdp", "Example Corp"),
			fixed(Release{Name: "9", Bounds: bounds("3.3.0-92.el9fdp")}, Clean, "3.3.0-92.el9fdp"), nil, Undetermined, "was built by Example Corp"},
		{"one of a package whose rows name no build at all", "rhel", "9.8", rpm("ovn", "25.03.1-1.el9fdp", redhat),
			Claim{Release: Release{Name: "9", Bounds: bounds()}, State: Clean}, nil, Undetermined, "el9fdp"},
		// Kernels of another origin (research of batch 2, item 2).
		{"Raspberry Pi OS", "debian", "12", deb("linux", "1:6.12.25-1+rpt1"), fixed(latest("12", "6.1.176-1"), Clean, "6.1.90-1"), nil, Undetermined, "epoch"},
		{"the kernel of Debian 12 on a machine that was upgraded to 13 and still runs it (CVE-2022-45888)", "debian", "13", deb("linux", "6.1.106-1"),
			Claim{Release: latest("13", "6.12.38-1", "6.12.122-1"), State: Clean}, []Claim{fixed(latest("12", "6.1.27-1", "6.1.195-1"), Affected, "6.1.119-1"), {Release: latest("sid", "7.3.11-1"), State: Clean}}, Affected, "is a kernel of the series 6.1, and Debian 13 has 6.12"},
		{"the one of Debian 11 on 12, about which no row is left", "debian", "12", deb("linux", "5.10.223-1"),
			Claim{Release: latest("12", "6.1.27-1", "6.1.195-1"), State: Clean}, []Claim{{Release: latest("sid", "7.3.11-1"), State: Clean}}, Undetermined, "is a kernel of the series 5.10, and Debian 12 has 6.1"},
		{"a kernel of Debian 13 on 12, and nobody has told the versions", "debian", "12", deb("linux", "6.12.38-1"), Claim{Release: Release{Name: "12"}, State: Clean}, nil, Undetermined, "is a kernel of the series 6.12, and Debian 12 has 6.1"},
		{"a plain kernel of Ubuntu, of the series that the release has", "ubuntu", "22.04", deb("linux", "5.15.60-051560.202208110735"), fixed(all("22.04", "5.15.0-25.25", "5.15.0-97.107"), Clean, "5.15.0-60.66"), nil, Undetermined, "plain kernel"},
		{"and of another one, with a row that says no fix", "ubuntu", "22.04", deb("linux", "6.8.0-060800.202403131158"), fixed(all("22.04", "5.15.0-25.25", "5.15.0-97.107"), Affected, ""), []Claim{fixed(all("24.04", "6.8.0-31.31"), Affected, "")}, Undetermined, "plain kernel"},
		{"a kernel of the Kmods group", "rhel", "9.6", rpm("kernel", "6.12.20-1.el9", "CentOS Kmods SIG"), fixed(Release{Name: "9"}, Clean, "5.14.0-503.11.1.el9_5"), nil, Undetermined, "CentOS Kmods SIG"},
		{"the same when the vendor was not collected", "rhel", "9.6", rpm("kernel", "6.12.20-1.el9", ""), fixed(Release{Name: "9"}, Clean, "5.14.0-503.11.1.el9_5"), nil, Undetermined, "is a kernel of the series 6.12, and Red Hat Enterprise Linux 9 has 5.14"},
		{"the same, and a row that says no fix", "rhel", "9.6", rpm("kernel", "6.12.20-1.el9", ""), fixed(Release{Name: "9"}, Affected, ""), nil, Undetermined, "series 6.12"},
		{"a kernel of the Hyperscale group", "rhel", "9.6", rpm("kernel", "6.12.0-0.hs1.hsx.el9", "CentOS"), Claim{Release: Release{Name: "9"}, State: Clean}, nil, Undetermined, "CentOS"},
		// "No fix" of the distribution, and another builder.
		{"nginx of nginx.org for Debian 13 (CVE-2026-137663)", "debian", "13", deb("nginx", "1.31.11-1~trixie"),
			fixed(latest("13", "1.26.3-3+deb13u12"), Affected, ""), []Claim{fixed(latest("sid", "1.30.6-8"), Clean, "1.30.6-8")}, Undetermined, "Debian 13 has no fix, and the first version with one in Debian sid is 1.30.6-8"},
		{"Django of experimental on Debian 13, and a fix of the series before", "debian", "13", deb("python-django", "3:6.0.1-1"),
			fixed(latest("13", "3:4.2.30-0+deb13u1"), Affected, ""), []Claim{fixed(latest("sid", "3:5.2.20-1"), Clean, "3:5.2.14-1")}, Undetermined, "the first version with one in Debian sid is 3:5.2.14-1"},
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
		{"an update for subscribers, above one for everybody", "ubuntu", "22.04", deb("redis", "5:6.0.16-1ubuntu1.1+esm1"), fixed(all("22.04", "5:6.0.16-1ubuntu1", "5:6.0.16-1ubuntu1+esm2", "5:6.0.16-1ubuntu1.1+esm1"), Clean, "5:6.0.16-1ubuntu1+esm2"), nil},
		{"a new upstream version in Ubuntu", "ubuntu", "22.04", deb("containerd", "1.7.28-0ubuntu1~22.04.1"), fixed(all("22.04", "1.5.9-0ubuntu3", "1.7.2-0ubuntu1~22.04.1"), Clean, "1.6.12-0ubuntu1~22.04.1"), nil},
		{"the kernel of Ubuntu, newer than the feed", "ubuntu", "22.04", deb("linux", "5.15.0-219.229"), fixed(all("22.04", "5.15.0-25.25", "5.15.0-217.227"), Clean, "5.15.0-100.110"), nil},
		{"the second kernel of Debian 12", "debian", "12", deb("linux-6.12", "6.12.122-1~deb12u1"), fixed(latest("12", "6.12.122-1~deb12u1"), Clean, "6.12.90-2~deb12u1"), nil},
		{"a kernel for an older release of Ubuntu", "ubuntu", "22.04", deb("linux-hwe-6.8", "6.8.0-40.40~22.04.3"), fixed(Release{Name: "22.04"}, Clean, "6.8.0-38.38~22.04.1"), nil},
		{"the kernel of RHEL", "rhel", "9.6", rpm("kernel", "5.14.0-570.12.1.el9_6", redhat), fixed(Release{Name: "9"}, Clean, "5.14.0-503.11.1.el9_5"), nil},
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
		{"Alpine without feed data, in a later series of the software", "alpine", "3.19.1", apk("nginx", "1.24.0-r16", ""), fixed(Release{Name: "3.19"}, Clean, "1.22.1-r0"), []Claim{fixed(Release{Name: "3.20"}, Clean, "1.22.1-r0")}},
		{"a bound that is an upstream version holds for every builder", "debian", "12", deb("nginx", "1.30.9-1~bookworm"), fixed(latest("12", "1.22.1-9+deb12u3"), Clean, "1.30.1"), nil},
		{"so does one that a stable release took from upstream", "debian", "12", deb("postgresql-15", "15.14-1.pgdg12+1"), fixed(latest("12", "15.14-0+deb12u1"), Clean, "15.13-0+deb12u1"), nil},
		{"the same in another release", "ubuntu", "24.04", deb("mariadb", "1:11.8.10+maria~ubu2404"), fixed(all("24.04", "1:10.11.13-0ubuntu0.24.04.1"), Clean, "1:10.11.13-0ubuntu0.24.04.1"),
			[]Claim{fixed(all("26.04", "1:11.8.5-4", "1:11.8.6-0ubuntu0.26.04.1"), Clean, "1:11.8.6-0ubuntu0.26.04.1")}},
		{"the same for an rpm", "rhel", "10.1", rpm("systemd", "257.6-1.1.hs+fb.el10", "CentOS Hyperscale SIG"), fixed(Release{Name: "10"}, Clean, "257.6"), nil},
		{"an update of Ubuntu that names its release", "ubuntu", "22.04", deb("squid", "5.9-0ubuntu0.22.04.5"), fixed(all("22.04", "5.2-1ubuntu4", "5.7-0ubuntu0.22.04.1", "5.9-0ubuntu0.22.04.4"), Clean, "5.9-0ubuntu0.22.04.2"), nil},
		{"the first one of a package that does", "ubuntu", "22.04", deb("tool", "5.2-1ubuntu4.22.04.1"), fixed(all("22.04", "5.2-1ubuntu4"), Clean, "5.2-1ubuntu4.22.04.1"), nil},
		{"a package that Ubuntu marks in the way of others", "ubuntu", "22.04", deb("snapd", "2.72+ubuntu22.04"), fixed(all("22.04", "2.55.3+22.04", "2.68.5+ubuntu22.04.1"), Clean, "2.68.5+ubuntu22.04.1"), nil},
		{"MariaDB of its own project with the version that has the fix", "debian", "13", deb("mariadb", "1:11.8.9+maria~deb13"), fixed(latest("13", "1:11.8.9+ds-0+deb13u1"), Clean, "1:11.8.8-0+deb13u1"), []Claim{fixed(latest("sid", "1:11.8.10+ds-2"), Clean, "1:11.8.9+ds-1")}},
		{"a version of testing that Debian 12 has built for itself", "debian", "13", deb("apache2", "2.4.68-1"), Claim{Release: latest("13", "2.4.71-1~deb13u1"), State: Clean}, []Claim{fixed(latest("12", "2.4.68-1~deb12u1"), Affected, "2.4.71-1~deb12u1")}},
		{"openssh of Alpine 3.24, whose number is higher than that of 3.23", "alpine", "3.24.1", apk("openssh", "10.3_p1-r1", ""), Claim{Release: latest("3.24", "10.3_p1-r3"), State: Clean}, []Claim{fixed(latest("3.23", "10.2_p1-r2"), Affected, "10.3_p1-r2")}},
		{"podman of RHEL 9.6 kept on 9.8, with the fix of 9.6", "rhel", "9.8", rpm("podman", "5:5.8.2-1.el9_6.1", redhat), Claim{Release: Release{Name: "9"}, State: Clean}, []Claim{fixed(Release{Name: "9.6"}, Clean, "5:5.8.2-1.el9_6.1")}},
		{"the same, and no other release names the flaw", "rhel", "9.8", rpm("podman", "5:5.4.0-20.el9_6.3", redhat), Claim{Release: Release{Name: "9"}, State: Clean}, nil},
		{"a fix that came with the first version of a series", "debian", "13", deb("nginx", "1.31.2-1"), fixed(latest("13", "1.26.3-3+deb13u12"), Clean, "1.26.3-3+deb13u5"), []Claim{fixed(latest("sid", "1.30.6-8"), Clean, "1.30.0-1")}},
		{"a fix from before a series that the distribution had since", "debian", "12", deb("nginx", "1.27.0-1"), fixed(latest("12", "1.22.1-9+deb12u12"), Clean, "1.18.0-6"), []Claim{fixed(latest("13", "1.26.3-3+deb13u12"), Clean, "1.18.0-6")}},
		{"a fix that the version of Debian 13 has, in its package without the updates", "debian", "12", deb("perl", "5.40.1-6"), fixed(latest("12", "5.36.0-7+deb12u3"), Clean, "5.36.0-7+deb12u1"), []Claim{fixed(latest("13", "5.40.1-6+deb13u2"), Clean, "5.38.2-4")}},
		{"a microcode, whose versions are days", "debian", "12", deb("intel-microcode", "3.20251111.1"), fixed(latest("12", "3.20250812.1~deb12u1"), Clean, "3.20250812.1~deb12u1"), []Claim{fixed(latest("sid", "3.20260512.1"), Clean, "3.20250812.1")}},
		{"the fix of samba for Ubuntu 20.04, which names 21.04 (CVE-2021-44142)", "ubuntu", "20.04", deb("samba", "2:4.13.17~dfsg-0ubuntu0.21.04.1"), fixed(Release{Name: "20.04"}, Clean, "2:4.13.17~dfsg-0ubuntu0.21.04.1"),
			[]Claim{fixed(Release{Name: "18.04"}, Clean, "2:4.7.6+dfsg~ubuntu-0ubuntu2.28")}},
		{"a fix whose mark no other version has (CVE-2023-46604)", "ubuntu", "18.04", deb("activemq", "5.15.8-2~18.04.1~esm1"), fixed(all("18.04", "5.15.2-2", "5.15.8-2~18.04"), Clean, "5.15.8-2~18.04.1~esm1"),
			[]Claim{fixed(all("20.04", "5.15.11-1"), Clean, "5.15.11-1ubuntu0.1~esm1")}},
		{"util-linux of Debian 13 as it came out (CVE-2024-28085)", "debian", "13", deb("util-linux", "2.41-5"), fixed(latest("13", "2.41-5", "2.41.5-0+deb13u1"), Clean, "2.39.3-11"), []Claim{fixed(latest("sid", "2.42.3-1"), Clean, "2.39.3-11")}},
		{"xz of Debian 12 as it came out (CVE-2022-1271)", "debian", "12", deb("xz-utils", "5.4.1-0.2"), fixed(latest("12", "5.4.1-0.2", "5.4.1-1+deb12u1", "5.4.1-1+deb12u2"), Clean, "5.2.5-2.1"),
			[]Claim{fixed(latest("13", "5.8.1-1+deb13u1"), Clean, "5.2.5-2.1"), fixed(latest("sid", "5.8.4-1"), Clean, "5.2.5-2.1")}},
		{"the first version, and a fix that it came out with", "debian", "13", deb("postfix", "3.10.3-2"), fixed(latest("13", "3.10.3-2", "3.10.13-0+deb13u1"), Clean, "3.8.4-1"), []Claim{fixed(latest("12", "3.7.5-2", "3.7.11-0+deb12u1"), Affected, "3.7.9-0+deb12u1")}},
		{"an update without the mark, and a fix that an earlier one brought", "debian", "12", deb("nvidia-graphics-drivers", "535.261.03-1"), fixed(latest("12", "525.105.17-1", "535.261.03-1", "535.309.01-0+deb12u1"), Clean, "535.183.01-1~deb12u1"), nil},
		{"the kernel of Debian 12 on a machine that was upgraded to 13, and a fix that it has", "debian", "13", deb("linux", "6.1.195-1"), Claim{Release: latest("13", "6.12.122-1"), State: Clean}, []Claim{fixed(latest("12", "6.1.27-1", "6.1.195-1"), Clean, "6.1.119-1")}},
		{"a kernel that unstable had, and a flaw that it never had", "debian", "13", deb("linux", "7.1.5-1"), Claim{Release: latest("13", "6.12.122-1"), State: Clean}, []Claim{{Release: latest("sid", "7.3.11-1"), State: Clean}}},
		{"a version that two releases came out with, and an update in one of them", "debian", "13", deb("glance", "2:25.1.0-2"), fixed(latest("13", "2:25.1.0-2+deb13u1"), Clean, "2:22.0.0-1"), []Claim{fixed(latest("12", "2:25.1.0-2"), Affected, "")}},
		{"the same version, seen from the older release", "debian", "12", deb("glance", "2:25.1.0-2"), fixed(latest("12", "2:25.1.0-2+deb12u3"), Clean, "2:22.0.0-1"), []Claim{fixed(latest("13", "2:25.1.0-2"), Affected, "")}},
		{"xz between the first version and the one of today", "debian", "12", deb("xz-utils", "5.4.1-1"), fixed(latest("12", "5.4.1-0.2", "5.4.1-1+deb12u2"), Clean, "5.2.5-2.1"), nil},
		{"apache2 as Debian 12 came out with it, kept on 13, and a fix from before", "debian", "13", deb("apache2", "2.4.57-2"), Claim{Release: latest("13", "2.4.65-2", "2.4.72-1~deb13u1"), State: Clean}, []Claim{fixed(latest("12", "2.4.57-2", "2.4.72-1~deb12u1"), Clean, "2.4.56-1")}},
		{"an update of Ubuntu that no record names, with its versions told", "ubuntu", "24.04", deb("netplan.io", "1.1.2-2~ubuntu24.04.1"),
			fixed(all("24.04", "1.0-2ubuntu1", "1.1.1-1~ubuntu24.04.1", "1.1.2-2~ubuntu24.04.1"), Clean, "1.0-2ubuntu1.2"), nil},
		{"and the next one in this form, which nobody has told", "ubuntu", "24.04", deb("netplan.io", "1.1.3-1~ubuntu24.04.1"),
			fixed(all("24.04", "1.0-2ubuntu1", "1.1.1-1~ubuntu24.04.1", "1.1.2-2~ubuntu24.04.1"), Clean, "1.0-2ubuntu1.2"), nil},
		{"Open vSwitch of Fast Datapath, whose rows are all about it", "rhel", "9.8", rpm("openvswitch3.3", "3.3.0-92.el9fdp", redhat), fixed(Release{Name: "9", Bounds: bounds("3.3.0-92.el9fdp", "3.3.8-12.el9fdp.6")}, Clean, "3.3.0-92.el9fdp"), nil},
		{"the same, and a row that says never affected", "rhel", "9.8", rpm("openvswitch3.3", "3.3.0-92.el9fdp", redhat), Claim{Release: Release{Name: "9", Bounds: bounds("3.3.0-92.el9fdp")}, State: Clean}, nil},
		{"libreswan of Fast Datapath, and a fix there", "rhel", "9.8", rpm("libreswan", "5.3.3-3.el9fdp", redhat), fixed(Release{Name: "9", Bounds: bounds("4.12-1.el9", "5.3.2-1.el9fdp")}, Clean, "5.3.2-1.el9fdp"), nil},
		{"a module build of an update that came between two minor releases", "rhel", "9.2", rpm("nodejs", "1:18.12.1-1.module+el9.1.0.z+17326+318294bb", redhat), fixed(Release{Name: "9"}, Clean, "1:18.12.1-1.module+el9.1.0.z+17326+318294bb"), nil},
		{"a build of trixie on Debian 12 with the fix of trixie", "debian", "12", deb("openssh", "1:10.0p1-7+deb13u1"), fixed(latest("12", "1:9.2p1-2+deb12u7"), Clean, "1:9.2p1-2+deb12u6"), []Claim{fixed(latest("13", "1:10.0p1-7+deb13u1"), Clean, "1:10.0p1-7+deb13u1")}},
	} {
		w := World{Distro: c.distro}
		if got := w.Judge(c.p, c.release, c.here, c.others); got.State != Clean {
			t.Errorf("%s: %v by %d: %s", c.name, got.State, got.By, got.Why)
		}
	}
}

// TestHalfUpgradedMachine: Debian 13 on which a package of Debian 12 was kept. Its
// own release says that it never had the flaw, or that it has the fix. Finding of
// 26 December 2026, with the rows of that day.
func TestHalfUpgradedMachine(t *testing.T) {
	w := World{Distro: "debian"}
	d12 := func(state State, bound string, versions ...string) Claim {
		return fixed(latest("12", versions...), state, bound)
	}
	for _, c := range []struct {
		name  string
		build string
		here  Claim
		old   Claim
		want  State
		by    int
	}{
		{"coreutils, CVE-2024-0684", "9.1-1", fixed(latest("13", "9.7-3"), Affected, "9.5-1"), d12(Clean, "", "9.1-1"), Clean, 0},
		{"no fix in Debian 13", "9.1-1", fixed(latest("13", "9.7-3"), Affected, ""), d12(Clean, "", "9.1-1"), Clean, 0},
		{"the version before the updates of Debian 12", "10.42-1", fixed(latest("13", "10.46-1~deb13u3"), Affected, "10.46-1~deb13u1"), d12(Clean, "", "10.42-1+deb12u2"), Clean, 0},
		{"with the fix of Debian 12", "10.42-1+deb12u2", fixed(latest("13", "10.46-1~deb13u3"), Affected, "10.46-1~deb13u2"), d12(Clean, "10.42-1+deb12u1", "10.42-1", "10.42-1+deb12u2"), Clean, 0},
		{"without it", "10.42-1", fixed(latest("13", "10.46-1~deb13u3"), Affected, "10.46-1~deb13u2"), d12(Affected, "10.42-1+deb12u1", "10.42-1", "10.42-1+deb12u2"), Affected, -1},
		{"a version that Debian 12 never had", "9.2-1", fixed(latest("13", "9.7-3"), Affected, "9.5-1"), d12(Clean, "", "9.1-1"), Affected, -1},
		{"one that Debian 13 has too", "9.1-1", fixed(latest("13", "9.1-1"), Affected, ""), d12(Clean, "", "9.1-1"), Affected, -1},
		{"nobody knows what Debian 13 has", "9.1-1", fixed(Release{Name: "13"}, Affected, "9.5-1"), d12(Clean, "", "9.1-1"), Affected, -1},
		{"a build of somebody else", "9.1-1vendor1", fixed(latest("13", "9.7-3"), Affected, "9.5-1"), d12(Clean, "", "9.1-1"), Affected, -1},
	} {
		got := w.Judge(deb("coreutils", c.build), "13", c.here, []Claim{c.old})
		if got.State != c.want || got.By != c.by {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// The other way round it says nothing: Debian 12 with a package of Debian 13.
	if got := w.Judge(deb("coreutils", "9.7-3"), "12", d12(Affected, "9.8-1", "9.1-1"), []Claim{{Release: latest("11", "8.32-4"), State: Clean}}); got.State != Affected {
		t.Errorf("a build that is newer: %+v", got)
	}
}

// TestRowsAboutOtherPackages: "affected" stands for a build of another vendor
// unless something speaks against it, and the answer says whose build it is.
func TestRowsAboutOtherPackages(t *testing.T) {
	d13, sid := latest("13", "1.26.3-3+deb13u12"), latest("sid", "1.30.6-8")
	for _, c := range []struct {
		name   string
		here   Claim
		others []Claim
	}{
		{"nobody has a fix", fixed(d13, Affected, ""), []Claim{fixed(sid, Affected, "")}},
		{"the line has the fix in a later version", fixed(d13, Affected, ""), []Claim{fixed(sid, Affected, "1.32.0-1")}},
		{"the line never had the flaw", fixed(d13, Affected, ""), []Claim{{Release: sid, State: Clean}}},
		{"another release has added the fix to its version", fixed(d13, Affected, ""), []Claim{fixed(latest("12", "1.22.1-9+deb12u12"), Clean, "1.22.1-9+deb12u10")}},
		{"the version with the fix is later than the build", fixed(d13, Affected, "1.32.0-1"), []Claim{fixed(sid, Clean, "1.30.6-8")}},
	} {
		got := World{Distro: "debian"}.Judge(deb("nginx", "1.31.11-1~trixie"), "13", c.here, c.others)
		if got.State != Affected || got.By != -1 || !strings.Contains(got.Why, `has "trixie" in its version, as no version of Debian does. The row for Debian 13 is about its own packages`) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}
