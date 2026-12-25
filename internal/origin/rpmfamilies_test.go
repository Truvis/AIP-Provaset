package origin

import (
	"strings"
	"testing"
)

const suse = "SUSE LLC <https://www.suse.com/>"

// The versions and vendors are those of the official images of December 2026,
// except for the packages of strangers.
func TestOriginOfOtherRPMFamilies(t *testing.T) {
	for _, c := range []struct {
		distro, release, version, vendor string
		want                             Kind
		home, why                        string
	}{
		{"almalinux", "9.2", "9.9p1-16.el9_9.alma.1", "AlmaLinux", Own, "", ""},
		{"almalinux", "8.10", "11-5.el8", "CloudLinux", Own, "", ""},
		{"almalinux", "9.9", "1:18.12.1-1.module_el9.1.0+16+91bc168f", "AlmaLinux", Own, "", ""},
		{"almalinux", "9.9", "10.0p1-1.el10_1", "AlmaLinux", Elsewhere, "10", "built for AlmaLinux 10"},
		{"almalinux", "9.9", "1.20.1-1.el9", "Fedora Project", Foreign, "", "Fedora Project"},
		{"almalinux", "9.9", "1.20.1-1.el9", "(none)", Foreign, "", "nobody it names"},
		{"almalinux", "9.9", "1.20.1-1.el9", "", Own, "", ""}, // an old recording: nobody asked
		{"rocky", "8.10", "4.18.0-553.el8_10", "Rocky", Own, "", ""},
		{"rocky", "9.9", "5.14.0-1.el9", "Rocky Enterprise Software Foundation", Own, "", ""},
		{"rocky", "9.9", "1.1-1.el8", "Rocky Enterprise Software Foundation", Elsewhere, "8", "Rocky Linux 8"},
		{"rocky", "9.9", "1.1-1.el9", "AlmaLinux", Foreign, "", "AlmaLinux"},
		{"sles", "15.7", "9.6p1-150600.6.3.1", suse, Own, "", ""},
		{"sles", "15.7", "3.4.2-4.34.1", suse, Own, "", ""},
		{"sles", "15.6", "6.4.0-150700.53.3.1", suse, Elsewhere, "15.7", "Enterprise Server 15.7"},
		{"sles", "15.7", "2.40-160000.7.1", suse, Elsewhere, "16.0", ""},
		{"sles", "15.7", "1.0-bp157.1.2", "openSUSE", Foreign, "", "openSUSE"},
		{"sles", "15.7", "1.0-lp156.1.1", "obs://build.opensuse.org/home:somebody", Foreign, "", "home:somebody"},
		{"sles", "12.5", "7.2p2-81.13.1", "SUSE Linux Products GmbH, Nuernberg, Germany", Own, "", ""},
		{"opensuse-leap", "15.6", "2.38-150600.14.37.1", suse, Own, "", ""},
		{"opensuse-leap", "15.6", "15.6-lp156.421.4", "openSUSE", Own, "", ""},
		{"opensuse-leap", "15.6", "15.6-lp160.421.4", "openSUSE", Elsewhere, "16.0", "openSUSE Leap 16.0"},
		{"opensuse-tumbleweed", "20261224", "9.6p1-10.1", "openSUSE", Own, "", ""},
		{"opensuse-tumbleweed", "20261224", "9.6p1-10.1", "http://packman.links2linux.de", Foreign, "", "packman"},
		{"azurelinux", "3.0", "3.3.7-9.azl3", "Microsoft Corporation", Own, "", ""},
		{"azurelinux", "3.0", "7.4.6-1.rh", "Microsoft Corporation", Foreign, "", "names no release of Azure Linux"},
		{"azurelinux", "3.0", "1.1.1k-38.cm2", "Microsoft Corporation", Elsewhere, "2", "Azure Linux 2"},
		{"amzn", "2023", "3.0.8-1.amzn2023.0.12", "Amazon Linux", Own, "", ""},
		{"amzn", "2023", "3.0.8-1.amzn2.0.12", "Amazon Linux", Elsewhere, "2", ""},
		{"ol", "9.9", "1:3.0.7-27.0.3.el9", "Oracle America", Own, "", ""},
		{"fedora", "45", "5.3.0-2.fc45", "Fedora Project", Own, "", ""},
		{"fedora", "45", "5.3.0-2.fc44", "Fedora Project", Elsewhere, "44", ""},
	} {
		w := World{Distro: c.distro}
		o := w.Origin(rpm("x", c.version, c.vendor), c.release, Release{Name: c.release})
		if o.Kind != c.want || o.Home != c.home || !strings.Contains(o.Why, c.why) || (o.Kind == Own) != (o.Why == "") {
			t.Errorf("%s %s, %s of %q: %+v, want kind %d home %q", c.distro, c.release, c.version, c.vendor, o, c.want, c.home)
		}
	}
}

// A build of somebody else sorts above the fixed version and nobody knows whether
// it has the fix.
func TestNobodyIsCalledCleanForAnotherVendor(t *testing.T) {
	for _, c := range []struct {
		distro, release, version, vendor string
		want                             State
	}{
		{"almalinux", "9", "99-1.el9", "AlmaLinux", Clean},
		{"almalinux", "9", "99-1.el9", "Fedora Project", Undetermined},
		{"almalinux", "9", "99-1.el10", "AlmaLinux", Undetermined},
		{"sles", "15.7", "99-150700.1.1", suse, Clean},
		{"sles", "15.7", "99-150700.1.1", "obs://build.opensuse.org/home:x", Undetermined},
		{"sles", "15.7", "99-160000.1.1", suse, Undetermined},
		{"azurelinux", "3", "99-1", "Microsoft Corporation", Undetermined},
	} {
		w := World{Distro: c.distro}
		here := Claim{Release: Release{Name: c.release}, State: Clean, Bound: "2-1"}
		if a := w.Judge(rpm("x", c.version, c.vendor), c.release, here, nil); a.State != c.want {
			t.Errorf("%s %s of %q: %v (%s), want %v", c.distro, c.version, c.vendor, a.State, a.Why, c.want)
		}
	}
}
