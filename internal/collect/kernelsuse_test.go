package collect

import (
	"strings"
	"testing"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

func TestKernelPackageOnSUSEAndAzureLinux(t *testing.T) {
	row := func(name, version, release string) string {
		return name + "\t(none)\t" + version + "\t" + release + "\tx86_64\t" + name + "-" + version + "-" + release + ".nosrc.rpm\t\tSUSE LLC <https://www.suse.com/>\n"
	}
	sp7 := row("kernel-default", "6.4.0", "150700.53.3.1") + row("kernel-default-devel", "6.4.0", "150700.53.9.1") + row("kernel-macros", "6.4.0", "150700.53.9.1")
	for _, c := range []struct{ name, release, list, pkg, version, newer string }{
		{"the installed one runs", "6.4.0-150700.53.3-default", sp7, "kernel-default", "6.4.0-150700.53.3.1", "false"},
		{"a newer one waits", "6.4.0-150700.53.3-default", sp7 + row("kernel-default", "6.4.0", "150700.53.31.1"), "kernel-default", "6.4.0-150700.53.3.1", "true"},
		{"an older one runs", "6.4.0-150700.53.3-default", row("kernel-default", "6.4.0", "150700.53.31.1"), "", "", "unknown"},
		{"53.3 is not the start of 53.31", "6.4.0-150700.53.31-default", sp7, "", "", "unknown"},
		{"two builds, the older one counts", "6.4.0-150700.53.3-default", row("kernel-default", "6.4.0", "150700.53.3.2") + sp7, "kernel-default", "6.4.0-150700.53.3.1", "true"},
		{"the small build for virtual machines", "6.4.0-150700.53.3-default", row("kernel-default-base", "6.4.0", "150700.53.3.1.150700.17.2.1"), "kernel-default-base", "6.4.0-150700.53.3.1.150700.17.2.1", "false"},
		{"another flavour", "6.4.0-150700.20.3-azure", sp7, "", "", "unknown"},
		{"the azure flavour", "6.4.0-150700.20.3-azure", sp7 + row("kernel-azure", "6.4.0", "150700.20.3.1"), "kernel-azure", "6.4.0-150700.20.3.1", "false"},
		{"realtime", "6.4.0-150700.7.3-rt", row("kernel-rt", "6.4.0", "150700.7.3.1"), "kernel-rt", "6.4.0-150700.7.3.1", "false"},
		{"Azure Linux names no architecture", "6.6.163.2-1.azl3", row("kernel", "6.6.163.2", "1.azl3") + row("kernel", "6.6.161.1", "1.azl3"), "kernel", "6.6.163.2-1.azl3", "false"},
		{"Amazon Linux", "6.12.63-84.121.amzn2023.x86_64", row("kernel6.12", "6.12.63", "84.121.amzn2023"), "kernel6.12", "6.12.63-84.121.amzn2023", "false"},
	} {
		tr := liveFixture(t, "rocky9", map[string]fakeCmd{
			strings.Join(rpmQueryArgv, " "):                {stdout: row("bash", "5.1.8", "9") + row("kernel-default", "6.4.0", "150700.53.3.1")},
			"rpm -qa --qf " + rpmVendorFormat + " kernel*": {stdout: c.list},
		})
		tr.overlay["/proc/sys/kernel/osrelease"] = c.release + "\n"
		tr.overlay["/proc/cmdline"] = "quiet\n"
		facts := collectOK(t, tr, kernelReq)
		checkKernel(t, c.name, facts, c.release, c.pkg, c.version, c.newer)
		// What starts next is known for them as for Enterprise Linux.
		if next := kernels.Next(facts); (next != nil) != (c.newer == "true") || next != nil && (next.Package != "kernel-default" || next.Vendor != "SUSE LLC") {
			t.Errorf("%s: the next kernel is %+v", c.name, next)
		}
	}
}

// Nothing in the packages tells a machine with a kernel of its own from a
// container. The modules do.
func TestAKernelThatNobodyPacked(t *testing.T) {
	files := map[string]string{"/etc/os-release": "ID=debian\nVERSION_ID=12\n", "/var/lib/dpkg/status": "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.15-2\n\n"}
	with := func(more map[string]string) *model.Facts {
		tree := map[string]string{}
		for _, m := range []map[string]string{files, more} {
			for name, text := range m {
				tree[name] = text
			}
		}
		tr := liveTree(t, writeTree(t, tree), nil)
		tr.overlay["/proc/sys/kernel/osrelease"] = "6.9.1-custom\n"
		tr.overlay["/proc/sys/kernel/version"] = "#1 SMP\n"
		tr.overlay["/proc/cmdline"] = "quiet\n"
		return collectOK(t, tr, kernelReq)
	}
	if facts := with(map[string]string{"/lib/modules/6.9.1-custom/modules.dep": ""}); !kernels.Stray(facts) {
		t.Errorf("a machine: %+v", facts.Unknown)
	}
	for name, more := range map[string]map[string]string{"a container": nil, "modules of another kernel": {"/lib/modules/6.1.0-9-amd64/modules.dep": ""}} {
		facts := with(more)
		if kernels.Stray(facts) || !strings.Contains(reasonOf(facts, model.UnknownKernelPackage), "container") {
			t.Errorf("%s: %+v", name, facts.Unknown)
		}
	}
}
