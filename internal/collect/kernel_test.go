package collect

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

var kernelReq = model.FactRequest{Fact: model.FactKernel}

func kmodReq(name string) model.FactRequest {
	return model.FactRequest{Fact: model.FactKmod, Name: name}
}

// The texts of "uname -v" were read from the kernel images of Debian 12,
// Ubuntu 24.04, Rocky Linux 9 and Alpine 3.19 with file(1).
const (
	unameDebian = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.176-1 (2026-07-02)"
	unameUbuntu = "#163-Ubuntu SMP PREEMPT_DYNAMIC Mon Dec  7 15:11:42 UTC 2026"
	unameHWE    = "#40~22.04.3-Ubuntu SMP PREEMPT_DYNAMIC Tue Jul 30 17:30:19 UTC 2"
	unameRocky  = "#1 SMP PREEMPT_DYNAMIC Tue Dec 22 14:55:09 UTC 2026"
	unameAlpine = "#1-Alpine SMP PREEMPT_DYNAMIC Thu, 04 Jun 2026 14:00:10 +0000"
)

func dpkgEntries(packages ...string) string {
	var b strings.Builder
	b.WriteString("Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 12.4\n\n")
	for _, p := range packages {
		name, version, _ := strings.Cut(p, "=")
		b.WriteString("Package: " + name + "\nStatus: install ok installed\nArchitecture: amd64\nVersion: " + version + "\n\n")
	}
	return b.String()
}

func TestKernelPackageOnDpkg(t *testing.T) {
	cases := []struct {
		name, release, build string
		packages             []string
		pkg, version         string // "" for unknown
		newer                string // "true", "false" or "unknown"
	}{
		{"the installed build runs", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64=6.1.176-1", "linux-image-amd64=6.1.176-1"},
			"linux-image-6.1.0-50-amd64", "6.1.176-1", "false"},
		// The text of Proxmox was not read from a machine. When it is another one, the
		// package is known and the build is not.
		{"Proxmox", "6.8.12-9-pve", "#1 SMP PREEMPT_DYNAMIC PMX 6.8.12-9 (2025-03-16T19:18Z)",
			[]string{"proxmox-kernel-6.8.12-9-pve-signed=6.8.12-9", "proxmox-kernel-6.8=6.8.12-9"}, "proxmox-kernel-6.8.12-9-pve-signed", "6.8.12-9", "false"},
		{"an older Proxmox", "5.15.158-2-pve", "something else", []string{"pve-kernel-5.15.158-2-pve=5.15.158-2"}, "pve-kernel-5.15.158-2-pve", "", "unknown"},
		{"a newer release waits for a restart", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64=6.1.176-1", "linux-image-6.1.0-51-amd64=6.1.180-1"},
			"linux-image-6.1.0-50-amd64", "6.1.176-1", "true"},
		{"a newer build of the same name waits for a restart", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64=6.1.178-1"},
			"linux-image-6.1.0-50-amd64", "6.1.176-1", "true"},
		{"an older kernel is still installed", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64=6.1.176-1", "linux-image-6.1.0-9-amd64=6.1.27-1"},
			"linux-image-6.1.0-50-amd64", "6.1.176-1", "false"},
		{"a newer kernel of another kind", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64=6.1.176-1", "linux-image-6.1.0-51-cloud-amd64=6.1.180-1", "linux-image-6.1.0-51-amd64-dbg=6.1.180-1"},
			"linux-image-6.1.0-50-amd64", "6.1.176-1", "false"},
		{"Debian, a kernel without a signature, and debug symbols of a newer one", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64-unsigned=6.1.176-1", "linux-image-6.1.0-51-amd64-dbg=6.1.180-1"},
			"linux-image-6.1.0-50-amd64-unsigned", "6.1.176-1", "false"},
		{"the same, and a signed one that is newer", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64-unsigned=6.1.176-1", "linux-image-6.1.0-51-amd64=6.1.180-1"},
			"linux-image-6.1.0-50-amd64-unsigned", "6.1.176-1", "true"},
		{"a backport is of the same kind", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-50-amd64=6.1.176-1", "linux-image-6.12.30+bpo-amd64=6.12.30-1~bpo12+1"},
			"linux-image-6.1.0-50-amd64", "6.1.176-1", "true"},
		{"the package of the running kernel is gone", "6.1.0-50-amd64", unameDebian,
			[]string{"linux-image-6.1.0-51-amd64=6.1.180-1"}, "", "", "unknown"},
		{"a container", "6.18.44-fc", "#1 SMP PREEMPT_DYNAMIC @1764000000", nil, "", "", "unknown"},
		{"Ubuntu", "6.8.0-163-generic", unameUbuntu,
			[]string{"linux-image-6.8.0-163-generic=6.8.0-163.163"}, "linux-image-6.8.0-163-generic", "6.8.0-163.163", "false"},
		{"Ubuntu, unsigned image and a newer one", "6.8.0-163-generic", unameUbuntu,
			[]string{"linux-image-unsigned-6.8.0-163-generic=6.8.0-163.163", "linux-image-6.8.0-164-generic=6.8.0-164.164"},
			"linux-image-unsigned-6.8.0-163-generic", "6.8.0-163.163", "true"},
		{"Ubuntu, HWE kernel", "6.8.0-40-generic", unameHWE,
			[]string{"linux-image-6.8.0-40-generic=6.8.0-40.40~22.04.3"}, "linux-image-6.8.0-40-generic", "6.8.0-40.40~22.04.3", "false"},
		{"a build text of another form", "6.1.0-50-amd64", "#1 SMP custom",
			[]string{"linux-image-6.1.0-50-amd64=6.1.176-1"}, "linux-image-6.1.0-50-amd64", "", "unknown"},
	}
	for _, c := range cases {
		tr := liveTree(t, writeTree(t, map[string]string{
			"/etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n", "/var/lib/dpkg/status": dpkgEntries(c.packages...),
		}), nil)
		tr.overlay["/proc/sys/kernel/osrelease"] = c.release + "\n"
		tr.overlay["/proc/sys/kernel/version"] = c.build + "\n"
		tr.overlay["/proc/cmdline"] = "quiet\n"
		facts := collectOK(t, tr, kernelReq)
		checkKernel(t, c.name, facts, c.release, c.pkg, c.version, c.newer)
	}
}

func checkKernel(t *testing.T, name string, facts *model.Facts, release, pkg, version, newer string) {
	t.Helper()
	k := facts.Kernel
	if k == nil {
		t.Errorf("%s: no kernel fact: %v", name, facts.Unknown)
		return
	}
	if k.Release != release || k.Package != pkg || k.PackageVersion != version || boolText(k.NewerInstalled) != newer {
		t.Errorf("%s: got %+v, newer %s, want %s %s %s, newer %s; unknown %v", name, *k, boolText(k.NewerInstalled), release, pkg, version, newer, facts.Unknown)
	}
	for path, known := range map[string]bool{
		"kernel.package": pkg != "", "kernel.package_version": version != "", "kernel.newer_installed": newer != "unknown",
	} {
		if (reasonOf(facts, path) == "") != known {
			t.Errorf("%s: %s: known=%v, unknown list %v", name, path, known, facts.Unknown)
		}
	}
}

func TestKernelPackageOnRPM(t *testing.T) {
	by := func(vendor, name, version, release string) string {
		return name + "\t(none)\t" + version + "\t" + release + "\tx86_64\tkernel-" + version + "-" + release + ".src.rpm\t\t" + vendor + "\n"
	}
	row := func(name, version, release string) string { return by("Red Hat, Inc.", name, version, release) }
	el9 := row("kernel-core", "5.14.0", "741.38.1.el9_9") + row("kernel-modules-core", "5.14.0", "741.38.1.el9_9") + row("kernel", "5.14.0", "741.38.1.el9_9")
	cases := []struct {
		name, release, list, pkg, version, newer string
	}{
		{"one kernel", "5.14.0-741.38.1.el9_9.x86_64", el9, "kernel-core", "5.14.0-741.38.1.el9_9", "false"},
		{"a newer one waits", "5.14.0-741.38.1.el9_9.x86_64", el9 + row("kernel-core", "5.14.0", "741.40.1.el9_9"), "kernel-core", "5.14.0-741.38.1.el9_9", "true"},
		{"an older one is still there", "5.14.0-741.38.1.el9_9.x86_64", row("kernel-core", "5.14.0", "427.13.1.el9_4") + el9, "kernel-core", "5.14.0-741.38.1.el9_9", "false"},
		{"newer headers and tools do not count", "5.14.0-741.38.1.el9_9.x86_64", el9 + row("kernel-headers", "5.14.0", "999.el9") + row("kernel-tools", "5.14.0", "999.el9"), "kernel-core", "5.14.0-741.38.1.el9_9", "false"},
		{"the realtime variant", "5.14.0-741.38.1.el9_9.x86_64+rt", el9 + row("kernel-rt-core", "5.14.0", "741.38.1.el9_9"), "kernel-rt-core", "5.14.0-741.38.1.el9_9", "false"},
		{"a variant that is not installed", "5.14.0-741.38.1.el9_9.x86_64+rt", el9, "", "", "unknown"},
		{"the debug variant is installed too", "5.14.0-741.38.1.el9_9.x86_64", row("kernel-debug-core", "5.14.0", "741.38.1.el9_9") + el9, "kernel-core", "5.14.0-741.38.1.el9_9", "false"},
		{"RHEL 7", "3.10.0-1160.el7.x86_64", row("kernel", "3.10.0", "1160.el7") + row("kernel", "3.10.0", "1160.119.1.el7"), "kernel", "3.10.0-1160.el7", "true"},
		{"Oracle UEK", "5.15.0-200.131.27.el8uek.x86_64", el9 + row("kernel-uek-core", "5.15.0", "200.131.27.el8uek"), "kernel-uek-core", "5.15.0-200.131.27.el8uek", "false"},
		{"removed after an update", "5.14.0-427.el9.x86_64", el9, "", "", "unknown"},
		{"no kernel package", "5.14.0-427.el9.x86_64", "", "", "", "unknown"},
		{"another architecture", "5.14.0-741.38.1.el9_9.aarch64", el9, "", "", "unknown"},
		{"only the unified kernel image", "5.14.0-741.38.1.el9_9.x86_64", row("kernel-uki-virt", "5.14.0", "741.38.1.el9_9") + row("kernel-modules-core", "5.14.0", "741.38.1.el9_9") + row("kernel-uki-virt-addons", "5.14.0", "999.el9"), "kernel-uki-virt", "5.14.0-741.38.1.el9_9", "false"},
		{"a newer unified kernel image waits", "5.14.0-741.38.1.el9_9.x86_64", row("kernel-uki-virt", "5.14.0", "741.38.1.el9_9") + row("kernel-uki-virt", "5.14.0", "741.40.1.el9_9"), "kernel-uki-virt", "5.14.0-741.38.1.el9_9", "true"},
	}
	for _, c := range cases {
		tr := liveFixture(t, "rocky9", map[string]fakeCmd{
			strings.Join(rpmQueryArgv, " "):                {stdout: row("bash", "5.1.8", "9.el9")},
			"rpm -qa --qf " + rpmVendorFormat + " kernel*": {stdout: c.list},
		})
		tr.overlay["/proc/sys/kernel/osrelease"] = c.release + "\n"
		tr.overlay["/proc/sys/kernel/version"] = unameRocky + "\n"
		tr.overlay["/proc/cmdline"] = "quiet\n"
		checkKernel(t, c.name, collectOK(t, tr, kernelReq), c.release, c.pkg, c.version, c.newer)
	}
	// Every kernel, with its source and who built it. The package list has one of them.
	tr := liveFixture(t, "rocky9", map[string]fakeCmd{
		strings.Join(rpmQueryArgv, " "):                {stdout: row("bash", "5.1.8", "9.el9")},
		"rpm -qa --qf " + rpmVendorFormat + " kernel*": {stdout: el9 + by("CentOS", "kernel-core", "5.14.0", "763.el9") + by("(none)", "kernel-core", "6.1.0", "1") +
			strings.Replace(row("kernel-rt-core", "5.14.0", "284.30.1.rt14.315.el9_2"), "\tkernel-5", "\tkernel-rt-5", 1)},
	})
	tr.overlay["/proc/sys/kernel/osrelease"], tr.overlay["/proc/cmdline"] = "5.14.0-763.el9.x86_64\n", "quiet\n"
	tr.overlay["/sys/kernel/livepatch/kpatch_763/enabled"] = "1\n"
	k := collectOK(t, tr, kernelReq).Kernel
	want := []model.KernelImage{{Package: "kernel-core", Version: "5.14.0-741.38.1.el9_9", Source: "kernel", Vendor: "Red Hat, Inc."}, {Package: "kernel", Version: "5.14.0-741.38.1.el9_9", Source: "kernel", Vendor: "Red Hat, Inc."},
		{Package: "kernel-core", Version: "5.14.0-763.el9", Source: "kernel", Vendor: "CentOS"}, {Package: "kernel-core", Version: "6.1.0-1", Source: "kernel", Vendor: model.NoVendor},
		{Package: "kernel-rt-core", Version: "5.14.0-284.30.1.rt14.315.el9_2", Source: "kernel-rt", Vendor: "Red Hat, Inc."}}
	if k == nil || !slices.Equal(k.Installed, want) || !slices.Equal(k.LivePatches, []string{"kpatch_763"}) {
		t.Errorf("kernel %+v", k)
	}
	// An error of rpm is not "nothing newer".
	for name, cmd := range map[string]fakeCmd{
		"exit code": {stdout: el9, exit: 1}, "error text": {stdout: el9, stderr: "error: rpmdbNextIterator: skipping"},
		"short line": {stdout: el9 + "kernel-core\t5.14.0\n"}, "no command": {err: ErrCommandNotFound},
	} {
		tr := liveFixture(t, "rocky9", map[string]fakeCmd{
			strings.Join(rpmQueryArgv, " "):                {stdout: row("bash", "5.1.8", "9.el9")},
			"rpm -qa --qf " + rpmVendorFormat + " kernel*": cmd,
		})
		tr.overlay["/proc/sys/kernel/osrelease"] = "5.14.0-741.38.1.el9_9.x86_64\n"
		tr.overlay["/proc/cmdline"] = "quiet\n"
		checkKernel(t, name, collectOK(t, tr, kernelReq), "5.14.0-741.38.1.el9_9.x86_64", "", "", "unknown")
	}
}

func TestKernelPackageOnAPK(t *testing.T) {
	cases := []struct{ name, release, installed, pkg, version, newer string }{
		{"the installed one runs", "6.6.142-0-virt", "P:linux-virt\nV:6.6.142-r0\nA:x86_64\n\n", "linux-virt", "6.6.142-r0", "false"},
		{"replaced by an update", "6.6.140-1-virt", "P:linux-virt\nV:6.6.142-r0\nA:x86_64\n\n", "linux-virt", "6.6.140-r1", "true"},
		{"another kind", "6.6.142-0-lts", "P:linux-virt\nV:6.6.142-r0\nA:x86_64\n\n", "", "", "unknown"},
	}
	for _, c := range cases {
		tr := liveTree(t, writeTree(t, map[string]string{
			"/etc/os-release": "ID=alpine\nVERSION_ID=3.19.1\n", "/lib/apk/db/installed": "P:musl\nV:1.2.4_git20230717-r4\nA:x86_64\n\n" + c.installed,
		}), nil)
		tr.overlay["/proc/sys/kernel/osrelease"] = c.release + "\n"
		tr.overlay["/proc/sys/kernel/version"] = unameAlpine + "\n"
		tr.overlay["/proc/cmdline"] = "quiet\n"
		checkKernel(t, c.name, collectOK(t, tr, kernelReq), c.release, c.pkg, c.version, c.newer)
	}
}

func TestBootArgs(t *testing.T) {
	line := `BOOT_IMAGE=/vmlinuz root=UUID=x ro password=MARKER-boot initcall_blacklist=algif_aead_init,b_init ` +
		`module-blacklist=nf_tables initcall_blacklist=c_init "mitigations=auto,nosmt" ipv6.disable=1 nokaslr ` +
		`luks.key=MARKER-luks selinux="0" MODULE_BLACKLIST=esp4 -- lockdown=none`
	got := parseBootArgs(line)
	want := map[string][]string{
		"initcall_blacklist": {"algif_aead_init", "b_init", "c_init"}, "module_blacklist": {"nf_tables"},
		"mitigations": {"auto", "nosmt"}, "ipv6.disable": {"1"}, "nokaslr": {}, "selinux": {"0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}

	tr := liveTree(t, writeTree(t, baseSystem(nil)), nil)
	tr.overlay["/proc/sys/kernel/osrelease"] = "6.1.0-50-amd64\n"
	tr.overlay["/proc/cmdline"] = line + "\n"
	facts := collectOK(t, tr, kernelReq)
	if doc := string(checkFactsSchema(t, facts)); strings.Contains(doc, "MARKER") {
		t.Errorf("a value of the boot line leaked: %s", doc)
	}
	tr.fail["/proc/cmdline"] = permissionDenied
	facts = collectOK(t, tr, kernelReq)
	wantUnknown(t, facts, "kernel.args", "permission denied")
	if facts.Kernel == nil || facts.Kernel.Args != nil {
		t.Errorf("unreadable boot line: %+v", facts.Kernel)
	}
}

func TestKernelIsRuntimeState(t *testing.T) {
	facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{"/proc/sys/kernel/osrelease": "6.1.0\n"}))), kernelReq)
	wantUnknown(t, facts, "kernel", "offline")
	tr := liveTree(t, writeTree(t, baseSystem(nil)), nil)
	facts = collectOK(t, tr, kernelReq)
	wantUnknown(t, facts, "kernel", "does not exist")
}

// moduleTree is a system with one kernel. The index lines are from the
// packages of Debian 12.
func moduleTree(files map[string]string) map[string]string {
	out := baseSystem(map[string]string{
		"/lib/modules/6.1.0-50-amd64/modules.builtin": "kernel/arch/x86/crypto/sha256-ssse3.ko\nkernel/net/tls/tls.ko\n",
		"/lib/modules/6.1.0-50-amd64/modules.dep": "kernel/crypto/algif_aead.ko: kernel/crypto/af_alg.ko\nkernel/crypto/af_alg.ko:\n" +
			"kernel/net/ipv4/esp4.ko.xz: kernel/net/xfrm/xfrm_algo.ko\nkernel/net/ipv6/esp6.ko.zst:\nkernel/net/netfilter/nf-tables.ko:\n",
	})
	for p, content := range files {
		out[p] = content
	}
	return out
}

func liveModules(t *testing.T, files map[string]string) *fakeTransport {
	tr := liveTree(t, writeTree(t, moduleTree(files)), nil)
	tr.overlay["/proc/sys/kernel/osrelease"] = "6.1.0-50-amd64\n"
	tr.overlay["/proc/cmdline"] = "quiet\n"
	tr.overlay["/proc/modules"] = "esp4 28672 0 - Live 0x0000000000000000\naf_alg 32768 1 algif_aead, Live 0x0\n"
	return tr
}

func kmodText(m model.KmodFact) string {
	var out []string
	for _, f := range model.KmodFields() {
		out = append(out, f+"="+boolText(m.Field(f)))
	}
	return strings.Join(out, " ")
}

func TestKmod(t *testing.T) {
	tr := liveModules(t, map[string]string{"/etc/modprobe.d/x.conf": "install nf_tables /bin/false\nblacklist algif-aead\n"})
	facts := collectOK(t, tr, kmodReq("esp4"), kmodReq("esp6"), kmodReq("algif_aead"), kmodReq("tls"), kmodReq("nf_tables"), kmodReq("nosuch"), kmodReq("sha256_ssse3"))
	want := map[string]string{
		"esp4":         "loaded=true builtin=false available=true blocked=false blacklisted=false",
		"esp6":         "loaded=false builtin=false available=true blocked=false blacklisted=false",
		"algif_aead":   "loaded=false builtin=false available=true blocked=false blacklisted=true",
		"tls":          "loaded=false builtin=true available=false blocked=false blacklisted=false",
		"nf_tables":    "loaded=false builtin=false available=true blocked=true blacklisted=false",
		"nosuch":       "loaded=false builtin=false available=false blocked=false blacklisted=false",
		"sha256_ssse3": "loaded=false builtin=true available=false blocked=false blacklisted=false",
	}
	for name, text := range want {
		if got := kmodText(facts.Kmod[name]); got != text {
			t.Errorf("%s: %s, want %s", name, got, text)
		}
	}
	if n := strings.Count(strings.Join(tr.calls, "\n"), "modprobe"); n != 0 {
		t.Errorf("modprobe was run %d times", n)
	}

	// The boot argument blocks on its own. It is one string in the kernel: the
	// last one replaces the others, and a name is compared byte by byte with
	// the one the module has, which is written with "_" (blacklisted() in
	// kernel/module/main.c of 6.1).
	for line, want := range map[string]string{
		"module_blacklist=esp4,algif_aead":                     "algif_aead",
		"module-blacklist=esp6":                                "esp6",
		"module_blacklist=algif_aead module_blacklist=esp6":    "esp6",
		"module_blacklist=algif_aead module_blacklist=":        "",
		"module_blacklist=algif-aead,esp6x":                    "",
		"initcall_blacklist=esp6 initcall_blacklist=esp6_init": "",
	} {
		tr = liveModules(t, nil)
		tr.overlay["/proc/cmdline"] = line + "\n"
		facts = collectOK(t, tr, kmodReq("algif_aead"), kmodReq("esp6"))
		for _, name := range []string{"algif_aead", "esp6"} {
			if got := *facts.Kmod[name].Blocked; got != (name == want) {
				t.Errorf("%s: %s blocked=%v", line, name, got)
			}
		}
	}
}

// kmod reads /usr/local/lib/modprobe.d since version 29. On Rocky Linux 9 and
// Debian 11, which have 28, "modprobe -c" showed no line of a file there.
func TestModprobeLocalDirectory(t *testing.T) {
	const local = "/usr/local/lib/modprobe.d/cis.conf"
	for _, c := range []struct {
		name, kmod string
		files      map[string]string
		want       string // of esp6: blocked and blacklisted
	}{
		{"Debian 12", "kmod=30+20221128-1", map[string]string{local: "install esp6 /bin/false\nblacklist esp6\n"}, "true true"},
		{"Ubuntu 22.04", "kmod=29-1ubuntu1", map[string]string{local: "install esp6 /bin/false\n"}, "true false"},
		{"Debian 11", "kmod=28-1", map[string]string{local: "install esp6 /bin/false\nblacklist esp6\n"}, "false false"},
		{"Debian 11 and a file it does read", "kmod=28-1", map[string]string{"/etc/modprobe.d/cis.conf": "install esp6 /bin/false\n"}, "true false"},
		{"Debian 11, the file hides nothing", "kmod=28-1", map[string]string{local: "options x y=1\n", "/usr/lib/modprobe.d/cis.conf": "install esp6 /bin/false\n"}, "true false"},
		{"no kmod in the package list", "", map[string]string{local: "install esp6 /bin/false\nblacklist esp6\n"}, "unknown unknown"},
		{"no kmod, and the file says nothing about the module", "", map[string]string{local: "install esp4 /bin/false\n"}, "false false"},
		{"no kmod, and another file says the same", "", map[string]string{local: "install esp6 /bin/false\n", "/etc/modprobe.d/a.conf": "install esp6 /bin/true\n"}, "true false"},
	} {
		files := moduleTree(c.files)
		if c.kmod != "" {
			files["/var/lib/dpkg/status"] = dpkgEntries(c.kmod)
		}
		facts := collectOK(t, openTree(t, writeTree(t, files)), kmodReq("esp6"))
		if m := facts.Kmod["esp6"]; boolText(m.Blocked)+" "+boolText(m.Blacklisted) != c.want {
			t.Errorf("%s: blocked=%s blacklisted=%s, want %s", c.name, boolText(m.Blocked), boolText(m.Blacklisted), c.want)
		}
	}
}

func TestKmodUnknown(t *testing.T) {
	cases := []struct {
		name   string
		change func(*fakeTransport)
		want   string
	}{
		{"modules file", func(tr *fakeTransport) { delete(tr.overlay, "/proc/modules") }, "loaded=unknown builtin=false available=true blocked=false blacklisted=false"},
		{"modules file denied", func(tr *fakeTransport) { tr.fail["/proc/modules"] = permissionDenied }, "loaded=unknown builtin=false available=true blocked=false blacklisted=false"},
		{"release", func(tr *fakeTransport) { delete(tr.overlay, "/proc/sys/kernel/osrelease") }, "loaded=false builtin=unknown available=unknown blocked=false blacklisted=false"},
		{"container", func(tr *fakeTransport) { tr.overlay["/proc/sys/kernel/osrelease"] = "6.18.44\n" }, "loaded=false builtin=unknown available=unknown blocked=false blacklisted=false"},
		{"release with a slash", func(tr *fakeTransport) { tr.overlay["/proc/sys/kernel/osrelease"] = "../../etc\n" }, "loaded=false builtin=unknown available=unknown blocked=false blacklisted=false"},
		{"index", func(tr *fakeTransport) { tr.fail["/lib/modules/6.1.0-50-amd64/modules.dep"] = permissionDenied }, "loaded=false builtin=unknown available=unknown blocked=false blacklisted=false"},
		{"boot line", func(tr *fakeTransport) { tr.fail["/proc/cmdline"] = permissionDenied }, "loaded=false builtin=false available=true blocked=unknown blacklisted=false"},
		{"modprobe.d", func(tr *fakeTransport) { tr.fail["/etc/modprobe.d"] = permissionDenied }, "loaded=false builtin=false available=true blocked=unknown blacklisted=unknown"},
		{"one modprobe file", func(tr *fakeTransport) { tr.fail["/etc/modprobe.d/a.conf"] = permissionDenied }, "loaded=false builtin=false available=true blocked=unknown blacklisted=unknown"},
	}
	for _, c := range cases {
		tr := liveModules(t, map[string]string{"/etc/modprobe.d/a.conf": "options x y=1\n"})
		c.change(tr)
		facts := collectOK(t, tr, kmodReq("esp6"))
		if got := kmodText(facts.Kmod["esp6"]); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	tr := liveModules(t, map[string]string{"/etc/modprobe.d/a.conf": "install esp[[:digit:]] /bin/true\n"})
	facts := collectOK(t, tr, kmodReq("esp6"))
	wantUnknown(t, facts, "kmod.esp6.blocked", "character classes")
	// A link to /dev/null masks a file of the vendor.
	tr = liveModules(t, map[string]string{"/etc/modprobe.d/a.conf": "-> /dev/null", "/usr/lib/modprobe.d/a.conf": "install esp6 /bin/true\n"})
	if facts := collectOK(t, tr, kmodReq("esp6")); *facts.Kmod["esp6"].Blocked {
		t.Error("a masked file counts")
	}
}

func TestKmodOffline(t *testing.T) {
	open := func(files map[string]string) *model.Facts {
		return collectOK(t, openTree(t, writeTree(t, files)), kmodReq("esp6"), kmodReq("nf_tables"))
	}
	facts := open(moduleTree(map[string]string{"/etc/modprobe.d/a.conf": "install nf_tables /bin/true\n"}))
	if got, want := kmodText(facts.Kmod["nf_tables"]), "loaded=unknown builtin=false available=true blocked=true blacklisted=false"; got != want {
		t.Errorf("offline: %s, want %s", got, want)
	}
	// Two kernels that agree, and two that do not.
	second := map[string]string{
		"/lib/modules/6.1.0-51-amd64/modules.builtin": "kernel/net/ipv6/esp6.ko\n",
		"/lib/modules/6.1.0-51-amd64/modules.dep":     "kernel/net/netfilter/nf_tables.ko:\n",
		"/lib/modules/6.1.0-40-amd64/updates/x.ko":    "left behind by an external module",
	}
	facts = open(moduleTree(second))
	if got, want := kmodText(facts.Kmod["nf_tables"]), "loaded=unknown builtin=false available=true blocked=false blacklisted=false"; got != want {
		t.Errorf("kernels that agree: %s, want %s", got, want)
	}
	if got, want := kmodText(facts.Kmod["esp6"]), "loaded=unknown builtin=unknown available=unknown blocked=false blacklisted=false"; got != want {
		t.Errorf("kernels that differ: %s, want %s", got, want)
	}
	// An image without a kernel says nothing about modules.
	facts = open(baseSystem(nil))
	wantUnknown(t, facts, "kmod.esp6.available", "no kernel is installed")
}

// What modprobe itself does with the same files.
func TestModprobeOracle(t *testing.T) {
	var cases []struct {
		Files    map[string]string
		Modprobe map[string]any
	}
	readOracle(t, "kmod.json", &cases)
	if len(cases) < 80 {
		t.Fatalf("only %d cases", len(cases))
	}
	blocked, aliasOff := 0, 0
	for i, c := range cases {
		files := baseSystem(c.Files)
		files["/var/lib/dpkg/status"] = dpkgEntries("kmod=30+20221128-1") // the version that was asked
		tr := openTree(t, writeTree(t, files))
		var reqs []model.FactRequest
		for name := range c.Modprobe {
			if name != "blacklist" {
				reqs = append(reqs, kmodReq(name))
			}
		}
		facts := collectOK(t, tr, reqs...)
		black := map[string]bool{}
		for _, name := range c.Modprobe["blacklist"].([]any) {
			black[name.(string)] = true
		}
		for _, r := range reqs {
			line := c.Modprobe[r.Name].(string)
			command, installs := strings.CutPrefix(line, "install ")
			// modprobe prints the command it would run in place of loading.
			want := installs && doesNothing(command)
			if line == "" {
				// "alias x off", or a command that is one carriage return
				// away from /bin/true. modprobe loads nothing.
				aliasOff++
				continue
			}
			got := facts.Kmod[r.Name]
			if got.Blocked == nil || *got.Blocked != want {
				t.Errorf("case %d, %s: blocked=%s, modprobe says %q\n%q", i, r.Name, boolText(got.Blocked), line, c.Files)
			}
			if got.Blacklisted == nil || *got.Blacklisted != black[r.Name] {
				t.Errorf("case %d, %s: blacklisted=%s, modprobe -c says %v\n%q", i, r.Name, boolText(got.Blacklisted), black[r.Name], c.Files)
			}
			if want {
				blocked++
			}
		}
	}
	if blocked < 40 || aliasOff > 4 {
		t.Errorf("%d blocked modules and %d without an answer in the recorded cases", blocked, aliasOff)
	}
}

// The package database and the kernel files are read, and nothing is run.
func TestKernelRunsNoCommandOnDpkg(t *testing.T) {
	tr := liveModules(t, nil)
	collectOK(t, tr, kernelReq, kmodReq("esp4"))
	if len(tr.calls) != 0 {
		t.Errorf("commands were run: %v", tr.calls)
	}
}
