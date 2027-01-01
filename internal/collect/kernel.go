package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Files that describe the running kernel. All are readable by every account.
const (
	kernelReleaseFile = "/proc/sys/kernel/osrelease" // uname -r
	kernelVersionFile = "/proc/sys/kernel/version"   // uname -v
	kernelCmdlineFile = "/proc/cmdline"
	livePatchDir      = "/sys/kernel/livepatch" // one directory for each patch that is loaded
)

// maxLivePatches is the most live patches that are named. A kernel has one or two.
const maxLivePatches = 16

// maxBootLine caps /proc/cmdline. The kernel's own limit is lower.
const maxBootLine = 64 << 10

// collectKernel fills facts.Kernel: the running release, the package it came
// from, whether a newer one waits for a restart, and the boot arguments of
// model.KernelArgs. No command runs, except rpm on an rpm system.
//
// The kernel is runtime state. Offline the whole fact is unknown: the
// installed packages are in pkg, and which of them runs cannot be known.
//
// In a container the release is that of the host, and no package of the
// container belongs to it. The package is then unknown.
func (c *collector) collectKernel(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactKernel); err != nil {
		return err
	}
	if !c.live {
		c.unknown(model.UnknownKernel, reasonOfflineRuntime)
		return nil
	}
	data, err := c.readFile(ctx, kernelReleaseFile, maxSysctlBytes)
	if err != nil {
		c.unknown(model.UnknownKernel, reasonAt(kernelReleaseFile, err))
		return nil
	}
	release := strings.TrimSpace(string(data))
	if !validPkgToken(release) || len(release) > 128 {
		c.unknown(model.UnknownKernel, kernelReleaseFile+": not a kernel release")
		return nil
	}
	fact := &model.KernelFact{Release: release}

	id, err := c.identifyKernel(ctx, release)
	if err != nil {
		reason := why(err)
		if absent := absentKernel(""); errors.As(err, &absent) && c.hasModulesOf(ctx, release) {
			reason = kernels.ByHand
		}
		c.unknown(model.UnknownKernelPackage, reason)
		c.unknown(model.UnknownKernelVersion, reason)
		c.unknown(model.UnknownKernelNewer, reason)
	} else {
		fact.Package, fact.PackageVersion, fact.Installed = id.name, id.version, id.installed
		fact.LivePatches = c.livePatches(ctx)
		if id.version == "" {
			c.unknown(model.UnknownKernelVersion, id.reason)
		}
		if id.newerReason != "" {
			c.unknown(model.UnknownKernelNewer, id.newerReason)
		} else {
			fact.NewerInstalled = model.Bool(id.newer)
		}
	}

	if line, err := c.readFile(ctx, kernelCmdlineFile, maxBootLine); err != nil {
		c.unknown(model.UnknownKernelArgs, reasonAt(kernelCmdlineFile, err))
	} else {
		fact.Args = parseBootArgs(string(line))
	}
	c.facts.Kernel = fact
	return nil
}

// hasModulesOf reports whether the modules of the running kernel are here. That
// tells a machine whose kernel came without a package from a container, which has
// none and runs the kernel of its host.
func (c *collector) hasModulesOf(ctx context.Context, release string) bool {
	if strings.Contains(release, "/") || strings.HasPrefix(release, ".") {
		return false
	}
	for _, dir := range []string{"/lib/modules/", "/usr/lib/modules/"} {
		if found, isDir, err := c.exists(ctx, dir+release); err == nil && found && isDir {
			return true
		}
	}
	return false
}

// livePatches returns the names of the patches that are loaded into the running
// kernel. A machine without the directory has none, and that it cannot be read is
// no gap in what is known about versions.
func (c *collector) livePatches(ctx context.Context) []string {
	entries, err := c.readDir(ctx, livePatchDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir && validPkgToken(e.Name) && len(out) < maxLivePatches {
			out = append(out, e.Name)
		}
	}
	slices.Sort(out)
	return out
}

// kernelID is what is known about the package of the running kernel.
type kernelID struct {
	name    string // installed package
	version string // version of the build that runs, "" when unknown
	reason  string // why version is unknown
	newer   bool   // a newer kernel of the same kind is installed
	// newerReason says why newer is unknown.
	newerReason string
	// installed is every kernel image of an rpm system, with who built it.
	installed []model.KernelImage
}

// errKernelPackage marks a running kernel that no installed package accounts
// for.
var errKernelPackage = errors.New("the running kernel cannot be matched to an installed package")

func noKernelPackage(release string) error { return absentKernel(release) }

// absentKernel is the running release that no installed package has.
type absentKernel string

func (r absentKernel) Error() string {
	// Shorter than the 200 characters that a reason of a fact has.
	return "no installed package has the running release " + printable(string(r), 60) + ": a container runs the kernel of its host, and the package can have been removed"
}

// identifyKernel finds the installed package of the running kernel.
func (c *collector) identifyKernel(ctx context.Context, release string) (*kernelID, error) {
	if c.facts.Pkg == nil {
		return nil, fmt.Errorf("the package list is unknown: %w", errKernelPackage)
	}
	manager := ""
	for _, p := range c.facts.Pkg {
		manager = p.Manager
		break
	}
	switch manager {
	case model.ManagerDpkg:
		build, err := c.readFile(ctx, kernelVersionFile, maxSysctlBytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", kernelVersionFile, err)
		}
		return dpkgKernel(release, strings.TrimSpace(string(build)), c.facts.Pkg)
	case model.ManagerRPM:
		res, err := c.run(ctx, "rpm", "-qa", "--qf", rpmVendorFormat, "kernel*")
		if err != nil {
			return nil, fmt.Errorf("rpm -qa kernel*: %w", err)
		}
		if res.ExitCode != 0 || rpmError(res.Stderr) != "" {
			return nil, fmt.Errorf("rpm -qa kernel* failed: %w", errKernelPackage)
		}
		return rpmKernel(release, res.Stdout)
	case model.ManagerAPK:
		return apkKernel(release, c.facts.Pkg)
	}
	return nil, fmt.Errorf("package manager %q is not supported: %w", printable(manager, 32), errKernelPackage)
}

var (
	// "linux-image-6.1.0-50-amd64", "linux-image-unsigned-6.8.0-163-generic".
	// The last part is the kind of kernel: "amd64", "cloud-amd64", "generic".
	// Debian's kernel without a signature is linux-image-6.1.0-50-amd64-unsigned.
	dpkgImageRE = regexp.MustCompile(`^linux-image-(?:unsigned-)?([0-9][0-9A-Za-z.+~]*(?:-[0-9][0-9A-Za-z.]*)?)-([a-z][0-9A-Za-z.-]*)$`)
	// uname -v on Debian: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.176-1 (2026-07-02)",
	// and on Proxmox "#1 SMP PREEMPT_DYNAMIC PMX 6.8.12-9 (2025-03-16T19:18Z)".
	debianBuildRE = regexp.MustCompile(`\b(?:Debian|PMX) (\S+) \(`)
	// uname -v on Ubuntu: "#163-Ubuntu SMP PREEMPT_DYNAMIC ...",
	// "#40~22.04.3-Ubuntu SMP ...". The number is the end of the package
	// version: 6.8.0-163.163.
	ubuntuBuildRE = regexp.MustCompile(`^#([0-9][0-9A-Za-z.~+]*)-Ubuntu\b`)
	ubuntuBaseRE  = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)-[a-z]`)
)

const unsigned = "-unsigned"

// dpkgKernel finds the package of a running kernel on Debian and Ubuntu.
//
// The release is a part of the package name. It stays the same for several
// builds: an update can replace linux-image-6.1.0-21-amd64 by a newer build
// of the same name, and the old one goes on running. The text of "uname -v"
// names the build that runs.
func dpkgKernel(release, build string, pkgs map[string]model.PkgFact) (*kernelID, error) {
	id := &kernelID{}
	for _, name := range []string{"linux-image-" + release, "linux-image-unsigned-" + release, "linux-image-" + release + unsigned,
		// Proxmox
		"proxmox-kernel-" + release + "-signed", "proxmox-kernel-" + release, "pve-kernel-" + release + "-signed", "pve-kernel-" + release} {
		if _, ok := pkgs[name]; ok {
			id.name = name
			break
		}
	}
	if id.name == "" {
		return nil, noKernelPackage(release)
	}
	if m := debianBuildRE.FindStringSubmatch(build); m != nil {
		id.version = m[1]
	} else if m := ubuntuBuildRE.FindStringSubmatch(build); m != nil {
		if base := ubuntuBaseRE.FindStringSubmatch(release); base != nil {
			id.version = base[1] + "." + m[1]
		}
	}
	if !validPkgToken(id.version) {
		id.version = ""
		id.reason = "the text of uname -v does not name the package version"
		id.newerReason = id.reason
		return id, nil
	}
	kindOf := func(name string) string {
		if m := dpkgImageRE.FindStringSubmatch(name); m != nil && kernels.IsImage(model.EcosystemDeb, name) {
			return strings.TrimSuffix(m[2], unsigned)
		}
		return ""
	}
	kind := kindOf(id.name)
	for name, p := range pkgs {
		if k := kindOf(name); name != id.name && (k == "" || k != kind) {
			continue
		}
		older, ok := lowerVersion(model.ManagerDpkg, id.version, p.Version)
		if !ok {
			id.newerReason = "the version of " + name + " cannot be compared"
			return id, nil
		}
		id.newer = id.newer || older
	}
	return id, nil
}

// rpmImageRE matches the packages that hold a kernel image, not the headers,
// tools and modules next to it. The group is the kind of kernel. A machine that
// boots the unified kernel image has kernel-uki-virt and no kernel-core.
var rpmImageRE = regexp.MustCompile(`^kernel(?:[0-9]+\.[0-9]+)?(?:-(uek|rt|64k|debug|rt-debug|64k-debug|rt-64k|rt-64k-debug|ml|lt))?(-core|-uki-virt|-uki-dtbloader)?$`)

// rpmKernel finds the package of a running kernel in the output of "rpm -qa"
// for kernel packages. Several versions are installed side by side. The
// release is version, release and architecture of the package, with a suffix
// such as "+rt" for a variant that is built from the same source.
func rpmKernel(release string, out []byte) (*kernelID, error) {
	base, variant, _ := strings.Cut(release, "+")
	type image struct{ name, kind, version, source, vendor string }
	var images []image
	var flavoured []model.KernelImage
	var match *image
	better := func(a, b *image) bool { // a is the better match
		if (a.kind == variant) != (b.kind == variant) {
			return a.kind == variant
		}
		return strings.HasSuffix(a.name, "-core") && !strings.HasSuffix(b.name, "-core")
	}
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 8 {
			return nil, fmt.Errorf("rpm printed a line with %d fields, expected 8: %w", len(f), errKernelPackage)
		}
		m := rpmImageRE.FindStringSubmatch(f[0])
		if m == nil && !kernels.IsFlavoured(f[0]) {
			continue
		}
		img := image{name: f[0], version: f[2] + "-" + f[3], source: f[0], vendor: cmp.Or(vendorText(f[7]), model.NoVendor)}
		if source, _, ok := splitSourceRPM(f[5]); ok {
			img.source = source
		}
		if kernels.IsFlavoured(f[0]) {
			flavoured = append(flavoured, model.KernelImage{Package: img.name, Version: img.version, Source: img.source, Vendor: img.vendor})
		}
		if m == nil {
			continue
		}
		img.kind = strings.ReplaceAll(m[1], "-", "+")
		images = append(images, img)
		if (img.version+"."+f[4] == base || img.version == base) && (variant == "" || img.kind == variant) && (match == nil || better(&img, match)) {
			match = &img
		}
	}
	if match == nil {
		return flavouredKernel(release, flavoured)
	}
	if !validPkgToken(match.version) {
		return nil, noKernelPackage(release)
	}
	id := &kernelID{name: match.name, version: match.version}
	for _, img := range images {
		if validPkgToken(img.version) {
			id.installed = append(id.installed, model.KernelImage{Package: img.name, Version: img.version, Source: img.source, Vendor: img.vendor})
		}
		if img.name == match.name {
			older, _ := lowerVersion(model.ManagerRPM, match.version, img.version)
			id.newer = id.newer || older
		}
	}
	return id, nil
}

// apkReleaseRE splits an Alpine release: 6.6.142-0-virt is version 6.6.142-r0
// of linux-virt.
var apkReleaseRE = regexp.MustCompile(`^([0-9][0-9A-Za-z._]*)-([0-9]+)-([a-z][a-z0-9-]*)$`)

// apkKernel finds the package of a running kernel on Alpine. Only one version
// of a package is installed at a time, so an update replaces the files of the
// kernel that runs.
func apkKernel(release string, pkgs map[string]model.PkgFact) (*kernelID, error) {
	m := apkReleaseRE.FindStringSubmatch(release)
	if m == nil {
		return nil, noKernelPackage(release)
	}
	name := "linux-" + m[3]
	p, ok := pkgs[name]
	if !ok {
		return nil, noKernelPackage(release)
	}
	id := &kernelID{name: name, version: m[1] + "-r" + m[2]}
	older, ok := lowerVersion(model.ManagerAPK, id.version, p.Version)
	if !ok {
		id.newerReason = "the version of " + name + " cannot be compared"
	}
	id.newer = older
	return id, nil
}

// parseBootArgs reads a boot line the way the kernel does: arguments are
// separated by spaces, double quotes keep spaces, "-" and "_" are the same in
// a name, and what follows "--" is for the init process. Only the names of
// model.KernelArgs are kept, because a boot line can hold passwords.
//
// module_blacklist is one variable of the kernel (core_param with a string in
// kernel/module/main.c), so the last argument with this name replaces those
// before it. initcall_blacklist adds up.
func parseBootArgs(line string) map[string][]string {
	out := map[string][]string{}
	for _, word := range bootWords(line) {
		if word == "--" {
			break
		}
		name, value, _ := strings.Cut(word, "=")
		name = strings.ReplaceAll(name, "-", "_")
		if !model.IsKernelArg(name) {
			continue
		}
		values := out[name]
		if values == nil || name == "module_blacklist" {
			values = []string{}
		}
		for _, v := range strings.Split(value, ",") {
			if v = printable(strings.TrimSpace(v), 256); v != "" {
				values = append(values, v)
			}
		}
		out[name] = values
	}
	return out
}

// bootWords splits a boot line at spaces outside double quotes and drops the
// quotes.
func bootWords(line string) []string {
	var out []string
	var cur strings.Builder
	quoted, started := false, false
	flush := func() {
		if started {
			out = append(out, cur.String())
		}
		cur.Reset()
		started = false
	}
	for i := 0; i < len(line); i++ {
		switch ch := line[i]; {
		case ch == '"':
			quoted, started = !quoted, true
		case !quoted && (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'):
			flush()
		default:
			cur.WriteByte(ch)
			started = true
		}
	}
	flush()
	return out
}
