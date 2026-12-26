package collect

import (
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/kernelparts"
	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Which parts the kernel that runs has, which of them are loaded, and with which settings
// it was built. Every file is one that each account may read. On a kernel of Debian that
// is 0.7 MB in some nine commands, so it is asked only when the kernel has open
// flaws.

const (
	modulesDisabledFile = "/proc/sys/kernel/modules_disabled"
	// maxBuildConfig caps the file with the settings of a build, which has 0.3 MB, and the
	// other files of the batch.
	maxBuildConfig = 2 << 20
	maxNamedParts  = 2000
)

var buildSettingRE = regexp.MustCompile(`(?m)^CONFIG_([A-Za-z0-9_]+)=([ym])$`)

// KernelParts reads what a machine says about the parts of the kernel that runs. missing
// is asked with what is known so far whether a part is looked for that was built and is
// not on the disk. Both answers are nil when the kernel that runs is not known.
//
// Nothing that goes wrong here is an error: what was not read is not known, and that counts
// like "in use".
func KernelParts(ctx context.Context, t Transport, facts *model.Facts, missing func(*kernelparts.Machine) bool) (*kernelparts.Machine, *model.KernelPartsFact) {
	if facts.Kernel == nil || !t.Live() {
		return nil, nil
	}
	release := facts.Kernel.Release
	if !validPkgToken(release) || strings.Contains(release, "/") || strings.HasPrefix(release, ".") {
		return nil, nil
	}
	ctx, cancel := partsTime(ctx)
	defer cancel()
	c := &collector{t: t, live: true, facts: &model.Facts{OS: facts.OS, Pkg: facts.Pkg}}
	out, m := &model.KernelPartsFact{Release: release}, &kernelparts.Machine{}
	unknown := func(format string, args ...any) {
		out.NotKnown = append(out.NotKnown, printable(fmt.Sprintf(format, args...), maxReasonLen))
	}
	dir := modulesDir + "/" + release
	builtin, order := dir+"/modules.builtin", dir+"/modules.order"
	configs := []string{"/boot/config-" + release, dir + "/config"}
	files := c.readProcs(ctx, append([]string{procModulesFile, modulesDisabledFile, builtin}, configs...), maxBuildConfig)
	whole := func(name string) (string, bool) {
		data, ok := files[name]
		return string(data), ok && len(data) < maxBuildConfig
	}
	if text, ok := whole(procModulesFile); ok {
		m.Loaded = moduleNames(text)
		if names := slices.Sorted(maps.Keys(m.Loaded)); len(names) <= maxNamedParts {
			for _, name := range names {
				out.Loaded = append(out.Loaded, printable(name, 100))
			}
		}
	} else {
		unknown("which parts of the kernel are loaded cannot be read (%s)", procModulesFile)
	}
	if text, ok := whole(modulesDisabledFile); ok {
		m.LoadingOff = strings.TrimSpace(text) == "1"
		out.LoadingOff = m.LoadingOff
	}
	if text, ok := whole(builtin); ok {
		m.BuiltIn = moduleSet(text)
		out.BuiltIn = len(m.BuiltIn)
	} else {
		unknown("which parts are in the kernel itself cannot be read (%s)", builtin)
	}
	for _, name := range configs {
		if text, ok := whole(name); ok && m.Settings == nil {
			found := buildSettingRE.FindAllStringSubmatch(text, -1)
			if len(found) < 100 {
				continue // a file that says something else
			}
			m.Settings = make(map[string]byte, len(found))
			for _, x := range found {
				m.Settings[x[1]] = x[2][0]
			}
		}
	}
	if m.Settings == nil {
		unknown("the settings that this kernel was built with cannot be read (%s)", configs[0])
	}
	// The first column of the file is the part, the rest are those that it needs. That is
	// four fifths of 0.7 MB.
	if res, err := c.run(ctx, "cut", "-d", ":", "-f", "1", "--", dir+"/modules.dep"); err == nil && res.ExitCode == 0 && len(res.Stdout) > 0 {
		m.OnDisk = moduleSet(string(res.Stdout))
	} else if data, err := c.t.ReadFile(ctx, dir+"/modules.dep", maxModuleIndex); err == nil {
		m.OnDisk = moduleSet(string(data))
	} else {
		unknown("which parts lie on the disk cannot be read (%s)", reasonAt(dir+"/modules.dep", err))
	}
	out.OnDisk = len(m.OnDisk)
	c.blockedParts(ctx, facts, m, unknown)
	for name := range m.OnDisk {
		if !m.Loaded[name] && m.Blocked != nil && m.Blocked(name) {
			out.Blocked++
		}
	}
	installed, ok := facts.Pkg[facts.Kernel.Package]
	m.SameBuild = ok && facts.Kernel.PackageVersion != "" && (installed.Manager != model.ManagerDpkg || installed.Version == facts.Kernel.PackageVersion || sameSource(facts, installed))
	if missing != nil && missing(m) {
		if data, err := c.t.ReadFile(ctx, order, maxModuleIndex); err == nil {
			m.Built = moduleSet(string(data))
		}
	}
	return m, out
}

// KernelOf names the kernel that runs and the parts that are loaded, for a machine whose
// kernel has no open flaw, and for a container, which has the kernel of its host. It is one
// command.
func KernelOf(ctx context.Context, t Transport, facts *model.Facts) *model.KernelPartsFact {
	ctx, cancel := partsTime(ctx)
	defer cancel()
	c := &collector{t: t, live: true, facts: facts}
	files := c.readProcs(ctx, []string{procModulesFile, kernelReleaseFile}, maxBuildConfig)
	out := &model.KernelPartsFact{Release: strings.TrimSpace(string(files[kernelReleaseFile]))}
	if !validPkgToken(out.Release) {
		return nil
	}
	if facts.Kernel == nil {
		out.OfHost = !kernels.Installed(facts.Pkg)
	}
	if out.OfHost {
		return out // the parts are those of the host
	}
	for _, name := range slices.Sorted(maps.Keys(moduleNames(string(files[procModulesFile])))) {
		if len(out.Loaded) < maxNamedParts {
			out.Loaded = append(out.Loaded, printable(name, 100))
		}
	}
	return out
}

// partsTime bounds a look at the kernel. The rest of the scan needs time too.
func partsTime(ctx context.Context) (context.Context, context.CancelFunc) {
	most := time.Minute
	if end, ok := ctx.Deadline(); ok {
		most = min(most, time.Until(end)/2)
	}
	return context.WithTimeout(ctx, most)
}

// moduleNames reads the first column of /proc/modules.
func moduleNames(text string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		if word, _, _ := strings.Cut(line, " "); word != "" {
			out[moduleName(word)] = true
		}
	}
	return out
}

// sameSource compares the version of the source, for a package whose own version has more.
func sameSource(facts *model.Facts, installed model.PkgFact) bool {
	_, version := kernels.Alias(installed.EffectiveSource(facts.Kernel.Package), installed.EffectiveSourceVersion())
	return version == facts.Kernel.PackageVersion
}

// blockedParts reads what modprobe is told not to load. A "blacklist" line does not count:
// it only keeps a part from being loaded for a device, and an account can still ask for it.
func (c *collector) blockedParts(ctx context.Context, facts *model.Facts, m *kernelparts.Machine, unknown func(string, ...any)) {
	c.listAhead(ctx, modprobeDirs)
	reads, known := c.readsLocalDir()
	config, err := c.readModprobeConfig(ctx, reads)
	if err != nil {
		unknown("which parts modprobe does not load cannot be read: %s", why(err))
		return
	}
	other := config
	if !known {
		if there, _, err := c.exists(ctx, modprobeLocalDir); there || err != nil {
			if other, err = c.readModprobeConfig(ctx, true); err != nil {
				unknown("which parts modprobe does not load cannot be read: %s", why(err))
				return
			}
		}
	}
	m.Listed = func(part string) bool { return config.blacklist[part] && other.blacklist[part] }
	boot := facts.Kernel.Args["module_blacklist"]
	m.Blocked = func(part string) bool {
		return slices.ContainsFunc(boot, func(b string) bool { return moduleName(b) == part }) || config.blocks(part) && other.blocks(part)
	}
}

// listAhead lists directories with two commands, so that readDir answers from memory.
func (c *collector) listAhead(ctx context.Context, dirs []string) {
	r, ok := c.t.(interface {
		listMany(ctx context.Context, dirs []string) map[string][]DirEntry
	})
	if !ok {
		return
	}
	c.look(ctx, dirs)
	var there []string
	for _, dir := range dirs {
		if known, ok := c.memo.stats[dir]; ok && known.err == nil && known.value.IsDir {
			there = append(there, dir)
		}
	}
	if len(there) == 0 {
		return
	}
	for dir, entries := range r.listMany(ctx, there) {
		if c.memo.dirs == nil {
			c.memo.dirs = map[string]answer[[]DirEntry]{}
		}
		c.memo.dirs[dir] = answer[[]DirEntry]{value: entries}
	}
}

// moduleSet reads the names of parts from a list of their files.
func moduleSet(text string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		file, _, _ := strings.Cut(line, ":")
		base := path.Base(strings.TrimSpace(file))
		name, _, ok := strings.Cut(base, ".ko")
		if !ok {
			name, ok = strings.CutSuffix(base, ".o") // modules.order of a newer kernel
		}
		if ok && name != "" {
			out[moduleName(name)] = true
		}
	}
	return out
}
