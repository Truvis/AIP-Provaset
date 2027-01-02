package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// Which parts the kernel that runs has, which of them are loaded, with which settings it was
// built, and which parts an ordinary account can have loaded. Every file is one that each
// account may read. On a kernel of Debian that is 0.7 MB in some ten commands, so it is asked
// only when the kernel has open flaws.

const (
	modulesDisabledFile = "/proc/sys/kernel/modules_disabled"
	// maxBuildConfig caps the file with the settings of a build, which has 0.3 MB, and the
	// other files of the batch.
	maxBuildConfig = 2 << 20
	maxNamedParts  = 2000

	// What decides whether an ordinary account has parts loaded.
	disciplinesFile   = "/proc/sys/dev/tty/ldisc_autoload"
	maxNamespacesFile = "/proc/sys/user/max_user_namespaces"
	namespacesFile    = "/proc/sys/kernel/unprivileged_userns_clone" // Debian and Arch
)

var buildSettingRE = regexp.MustCompile(`(?m)^(?:CONFIG_([A-Za-z0-9_]+)=(.*)|# CONFIG_([A-Za-z0-9_]+) is not set)$`)

// partsProgram prints the names of modules.dep without their directories, which are four fifths
// of 0.7 MB, and those lines of modules.alias that are no device on a bus.
const partsProgram = `FILENAME~/\.alias$/{if($1=="alias"&&($2!~/:/||$2~/^(devname|ip_set_[a-z]+):/))print "A",$2,$3;else if($1=="alias"){sub(/:.*/,"",$2);b[$3" "$2]}next}FILENAME~/\.softdep$/{print "S",$0;next}{gsub(/[^ :]*\//,"");gsub(/\.ko[.a-z0-9]*/,"");print "D",$0}END{for(i in b)print "B",i}`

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
	files := c.readProcs(ctx, append([]string{procModulesFile, modulesDisabledFile, builtin, disciplinesFile, maxNamespacesFile, namespacesFile}, configs...), maxBuildConfig)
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
	digest := ""
	for _, name := range configs {
		if text, ok := whole(name); ok && m.Settings == nil {
			found := buildSettingRE.FindAllStringSubmatch(text, -1)
			if len(found) < 100 || !configOf(text, release) {
				continue // a file that says something else, or about another kernel
			}
			m.Settings, digest = make(map[string]byte, len(found)), SettingsDigest(text)
			for _, x := range found {
				switch {
				case x[2] == "y" || x[2] == "m":
					m.Settings[x[1]] = x[2][0]
				default:
					m.Settings[cmp.Or(x[1], x[3])] = 'n'
				}
			}
		}
	}
	if m.Settings == nil {
		unknown("the settings that this kernel was built with cannot be read (%s)", configs[0])
	}
	c.partLists(ctx, dir, m)
	if m.OnDisk == nil {
		if data, err := c.t.ReadFile(ctx, dir+"/modules.dep", maxModuleIndex); err == nil && len(data) > 0 {
			m.OnDisk = moduleSet(string(data))
		} else {
			unknown("which parts lie on the disk cannot be read (%s)", reasonAt(dir+"/modules.dep", err))
		}
	}
	out.OnDisk = len(m.OnDisk)
	if m.Asks != nil {
		value := func(name string) string { return strings.TrimSpace(string(files[name])) }
		m.Asks.Disciplines = value(disciplinesFile) != "0"
		m.Asks.Namespaces = value(maxNamespacesFile) != "0" && value(namespacesFile) != "0" && (m.Settings == nil || m.Settings["USER_NS"] == 'y')
		c.openNodes(ctx, m)
	}
	if m.Asks == nil && m.OnDisk != nil {
		unknown("which parts an ordinary account can have loaded cannot be read (%s)", dir+"/modules.alias")
	}
	c.blockedParts(ctx, facts, m, unknown)
	for name := range m.OnDisk {
		if !m.Loaded[name] && m.Stopped(name) {
			out.Blocked++
		}
	}
	installed, ok := facts.Pkg[facts.Kernel.Package]
	m.SameBuild = ok && facts.Kernel.PackageVersion != "" && (installed.Manager != model.ManagerDpkg || installed.Version == facts.Kernel.PackageVersion || sameSource(facts, installed))
	if m.SameBuild {
		out.Settings = digest
	}
	if missing != nil && missing(m) {
		if data, err := c.t.ReadFile(ctx, order, maxModuleIndex); err == nil {
			m.Built = moduleSet(string(data))
		}
	}
	return m, out
}

var (
	configHeadRE = regexp.MustCompile(`(?m)^# Linux/\S+ ([0-9]+)\.([0-9]+)(?:\.([0-9]+))?`)
	releaseRE    = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:\.([0-9]+))?`)
)

// SettingsDigest makes one number of the settings that a kernel was built with: the lines about
// settings, sorted, each with a line feed. The pipeline makes the same one from the package of
// the settings (provaforge/applies/debian.py), so each byte of it counts.
func SettingsDigest(text string) string {
	lines := buildSettingRE.FindAllString(text, -1)
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n") + "\n"))
	return hex.EncodeToString(sum[:])
}

// configOf reports whether the head of a list of settings names the kernel that runs. The name
// of the file says so too, and a link or a copy can have any name. Ubuntu writes the last
// number of its sources into the head and always 0 into the name of the release.
func configOf(text, release string) bool {
	head, mine := configHeadRE.FindStringSubmatch(text[:min(len(text), 4096)]), releaseRE.FindStringSubmatch(release)
	if head == nil || mine == nil {
		return true
	}
	return head[1] == mine[1] && head[2] == mine[2] && (mine[3] == "" || mine[3] == "0" || head[3] == mine[3])
}

// partLists reads which parts lie on the disk, what is loaded with each of them, and the
// names under which the kernel asks for them.
func (c *collector) partLists(ctx context.Context, dir string, m *kernelparts.Machine) {
	res, err := c.run(ctx, "find", "-H", dir, "-maxdepth", "1", "(", "-name", "modules.dep", "-o", "-name", "modules.alias", "-o", "-name", "modules.softdep", ")", "-exec", "awk", partsProgram, "{}", "+")
	if err != nil || res.ExitCode != 0 {
		return
	}
	asks := &kernelparts.Asks{Needs: map[string][]string{}, Hard: map[string][]string{}}
	disk, buses := map[string]bool{}, map[string][]string{}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		f := strings.Fields(moduleName(line))
		switch {
		case len(f) >= 2 && f[0] == "D":
			part := strings.TrimSuffix(f[1], ":")
			disk[part] = true
			asks.Needs[part] = append(asks.Needs[part], f[2:]...)
			asks.Hard[part] = f[2:]
		case len(f) == 3 && f[0] == "A":
			asks.Names = append(asks.Names, kernelparts.Ask{Name: strings.Fields(line)[1], Part: f[2]})
		case len(f) == 3 && f[0] == "B":
			buses[f[1]] = append(buses[f[1]], f[2])
		case len(f) > 3 && f[0] == "S" && f[1] == "softdep":
			for _, word := range f[3:] {
				if !strings.HasSuffix(word, ":") {
					asks.Needs[f[2]] = append(asks.Needs[f[2]], word)
				}
			}
		}
	}
	if len(disk) > 0 {
		m.OnDisk, m.Buses = disk, buses
	}
	if len(disk) > 0 && len(asks.Names) > 0 {
		m.Asks = asks
	}
}

// openNodes finds the files of devices that every account may open. Opening one has the part
// behind it loaded.
func (c *collector) openNodes(ctx context.Context, m *kernelparts.Machine) {
	res, err := c.run(ctx, "find", "-H", "/dev", "-type", "c", "(", "-perm", "-0004", "-o", "-perm", "-0002", ")")
	nodes := map[string]bool{}
	if err == nil {
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			if name, ok := strings.CutPrefix(line, "/dev/"); ok && !strings.HasPrefix(name, "pts/") {
				nodes[name] = true
			}
		}
	}
	if !nodes["null"] { // every account may open this one, so the answer is none
		m.Asks = nil
		return
	}
	m.Asks.Nodes = nodes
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
	if m.Asks != nil {
		m.Asks.Ignored = func(part string) bool { return config.blacklist[part] && other.blacklist[part] }
		// A line of the configuration comes before modules.alias, and "off" is no part. Where it is
		// not known which files modprobe reads, only what holds in both cases takes a name away.
		names := m.Asks.Names
		m.Asks.Names = nil
		for _, x := range names {
			if !config.renames(x.Name) || !other.renames(x.Name) {
				m.Asks.Names = append(m.Asks.Names, x)
			}
		}
		for _, x := range slices.Concat(config.alias, other.alias) {
			m.Asks.Names = append(m.Asks.Names, kernelparts.Ask{Name: x.pattern, Part: moduleName(x.part)})
		}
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
