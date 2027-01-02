package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"provaset/internal/model"
)

const (
	procModulesFile = "/proc/modules"
	modulesDir      = "/lib/modules"
	// maxModuleIndex caps modules.dep and modules.builtin. They are about
	// 1 MB on a distribution kernel.
	maxModuleIndex = 16 << 20
	maxKernels     = 64
)

// modprobeDirs are searched by modprobe. A file in an earlier directory hides
// a file of the same name in a later one.
var modprobeDirs = []string{
	"/etc/modprobe.d", "/run/modprobe.d", modprobeLocalDir, "/usr/lib/modprobe.d", "/lib/modprobe.d",
}

// modprobeLocalDir is read since version 29 of kmod (its NEWS file). Red Hat
// Enterprise Linux 9 and Debian 11 have version 28.
const (
	modprobeLocalDir   = "/usr/local/lib/modprobe.d"
	modprobeLocalSince = 29
)

// kmodState is what one collection read about modules in general.
type kmodState struct {
	// wanted holds the modules that are asked for. Nothing else of the module
	// lists is kept: a target can have many kernels with long ones.
	wanted  map[string]bool
	done    bool
	loaded  map[string]bool
	loadErr string
	boot    []string // values of module_blacklist
	bootErr string
	// kernels holds the module index of every kernel that counts: the
	// running one, or offline every installed one.
	kernels   []moduleIndex
	kernelErr string
	config    *modprobeConfig
	configErr string
	// without is the configuration without modprobeLocalDir, when that
	// directory is there and it is not known whether modprobe reads it.
	without *modprobeConfig
}

type moduleIndex struct{ builtin, available map[string]bool }

// moduleName writes a module name the way the kernel does.
func moduleName(s string) string { return strings.ReplaceAll(s, "-", "_") }

// collectKmod fills facts.Kmod[name].
//
//	loaded       in /proc/modules. Offline unknown.
//	builtin      in modules.builtin of the kernel
//	available    in modules.dep of the kernel
//	blocked      modprobe runs a command that does nothing in place of
//	             loading it, or the boot argument module_blacklist names it
//	blacklisted  a "blacklist" line names it. That only stops loading by an
//	             alias, such as a device or protocol number. The kernel and
//	             any account that can make it ask for the module by name
//	             still load it.
//
// The kernel is the running one. Offline every installed kernel is looked at,
// and when they differ the answer is unknown. A boot argument is not seen
// offline.
func (c *collector) collectKmod(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactKmod); err != nil {
		return err
	}
	s := &c.kmods
	if !s.done {
		s.done = true
		c.readModules(ctx, s)
	}
	name := moduleName(r.Name)
	fact := model.KmodFact{}
	unknown := func(field, reason string) { c.unknown(model.UnknownKmod(r.Name, field), reason) }

	if s.loadErr != "" {
		unknown(model.KmodLoaded, s.loadErr)
	} else {
		fact.Loaded = model.Bool(s.loaded[name])
	}

	inKernel := func(field string, get func(moduleIndex) map[string]bool) *bool {
		if s.kernelErr != "" {
			unknown(field, s.kernelErr)
			return nil
		}
		first := get(s.kernels[0])[name]
		for _, k := range s.kernels[1:] {
			if get(k)[name] != first {
				unknown(field, "the installed kernels differ, and offline it is not known which one runs")
				return nil
			}
		}
		return model.Bool(first)
	}
	fact.Builtin = inKernel(model.KmodBuiltin, func(k moduleIndex) map[string]bool { return k.builtin })
	fact.Available = inKernel(model.KmodAvailable, func(k moduleIndex) map[string]bool { return k.available })

	switch {
	case s.bootErr == "" && slices.Contains(s.boot, name):
		fact.Blocked = model.Bool(true)
	case s.configErr != "":
		unknown(model.KmodBlocked, s.configErr)
	case s.without != nil && s.config.blocks(name) != s.without.blocks(name):
		unknown(model.KmodBlocked, localDirUnknown)
	case s.config.blocks(name):
		fact.Blocked = model.Bool(true)
	case s.bootErr != "":
		unknown(model.KmodBlocked, s.bootErr)
	default:
		fact.Blocked = model.Bool(false)
	}
	if s.configErr != "" {
		unknown(model.KmodBlacklisted, s.configErr)
	} else if s.without != nil && s.config.blacklist[name] != s.without.blacklist[name] {
		unknown(model.KmodBlacklisted, localDirUnknown)
	} else {
		fact.Blacklisted = model.Bool(s.config.blacklist[name])
	}

	if c.facts.Kmod == nil {
		c.facts.Kmod = map[string]model.KmodFact{}
	}
	c.facts.Kmod[r.Name] = fact
	return nil
}

const localDirUnknown = "it depends on a file in " + modprobeLocalDir + ", and whether the installed modprobe reads that directory is not known"

// readsLocalDir reports whether the installed modprobe reads modprobeLocalDir.
func (c *collector) readsLocalDir() (reads, known bool) {
	p, ok := c.facts.Pkg["kmod"]
	if !ok {
		return false, false
	}
	major, _, _ := strings.Cut(upstreamVersion(p.Version), ".")
	n, err := strconv.Atoi(major)
	return n >= modprobeLocalSince, err == nil
}

// readModules reads the state that all modules share.
func (c *collector) readModules(ctx context.Context, s *kmodState) {
	var releases []string
	if c.live {
		data, err := c.readFile(ctx, procModulesFile, maxModuleIndex)
		switch {
		case err == nil:
			s.loaded = map[string]bool{}
			for line := range strings.SplitSeq(string(data), "\n") {
				word, _, _ := strings.Cut(strings.TrimSpace(line), " ")
				if name := moduleName(word); s.wanted[name] {
					s.loaded[name] = true
				}
			}
		case isNotExist(err):
			// A kernel without support for modules has no such file. So
			// does a container that hides it, which must not look the same.
			s.loadErr = procModulesFile + " is not there"
		default:
			s.loadErr = reasonAt(procModulesFile, err)
		}
		if line, err := c.readFile(ctx, kernelCmdlineFile, maxBootLine); err != nil {
			s.bootErr = reasonAt(kernelCmdlineFile, err)
		} else {
			s.boot = parseBootArgs(string(line))["module_blacklist"]
		}
		release, err := c.readFile(ctx, kernelReleaseFile, maxSysctlBytes)
		name := strings.TrimSpace(string(release))
		if err != nil || !validPkgToken(name) || strings.Contains(name, "/") || strings.HasPrefix(name, ".") {
			s.kernelErr = kernelReleaseFile + ": the running release cannot be read"
		} else {
			releases = []string{name}
		}
	} else {
		s.loadErr = reasonOfflineRuntime
		entries, err := c.readDir(ctx, modulesDir)
		switch {
		case err != nil && !isNotExist(err):
			s.kernelErr = reasonAt(modulesDir, err)
		case len(entries) > maxKernels:
			s.kernelErr = fmt.Sprintf("%s has more than %d entries", modulesDir, maxKernels)
		}
		for _, e := range entries {
			// A directory that only an external module left behind has no
			// index and is no kernel.
			have, _, err := c.exists(ctx, modulesDir+"/"+e.Name+"/modules.builtin")
			if err != nil {
				s.kernelErr = why(err)
			}
			if have {
				releases = append(releases, e.Name)
			}
		}
		if s.kernelErr == "" && len(releases) == 0 {
			s.kernelErr = "no kernel is installed under " + modulesDir + ": in an image for containers the kernel is that of the host"
		}
	}
	for _, rel := range releases {
		if s.kernelErr != "" {
			break
		}
		if ctx.Err() != nil {
			s.kernelErr = cause(ctx.Err())
			break
		}
		index, err := c.readModuleIndex(ctx, modulesDir+"/"+rel, s.wanted)
		if err != nil {
			s.kernelErr = why(err)
			if isNotExist(err) {
				s.kernelErr = "the module index of the kernel is not there: in a container the kernel is that of the host"
			}
			break
		}
		s.kernels = append(s.kernels, index)
	}
	reads, known := c.readsLocalDir()
	var err error
	if s.config, err = c.readModprobeConfig(ctx, reads || !known); err != nil {
		s.configErr = why(err)
		return
	}
	if there, _, err := c.exists(ctx, modprobeLocalDir); !known && (there || err != nil) {
		if s.without, err = c.readModprobeConfig(ctx, false); err != nil {
			s.configErr = why(err)
		}
	}
}

// readModuleIndex reads the lists of built-in and loadable modules of one
// kernel.
func (c *collector) readModuleIndex(ctx context.Context, dir string, wanted map[string]bool) (moduleIndex, error) {
	var index moduleIndex
	any := false
	for _, f := range []struct {
		name string
		set  *map[string]bool
	}{{"modules.builtin", &index.builtin}, {"modules.dep", &index.available}} {
		data, err := c.readFile(ctx, dir+"/"+f.name, maxModuleIndex)
		if err != nil {
			return index, fmt.Errorf("%s/%s: %w", dir, f.name, err)
		}
		found, some := moduleFiles(string(data), wanted)
		*f.set, any = found, any || some
	}
	if !any {
		return index, fmt.Errorf("%s: the module index is empty", dir)
	}
	return index, nil
}

// moduleFiles reads the module names from modules.builtin ("kernel/a/b.ko")
// and modules.dep ("kernel/a/b.ko.xz: kernel/c.ko.xz"). It returns those of
// the wanted ones that are there, and whether the list names any module.
func moduleFiles(text string, wanted map[string]bool) (found map[string]bool, any bool) {
	found = map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		file, _, _ := strings.Cut(line, ":")
		name, _, isModule := strings.Cut(path.Base(strings.TrimSpace(file)), ".ko")
		if !isModule || name == "" {
			continue
		}
		any = true
		if name = moduleName(name); wanted[name] {
			found[name] = true
		}
	}
	return found, any
}

// modprobeConfig is the part of the modprobe configuration that stops a
// module from being loaded.
type modprobeConfig struct {
	install   []modprobeInstall
	blacklist map[string]bool
	alias     []modprobeAlias
}

// modprobeAlias gives a part another name. "off" as the part means none.
type modprobeAlias struct{ pattern, part string }

// renames reports whether a line gives the name to something else than modules.alias does.
func (m *modprobeConfig) renames(name string) bool {
	return slices.ContainsFunc(m.alias, func(a modprobeAlias) bool {
		ok, _ := path.Match(moduleName(a.pattern), moduleName(name))
		return ok
	})
}

type modprobeInstall struct{ pattern, command string }

// blocks reports whether modprobe runs a command that does nothing when it is
// asked for the module. The first matching install line counts.
func (m *modprobeConfig) blocks(name string) bool {
	for _, i := range m.install {
		if ok, _ := path.Match(i.pattern, name); ok {
			return doesNothing(i.command)
		}
	}
	return false
}

// doesNothing recognises the commands that administrators and hardening
// guides put in place of a module. modprobe hands the text to a shell, so a
// command with shell syntax may do more and does not count.
func doesNothing(command string) bool {
	if strings.ContainsAny(command, ";&|`$()<>\\\n") {
		return false
	}
	f := strings.Fields(command)
	if len(f) == 0 {
		return false
	}
	switch f[0] {
	case "/bin/true", "/bin/false", "/usr/bin/true", "/usr/bin/false", "true", "false", ":":
		return true
	}
	return false
}

// readModprobeConfig reads every *.conf file of the modprobe directories in
// the order of the file names, whatever directory they are in.
func (c *collector) readModprobeConfig(ctx context.Context, local bool) (*modprobeConfig, error) {
	files := map[string]string{} // name -> path
	for _, dir := range modprobeDirs {
		if dir == modprobeLocalDir && !local {
			continue
		}
		entries, err := c.readDir(ctx, dir)
		if err != nil {
			if isNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name, ".") || !strings.HasSuffix(e.Name, ".conf") && !strings.HasSuffix(e.Name, ".alias") {
				continue
			}
			if _, hidden := files[e.Name]; !hidden {
				files[e.Name] = dir + "/" + e.Name
			}
		}
		if len(files) > maxGlobMatches {
			return nil, fmt.Errorf("more than %d modprobe files: %w", maxGlobMatches, ErrTooLarge)
		}
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	paths := make([]string, len(names))
	for i, name := range names {
		paths[i] = files[name]
	}
	c.prefetch(ctx, paths)
	config := &modprobeConfig{blacklist: map[string]bool{}}
	for _, name := range names {
		data, err := c.readCounted(ctx, files[name], DefaultMaxFileBytes)
		if err != nil {
			if isNotExist(err) || errors.Is(err, errNotRegular) {
				continue // a link to nothing, or a link to /dev/null
			}
			return nil, fmt.Errorf("%s: %w", files[name], err)
		}
		if err := config.parse(string(data)); err != nil {
			return nil, fmt.Errorf("%s: %w", files[name], err)
		}
	}
	return config, nil
}

// parse adds the lines of one file. A backslash at the end of a line
// continues it. A line that starts with "#" is a comment.
func (m *modprobeConfig) parse(text string) error {
	text = strings.ReplaceAll(text, "\\\n", "")
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "install":
			if len(f) > 2 {
				pattern, err := goPattern(moduleName(f[1]))
				if err == nil {
					_, err = path.Match(pattern, "")
				}
				if err != nil {
					return fmt.Errorf("install line with the pattern %s: %w", printable(f[1], 80), err)
				}
				m.install = append(m.install, modprobeInstall{pattern, strings.Join(f[2:], " ")})
			}
		case "blacklist":
			m.blacklist[moduleName(f[1])] = true
		case "alias":
			if len(f) > 2 {
				m.alias = append(m.alias, modprobeAlias{f[1], f[2]})
			}
		}
	}
	return nil
}
