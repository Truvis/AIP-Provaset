package collect

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// This file reads the units of systemd the way systemd does: every directory
// of the search path in its order, other names of a unit, changes in drop-in
// directories for the unit, for the beginning of its name and for its type,
// the environment of the manager, and what starts a unit. On a running system
// it compares the result with what systemd itself has loaded.

// systemdPath is the search path of the system manager, the first directory
// goes first. "systemd-analyze unit-paths" prints it. A running manager is
// asked for its own.
var systemdPath = []string{
	"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early",
	"/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached",
	"/run/systemd/generator", "/usr/local/lib/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system",
	"/run/systemd/generator.late",
}

// Versions of systemd that added a place for drop-ins. A distribution can have
// it in an older one: 239 of Red Hat Enterprise Linux 8 reads "service.d".
const (
	systemdPrefixDropins = 239 // "a-.service.d" for a-b.service
	systemdTypeDropins   = 244 // "service.d" for every service
	systemdNoComment     = 254 // a backslash at the end of a comment no longer continues it
)

// sdUnit is one unit with everything that adds to it.
type sdUnit struct {
	name     string   // the name of its file, or of the instance of a template
	names    []string // every name it has
	fragment string   // the path of its file
	dropins  []string
	set      map[string][]string // "Service.ExecStart" -> values, after resets
	why      string              // why it is not known in full
	// doubt is set when a file may add to the unit or not, depending on what
	// this build of systemd reads.
	doubt string
}

func (u *sdUnit) values(section, key string) []string { return u.set[section+"."+key] }

func (u *sdUnit) last(section, key string) string {
	if v := u.set[section+"."+key]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

// sdLoaded is what a running systemd says about a unit.
type sdLoaded struct {
	active, enabled string
	fragment        string
	dropins         string
	commands        []string // "path|argv" of ExecStart, ExecStartPre and ExecStartPost
	mainPID         int
	reloaded        int64 // when its reload command ran last, in seconds since 1970
}

// systemd holds the units of a target.
type systemd struct {
	c       *collector
	ctx     context.Context
	path    []string
	version int  // 0 when it is not known
	booted  bool // it is the running service manager
	// file maps the name of a unit file to its path, alias a name to the
	// name of the unit that it is another name of. masked units are there
	// and start nothing.
	file   map[string]string
	alias  map[string]string
	masked map[string]bool
	dirs   map[string][]DirEntry // directories of units, with the ones for links and changes
	units  map[string]*sdUnit
	// wants maps a unit to those that a link starts with it.
	wants map[string][]string
	// links holds the units that a link below /etc or /run starts, whatever
	// the unit is that it belongs to.
	links map[string]bool
	// started holds the units that start on their own.
	started map[string]bool
	env     map[string]string // of the manager
	envWhy  string
	loaded  map[string]*sdLoaded // nil when systemd does not run or does not tell
	gaps    []string             // why there may be units that are not here
}

var unitSuffixes = []string{".service", ".socket", ".timer", ".path", ".target"}

func unitSuffix(name string) string {
	for _, s := range unitSuffixes {
		if strings.HasSuffix(name, s) && len(name) > len(s) {
			return s
		}
	}
	return ""
}

var unitNameRE = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]{1,255}$`)

// loadSystemd reads all units. It returns nil when the target has no systemd.
func (c *collector) loadSystemd(ctx context.Context) (*systemd, error) {
	have, err := c.anyExists(ctx, "/usr/lib/systemd/systemd", "/lib/systemd/systemd", "/usr/bin/systemd")
	if err != nil {
		return nil, err
	}
	if !have {
		return nil, nil
	}
	s := &systemd{c: c, ctx: ctx, path: systemdPath, file: map[string]string{}, alias: map[string]string{}, masked: map[string]bool{},
		dirs: map[string][]DirEntry{}, units: map[string]*sdUnit{}, wants: map[string][]string{}, links: map[string]bool{}, started: map[string]bool{}}
	if c.live {
		if s.booted, _, err = c.exists(ctx, systemdRunning); err != nil {
			return nil, err
		}
	} else {
		s.path = slices.DeleteFunc(slices.Clone(s.path), func(dir string) bool { return strings.HasPrefix(dir, "/run/") })
	}
	s.version = s.packageVersion()
	if s.booted {
		s.askManager()
	}
	if err := s.list(); err != nil {
		return nil, err
	}
	s.loadEnvironment()
	if err := s.loadUnits(); err != nil {
		return nil, err
	}
	s.closure()
	return s, nil
}

var systemdVersionRE = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]{3})(?:[^0-9]|$)`)

func (s *systemd) packageVersion() int {
	if p, ok := s.c.facts.Pkg["systemd"]; ok {
		if m := systemdVersionRE.FindStringSubmatch(p.Version); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
	}
	return 0
}

// askManager reads the search path, the environment and the loaded units of
// the running systemd.
func (s *systemd) askManager() {
	if out, ok := s.systemctl("show", "--property=UnitPath,Version"); ok {
		for _, line := range strings.Split(out, "\n") {
			key, value, _ := strings.Cut(line, "=")
			switch key {
			case "UnitPath":
				if dirs := strings.Fields(value); len(dirs) > 0 && !slices.ContainsFunc(dirs, func(d string) bool { return checkTargetPath(d) != nil }) {
					s.path = dirs
				}
			case "Version":
				if m := regexp.MustCompile(`^(?:systemd )?([0-9]{3})(?:[^0-9]|$)`).FindStringSubmatch(value); m != nil {
					s.version, _ = strconv.Atoi(m[1])
				}
			}
		}
	}
	out, ok := s.systemctl("show", "--property=Id,ActiveState,UnitFileState,FragmentPath,DropInPaths,ExecStart,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,MainPID",
		"--", "*.service", "*.socket", "*.timer", "*.path")
	if !ok {
		s.gaps = append(s.gaps, "systemctl does not tell which units are loaded")
		return
	}
	s.loaded = parseLoadedUnits(out)
}

func (s *systemd) systemctl(args ...string) (string, bool) {
	res, err := s.c.run(s.ctx, append([]string{"systemctl", "--no-pager"}, args...)...)
	if err != nil || res.ExitCode != 0 {
		return "", false
	}
	return string(res.Stdout), true
}

var (
	loadedCommandRE = regexp.MustCompile(`^\{ path=(.*?) ; argv\[\]=(.*) ; (?:ignore_errors|flags)=`)
	loadedTimeRE    = regexp.MustCompile(` ; start_time=\[[A-Z][a-z]{2} ([0-9-]{10} [0-9:]{8}) UTC\]`)
)

// parseLoadedUnits reads the output of "systemctl show" for many units: a
// block of lines for each, with an empty line between two.
func parseLoadedUnits(out string) map[string]*sdLoaded {
	units := map[string]*sdLoaded{}
	for _, block := range strings.Split(out, "\n\n") {
		u := &sdLoaded{}
		id := ""
		for _, line := range strings.Split(block, "\n") {
			key, value, _ := strings.Cut(line, "=")
			switch key {
			case "Id":
				id = value
			case "ActiveState":
				u.active = value
			case "UnitFileState":
				u.enabled = value
			case "FragmentPath":
				u.fragment = value
			case "DropInPaths":
				u.dropins = value
			case "MainPID":
				u.mainPID, _ = strconv.Atoi(value)
			case "ExecStart", "ExecCondition", "ExecStartPre", "ExecStartPost":
				if m := loadedCommandRE.FindStringSubmatch(value); m != nil {
					u.commands = append(u.commands, m[1]+"|"+m[2])
				}
			case "ExecReload":
				if m := loadedTimeRE.FindStringSubmatch(value); m != nil {
					if t, err := parseUTC(m[1]); err == nil && t > u.reloaded {
						u.reloaded = t
					}
				}
			}
		}
		if id != "" {
			units[id] = u
		}
	}
	return units
}

// list reads the names in every directory of the search path.
func (s *systemd) list() error {
	var dirs []string
	real := map[string]bool{}
	for _, dir := range s.path {
		have, isDir, err := s.c.exists(s.ctx, dir)
		if err != nil {
			return err
		}
		if !have || !isDir {
			continue
		}
		// /lib is a link to /usr/lib on a system with one directory for both.
		resolved, err := resolveVia(s.ctx, s.c.t, dir)
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		if !real[resolved] {
			real[resolved] = true
			dirs = append(dirs, dir)
		}
	}
	s.path = dirs
	tree, err := s.c.listTree(s.ctx, dirs)
	if err != nil {
		return err
	}
	s.dirs = tree
	var links []string
	for _, dir := range dirs {
		for _, e := range tree[dir] {
			if e.IsSymlink && unitSuffix(e.Name) != "" {
				links = append(links, dir+"/"+e.Name)
			}
		}
	}
	targets, err := s.c.readLinks(s.ctx, links)
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		for _, e := range tree[dir] {
			if err := s.name(dir, e, targets); err != nil {
				return err
			}
		}
	}
	return nil
}

// name notes one entry of a directory: a unit file, another name of a unit or
// a directory with links.
func (s *systemd) name(dir string, e DirEntry, targets map[string]string) error {
	p := dir + "/" + e.Name
	for _, suffix := range []string{".wants", ".requires", ".upholds"} {
		unit, ok := strings.CutSuffix(e.Name, suffix)
		if !ok || unitSuffix(unit) == "" {
			continue
		}
		entries, err := s.sub(p)
		if err != nil {
			return err
		}
		for _, link := range entries {
			if unitSuffix(link.Name) != "" && unitNameRE.MatchString(link.Name) {
				s.wants[unit] = append(s.wants[unit], link.Name)
				if strings.HasPrefix(dir, "/etc/") || strings.HasPrefix(dir, "/run/") {
					s.links[link.Name] = true
				}
			}
		}
		return nil
	}
	if unitSuffix(e.Name) == "" || !unitNameRE.MatchString(e.Name) || e.IsDir {
		return nil
	}
	if _, seen := s.file[e.Name]; seen || s.masked[e.Name] || s.alias[e.Name] != "" {
		return nil // a directory before this one has it
	}
	if e.IsSymlink {
		target := targets[p]
		if target == "/dev/null" {
			s.masked[e.Name] = true
			return nil
		}
		full := target
		if !strings.HasPrefix(full, "/") {
			full = dir + "/" + full
		}
		full = cleanAbs(full)
		base := path.Base(full)
		if base != e.Name && unitSuffix(base) == unitSuffix(e.Name) && s.inPath(path.Dir(full)) {
			s.alias[e.Name] = base
			return nil
		}
	}
	s.file[e.Name] = p
	return nil
}

// inPath reports whether a directory is one of the search path, under any of
// its names.
func (s *systemd) inPath(dir string) bool {
	if slices.Contains(s.path, dir) || slices.Contains(systemdPath, dir) {
		return true
	}
	resolved, err := resolveVia(s.ctx, s.c.t, dir)
	return err == nil && slices.Contains(s.path, resolved)
}

// sub lists a directory below one of the search path. A link to a directory
// counts as one.
func (s *systemd) sub(p string) ([]DirEntry, error) {
	if entries, ok := s.dirs[p]; ok {
		return entries, nil
	}
	entries, err := s.c.readDir(s.ctx, p)
	if isNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	s.dirs[p] = entries
	return entries, nil
}

// main returns the name of the unit that a name stands for.
func (s *systemd) main(name string) string {
	for range 10 {
		next, ok := s.alias[name]
		if !ok {
			return name
		}
		// A link "a@x.service" to a template "b@.service" is an instance of it.
		if template, instance := splitInstance(next); instance == "" && strings.Contains(template, "@.") {
			if _, i := splitInstance(name); i != "" {
				next = strings.Replace(next, "@.", "@"+i+".", 1)
			}
		}
		name = next
	}
	return name
}

// splitInstance returns the template and the instance in the name of a unit:
// "a@.service" and "x" for "a@x.service".
func splitInstance(name string) (template, instance string) {
	at, dot := strings.IndexByte(name, '@'), strings.LastIndexByte(name, '.')
	if at < 0 || dot < at {
		return name, ""
	}
	return name[:at+1] + name[dot:], name[at+1 : dot]
}

// where returns the path of the file of a unit.
func (s *systemd) where(name string) (string, bool) {
	if p, ok := s.file[name]; ok {
		return p, true
	}
	if template, instance := splitInstance(name); instance != "" {
		p, ok := s.file[s.main(template)]
		return p, ok
	}
	return "", false
}

// loadUnits reads the files of all units.
func (s *systemd) loadUnits() error {
	var files []string
	for _, p := range s.file {
		files = append(files, p)
	}
	for _, dir := range s.path {
		for _, e := range s.dirs[dir] {
			if unit, ok := strings.CutSuffix(e.Name, ".d"); ok && (e.IsDir || e.IsSymlink) {
				if entries, err := s.sub(dir + "/" + e.Name); err == nil && unit != "" {
					for _, conf := range entries {
						if strings.HasSuffix(conf.Name, ".conf") && !conf.IsDir {
							files = append(files, dir+"/"+e.Name+"/"+conf.Name)
						}
					}
				}
			}
		}
	}
	sort.Strings(files)
	s.c.prefetchSome(s.ctx, files)

	names := map[string]bool{}
	for name := range s.file {
		if template, _ := splitInstance(name); template != name || !strings.Contains(name, "@") {
			names[name] = true
		}
	}
	// Instances of templates: a link, another name or the running systemd
	// names them.
	add := func(name string) {
		name = s.main(name)
		if _, ok := s.where(name); ok && unitNameRE.MatchString(name) {
			names[name] = true
		}
	}
	for _, list := range s.wants {
		for _, name := range list {
			add(name)
		}
	}
	for name := range s.alias {
		if _, instance := splitInstance(name); instance != "" || !strings.Contains(name, "@") {
			add(name)
		}
	}
	for name := range s.loaded {
		if _, instance := splitInstance(name); instance != "" {
			add(name)
		}
	}
	for _, name := range sortedKeys(names) {
		if _, err := s.unit(name); err != nil {
			return err
		}
	}
	return nil
}

// unit returns a unit by any of its names, nil when there is none or when it
// is masked.
func (s *systemd) unit(name string) (*sdUnit, error) {
	name = s.main(name)
	if u, ok := s.units[name]; ok {
		return u, nil
	}
	template, instance := splitInstance(name)
	if s.masked[name] || instance != "" && s.masked[template] {
		return nil, nil
	}
	file, ok := s.where(name)
	if !ok {
		return nil, nil
	}
	u := &sdUnit{name: name, names: []string{name}, fragment: file, set: map[string][]string{}}
	for other := range s.alias {
		if s.main(other) == name {
			u.names = append(u.names, other)
		}
	}
	sort.Strings(u.names[1:])
	s.units[name] = u
	text, err := s.c.unitText(s.ctx, file)
	switch {
	case isNotExist(err):
		delete(s.units, name) // a link to nothing
		return nil, nil
	case errors.Is(err, errNotRegular):
		s.masked[name] = true
		delete(s.units, name)
		return nil, nil
	case err != nil:
		u.why = why(err)
		return u, nil
	case strings.TrimSpace(text) == "":
		s.masked[name] = true // an empty file has the same meaning as a link to /dev/null
		delete(s.units, name)
		return nil, nil
	}
	u.parse(text)
	if err := s.changes(u); err != nil {
		return nil, err
	}
	return u, nil
}

// changes adds the drop-in files to a unit.
func (s *systemd) changes(u *sdUnit) error {
	found := map[string]string{} // file name -> path, the first directory wins
	add := func(dir, sub string) error {
		if !hasEntry(s.dirs[dir], sub) {
			return nil
		}
		entries, err := s.sub(dir + "/" + sub)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if _, hidden := found[e.Name]; !hidden && strings.HasSuffix(e.Name, ".conf") && !e.IsDir {
				found[e.Name] = dir + "/" + sub + "/" + e.Name
			}
		}
		return nil
	}
	suffix := unitSuffix(u.name)
	for _, name := range u.names {
		for _, dir := range s.path {
			for _, sub := range s.dropinDirs(name) {
				before := len(found)
				if err := add(dir, sub); err != nil {
					return err
				}
				if len(found) > before && s.version < systemdPrefixDropins && strings.HasSuffix(sub, "-"+suffix+".d") && !s.hasRead(sub) {
					u.doubt = "whether this systemd reads the changes in " + sub + " is not known"
				}
			}
		}
	}
	own := maps.Clone(found)
	for _, dir := range s.path {
		if err := add(dir, suffix[1:]+".d"); err != nil {
			return err
		}
	}
	if len(found) > len(own) && s.version < systemdTypeDropins && !s.hasRead(suffix[1:]+".d") {
		u.doubt = "whether this systemd reads the changes in " + suffix[1:] + ".d is not known"
	}
	for _, name := range sortedKeys(found) {
		text, err := s.c.unitText(s.ctx, found[name])
		if isNotExist(err) || errors.Is(err, errNotRegular) {
			continue // a link to /dev/null hides a file of the same name
		}
		if err != nil {
			u.why = found[name] + ": " + cause(err)
			return nil
		}
		u.dropins = append(u.dropins, found[name])
		u.parse(text)
	}
	return nil
}

// dropinDirs returns the names of the directories with changes to one unit,
// the most specific first: "a-b@x.service.d", "a-.service.d", "a-b@.service.d".
func (s *systemd) dropinDirs(unit string) []string {
	suffix := unitSuffix(unit)
	out := []string{unit + ".d"}
	prefixes := func(name string) {
		name = strings.TrimSuffix(name, suffix)
		if at := strings.IndexByte(name, '@'); at >= 0 {
			name = name[:at]
		}
		for i := len(name) - 2; i > 0; i-- {
			if name[i] == '-' {
				out = append(out, name[:i+1]+suffix+".d")
			}
		}
	}
	prefixes(unit)
	if template, instance := splitInstance(unit); instance != "" {
		out = append(out, template+".d")
	}
	return uniqueStrings(out...)
}

// unitText reads a unit file or a file next to it.
func (c *collector) unitText(ctx context.Context, p string) (string, error) {
	data, err := c.readCounted(ctx, p, maxLaunchBytes)
	return string(data), err
}

// parse adds the settings of one file. An empty assignment resets a list.
func (u *sdUnit) parse(text string) {
	section := ""
	for _, line := range systemdLines(text) {
		if line[0] == '[' {
			section = strings.TrimSuffix(line[1:], "]")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			continue
		}
		name := section + "." + strings.TrimSpace(key)
		if value = strings.TrimSpace(value); value == "" {
			u.set[name] = nil
			continue
		}
		u.set[name] = append(u.set[name], value)
	}
}

// loadEnvironment reads the variables that the manager gives to every service.
func (s *systemd) loadEnvironment() {
	s.env = map[string]string{}
	if s.booted {
		out, ok := s.systemctl("show-environment")
		if !ok {
			s.envWhy = "systemctl does not tell the environment of the service manager"
			return
		}
		for _, line := range strings.Split(out, "\n") {
			name, value, ok := strings.Cut(line, "=")
			if !ok || !isEnvName(name) {
				continue
			}
			if strings.HasPrefix(value, "$'") {
				value = shText{}.text // escaped for a shell
				s.envWhy = "the environment of the service manager has a value that this engine does not read"
			}
			s.env[name] = value
		}
		return
	}
	// The first main file counts, and then the files next to it by name.
	roots := []string{"/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd", "/lib/systemd"}
	var files []string
	for _, root := range roots {
		if have, _, err := s.c.exists(s.ctx, root+"/system.conf"); err != nil {
			s.envWhy = why(err)
			return
		} else if have {
			files = append(files, root+"/system.conf")
			break
		}
	}
	extra := map[string]string{}
	for _, root := range roots {
		entries, err := s.c.readDir(s.ctx, root+"/system.conf.d")
		if isNotExist(err) {
			continue
		}
		if err != nil {
			s.envWhy = reasonAt(root+"/system.conf.d", err)
			return
		}
		for _, e := range entries {
			if _, hidden := extra[e.Name]; !hidden && strings.HasSuffix(e.Name, ".conf") {
				extra[e.Name] = root + "/system.conf.d/" + e.Name
			}
		}
	}
	for _, name := range sortedKeys(extra) {
		files = append(files, extra[name])
	}
	u := &sdUnit{set: map[string][]string{}}
	for _, file := range files {
		text, err := s.c.unitText(s.ctx, file)
		if isNotExist(err) || errors.Is(err, errNotRegular) {
			continue
		}
		if err != nil {
			s.envWhy = reasonAt(file, err)
			return
		}
		u.parse(text)
	}
	for _, line := range u.values("Manager", "DefaultEnvironment") {
		words, err := unitWords(line)
		if err != nil {
			s.envWhy = "DefaultEnvironment: " + err.Error()
			return
		}
		for _, word := range words {
			if name, value, ok := strings.Cut(word, "="); ok && isEnvName(name) {
				s.env[name] = value
			}
		}
	}
}

// Units that a system starts with, whatever its default target is.
var systemdRoots = []string{"sysinit.target", "basic.target", "sockets.target", "timers.target", "paths.target", "local-fs.target",
	"swap.target", "network.target"}

// startKeys are the settings with which a unit starts others.
var startKeys = [][2]string{
	{"Unit", "Wants"}, {"Unit", "Requires"}, {"Unit", "BindsTo"}, {"Unit", "Upholds"}, {"Unit", "OnFailure"}, {"Unit", "OnSuccess"},
	{"Service", "Sockets"}, {"Timer", "Unit"}, {"Path", "Unit"},
}

// closure finds the units that start on their own: those that the default
// target needs, those that they need, and the services of timers and paths.
// The service of a socket is not counted here, the socket itself stands for it.
func (s *systemd) closure() {
	var todo []string
	visit := func(name string) {
		if name = s.main(name); !s.started[name] {
			s.started[name] = true
			todo = append(todo, name)
		}
	}
	for _, name := range systemdRoots {
		visit(name)
	}
	if s.file["default.target"] != "" || s.alias["default.target"] != "" {
		visit("default.target")
	} else {
		visit("graphical.target")
		visit("multi-user.target")
	}
	// An administrator has linked these, for a target that this engine may
	// not follow.
	for name := range s.links {
		visit(name)
	}
	for name, u := range s.loaded {
		if u.enabled == "enabled" || u.enabled == "enabled-runtime" {
			visit(name)
		}
		// One that waits now starts its service, whether it is enabled or not.
		if suffix := unitSuffix(name); u.active == "active" && (suffix == ".timer" || suffix == ".path") {
			visit(name)
		}
	}
	for len(todo) > 0 {
		name := todo[0]
		todo = todo[1:]
		u, _ := s.unit(name)
		names := []string{name}
		if template, instance := splitInstance(name); instance != "" {
			names = append(names, template)
		}
		if u != nil {
			names = append(names, u.names...)
			for _, key := range startKeys {
				for _, line := range u.values(key[0], key[1]) {
					for _, other := range strings.Fields(line) {
						if other, ok := s.specifiers(other, u); ok && unitSuffix(other) != "" {
							visit(other)
						}
					}
				}
			}
			for _, kind := range []struct{ suffix, section string }{{".timer", "Timer"}, {".path", "Path"}} {
				if strings.HasSuffix(name, kind.suffix) && u.last(kind.section, "Unit") == "" {
					visit(strings.TrimSuffix(name, kind.suffix) + ".service")
				}
			}
		}
		for _, n := range names {
			for _, other := range s.wants[n] {
				visit(other)
			}
		}
	}
}

// specifiers fills in "%i" and the like. ok is false when one is not known
// from the files.
func (s *systemd) specifiers(text string, u *sdUnit) (string, bool) {
	if !strings.Contains(text, "%") {
		return text, true
	}
	name := strings.TrimSuffix(u.name, unitSuffix(u.name))
	prefix, instance := name, ""
	if at := strings.IndexByte(name, '@'); at >= 0 {
		prefix, instance = name[:at], name[at+1:]
	}
	last := prefix
	if i := strings.LastIndexByte(prefix, '-'); i >= 0 {
		last = prefix[i+1:]
	}
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] != '%' {
			b.WriteByte(text[i])
			continue
		}
		if i++; i >= len(text) {
			b.WriteByte('%')
			break
		}
		switch text[i] {
		case '%':
			b.WriteByte('%')
		case 'n':
			b.WriteString(u.name)
		case 'N':
			b.WriteString(name)
		case 'p':
			b.WriteString(prefix)
		case 'P':
			b.WriteString(unescapeUnit(prefix))
		case 'i':
			if instance == "" {
				return "", false
			}
			b.WriteString(instance)
		case 'I':
			if instance == "" {
				return "", false
			}
			b.WriteString(unescapeUnit(instance))
		case 'j':
			b.WriteString(last)
		case 'J':
			b.WriteString(unescapeUnit(last))
		case 't':
			b.WriteString("/run")
		case 'S':
			b.WriteString("/var/lib")
		case 'C':
			b.WriteString("/var/cache")
		case 'L':
			b.WriteString("/var/log")
		case 'E':
			b.WriteString("/etc")
		case 'T':
			b.WriteString("/tmp")
		case 'V':
			b.WriteString("/var/tmp")
		case 'h':
			b.WriteString("/root")
		case 'u', 'g':
			b.WriteString("root")
		case 'U', 'G':
			b.WriteString("0")
		default:
			return "", false
		}
	}
	return b.String(), true
}

// unescapeUnit undoes systemd-escape: "-" is "/", "\x2d" is "-".
func unescapeUnit(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '-':
			b.WriteByte('/')
		case strings.HasPrefix(s[i:], `\x`) && i+3 < len(s) && isHex(s[i+2]) && isHex(s[i+3]):
			b.WriteByte(unhex(s[i+2])<<4 | unhex(s[i+3]))
			i += 3
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

var errUnitQuotes = errors.New("a quote or an escape that systemd does not take")

// unitWords splits a value into words the way systemd does for a command line:
// quotes of both kinds around a word or a part of one, and the escapes of C.
func unitWords(s string) ([]string, error) {
	words, _, err := unitWordsRaw(s)
	return words, err
}

// unitWordsRaw also returns each word as it was written, to tell ";" from
// ";" in quotes.
func unitWordsRaw(s string) (words, raw []string, err error) {
	var cur strings.Builder
	quote, started, start := byte(0), false, 0
	flush := func(end int) {
		if started {
			words, raw = append(words, cur.String()), append(raw, s[start:end])
		}
		cur.Reset()
		started = false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !started && strings.IndexByte(" \t\n\r", ch) < 0 {
			start = i
		}
		switch {
		case ch == '\\':
			started = true
			n, text := unitEscape(s[i+1:])
			if n == 0 {
				return nil, nil, errUnitQuotes
			}
			cur.WriteString(text)
			i += n
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
		case ch == '"' || ch == '\'':
			quote, started = ch, true
		case strings.IndexByte(" \t\n\r", ch) >= 0:
			flush(i)
		default:
			cur.WriteByte(ch)
			started = true
		}
	}
	if quote != 0 {
		return nil, nil, errUnitQuotes
	}
	flush(len(s))
	return words, raw, nil
}

// unitEscape reads one escape behind the backslash. n is its length, 0 when it
// is none.
func unitEscape(s string) (n int, text string) {
	if s == "" {
		return 0, ""
	}
	if at := strings.IndexByte(`abfnrtvs\"'`, s[0]); at >= 0 {
		return 1, "\a\b\f\n\r\t\v \\\"'"[at : at+1]
	}
	switch {
	case s[0] == ';': // "\;" as a word of its own
		return 1, ";"
	case s[0] == 'x' && len(s) >= 3 && isHex(s[1]) && isHex(s[2]):
		return 3, string([]byte{unhex(s[1])<<4 | unhex(s[2])})
	case len(s) >= 3 && s[0] >= '0' && s[0] <= '3' && s[1] >= '0' && s[1] <= '7' && s[2] >= '0' && s[2] <= '7':
		return 3, string([]byte{(s[0]-'0')<<6 | (s[1]-'0')<<3 | (s[2] - '0')})
	}
	return 0, ""
}

func unitWordsOrNone(s string) []string {
	words, err := unitWords(s)
	if err != nil {
		return strings.Fields(s)
	}
	return words
}

// sdCommand is one command of a service.
type sdCommand struct {
	argv []string
	env  map[string]string
	// raw is the command before variables are filled in, as systemctl shows
	// it: "path|argv".
	raw string
	why string // why argv is not known, "" when it is
	// envWhy says why env may miss a variable.
	envWhy string
	files  []string // files with variables
}

// commands returns what a service starts: ExecStart and the commands around
// it.
func (s *systemd) commands(u *sdUnit) []sdCommand {
	env, files, envWhy := s.environment(u)
	var out []sdCommand
	for _, key := range []string{"ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost"} {
		if key == "ExecCondition" && s.version > 0 && s.version < 243 {
			continue // older ones do not know it
		}
		for _, line := range u.values("Service", key) {
			out = append(out, s.command(line, u, env, files, envWhy)...)
		}
	}
	return out
}

func (s *systemd) command(line string, u *sdUnit, env map[string]string, files []string, envWhy string) []sdCommand {
	words, raw, err := unitWordsRaw(line)
	if err != nil {
		return []sdCommand{{argv: strings.Fields(strings.TrimLeft(line, "@-:+!|")), env: env, why: err.Error(), envWhy: envWhy, files: files}}
	}
	var out []sdCommand
	for len(words) > 0 {
		end := slices.Index(raw, ";")
		if end < 0 {
			end = len(words)
		}
		argv := slices.Clone(words[:end])
		words, raw = words[min(end+1, len(words)):], raw[min(end+1, len(raw)):]
		if len(argv) == 0 {
			continue
		}
		cmd := sdCommand{env: env, envWhy: envWhy, files: files}
		file := strings.TrimLeft(argv[0], "@-:+!|")
		flags := argv[0][:len(argv[0])-len(file)]
		if file == "" && len(argv) > 1 { // "- /bin/x" is not legal
			cmd.why = "a command without a program"
			out = append(out, cmd)
			continue
		}
		argv[0] = file
		for i := range argv {
			text, ok := s.specifiers(argv[i], u)
			if !ok {
				cmd.why = "it has a specifier (%) whose value this engine does not know"
				break
			}
			argv[i] = text
		}
		if strings.Contains(flags, "@") && len(argv) > 1 {
			// The second word is the name that the program sees.
			cmd.raw = argv[0] + "|" + strings.Join(argv[1:], " ")
			argv = append(argv[:1:1], argv[2:]...)
		} else {
			cmd.raw = argv[0] + "|" + strings.Join(argv, " ")
		}
		if cmd.why == "" && !strings.Contains(flags, ":") {
			variables := slices.ContainsFunc(argv[1:], func(a string) bool { return strings.Contains(a, "$") })
			if variables && envWhy != "" {
				cmd.why = envWhy
			}
			full, err := s.c.expandCommand(argv[1:], env)
			if err != nil {
				cmd.why = confReason(err)
			}
			argv = append(argv[:1:1], full...)
		}
		cmd.argv = argv
		out = append(out, cmd)
	}
	return out
}

// environment returns the variables of a service, the files they come from,
// and why some may be missing.
func (s *systemd) environment(u *sdUnit) (map[string]string, []string, string) {
	env := map[string]string{}
	for k, v := range s.env {
		env[k] = v
	}
	envWhy := s.envWhy
	for _, line := range u.values("Service", "Environment") {
		words, err := unitWords(line)
		if err != nil {
			envWhy = "Environment of " + u.name + ": " + err.Error()
			continue
		}
		for _, word := range words {
			word, ok := s.specifiers(word, u)
			if !ok {
				envWhy = "Environment of " + u.name + " depends on the instance or the machine"
				continue
			}
			if name, value, ok := strings.Cut(word, "="); ok {
				env[name] = value
			}
		}
	}
	var files []string
	for _, line := range u.values("Service", "EnvironmentFile") {
		pattern, ok := s.specifiers(strings.TrimPrefix(line, "-"), u)
		if !ok {
			envWhy = "an environment file of " + u.name + " depends on the instance or the machine"
			continue
		}
		if !strings.HasPrefix(pattern, "/") {
			continue // systemd ignores it
		}
		list := []string{cleanAbs(pattern)}
		if hasGlobMeta(pattern) {
			var err error
			if list, err = s.c.glob(s.ctx, cleanAbs(pattern)); err != nil {
				envWhy = "the environment files of " + u.name + ": " + why(err)
				continue
			}
		}
		for _, file := range list {
			data, err := s.c.readCounted(s.ctx, file, maxLaunchBytes)
			if isNotExist(err) {
				files = append(files, file)
				continue
			}
			if err != nil {
				envWhy = "the environment file " + reasonAt(file, err)
				continue
			}
			files = append(files, file)
			vars, sure := parseEnvironment(string(data), s.version)
			if !sure {
				envWhy = file + " has a comment that ends with a backslash, and the version of systemd decides what that means"
			}
			for name, value := range vars {
				env[name] = value
			}
		}
	}
	for _, line := range u.values("Service", "PassEnvironment") {
		for _, name := range strings.Fields(line) {
			if _, ok := env[name]; !ok && envWhy == "" {
				envWhy = u.name + " gets the variable " + printable(name, 60) + " from the service manager, and its value is not known"
			}
		}
	}
	for _, line := range u.values("Service", "UnsetEnvironment") {
		for _, name := range strings.Fields(line) {
			name, value, one := strings.Cut(name, "=")
			if !one || env[name] == value {
				delete(env, name)
			}
		}
	}
	s.c.hideVars(env)
	return env, files, envWhy
}

// envRules are what differs between the versions of systemd when they read an
// environment file.
type envRules struct {
	// continued: a backslash at the end of a comment makes the next line a part
	// of it. Until 253.
	continued bool
	// everyEscape: between quotes of both kinds a backslash is dropped and the
	// next character stays, and with a line end both are dropped. 239 does so
	// and 252 does not. Newer ones follow the shell: a backslash between single
	// quotes is a plain character, and between double ones it stays except in
	// front of a character that needs it.
	everyEscape bool
}

// hasRead reports whether the running systemd has read a change from a
// directory of this name for any unit.
func (s *systemd) hasRead(sub string) bool {
	for _, u := range s.loaded {
		for _, file := range strings.Fields(u.dropins) {
			if path.Base(path.Dir(file)) == sub {
				return true
			}
		}
	}
	return false
}

// parseEnvironment reads an environment file the way systemd does. sure is
// false when the result depends on the version of systemd, 0 for one that is
// not known.
func parseEnvironment(text string, version int) (vars map[string]string, sure bool) {
	for _, rules := range []envRules{{true, true}, {true, false}, {false, false}} {
		if version != 0 && (rules.everyEscape && version >= 252 || !rules.everyEscape && version <= 239 || rules.continued != (version < systemdNoComment)) {
			continue
		}
		more := readEnvironment(text, rules)
		if vars != nil && !maps.Equal(vars, more) {
			return more, false
		}
		vars = more
	}
	return vars, true
}

// readEnvironment is the state machine of load_env_file.
func readEnvironment(text string, rules envRules) (vars map[string]string) {
	vars = map[string]string{}
	const blank = " \t"
	var key, value []byte
	push := func(trim bool) {
		k := strings.TrimRight(string(key), blank)
		v := string(value)
		if trim {
			v = strings.TrimRight(v, blank)
		}
		if isEnvName(k) {
			vars[k] = v
		}
		key, value = key[:0], value[:0]
	}
	// quotedEnd is the length of the value up to the last quote or escape,
	// behind which white space is dropped.
	const (
		preKey = iota
		inKey
		preValue
		inValue
		valueEscape
		single
		double
		doubleEscape
		singleEscape
		comment
		commentEscape
	)
	state, keep := preKey, 0
	text = strings.ReplaceAll(text, "\r", "\n")
	for i := 0; i < len(text); i++ {
		ch := text[i]
		newline := ch == '\n'
		white := strings.IndexByte(blank, ch) >= 0
		switch state {
		case preKey:
			switch {
			case ch == '#' || ch == ';':
				state = comment
			case !white && !newline:
				state = inKey
				key = append(key, ch)
			}
		case inKey:
			switch {
			case newline:
				state, key = preKey, key[:0]
			case ch == '=':
				state, value, keep = preValue, value[:0], 0
			default:
				key = append(key, ch)
			}
		case preValue:
			switch {
			case newline:
				state = preKey
				push(false)
			case ch == '\'':
				state = single
			case ch == '"':
				state = double
			case ch == '\\':
				state = valueEscape
			case !white:
				state = inValue
				value = append(value, ch)
			}
		case inValue:
			switch {
			case newline:
				state = preKey
				head := string(value[:keep])
				tail := strings.TrimRight(string(value[keep:]), blank)
				value = append(value[:0], head+tail...)
				push(false)
			case ch == '\\':
				state = valueEscape
			default:
				value = append(value, ch)
			}
		case valueEscape:
			state = inValue
			if !newline {
				value = append(value, ch)
				keep = len(value)
			}
		case single:
			switch {
			case ch == '\'':
				state, keep = preValue, len(value)
			case ch == '\\' && rules.everyEscape:
				state = singleEscape
			default:
				value = append(value, ch)
			}
		case singleEscape:
			state = single
			if !newline {
				value = append(value, ch)
			}
		case double:
			switch ch {
			case '"':
				state, keep = preValue, len(value)
			case '\\':
				state = doubleEscape
			default:
				value = append(value, ch)
			}
		case doubleEscape:
			state = double
			switch {
			case strings.IndexByte("\"\\`$", ch) >= 0 || rules.everyEscape && !newline:
				value = append(value, ch)
			case !newline:
				value = append(value, '\\', ch)
			}
		case comment:
			if ch == '\\' {
				state = commentEscape
			} else if newline {
				state = preKey
			}
		case commentEscape:
			state = comment
			if newline && !rules.continued {
				state = preKey
			}
		}
	}
	switch state {
	case preValue, inValue, valueEscape, single, singleEscape, double, doubleEscape:
		push(state == inValue)
	}
	return vars
}

// ownFiles returns why a service may see other files than everybody else, ""
// when it does not.
func (u *sdUnit) ownFiles() string {
	for _, key := range []string{"RootDirectory", "RootImage", "RootEphemeral", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem",
		"MountImages", "ExtensionImages", "ExtensionDirectories", "ConfigurationDirectorySymlink"} {
		if v := u.last("Service", key); v != "" && v != "no" {
			return u.name + " gives the program a file system of its own (" + key + ")"
		}
	}
	return ""
}

// compare returns why the running systemd has other settings for a unit than
// the files say, "" when they agree. Files that were changed without
// "systemctl daemon-reload" do not count yet.
func (s *systemd) compare(u *sdUnit, commands []sdCommand) string {
	mem := s.loaded[u.name]
	if mem == nil || mem.fragment == "" && len(mem.commands) == 0 {
		return ""
	}
	same := func(a, b string) bool { return a == b || s.c.sameFile(s.ctx, a, b) }
	if mem.fragment != "" && !same(mem.fragment, u.fragment) {
		return "the running systemd has read " + mem.fragment + " for " + u.name
	}
	drop := strings.Fields(mem.dropins)
	if len(drop) != len(u.dropins) || !slices.EqualFunc(drop, u.dropins, same) {
		return "the running systemd has read other changes for " + u.name + " than the files show"
	}
	var here []string
	for _, c := range commands {
		if c.raw != "" {
			here = append(here, c.raw)
		}
	}
	there := slices.Clone(mem.commands)
	for i, c := range here {
		// systemd shows the path that it has found for a plain name.
		if name, argv, _ := strings.Cut(c, "|"); !strings.HasPrefix(name, "/") {
			for _, m := range there {
				if file, text, _ := strings.Cut(m, "|"); text == argv && path.Base(file) == name {
					here[i] = m
				}
			}
		}
	}
	sort.Strings(here)
	sort.Strings(there)
	if !slices.Equal(here, there) {
		return "the running systemd has another command for " + u.name + " than its files"
	}
	return ""
}
