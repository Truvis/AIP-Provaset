package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"provaset/internal/model"
)

// systemd directories, in the order systemd itself searches them.
var (
	systemdEtcDir   = "/etc/systemd/system"
	systemdUnitDirs = []string{"/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	// systemdRunning exists exactly when systemd is the running service
	// manager (sd_booted(3)).
	systemdRunning = "/run/systemd/system"
)

// OpenRC locations, for targets without systemd (Alpine).
const (
	openrcRunlevels = "/etc/runlevels"
	openrcInitDir   = "/etc/init.d"
	openrcRunning   = "/run/openrc/softlevel"
)

// unitFiles remembers directory listings, link targets and resolved paths for
// the length of one collection. Every unit is looked up in the same
// directories, and on a remote target each listing costs two commands. "Does
// not exist" is an answer and is kept too. Any other failure is not: the read
// is tried again for the next unit.
type unitFiles struct {
	dirs    map[string]answer[[]DirEntry]
	links   map[string]answer[string]
	real    map[string]answer[string]
	systemd bool // a systemd unit directory was found
}

type answer[T any] struct {
	value T
	err   error // nil, or an error that isNotExist accepts
}

// remembered returns the answer kept for key, or reads it.
func remembered[T any](kept *map[string]answer[T], key string, read func() (T, error)) (T, error) {
	if a, ok := (*kept)[key]; ok {
		return a.value, a.err
	}
	v, err := read()
	if err == nil || isNotExist(err) {
		if *kept == nil {
			*kept = map[string]answer[T]{}
		}
		(*kept)[key] = answer[T]{v, err}
	}
	return v, err
}

func (c *collector) unitDir(ctx context.Context, dir string) ([]DirEntry, error) {
	return remembered(&c.units.dirs, dir, func() ([]DirEntry, error) { return c.t.ReadDir(ctx, dir) })
}

func (c *collector) unitLink(ctx context.Context, p string) (string, error) {
	return remembered(&c.units.links, p, func() (string, error) { return c.t.ReadLink(ctx, p) })
}

func (c *collector) unitRealDir(ctx context.Context, dir string) (string, error) {
	return remembered(&c.units.real, dir, func() (string, error) { return resolveVia(ctx, c.t, dir) })
}

// hasSystemdDirs reports whether the target has a systemd unit directory.
func (c *collector) hasSystemdDirs(ctx context.Context) (bool, error) {
	if c.units.systemd {
		return true, nil
	}
	have, err := c.anyExists(ctx, systemdUnitDirs...)
	c.units.systemd = have
	return have, err
}

// collectUnit fills facts.Unit[name]. enabled and active are decided
// separately, and each one that cannot be decided is listed as unknown.
//
//	enabled  live: "systemctl is-enabled", else the unit-file symlinks.
//	         offline: the unit-file symlinks.
//	active   live: "systemctl is-active" when systemd is running.
//	         offline: unknown.
//
// A unit that does not exist is known: enabled false and, on a running
// systemd, active false.
//
// On a target without systemd that has OpenRC, a request for
// "<name>.service" is answered from the OpenRC service <name>: enabled from
// /etc/runlevels, active from "rc-service <name> status".
func (c *collector) collectUnit(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactUnit); err != nil {
		return err
	}
	name := r.Name
	var fact model.UnitFact

	hasSystemd, err := c.hasSystemdDirs(ctx)
	hasOpenRC := false
	if !hasSystemd && err == nil {
		hasOpenRC, err = c.anyExists(ctx, openrcRunlevels)
	}

	switch {
	case err != nil:
		c.unknown(model.UnknownUnitEnabled(name), "service manager directories: "+why(err))
		c.unknown(model.UnknownUnitActive(name), "service manager directories: "+why(err))
	case hasSystemd:
		fact.Enabled = c.systemdEnabled(ctx, name)
		fact.Active = c.systemdActive(ctx, name)
	case hasOpenRC:
		fact.Enabled, fact.Active = c.openrcState(ctx, name)
	default:
		// No service manager at all, as in many containers. The software
		// may still be started directly, so "not enabled" would be a
		// guess.
		reason := "no systemd or OpenRC service manager found on the target"
		c.unknown(model.UnknownUnitEnabled(name), reason)
		if c.live {
			c.unknown(model.UnknownUnitActive(name), reason)
		} else {
			c.unknown(model.UnknownUnitActive(name), reasonOfflineRuntime)
		}
	}

	if c.facts.Unit == nil {
		c.facts.Unit = map[string]model.UnitFact{}
	}
	c.facts.Unit[name] = fact
	return nil
}

// anyExists reports whether one of the paths is there. The error is set
// when none was found and at least one could not be examined.
func (c *collector) anyExists(ctx context.Context, paths ...string) (bool, error) {
	var firstErr error
	for _, p := range paths {
		have, _, err := c.exists(ctx, p)
		if have {
			return true, nil
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return false, firstErr
}

// States "systemctl is-enabled" prints, mapped to the enabled fact. States
// that are not listed leave the fact unknown: static, indirect, generated
// and transient units have no enablement of their own and may still be
// started by another unit, and "bad" means the unit file is invalid.
var systemctlEnabledStates = map[string]bool{
	"enabled":         true,
	"enabled-runtime": true,
	"alias":           true,
	"disabled":        false,
	"masked":          false,
	"masked-runtime":  false,
	"linked":          false,
	"linked-runtime":  false,
	"not-found":       false,
}

// systemdEnabled decides the enabled fact. It returns nil after recording
// the unknown.
func (c *collector) systemdEnabled(ctx context.Context, name string) *bool {
	if model.ValidateName(name) != nil {
		c.unknown(model.UnknownUnitEnabled(name), "invalid unit name")
		return nil
	}
	if c.live {
		res, err := c.run(ctx, "systemctl", "is-enabled", "--", name)
		if err == nil {
			state := firstWord(res.Stdout)
			if v, ok := systemctlEnabledStates[state]; ok {
				return model.Bool(v)
			}
			if state != "" && isSystemctlState(state) {
				c.unknown(model.UnknownUnitEnabled(name), "systemctl is-enabled reports "+state+": the unit has no enablement of its own")
				return nil
			}
		}
		// systemctl is missing, failed, or printed nothing usable: read
		// the unit files instead.
	}
	v, reason := c.enabledFromFiles(ctx, name)
	if reason != "" {
		c.unknown(model.UnknownUnitEnabled(name), reason)
		return nil
	}
	return model.Bool(v)
}

func isSystemctlState(s string) bool {
	switch s {
	case "static", "indirect", "generated", "transient", "bad":
		return true
	}
	return false
}

// firstWord returns the first whitespace-separated word of command output.
func firstWord(b []byte) string {
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// enabledFromFiles decides "enabled" the way "systemctl is-enabled" does,
// from files alone:
//
//  1. /etc/systemd/system/<unit> is a link to /dev/null: masked, false.
//  2. A link named <unit> exists in a *.wants or *.requires directory under
//     /etc/systemd/system: true.
//  3. A link in /etc/systemd/system points at the unit file under another
//     name, or the unit name is itself a link to another unit's file (an
//     Alias= link, as "sshd.service" is for "ssh.service" on Debian): true.
//  4. No unit file in any unit directory: the unit does not exist, false,
//     unless a SysV init script of that name exists, which systemd would
//     turn into a generated unit: unknown.
//  5. No [Install] section: a static unit, unknown.
//  6. A link named <unit> exists in a *.wants or *.requires directory of a
//     vendor unit directory: the unit is started through a dependency the
//     distribution ships, whatever its own enablement, unknown.
//  7. Otherwise the unit can be enabled and is not: false.
//
// A non-empty reason means unknown.
func (c *collector) enabledFromFiles(ctx context.Context, name string) (enabled bool, reason string) {
	if model.ValidateName(name) != nil {
		return false, "invalid unit name"
	}
	// 1. masked
	if target, err := c.t.ReadLink(ctx, systemdEtcDir+"/"+name); err == nil && target == "/dev/null" {
		return false, ""
	}
	// 2 and 3. links under /etc/systemd/system
	entries, err := c.unitDir(ctx, systemdEtcDir)
	if err != nil && !isNotExist(err) {
		return false, reasonAt(systemdEtcDir, err)
	}
	for _, e := range entries {
		switch {
		case e.IsDir && (strings.HasSuffix(e.Name, ".wants") || strings.HasSuffix(e.Name, ".requires")):
			sub, err := c.unitDir(ctx, systemdEtcDir+"/"+e.Name)
			if err != nil {
				if isNotExist(err) {
					continue
				}
				return false, reasonAt(systemdEtcDir+"/"+e.Name, err)
			}
			for _, s := range sub {
				if s.Name == name {
					return true, ""
				}
			}
		case e.IsSymlink:
			target, err := c.unitLink(ctx, systemdEtcDir+"/"+e.Name)
			if err != nil || target == "/dev/null" {
				continue
			}
			// Another name linked to this unit's file, or this name
			// linked to another unit's file: an alias of an enabled unit.
			if (e.Name == name) != (path.Base(target) == name) {
				return true, ""
			}
		}
	}
	// 4 to 6. the unit file itself
	fileName := name
	if i := strings.IndexByte(name, '@'); i > 0 {
		// An instance "getty@tty1.service" is defined by the template
		// "getty@.service".
		if dot := strings.LastIndexByte(name, '.'); dot > i {
			fileName = name[:i+1] + name[dot:]
		}
	}
	for _, dir := range systemdUnitDirs {
		for _, candidate := range uniqueStrings(name, fileName) {
			data, err := c.readFile(ctx, dir+"/"+candidate, DefaultMaxFileBytes)
			if err != nil {
				if isNotExist(err) || errors.Is(err, errNotRegular) {
					continue
				}
				return false, reasonAt(dir+"/"+candidate, err)
			}
			if !unitHasInstallSection(data) {
				return false, "static unit: it has no [Install] section and may be started by another unit"
			}
			wantedIn, err := c.vendorWants(ctx, name)
			if err != nil {
				return false, why(err)
			}
			if wantedIn != "" {
				return false, "not enabled by the administrator, but linked from " + wantedIn + ", so it starts as a dependency"
			}
			return false, ""
		}
	}
	if strings.HasSuffix(name, ".service") {
		script := openrcInitDir + "/" + strings.TrimSuffix(name, ".service")
		if have, _, err := c.exists(ctx, script); have || err != nil {
			return false, "no unit file, but an init script of that name exists and systemd would generate a unit from it"
		}
	}
	return false, ""
}

// vendorWants looks for a link named name in the *.wants and *.requires
// directories that packages ship under the vendor unit directories. It
// returns the directory that has one, or "".
func (c *collector) vendorWants(ctx context.Context, name string) (string, error) {
	seen := map[string]bool{}
	for _, dir := range systemdUnitDirs[1:] {
		// /lib is a link to /usr/lib on merged systems: list it once.
		real, err := c.unitRealDir(ctx, dir)
		if err != nil {
			if isNotExist(err) {
				continue
			}
			return "", err
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		entries, err := c.unitDir(ctx, dir)
		if err != nil {
			if isNotExist(err) {
				continue
			}
			return "", fmt.Errorf("%s: %w", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir || !(strings.HasSuffix(e.Name, ".wants") || strings.HasSuffix(e.Name, ".requires")) {
				continue
			}
			sub, err := c.unitDir(ctx, dir+"/"+e.Name)
			if err != nil {
				if isNotExist(err) {
					continue
				}
				return "", fmt.Errorf("%s/%s: %w", dir, e.Name, err)
			}
			for _, s := range sub {
				if s.Name == name {
					return dir + "/" + e.Name, nil
				}
			}
		}
	}
	return "", nil
}

func uniqueStrings(list ...string) []string {
	var out []string
	seen := make(map[string]bool, len(list))
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// unitHasInstallSection reports whether a unit file has an [Install]
// section with at least one setting.
func unitHasInstallSection(data []byte) bool {
	inInstall := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			inInstall = line == "[Install]"
			continue
		}
		if inInstall && strings.Contains(line, "=") {
			return true
		}
	}
	return false
}

// States "systemctl is-active" prints. A unit on its way up or down still
// has processes, so it counts as active.
var systemctlActiveStates = map[string]bool{
	"active":       true,
	"reloading":    true,
	"refreshing":   true,
	"activating":   true,
	"deactivating": true,
	"inactive":     false,
	"failed":       false,
	"maintenance":  false,
}

// systemdActive decides the active fact. It returns nil after recording the
// unknown.
func (c *collector) systemdActive(ctx context.Context, name string) *bool {
	unknownPath := model.UnknownUnitActive(name)
	if model.ValidateName(name) != nil {
		c.unknown(unknownPath, "invalid unit name")
		return nil
	}
	if !c.live {
		c.unknown(unknownPath, reasonOfflineRuntime)
		return nil
	}
	running, _, err := c.exists(ctx, systemdRunning)
	if err != nil {
		c.unknown(unknownPath, why(err))
		return nil
	}
	if !running {
		// Without systemd as the service manager no unit is active, yet
		// the software may run all the same (a container entry point).
		c.unknown(unknownPath, "systemd is not running on the target, so unit state says nothing about the process")
		return nil
	}
	res, err := c.run(ctx, "systemctl", "is-active", "--", name)
	if err != nil {
		c.unknown(unknownPath, "systemctl is-active: "+why(err))
		return nil
	}
	state := firstWord(res.Stdout)
	if v, ok := systemctlActiveStates[state]; ok {
		return model.Bool(v)
	}
	if state == "unknown" && res.ExitCode != 0 {
		// Older systemd prints "unknown" for a unit that is not loaded.
		return model.Bool(false)
	}
	c.unknown(unknownPath, "systemctl is-active gave no usable answer: "+firstLine(res.Stderr))
	return nil
}

// openrcState answers a unit request on an OpenRC system.
func (c *collector) openrcState(ctx context.Context, name string) (enabled, active *bool) {
	enabledPath, activePath := model.UnknownUnitEnabled(name), model.UnknownUnitActive(name)
	if !strings.HasSuffix(name, ".service") {
		// A socket, timer or target has no OpenRC counterpart: the unit
		// does not exist.
		if !c.live {
			c.unknown(activePath, reasonOfflineRuntime)
			return model.Bool(false), nil
		}
		return model.Bool(false), model.Bool(false)
	}
	service := strings.TrimSuffix(name, ".service")
	if model.ValidateName(name) != nil || model.ValidateName(service) != nil {
		c.unknown(enabledPath, "invalid service name")
		c.unknown(activePath, "invalid service name")
		return nil, nil
	}

	// enabled: the service is linked into a runlevel.
	levels, err := c.t.ReadDir(ctx, openrcRunlevels)
	if err != nil {
		c.unknown(enabledPath, reasonAt(openrcRunlevels, err))
	} else {
		found, failed := false, ""
		for _, level := range levels {
			if !level.IsDir {
				continue
			}
			have, _, err := c.exists(ctx, openrcRunlevels+"/"+level.Name+"/"+service)
			if err != nil {
				failed = why(err)
			}
			if have {
				found = true
				break
			}
		}
		switch {
		case found:
			enabled = model.Bool(true)
		case failed != "":
			c.unknown(enabledPath, failed)
		default:
			enabled = model.Bool(false)
		}
	}

	// active
	if !c.live {
		c.unknown(activePath, reasonOfflineRuntime)
		return enabled, nil
	}
	booted, _, err := c.exists(ctx, openrcRunning)
	if err != nil || !booted {
		c.unknown(activePath, "OpenRC is not running on the target, so service state says nothing about the process")
		return enabled, nil
	}
	// The service name is validated and cannot start with "-".
	res, err := c.run(ctx, "rc-service", service, "status")
	switch {
	case err != nil:
		c.unknown(activePath, "rc-service status: "+why(err))
	case res.ExitCode == 0:
		active = model.Bool(true)
	case res.ExitCode == 3:
		active = model.Bool(false)
	case strings.Contains(string(res.Stderr)+string(res.Stdout), "does not exist"):
		active = model.Bool(false)
	default:
		c.unknown(activePath, "rc-service status exited with an unexpected code")
	}
	return enabled, active
}
