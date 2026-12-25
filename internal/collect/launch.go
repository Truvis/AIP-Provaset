package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"provaset/internal/model"
)

// A setting in a configuration file is not the last word when the program
// is started with an option or an environment variable that replaces it.
// This file finds how a program is started: from its systemd unit with all
// drop-ins, from an init script, and on a live target from the processes that
// run. The parsers of this package then look for the settings they were
// asked for.

// program names the ways one program is started.
type program struct {
	names []string // base names of the executable
	units []string // systemd units and, without ".service", init scripts
	env   string   // prefix of the environment variables that set something, "" for none
	vars  []string // more environment variables that set something, by name
	// known are its names in the catalogue of the fact instances, which finds
	// its processes under any name.
	known []string
}

// sets reports whether an environment variable is one of the program.
func (p program) sets(name string) bool {
	return p.env != "" && strings.HasPrefix(name, p.env) || slices.Contains(p.vars, name)
}

func (p program) readsEnv() bool { return p.env != "" || len(p.vars) > 0 }

// launch is one way a program is started.
type launch struct {
	from string // "redis-server.service", "process 12", for reasons
	// argv is the command line, the program first. Empty when only text is
	// known.
	argv []string
	// env holds the variables of the program.
	env map[string]string
	// envErr says why the environment is not known.
	envErr string
	// text is an init script, or a command line that starts something else
	// first (a shell). It can only be searched.
	text string
	// pids are the running processes with this command line and environment.
	// Empty for a unit and a script.
	pids []string
}

// running reports whether the launch is a process and no unit or script.
func (l launch) running() bool { return len(l.pids) > 0 }

// anchored reports whether one of the launches comes from somebody who may
// decide how a service runs: a unit, a script, or a process of the account that
// process 1 has. That account is root on a machine. In a container it is the
// one the image was made to run as.
//
// Every account can start a process with the name of a server, a command line
// of its choice and a configuration file in its home directory. Such a process
// may be a real server, so it counts, but never alone: it can make an answer
// unknown and cannot put its own file in the place of the one of the service.
func (c *collector) anchored(ctx context.Context, list []launch) bool {
	for _, l := range list {
		if !l.running() {
			return true
		}
		for _, pid := range l.pids {
			if owner := c.owner(ctx, pid); owner != "" && owner == c.owner(ctx, "1") {
				return true
			}
		}
	}
	return false
}

// statusUIDRE finds the real, effective, saved and file system user of a
// process.
var statusUIDRE = regexp.MustCompile(`(?m)^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s*$`)

// owner returns the user a process runs as, "" when that is not known or not
// one user.
func (c *collector) owner(ctx context.Context, pid string) string {
	data, err := c.t.ReadFile(ctx, "/proc/"+pid+"/status", 64<<10)
	if err != nil {
		return ""
	}
	m := statusUIDRE.FindSubmatch(data)
	if m == nil || string(m[1]) != string(m[2]) {
		return ""
	}
	return string(m[1])
}

// starts returns the launches and, when none of them is anchored, the way the
// program starts by default as well: a command line with nothing but its name.
func (c *collector) starts(ctx context.Context, p program) ([]launch, error) {
	list, err := c.launches(ctx, p)
	if err != nil || len(list) == 0 || c.anchored(ctx, list) {
		return list, err
	}
	return append(list, launch{from: "the default start", argv: []string{p.names[0]}, env: map[string]string{}}), nil
}

// maxLaunchBytes caps the text of unit files, scripts and environments.
const maxLaunchBytes = 1 << 20

// launches returns every known way the program is started on the target. No
// result means that nothing starts it, as far as the target shows. An error
// means that something that starts it could not be read.
func (c *collector) launches(ctx context.Context, p program) ([]launch, error) {
	var out []launch
	for _, unit := range p.units {
		l, err := c.unitLaunches(ctx, unit, p)
		if err != nil {
			return nil, err
		}
		if l == nil {
			if l, err = c.scriptLaunch(ctx, unit); err != nil {
				return nil, err
			}
		}
		out = append(out, l...)
	}
	if !c.live {
		return out, nil
	}
	running, err := c.processLaunches(ctx, p, len(out) > 0)
	if err != nil {
		return nil, err
	}
	return append(out, running...), nil
}

// processLaunches returns the running processes of the program. Without a
// process list nothing is added: the files say how the program is started.
// hasUnit is true when a unit or a script was found, which then also tells
// the environment.
func (c *collector) processLaunches(ctx context.Context, p program, hasUnit bool) ([]launch, error) {
	snap := c.processSnapshot(ctx)
	if snap == nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	var out []launch
	seen := map[string]int{} // index in out
	list := p.names
	known, whyKnown, isKnown := []string(nil), "", false
	if len(p.known) > 0 {
		known, whyKnown, isKnown = c.programPids(ctx, p.known)
	}
	if isKnown {
		if whyKnown != "" {
			return nil, fmt.Errorf("%s: %w", whyKnown, errConfSyntax)
		}
		if len(known) > maxLaunches {
			return nil, fmt.Errorf("the processes of %s: there are more than %d that no other one started", p.names[0], maxLaunches)
		}
		list = p.names[:1]
	}
	for _, name := range list {
		pids := known
		if !isKnown {
			comm := name
			if len(comm) > commLen {
				comm = comm[:commLen]
			}
			var err error
			if pids, err = c.masters(ctx, snap.pids[comm]); err != nil {
				return nil, fmt.Errorf("the processes of %s: %w", name, err)
			}
		}
		for _, pid := range pids {
			if c.inOtherContainer(ctx, pid) {
				continue
			}
			data, err := c.t.ReadFile(ctx, "/proc/"+pid+"/cmdline", maxCmdlineBytes)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if isNotExist(err) {
					continue // it ended
				}
				return nil, fmt.Errorf("the command line of a running %s: %w", name, err)
			}
			l := launch{from: "a running " + name, argv: splitNUL(data), pids: []string{pid}}
			if p.readsEnv() {
				env, err := c.t.ReadFile(ctx, "/proc/"+pid+"/environ", maxLaunchBytes)
				switch {
				case err == nil:
					l.env = map[string]string{}
					for _, v := range splitNUL(env) {
						if key, value, ok := strings.Cut(v, "="); ok && p.sets(key) {
							l.env[key] = value
						}
					}
				case ctx.Err() != nil:
					return nil, ctx.Err()
				case isNotExist(err):
					continue
				case !hasUnit:
					l.envErr = "the environment of the running " + name + " cannot be read: " + cause(err)
				}
			}
			id := fmt.Sprint(l.argv, l.env, l.envErr)
			if at, ok := seen[id]; ok {
				out[at].pids = append(out[at].pids, pid)
				continue
			}
			seen[id] = len(out)
			out = append(out, l)
		}
	}
	return out, nil
}

// maxLaunches bounds the processes of one program that are looked at.
const maxLaunches = 32

// psParentsArgv prints the parent of every process.
var psParentsArgv = []string{"ps", "-e", "-o", "pid=,ppid="}

// masters leaves out the processes that another process of the list started. A
// server with a process per connection has hundreds of them, all with the
// command line and environment of the first.
func (c *collector) masters(ctx context.Context, pids []string) ([]string, error) {
	if len(pids) > 1 {
		res, err := c.run(ctx, psParentsArgv...)
		if err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && res.ExitCode == 0 {
			parent := map[string]string{}
			for _, line := range strings.Split(string(res.Stdout), "\n") {
				if f := strings.Fields(line); len(f) == 2 {
					parent[f[0]] = f[1]
				}
			}
			mine := wordSet(pids...)
			var first []string
			for _, pid := range pids {
				if !mine[parent[pid]] {
					first = append(first, pid)
				}
			}
			pids = first
		}
	}
	if len(pids) > maxLaunches {
		return nil, fmt.Errorf("there are more than %d that no other one started", maxLaunches)
	}
	return pids, nil
}

// containerRE finds the container a process belongs to in its cgroup file.
var containerRE = regexp.MustCompile(`(?:docker|containerd|crio|libpod|kubepods|lxc)[^\n]*?([0-9a-f]{32,64})`)

// inOtherContainer reports whether a process runs in a container that is not
// the target. The process list of a host shows them too, and the files they
// name are inside the container.
func (c *collector) inOtherContainer(ctx context.Context, pid string) bool {
	id := func(pid string) string {
		data, err := c.t.ReadFile(ctx, "/proc/"+pid+"/cgroup", 64<<10)
		if m := containerRE.FindSubmatch(data); err == nil && m != nil {
			return string(m[1])
		}
		return ""
	}
	other := id(pid)
	return other != "" && other != id("self")
}

// splitNUL splits the content of /proc/<pid>/cmdline or environ.
func splitNUL(data []byte) []string {
	text := strings.TrimRight(string(data), "\x00")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\x00")
}

// processSnapshot returns the process list, read once per collection, or nil.
func (c *collector) processSnapshot(ctx context.Context) *procSnapshot {
	if !c.procsDone {
		c.procsDone = true
		snap, err := c.processes(ctx)
		if err != nil {
			c.procsErr = why(err)
		} else {
			c.procs = snap
		}
	}
	return c.procs
}

// scriptLaunch reads an init script with the files it takes its options from.
// A shell script can do anything, so only its text is returned.
func (c *collector) scriptLaunch(ctx context.Context, unit string) ([]launch, error) {
	name := strings.TrimSuffix(unit, ".service")
	if entries, err := c.readDir(ctx, openrcInitDir); isNotExist(err) || err == nil && !hasEntry(entries, name) {
		return nil, nil
	}
	var text strings.Builder
	for _, dir := range []string{openrcInitDir, "/etc/conf.d", "/etc/default", "/etc/sysconfig"} {
		data, err := c.readCounted(ctx, dir+"/"+name, maxLaunchBytes)
		if err != nil {
			if isNotExist(err) || errors.Is(err, errNotRegular) {
				if dir == openrcInitDir {
					return nil, nil
				}
				continue
			}
			return nil, fmt.Errorf("%s/%s: %w", dir, name, err)
		}
		text.WriteString(withoutComments(string(data)) + "\n")
	}
	return []launch{{from: openrcInitDir + "/" + name, text: text.String()}}, nil
}

// withoutComments drops the lines of a shell script that are comments.
func withoutComments(text string) string {
	lines := strings.Split(text, "\n")
	out := lines[:0]
	for _, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// unitDirs are the directories systemd reads units from, the first one wins.
// The one under /run belongs to the running system.
func (c *collector) unitSearchPath() []string {
	if c.live {
		return append([]string{systemdEtcDir, "/run/systemd/system"}, systemdUnitDirs[1:]...)
	}
	return systemdUnitDirs
}

// unitService is what the [Service] sections of a unit and its drop-ins say.
type unitService struct {
	execStart []string
	env       []string // assignments, in order
	envFiles  []string
}

// unitLaunches returns the commands a systemd service starts, nil when there
// is no such unit. A masked unit is there and starts nothing.
func (c *collector) unitLaunches(ctx context.Context, unit string, p program) ([]launch, error) {
	if model.ValidateName(unit) != nil {
		return nil, nil
	}
	dirs := c.unitSearchPath()
	var service unitService
	found := false
	for _, dir := range dirs {
		// One listing per directory serves all units.
		if entries, err := c.readDir(ctx, dir); isNotExist(err) || err == nil && !hasEntry(entries, unit) {
			continue
		}
		if target, err := c.t.ReadLink(ctx, dir+"/"+unit); err == nil && target == "/dev/null" {
			return []launch{}, nil // masked
		}
		data, err := c.readCounted(ctx, dir+"/"+unit, maxLaunchBytes)
		if err != nil {
			if isNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("%s/%s: %w", dir, unit, err)
		}
		service.parse(string(data))
		found = true
		break
	}
	if !found {
		return nil, nil
	}
	dropins := map[string]string{} // file name -> path, the first directory wins
	add := func(dir, sub string) error {
		if all, err := c.readDir(ctx, dir); isNotExist(err) || err == nil && !hasEntry(all, sub) {
			return nil
		}
		entries, err := c.readDir(ctx, dir+"/"+sub)
		if err != nil {
			if isNotExist(err) {
				return nil
			}
			return fmt.Errorf("%s/%s: %w", dir, sub, err)
		}
		for _, e := range entries {
			if _, hidden := dropins[e.Name]; !hidden && strings.HasSuffix(e.Name, ".conf") {
				dropins[e.Name] = dir + "/" + sub + "/" + e.Name
			}
		}
		return nil
	}
	for _, dir := range dirs {
		for _, sub := range dropinDirs(unit) {
			if err := add(dir, sub); err != nil {
				return nil, err
			}
		}
	}
	for _, dir := range dirs {
		if err := add(dir, "service.d"); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(dropins))
	for name := range dropins {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := c.readCounted(ctx, dropins[name], maxLaunchBytes)
		if err != nil {
			if isNotExist(err) || errors.Is(err, errNotRegular) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", dropins[name], err)
		}
		service.parse(string(data))
	}

	env := map[string]string{}
	for _, line := range service.env {
		for _, word := range systemdWords(line) {
			if key, value, ok := strings.Cut(word, "="); ok {
				env[key] = value
			}
		}
	}
	for _, file := range service.envFiles {
		file = strings.TrimPrefix(file, "-")
		if strings.ContainsAny(file, "%*?[") {
			return nil, fmt.Errorf("%s takes its environment from %s, which this engine does not expand", unit, printable(file, 80))
		}
		data, err := c.readCounted(ctx, file, maxLaunchBytes)
		if err != nil {
			if isNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("the environment file of %s, %s: %w", unit, printable(file, 80), err)
		}
		for key, value := range parseEnvironmentFile(string(data)) {
			env[key] = value
		}
	}
	mine := map[string]string{}
	for key, value := range env {
		if p.sets(key) {
			mine[key] = value
		}
	}
	var out []launch
	for _, command := range service.execStart {
		argv, err := c.expandCommand(systemdWords(strings.TrimLeft(command, "@-:+!| ")), env)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", unit, err)
		}
		if len(argv) == 0 {
			continue
		}
		l := launch{from: unit, env: mine}
		if isProgram(argv[0], p.names) {
			l.argv = argv
		} else {
			l.text = strings.Join(argv, " ")
		}
		out = append(out, l)
	}
	return out, nil
}

// dropinDirs returns the directories with changes to one unit, the most
// specific first. A name with dashes has more than one: for a-b.service there
// is "a-.service.d" too (systemd.unit(5)).
func dropinDirs(unit string) []string {
	out := []string{unit + ".d"}
	name, suffix := strings.TrimSuffix(unit, ".service"), ".service"
	for i := len(name) - 2; i > 0; i-- {
		if name[i] == '-' {
			out = append(out, name[:i+1]+suffix+".d")
		}
	}
	return out
}

// instances returns the names of the units made from a template, such as
// "redis-server@b.service" for "redis-server@", that the target has or starts.
func (c *collector) instances(ctx context.Context, template string) ([]string, error) {
	found := map[string]bool{}
	look := func(dir string) ([]DirEntry, error) {
		entries, err := c.readDir(ctx, dir)
		if err != nil {
			if isNotExist(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		for _, e := range entries {
			if rest, ok := strings.CutPrefix(e.Name, template); ok && strings.HasSuffix(rest, ".service") && rest != ".service" {
				found[e.Name] = true
			}
		}
		return entries, nil
	}
	for _, dir := range c.unitSearchPath() {
		entries, err := look(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name, ".wants") || strings.HasSuffix(e.Name, ".requires") {
				if _, err := look(dir + "/" + e.Name); err != nil {
					return nil, err
				}
			}
		}
	}
	return sortedKeys(found), nil
}

func hasEntry(entries []DirEntry, name string) bool {
	for _, e := range entries {
		if e.Name == name {
			return true
		}
	}
	return false
}

func isProgram(file string, names []string) bool {
	base := path.Base(file)
	for _, name := range names {
		if base == name {
			return true
		}
	}
	return false
}

// parse adds the settings of the [Service] section of one file. An empty
// assignment resets a list.
func (u *unitService) parse(text string) {
	section := ""
	for _, line := range systemdLines(text) {
		if line[0] == '[' {
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section != "[Service]" {
			continue
		}
		var list *[]string
		switch strings.TrimSpace(key) {
		case "ExecStart":
			list = &u.execStart
		case "Environment":
			list = &u.env
		case "EnvironmentFile":
			list = &u.envFiles
		default:
			continue
		}
		if value = strings.TrimSpace(value); value == "" {
			*list = nil
		} else {
			*list = append(*list, value)
		}
	}
}

// systemdLines returns the lines of a unit file without comments and empty
// lines. A backslash at the end continues a line. A comment inside a
// continued line does not end it.
func systemdLines(text string) []string {
	var out []string
	var current []byte
	continued := false
	flush := func() {
		if line := strings.TrimSpace(string(current)); line != "" {
			out = append(out, line)
		}
		current, continued = current[:0], false
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if body, more := strings.CutSuffix(line, "\\"); more && !oddBackslashes(body) {
			current = append(append(current, body...), ' ')
			continued = true
			continue
		}
		current = append(current, line...)
		flush()
	}
	if continued {
		flush()
	}
	return out
}

// oddBackslashes reports whether a text ends with an odd number of
// backslashes. One more after them is then a plain backslash.
func oddBackslashes(s string) bool {
	return (len(s)-len(strings.TrimRight(s, "\\")))%2 == 1
}

// systemdWords splits a value into words. Quotes group a part, a backslash
// keeps the next character.
func systemdWords(s string) []string {
	var out []string
	var cur strings.Builder
	quote, started := byte(0), false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			started = true
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
		case ch == '"' || ch == '\'':
			quote, started = ch, true
		case ch == ' ' || ch == '\t':
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteByte(ch)
			started = true
		}
	}
	if started {
		out = append(out, cur.String())
	}
	return out
}

// expandCommand puts the environment into a command line. "$NAME" as a word
// of its own becomes the words of the value, "${NAME}" stays one word.
func (c *collector) expandCommand(argv []string, env map[string]string) ([]string, error) {
	var out []string
	for _, word := range argv {
		if name, ok := strings.CutPrefix(word, "$"); ok && isEnvName(name) {
			if err := c.countMade(len(env[name])); err != nil {
				return nil, err
			}
			out = append(out, systemdWords(env[name])...)
			continue
		}
		word, err := c.expandBraces(word, env)
		if err != nil {
			return nil, err
		}
		out = append(out, word)
	}
	return out, nil
}

// expandBraces puts variables into a word. "$$" is a plain "$".
func (c *collector) expandBraces(word string, env map[string]string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(word); i++ {
		rest := word[i:]
		if strings.HasPrefix(rest, "$$") {
			b.WriteByte('$')
			i++
			continue
		}
		if strings.HasPrefix(rest, "${") {
			// A name is short. Without the limit a word of many "${" would be
			// searched to its end each time.
			if end := strings.IndexByte(rest[:min(len(rest), 256)], '}'); end > 0 && isEnvName(rest[2:end]) {
				value := env[rest[2:end]]
				if err := c.countMade(len(value)); err != nil {
					return "", err
				}
				b.WriteString(value)
				i += end
				continue
			}
		}
		b.WriteByte(word[i])
	}
	return b.String(), nil
}

func isEnvName(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch != '_' && !(ch >= 'A' && ch <= 'Z') && !(ch >= 'a' && ch <= 'z') && !(i > 0 && ch >= '0' && ch <= '9') {
			return false
		}
	}
	return s != ""
}

// parseEnvironmentFile reads an EnvironmentFile= file: lines "NAME=value"
// with shell quotes and no expansion.
func parseEnvironmentFile(text string) map[string]string {
	out := map[string]string{}
	for _, line := range systemdLines(text) {
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if key = strings.TrimSpace(key); !ok || !isEnvName(key) {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.ContainsAny(value, `"'\`) {
			value = unquoteEnv(value)
		}
		out[key] = value
	}
	return out
}

// unquoteEnv removes the quotes of an environment file. Unlike in a list of
// words, white space outside quotes stays.
func unquoteEnv(s string) string {
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\\' && quote != '\'' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case quote != 0 && ch == quote:
			quote = 0
		case quote == 0 && (ch == '"' || ch == '\''):
			quote = ch
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}
