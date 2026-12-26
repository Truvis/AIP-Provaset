package collect

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// This file holds what places.go needs to follow a command to the program that
// it starts in the end: which commands are the ones that everybody knows,
// scripts in other languages, supervisors with files of their own, and the
// rarer things that start programs.

var systemDirectories = wordSet("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec", "/lib", "/usr/lib")

// knownAs returns the name under which this engine knows what a command does, and
// "" for a program that only has such a name: /opt/app/start is a script of
// somebody, and not the command of Upstart.
func (d *discovery) knownAs(word string) string {
	name := path.Base(word)
	file := d.program(word)
	if file == "" {
		return name // a function of the init scripts, or nothing
	}
	switch {
	case slices.Contains([]string{"start", "stop", "restart", "status", "reload"}, name):
		if path.Base(file) != "initctl" {
			return ""
		}
	case systemDirectories[path.Dir(file)]:
	case d.isScript(file), slices.Contains([]string{"systemctl", "service", "rc-service", "invoke-rc.d", "initctl", "ip"}, name):
		return "" // the small programs that containers begin with are copied anywhere
	}
	return name
}

// harmlessCommand reports whether a command names programs without starting them.
func (d *discovery) harmlessCommand(argv []string) bool {
	name := d.knownAs(argv[0])
	if name == "awk" || name == "gawk" || name == "mawk" {
		return !slices.ContainsFunc(argv[1:], func(a string) bool {
			return strings.Contains(a, "system(") || strings.Contains(a, "| \"") || strings.Contains(a, "getline")
		})
	}
	return harmless[name]
}

// starter returns how a command of the catalogue starts a program. Its name
// alone does not tell: many programs have a startup.sh, and only the one that
// stands next to catalina.sh is Tomcat's.
func (d *discovery) starter(s *server, word string) starter {
	file := d.program(word)
	for _, name := range uniqueStrings(path.Base(file), path.Base(word)) {
		start := s.starters[name]
		if start == nil || file == "" && strings.Contains(word, "/") {
			continue
		}
		dir := path.Dir(file)
		switch {
		case file == "" || systemDirectories[dir]:
		case s.Name == "tomcat":
			if name != "tomcat-start.sh" && d.program(dir+"/catalina.sh") == "" {
				continue
			}
		case s.Name == "httpd":
			if d.program(dir+"/httpd") == "" && d.program(dir+"/apache2") == "" {
				continue
			}
		}
		return start
	}
	return nil
}

// isScriptOf reports whether a file is the script that the catalogue names for a
// program.
func (d *discovery) isScriptOf(s *server, file string) bool {
	return s.isScript(file) && (path.Base(file) != "startup.sh" || d.program(path.Dir(file)+"/catalina.sh") != "")
}

// --- scripts in other languages -------------------------------------------------

var interpreterRE = regexp.MustCompile(`^(python|pypy|perl|ruby|node|nodejs|php|lua|tclsh|expect)[0-9.]*$`)

// foreignScript returns the place of a script that an interpreter runs and this
// engine does not follow. Its text is searched for the names of programs.
func (d *discovery) foreignScript(p place, file string) *place {
	if !interpreterRE.MatchString(path.Base(file)) {
		return nil
	}
	for _, s := range servers {
		if _, ok := s.interpreted(p.argv); ok {
			return nil // the catalogue knows it
		}
	}
	for i := 1; i < len(p.argv); i++ {
		word := p.argv[i]
		if strings.HasPrefix(word, "-") {
			if slices.Contains([]string{"-c", "-e", "-m", "-r"}, word) {
				return nil // instances.go looks at the words
			}
			continue
		}
		if !strings.HasPrefix(word, "/") {
			if p.dir == "" {
				return nil
			}
			word = p.dir + "/" + word
		}
		script := d.program(word)
		if script == "" {
			return nil
		}
		q := p
		q.files = append(slices.Clone(p.files), script)
		q.argv = nil
		data, err := d.c.readFile(d.ctx, script, maxShellBytes)
		if err != nil {
			d.unread(p, script, err)
			return nil
		}
		q.why, q.text, q.loose = "it is started by a script in a language that this engine does not follow", withoutComments(string(data)), true
		return &q
	}
	return nil
}

// scriptNames reports whether a process runs a script in a language that is not
// followed, and the script names the program.
func (d *discovery) scriptNames(s *server, p *procEntry, files *programFiles) bool {
	file := p.exe
	if file == "" {
		file = p.argv0()
	}
	if !interpreterRE.MatchString(path.Base(file)) || d.elsewhere(p) {
		return false
	}
	q := d.foreignScript(place{argv: p.argv, enabled: no()}, file)
	return q != nil && s.named(q.text, files)
}

// unread notes that a script that runs on its own could not be read.
func (d *discovery) unread(p place, script string, err error) {
	if isNotExist(err) || errors.Is(err, errNotRegular) || p.enabled != nil && !*p.enabled {
		return
	}
	d.gap("the script %s cannot be read: %s", printable(script, 100), cause(err))
}

// managerRE matches a command to a service manager. It names a service and no
// program.
var managerRE = regexp.MustCompile(`\b(?:systemctl|service|invoke-rc\.d|rc-service|initctl|update-rc\.d|chkconfig|deb-systemd-helper|deb-systemd-invoke)\b[^\n;&|]*`)

// namedRE matches what stands behind the name server and not behind the word of
// the language: 'named', named -c.
var namedRE = regexp.MustCompile(`^(["']|\s+-)`)

// named reports whether a text has the name of the program anywhere as a word of
// its own. It is asked about a text that nobody can follow. What it finds is a
// doubt and no instance.
func (s *server) named(text string, files *programFiles) bool {
	if s.mentions(text, files) {
		return true
	}
	text = managerRE.ReplaceAllString(text, "")
	inWord := func(ch byte) bool {
		return ch >= '0' && ch <= '9' || ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || strings.IndexByte("_.-/$", ch) >= 0
	}
	for _, word := range s.words {
		for at := 0; ; {
			i := strings.Index(text[at:], word)
			if i < 0 {
				break
			}
			from, to := at+i, at+i+len(word)
			if (from == 0 || !inWord(text[from-1])) && (to == len(text) || !inWord(text[to])) && (word != "named" || namedRE.MatchString(text[to:])) {
				return true
			}
			at = to
		}
	}
	return false
}

// --- other builds of a program ------------------------------------------------------

const (
	// maxMarkBytes is the size of the largest program file that is searched for a
	// mark. The servers that have one are smaller.
	maxMarkBytes = 16 << 20
	// maxMarkFiles bounds the files that are searched on one target.
	maxMarkFiles = 24
)

// otherBuilds adds the program files that are the program under a name of their
// own: copies anywhere, and builds that carry its mark. Only the files that
// something starts and those that run are looked at. A file in a directory of
// the system is searched only when it has the name of the program in its own,
// such as sshd-legacy.
func (d *discovery) otherBuilds(s *server, out *programFiles) {
	if s.interpreter != nil {
		return
	}
	var files []string
	add := func(file string) {
		if file != "" && !out.paths[file] && !slices.Contains(files, file) && !d.knownProgram(file) {
			files = append(files, file)
		}
	}
	for _, p := range d.places {
		if len(p.argv) > 0 {
			add(d.program(p.argv[0]))
		}
	}
	if d.table != nil {
		for _, p := range d.table.byPID {
			if !p.deleted && !p.thread && !p.zombie && !d.elsewhere(p) {
				add(p.exe)
			}
		}
	}
	slices.Sort(files)
	ids := d.c.identify(d.ctx, files)
	for _, file := range files {
		id, ok := ids[file]
		if !ok || id.dir || id.size < 16<<10 {
			continue
		}
		if d.has(out, file, id) || s.mark != "" && d.hasMark(s, file, id.size) {
			out.paths[file] = true
		}
	}
}

func (d *discovery) hasMark(s *server, file string, size int64) bool {
	dir := path.Dir(file)
	system := systemDirectories[dir] || strings.HasPrefix(dir, "/usr/lib") || strings.HasPrefix(dir, "/lib")
	if system && !slices.ContainsFunc(s.words, func(w string) bool { return strings.Contains(path.Base(file), w) }) {
		return false
	}
	marks, ok := d.marked[file]
	if !ok {
		if size <= maxMarkBytes && len(d.marked) < maxMarkFiles && strings.HasPrefix(d.begin(file), "\x7fELF") {
			if data, err := d.c.t.ReadFile(d.ctx, file, maxMarkBytes); err == nil {
				for name, other := range servers {
					if other.mark != "" && strings.Contains(string(data), other.mark) {
						marks = append(marks, name)
					}
				}
			}
		}
		d.marked[file] = marks
	}
	return slices.Contains(marks, s.Name)
}

// --- programs that run others from their arguments ---------------------------------

var loaderRE = regexp.MustCompile(`^(ld-linux.*\.so\.[0-9]+|ld64\.so\.[0-9]+|ld-[0-9.]+\.so|ld\.so(\.[0-9]+)?|ld-musl-.*\.so\.[0-9]+)$`)

var (
	loaderArgs = skipOptions("--library-path", "--inhibit-rpath", "--audit", "--preload", "--argv0", "--glibc-hwcaps-prepend", "--glibc-hwcaps-mask")
	xargsArgs  = skipOptions("-I", "-n", "-P", "-L", "-s", "-d", "-a", "-E", "--max-args", "--max-procs", "--max-lines", "--delimiter", "--arg-file", "--replace")
)

// withoutLoader makes a process that was started through the loader of the C
// library, /lib64/ld-linux-x86-64.so.2 /usr/sbin/nginx, one of the program behind
// it. Which file that is, the kernel does not tell then.
func (p *procEntry) withoutLoader() {
	if len(p.argv) < 2 || !loaderRE.MatchString(path.Base(p.argv[0])) || p.exe != "" && !loaderRE.MatchString(path.Base(p.exe)) {
		return
	}
	rest, _ := loaderArgs(p.argv[1:])
	if len(rest) == 0 {
		return
	}
	_, raw, _ := strings.Cut(p.raw, "\x00")
	for range len(p.argv) - 1 - len(rest) {
		_, raw, _ = strings.Cut(raw, "\x00")
	}
	p.argv, p.raw, p.exe, p.id, p.deleted = rest, raw, "", fileID{}, false
}

// findCommands returns the commands that find runs.
func findCommands(args []string) [][]string {
	var out [][]string
	for i := 0; i < len(args); i++ {
		if !slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir"}, args[i]) {
			continue
		}
		end := i + 1
		for end < len(args) && args[end] != ";" && args[end] != "+" {
			end++
		}
		if end > i+1 {
			out = append(out, args[i+1:end])
		}
		i = end
	}
	return out
}

var plainNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// runParts returns the commands for the programs in a directory that run-parts
// starts: those with a plain name, or on the Red Hat family all but the copies
// that a package manager or an editor leaves behind.
func (d *discovery) runParts(p place, args []string) ([]place, error) {
	dir, plain := "", !d.isScript(d.program(p.argv[0]))
	var pass []string
	for i := 0; i < len(args); i++ {
		switch word := args[i]; {
		case word == "--test" || word == "--list":
			return nil, nil
		case word == "--regex" || strings.HasPrefix(word, "--regex=") || word == "--lsbsysinit":
			plain = false
		case word == "-a" && i+1 < len(args):
			i++
			pass = append(pass, args[i])
		case strings.HasPrefix(word, "--arg="):
			pass = append(pass, strings.TrimPrefix(word, "--arg="))
		case strings.HasPrefix(word, "-"):
		case dir == "":
			dir = word
		}
	}
	if !strings.HasPrefix(dir, "/") {
		return nil, nil
	}
	entries, err := d.c.readDir(d.ctx, dir)
	if isNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.IsDir || strings.HasPrefix(e.Name, ".") || plain && !plainNameRE.MatchString(e.Name) ||
			slices.ContainsFunc([]string{"~", ",", ".rpmsave", ".rpmorig", ".rpmnew", ".swp", ",v", ".cfsaved"}, func(end string) bool { return strings.HasSuffix(e.Name, end) }) {
			continue
		}
		files = append(files, dir+"/"+e.Name)
	}
	d.c.prefetchSome(d.ctx, files)
	var out []place
	for _, file := range files {
		if fi, err := d.c.stat(d.ctx, file); err != nil || fi.IsDir || fi.Mode&0o111 == 0 {
			continue
		}
		q := p
		q.argv = append([]string{file}, pass...)
		q.files = append(slices.Clone(p.files), file)
		out = append(out, q)
	}
	return out, nil
}

// --- supervisors ----------------------------------------------------------------

// supervised returns the files that a supervisor reads when it is started with
// some arguments, as patterns. ok is false for a program that is none.
func (d *discovery) supervised(p place) (patterns []string, ok bool) {
	args := p.argv[1:]
	value := func(names ...string) string {
		for i, a := range args {
			for _, n := range names {
				switch {
				case a == n && i+1 < len(args):
					return args[i+1]
				case strings.HasPrefix(n, "--") && strings.HasPrefix(a, n+"="):
					return a[len(n)+1:]
				case !strings.HasPrefix(n, "--") && strings.HasPrefix(a, n) && len(a) > len(n):
					return a[len(n):]
				}
			}
		}
		return ""
	}
	last := func() string {
		for _, a := range slices.Backward(args) {
			if strings.HasPrefix(a, "/") {
				return a
			}
		}
		return ""
	}
	usual := func(program string) []string {
		for _, v := range supervisors {
			if slices.ContainsFunc(v.programs, func(f string) bool { return path.Base(f) == program }) {
				return v.files
			}
		}
		return nil
	}
	name := path.Base(p.argv[0])
	switch name {
	case "supervisord":
		if file := value("-c", "--configuration"); file != "" {
			return []string{file}, true
		}
		return usual(name), true
	case "monit":
		if file := value("-c"); file != "" {
			return []string{file}, true
		}
		return usual(name), true
	case "circusd":
		if file := last(); file != "" {
			return []string{file}, true
		}
		return usual(name), true
	case "runsvdir", "runsvdir-start", "svscan", "s6-svscan":
		// A log in the arguments of runsvdir is a row of dots.
		if dir := last(); dir != "" {
			return []string{dir + "/*/run"}, true
		}
		if name == "svscan" && p.dir != "" {
			return []string{p.dir + "/*/run"}, true
		}
		return append(usual("runsvdir"), usual("s6-svscan")...), true
	case "svscanboot":
		return []string{"/service/*/run", "/etc/service/*/run", "/command/service/*/run"}, true
	case "runsv", "supervise", "s6-supervise":
		if dir := last(); dir != "" {
			return []string{dir + "/run"}, true
		}
	}
	return nil, false
}

var supervisorIncludeRE = regexp.MustCompile(`(?m)^\s*(?:files\s*[=:]|include[ \t=])\s*(.+(?:\n[ \t]+\S.*)*)`)

// supervisedPlaces returns the files of a supervisor that a place starts, with
// those that they include. Each of them is searched for the name of a program and
// not followed. A file that cannot be read is a gap.
func (d *discovery) supervisedPlaces(p place, patterns []string) []place {
	var out []place
	seen := map[string]bool{}
	todo := slices.Clone(patterns)
	for n := 0; len(todo) > 0 && n < 200; n++ {
		pattern := todo[0]
		todo = todo[1:]
		if !strings.HasPrefix(pattern, "/") {
			if p.dir == "" {
				d.gap("%s reads %s, whose directory is not known", printable(p.name, 80), printable(pattern, 80))
				continue
			}
			pattern = p.dir + "/" + pattern
		}
		files := []string{pattern}
		if strings.ContainsAny(pattern, "*?[") {
			var err error
			if files, err = d.c.glob(d.ctx, pattern); err != nil {
				d.gap("the files of the supervisor of %s cannot be listed: %s", printable(p.name, 80), cause(err))
				continue
			}
		}
		for _, file := range files {
			if seen[file] || len(seen) > 400 {
				continue
			}
			seen[file] = true
			text, err := d.c.unitText(d.ctx, file)
			if isNotExist(err) || errors.Is(err, errNotRegular) {
				continue
			}
			if err != nil {
				d.gap("%s", reasonAt(file, err))
				continue
			}
			q := p
			q.kind, q.argv, q.text, q.loose = model.StartScript, nil, withoutComments(text), true
			q.name, q.files = file, append(slices.Clone(p.files), file)
			q.why = "it is started by a supervisor, whose files this engine does not follow"
			out = append(out, q)
			for _, m := range supervisorIncludeRE.FindAllStringSubmatch(text, -1) {
				for _, more := range strings.Fields(m[1]) {
					more = strings.ReplaceAll(strings.Trim(more, `"'`), "%(here)s", path.Dir(file))
					if !strings.HasPrefix(more, "/") {
						more = path.Dir(file) + "/" + more
					}
					todo = append(todo, more)
				}
			}
		}
	}
	return out
}

// --- things that start programs later or when something happens -----------------------

// laterPlaces finds jobs of at, the units of accounts whose service manager runs
// without a login, services that a message on the D-Bus starts, and scripts for
// network interfaces.
func (d *discovery) laterPlaces() error {
	if have, err := d.c.anyExists(d.ctx, "/usr/sbin/atd", "/usr/bin/at"); err != nil {
		return err
	} else if have {
		for _, dir := range []string{"/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs"} {
			entries, err := d.c.readDir(d.ctx, dir)
			if isNotExist(err) {
				continue
			}
			if err != nil {
				d.gap("the jobs of at cannot be listed: %s", reasonAt(dir, err))
				continue
			}
			for _, e := range entries {
				file := dir + "/" + e.Name
				if e.IsDir || strings.HasPrefix(e.Name, ".") {
					continue
				}
				base := place{kind: model.StartCron, name: file, files: []string{file}, enabled: yes()}
				text, err := d.c.unitText(d.ctx, file)
				if err != nil {
					d.unread(base, file, err)
					continue
				}
				d.places = append(d.places, d.runText(base, "/bin/sh", text, nil)...)
			}
		}
	}
	if d.sd != nil {
		d.accountUnits()
		d.busServices()
	}
	d.deviceRules()
	for _, pattern := range []string{"/etc/network/if-*.d/*", "/etc/NetworkManager/dispatcher.d/*", "/etc/networkd-dispatcher/*.d/*", "/etc/ppp/ip-up.d/*"} {
		files, err := d.c.glob(d.ctx, pattern)
		if err != nil {
			d.gap("the scripts for network interfaces cannot be listed: %s", cause(err))
			continue
		}
		for _, file := range files {
			fi, err := d.c.stat(d.ctx, file)
			if err != nil || fi.IsDir || fi.Mode&0o111 == 0 {
				continue
			}
			base := place{kind: model.StartScript, name: file, dir: "/", files: []string{file}, enabledWhy: "it runs when something changes about a network interface"}
			d.places = append(d.places, d.scriptPlaces(base, file, nil)...)
		}
	}
	return nil
}

// accountUnits looks at the units of accounts that keep a service manager without
// a login. They are searched for names and not followed.
func (d *discovery) accountUnits() {
	entries, err := d.c.readDir(d.ctx, "/var/lib/systemd/linger")
	if err != nil {
		if !isNotExist(err) {
			d.gap("the accounts with services of their own are not known: %s", cause(err))
		}
		return
	}
	if len(entries) == 0 {
		return
	}
	homes := map[string]string{}
	if text, err := d.c.unitText(d.ctx, "/etc/passwd"); err == nil {
		for _, line := range strings.Split(text, "\n") {
			if f := strings.Split(line, ":"); len(f) > 5 {
				homes[f[0]] = f[5]
			}
		}
	}
	patterns := []string{"/etc/systemd/user/*.service"}
	for _, e := range entries {
		home := homes[e.Name]
		if !strings.HasPrefix(home, "/") {
			d.gap("where the account %s has its services is not known", printable(e.Name, 40))
			continue
		}
		patterns = append(patterns, cleanAbs(home)+"/.config/systemd/user/*.service", cleanAbs(home)+"/.local/share/systemd/user/*.service")
	}
	for _, pattern := range patterns {
		files, err := d.c.glob(d.ctx, pattern)
		if err != nil {
			d.gap("the services of an account cannot be listed: %s", reasonAt(path.Dir(pattern), err))
			continue
		}
		for _, file := range files {
			text, err := d.c.unitText(d.ctx, file)
			if err != nil {
				if !isNotExist(err) && !errors.Is(err, errNotRegular) {
					d.gap("%s", reasonAt(file, err))
				}
				continue
			}
			d.places = append(d.places, place{kind: model.StartSystemd, name: file, files: []string{file}, text: withoutComments(text), loose: true,
				enabledWhy: "it is a service of an account, and whether it starts is not known", why: "it is a service of an account, which this engine does not follow"})
		}
	}
}

// busServices notes the units that a message on the D-Bus starts, and commands
// that it starts on its own.
func (d *discovery) busServices() {
	for _, dir := range []string{"/usr/share/dbus-1/system-services", "/usr/local/share/dbus-1/system-services", "/etc/dbus-1/system-services", "/lib/dbus-1/system-services"} {
		files, err := d.c.glob(d.ctx, dir+"/*.service")
		if err != nil {
			d.gap("the services of the D-Bus cannot be listed: %s", cause(err))
			continue
		}
		d.c.prefetchSome(d.ctx, files)
		for _, file := range files {
			text, err := d.c.unitText(d.ctx, file)
			if err != nil {
				continue // nothing starts from it either
			}
			unit, command := "", ""
			for _, line := range strings.Split(text, "\n") {
				key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
				switch strings.TrimSpace(key) {
				case "SystemdService":
					unit = strings.TrimSpace(value)
				case "Exec":
					command = strings.TrimSpace(value)
				}
			}
			if unit != "" {
				d.asked[strings.TrimSuffix(unit, ".service")] = true
				d.asker[strings.TrimSuffix(unit, ".service")] = "a message on the D-Bus starts the service (" + printable(file, 120) + ")"
			} else if command != "" && !strings.HasSuffix(command, "/false") && !strings.HasSuffix(command, "/true") {
				base := place{kind: model.StartScript, name: file, files: []string{file}, enabledWhy: "a message on the D-Bus starts it"}
				d.places = append(d.places, d.runText(base, "/bin/sh", command, nil)...)
			}
		}
	}
}

var (
	deviceUnitRE = regexp.MustCompile(`ENV\{SYSTEMD_WANTS\}\s*\+?=\s*"([^"]*)"`)
	deviceRunRE  = regexp.MustCompile(`\bRUN(?:\{program\})?\s*\+?=\s*"([^"]*)"`)
)

// deviceRules looks at what an administrator starts when a device appears. The
// rules of packages are left out.
func (d *discovery) deviceRules() {
	files, err := d.c.glob(d.ctx, "/etc/udev/rules.d/*.rules")
	if err != nil {
		d.gap("the rules for devices cannot be listed: %s", cause(err))
		return
	}
	for _, file := range files {
		text, err := d.c.unitText(d.ctx, file)
		if err != nil {
			continue
		}
		text = withoutComments(text)
		for _, m := range deviceUnitRE.FindAllStringSubmatch(text, -1) {
			for _, unit := range strings.Fields(m[1]) {
				d.asked[strings.TrimSuffix(unit, ".service")] = true
				d.asker[strings.TrimSuffix(unit, ".service")] = "a rule for a device starts the service (" + printable(file, 120) + ")"
			}
		}
		for _, m := range deviceRunRE.FindAllStringSubmatch(text, -1) {
			base := place{kind: model.StartScript, name: file, files: []string{file}, enabledWhy: "it runs when a device appears"}
			d.places = append(d.places, d.runText(base, "/bin/sh", m[1], nil)...)
		}
	}
}

// --- inetd -----------------------------------------------------------------------

// superServer looks for services that a running inetd or xinetd still has and its
// files do not name any more. It reads them when it starts and when it is told
// to. names are the services that its files name now, by name or port.
func (d *discovery) superServer(kind string, daemons []*procEntry, files, names []string) {
	if len(daemons) == 0 {
		return
	}
	ports := map[int]bool{}
	known := map[string]int{}
	if text, err := d.c.unitText(d.ctx, "/etc/services"); err == nil {
		for _, line := range strings.Split(text, "\n") {
			line, _, _ = strings.Cut(line, "#")
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			number, _, _ := strings.Cut(f[1], "/")
			if n, err := strconv.Atoi(number); err == nil {
				for _, name := range append(f[:1:1], f[2:]...) {
					if _, have := known[name]; !have {
						known[name] = n
					}
				}
			}
		}
	}
	sure := true
	for _, name := range names {
		if at := strings.LastIndexByte(name, ':'); at >= 0 {
			name = name[at+1:] // an address in front
		}
		name, _, _ = strings.Cut(name, "/")
		if n, err := strconv.Atoi(name); err == nil {
			ports[n] = true
		} else if n, ok := known[name]; ok {
			ports[n] = true
		} else {
			sure = false
		}
	}
	for _, p := range daemons {
		if d.elsewhere(p) {
			continue
		}
		sp := &startPoint{procs: []*procEntry{p}, running: yes()}
		listeners, reason := d.listen(sp)
		if reason == "" && sure {
			for _, l := range listeners {
				if !ports[l.Port] {
					d.gap("%s listens on port %d, and its files do not name a service for it any more", kind, l.Port)
				}
			}
		}
		if why := d.changed(&startPoint{procs: []*procEntry{p}, place: place{unit: d.unitOf(p)}}, files); why != "" {
			d.gap("the services that %s has are not known: %s", kind, why)
		}
	}
}
