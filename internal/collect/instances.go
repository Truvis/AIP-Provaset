package collect

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// This file serves the fact instances: every place that runs one program or can
// start it. places.go finds what starts anything, proctable.go what runs. Here
// the two are searched for one program and put together: a process belongs to
// the unit or script that starts it with the same command line, and every
// process that belongs to none is an instance of its own.
//
// The list is complete, or the reason why it may not be stands in unknown.

const (
	// maxInstances bounds the instances of one program.
	maxInstances = 200
	// changedSlack is the uncertainty, in seconds, of the time a process
	// started at.
	changedSlack = 2
)

// startPoint is one instance while it is put together.
type startPoint struct {
	place
	start    serverStart
	args     []string // without the program
	exe      string   // resolved
	exeWhy   string
	build    string // the path that this build was made for: exe, or the program that exe is a copy of
	argsWhy  string
	config   []string
	confWhy  string
	settings settingsAnswer

	procs   []*procEntry // the main processes
	process bool         // it is a process that no place accounts for
	made    bool         // another program of the catalogue starts it
	handed  bool         // systemd opens its sockets and hands them over (serverasks.go)
}

// settingsAnswer is what a reader said about the settings of an instance.
type settingsAnswer struct {
	places map[string][]model.Setting
	why    string            // for all settings
	single map[string]string // for one
}

// collectInstances fills facts.Instances[program].
func (c *collector) collectInstances(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactInstances); err != nil {
		return err
	}
	s := servers[r.Name]
	d := c.discover(ctx)
	list, gaps := d.instancesOf(s)
	if err := ctx.Err(); err != nil {
		c.unknown(model.UnknownInstances(r.Name), why(err))
		return nil
	}
	if len(list) > maxInstances {
		c.unknown(model.UnknownInstances(r.Name), fmt.Sprintf("there are more than %d places that start %s", maxInstances, r.Name))
		return nil
	}
	out := make([]model.Instance, 0, len(list))
	keys := r.Keys.List()
	for _, p := range list {
		if len(keys) > 0 {
			d.readSettings(s, p, keys)
		}
		out = append(out, d.instance(s, p, keys))
	}
	if c.facts.Instances == nil {
		c.facts.Instances = map[string][]model.Instance{}
	}
	c.facts.Instances[r.Name] = out
	if len(gaps) > 0 {
		c.unknown(model.UnknownInstancesComplete(r.Name), strings.Join(gaps, "; "))
	}
	return nil
}

// instancesOf returns the instances of a program and the reasons why there
// may be more.
func (d *discovery) instancesOf(s *server) ([]*startPoint, []string) {
	files := d.programFiles(s)
	var list []*startPoint
	for i := range d.places {
		if p := d.belongs(s, &d.places[i], files); p != nil {
			list = append(list, p)
		}
	}
	gaps := slices.Concat(d.gaps, d.only[s.Name])
	if d.tableWhy != "" {
		gaps = append(gaps, d.tableWhy)
	}
	var running []*procEntry
	if d.table != nil {
		mine, wrappers, why := d.processesOf(s, files)
		if why != "" {
			gaps = append(gaps, why)
		}
		running = mine
		for _, w := range wrappers {
			list = append(list, w)
		}
	}
	parents := map[int]bool{}
	for _, name := range s.madeBy {
		more, pids := d.madeBy(s, servers[name])
		list = append(list, more...)
		for _, pid := range pids {
			parents[pid] = true
		}
	}
	d.join(s, &list, running, parents)
	for _, p := range list {
		d.complete(s, p, files)
	}
	return dropTwice(list), gaps
}

// madeBy returns the instances that come from another program, which starts this
// one for a part of its work: samba starts smbd and winbindd, and hands its own
// configuration on. It also returns the processes of the other program.
func (d *discovery) madeBy(s, parent *server) ([]*startPoint, []int) {
	files := d.programFiles(parent)
	var out []*startPoint
	for i := range d.places {
		p := d.belongs(parent, &d.places[i], files)
		if p == nil {
			continue
		}
		p.made = true
		p.exe, p.exeWhy = "", "the program that starts it is not found"
		if file := d.firstThere("/usr/sbin/"+s.Name, "/usr/local/samba/sbin/"+s.Name); d.program(file) != "" {
			p.exe, p.exeWhy = d.program(file), ""
		} else {
			continue // it is not installed
		}
		out = append(out, p)
	}
	var pids []int
	if d.table != nil {
		mine, _, _ := d.processesOf(parent, files)
		for _, p := range mine {
			pids = append(pids, p.pid)
		}
	}
	return out, pids
}

// under reports whether a process descends from one of the given ones.
func (d *discovery) under(p *procEntry, pids map[int]bool) bool {
	for n := 0; p != nil && n < 50 && len(pids) > 0; p, n = d.table.byPID[p.ppid], n+1 {
		if pids[p.ppid] {
			return true
		}
	}
	return false
}

// programFiles is what is known about the program files of a server.
type programFiles struct {
	paths map[string]bool // files that are the program, under every name found
	ids   []fileID
	of    []string // a path for each of ids
}

// has reports whether a file is one of the program files: the same one under
// another name, or a copy. A copy has the same size to the byte and begins
// with the same bytes, among them the number of the build.
func (d *discovery) has(f *programFiles, file string, id fileID) bool {
	for i, o := range f.ids {
		if o.same(id) {
			return true
		}
		if id.size < 16<<10 || o.size != id.size {
			continue
		}
		if a, b := d.begin(f.of[i]), d.begin(file); a != "" && a == b {
			return true
		}
	}
	return false
}

// begin returns the first bytes of a program file.
func (d *discovery) begin(file string) string {
	if text, ok := d.begins[file]; ok {
		return text
	}
	const n = 4096
	var data []byte
	if t, ok := d.c.t.(fileOpener); ok {
		// Read whole, a program of more than 4 MB would be too large.
		if f, _, err := t.openFile(d.ctx, file); err == nil {
			data, _ = io.ReadAll(io.LimitReader(f, n))
			f.Close()
		}
	}
	if data == nil {
		data = d.c.readProcs(d.ctx, []string{file}, n)[file]
	}
	d.begins[file] = string(data)
	return string(data)
}

// programFiles finds the files that are the program: by their name in the
// directories of commands, in every place that starts something, and among the
// running processes, and then links and copies of them under other names.
func (d *discovery) programFiles(s *server) *programFiles {
	out := &programFiles{paths: map[string]bool{}}
	var found []string
	add := func(file string) {
		if file != "" && !slices.Contains(found, file) {
			found = append(found, file)
		}
	}
	for _, dir := range d.commandNames() {
		for name, file := range dir {
			if s.isExe(name) || s.isExe(file) {
				add(file)
			}
		}
	}
	for _, p := range d.places {
		for _, a := range p.argv {
			if strings.HasPrefix(a, "/") && s.isExe(a) {
				add(d.program(a))
			}
		}
		if len(p.argv) > 0 {
			if file := d.program(p.argv[0]); s.isExe(file) {
				add(file)
			}
		}
	}
	if d.table != nil {
		for _, p := range d.table.byPID {
			if s.isExe(p.exe) {
				if p.id.ino != 0 {
					out.ids, out.of = append(out.ids, p.id), append(out.of, "/proc/"+strconv.Itoa(p.pid)+"/exe")
				}
				if !p.deleted {
					add(p.exe)
				}
			}
		}
	}
	ids := d.c.identify(d.ctx, found)
	for _, file := range found {
		out.paths[file] = true
		if id, ok := ids[file]; ok {
			out.ids, out.of = append(out.ids, id), append(out.of, file)
		}
	}
	d.otherBuilds(s, out)
	// Other names in the directories of commands: links to one of the files,
	// hard links and copies.
	for _, dir := range d.commandNames() {
		for name, file := range dir {
			if out.paths[file] {
				out.paths[name] = true
			}
		}
	}
	if len(out.ids) > 0 {
		for file, id := range d.sameSize(out.ids) {
			if d.has(out, file, id) {
				out.paths[file] = true
			}
		}
	}
	return out
}

// commandDirectories are the directories in which programs are looked for by
// name.
var commandDirectories = append(strings.Split(commandPath, ":"), "/usr/local/nginx/sbin", "/usr/local/apache2/bin", "/usr/libexec",
	"/usr/lib/postfix/sbin", "/usr/libexec/postfix", "/usr/lib/postfix")

// commandNames maps, for each directory of commands, the links in it to the
// files they lead to, and the program files that have a name of their own.
func (d *discovery) commandNames() []map[string]string {
	if d.commands != nil {
		return d.commands
	}
	d.commands, d.listed, d.links = []map[string]string{}, map[string]int{}, map[string]bool{}
	var there []string
	for _, dir := range commandDirectories {
		if fi, err := d.c.stat(d.ctx, dir); err == nil && fi.IsDir {
			there = append(there, dir)
		}
	}
	tree, err := d.c.listTree(d.ctx, there)
	if err != nil {
		tree = map[string][]DirEntry{} // each one is tried on its own
	}
	byReal := map[string]int{}
	for _, dir := range commandDirectories {
		real, err := resolveVia(d.ctx, d.c.t, dir)
		if isNotExist(err) {
			d.listed[dir] = len(d.commands) // an empty one
			d.commands, d.commandDirs = append(d.commands, map[string]string{}), append(d.commandDirs, dir)
			continue
		}
		if err != nil {
			continue
		}
		if at, seen := byReal[real]; seen {
			d.listed[dir] = at
			continue
		}
		entries, ok := tree[dir]
		if !ok {
			if entries, err = d.c.readDir(d.ctx, dir); err != nil {
				continue // the names in it are looked for one by one
			}
		}
		names := map[string]string{}
		var links []string
		for _, e := range entries {
			switch {
			case e.IsSymlink:
				links = append(links, dir+"/"+e.Name)
			case !e.IsDir:
				names[dir+"/"+e.Name] = real + "/" + e.Name
			}
		}
		targets := map[string]string{}
		if bulk, ok := d.c.t.(interface {
			resolveMany(ctx context.Context, paths []string) map[string]string
		}); ok {
			targets = bulk.resolveMany(d.ctx, links)
		}
		for _, l := range links {
			file := targets[l]
			if file == "" {
				if file, err = resolveVia(d.ctx, d.c.t, l); err != nil {
					continue // it leads to nothing
				}
			}
			names[l] = file
			d.links[l] = true
		}
		d.listed[dir], byReal[real] = len(d.commands), len(d.commands)
		d.commands, d.commandDirs = append(d.commands, names), append(d.commandDirs, dir)
	}
	return d.commands
}

// sameSize returns the program files in the directories of commands that have
// the size of one of the given files. A program that was copied under another
// name is found that way.
func (d *discovery) sameSize(ids []fileID) map[string]fileID {
	out := map[string]fileID{}
	sizes := map[int64]bool{}
	for _, id := range ids {
		sizes[id.size] = true
	}
	r, bulk := d.c.t.(interface {
		findSize(ctx context.Context, dirs []string, size int64) []string
	})
	if bulk {
		for size := range sizes {
			if size >= 16<<10 && !d.sized[size] {
				d.sized[size] = true
				d.bySize = append(d.bySize, r.findSize(d.ctx, strings.Split(commandPath, ":"), size)...)
			}
		}
	} else if d.bySize == nil {
		for _, dir := range d.commandNames() {
			for name, file := range dir {
				if path.Base(name) == path.Base(file) {
					d.bySize = append(d.bySize, name)
				}
			}
		}
	}
	for file, id := range d.c.identify(d.ctx, uniqueStrings(d.bySize...)) {
		if sizes[id.size] {
			out[file] = id
		}
	}
	return out
}

// findSize lists the files of one size in some directories.
func (r remoteFS) findSize(ctx context.Context, dirs []string, size int64) []string {
	argv := append([]string{"find", "-H"}, dirs...)
	argv = append(argv, "-maxdepth", "1", "-type", "f", "-size", strconv.FormatInt(size, 10)+"c")
	res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
	if err != nil {
		return nil // directories that are not there make the command fail, and it prints the rest
	}
	var out []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if strings.HasPrefix(line, "/") && len(out) < 100 {
			out = append(out, line)
		}
	}
	return out
}

// harmless are commands that name a program and do not start it.
var harmless = wordSet("test", "[", "chmod", "chown", "chgrp", "chcon", "restorecon", "semanage", "setcap", "getcap", "kill", "killall", "pkill", "pgrep",
	"pidof", "killproc", "pidofproc", "status_of_proc", "status", "checkproc", "ls", "ln", "rm", "cp", "mv", "install", "stat", "cat", "head", "tail",
	"grep", "sed", "awk", "gawk", "which", "whereis", "type", "command", "echo", "printf", "logger", "touch", "mkdir", "checkpath", "find", "file",
	"readlink", "sha256sum", "md5sum", "ldd", "strings", "vi", "vim", "nano", "less", "more", "logrotate", "cmp", "diff", "true", "false", "sleep",
	"start-stop-daemon", "systemd-tmpfiles", "journalctl", "man", "apt-get", "apt", "dpkg", "dnf", "yum", "rpm", "apk", "ps", "ss", "lsof", "xargs")

// mentions reports whether a text names the program as something to start.
func (s *server) mentions(text string, files *programFiles) bool {
	for _, m := range pathRE.FindAllString(text, -1) {
		if files.paths[m] || s.exe.MatchString(m) || s.starters[path.Base(m)] != nil && strings.Contains(m, "bin/") {
			return true
		}
	}
	for _, m := range commandWordRE.FindAllStringSubmatch(text, -1) {
		if slices.Contains(s.words, m[1]) {
			return true
		}
	}
	return false
}

var (
	pathRE        = regexp.MustCompile(`/[A-Za-z0-9_.+@-]+(?:/[A-Za-z0-9_.+@-]+)+`)
	commandWordRE = regexp.MustCompile(`(?m)(?:^|[;&|({\x60]|\b(?:exec|daemon|start_daemon|startproc|nohup|env|sudo|then|do|else|command)\s)\s*["']?([A-Za-z0-9_.+-]+)`)
)

// belongs returns the start point when a place starts the program, else nil.
func (d *discovery) belongs(s *server, p *place, files *programFiles) *startPoint {
	unclear := func(why string) *startPoint {
		if p.why != "" {
			why = p.why
		}
		return &startPoint{place: *p, argsWhy: why}
	}
	if len(p.argv) == 0 {
		if p.why != "" && (s.mentions(p.text, files) || p.loose && s.named(p.text, files)) {
			return unclear("")
		}
		return nil
	}
	name := path.Base(p.argv[0])
	file := d.program(p.argv[0])
	args := p.argv[1:]
	is := files.paths[file] || files.paths[p.argv[0]] || s.isExe(p.argv[0]) && !d.otherProgram(s, file)
	if file == "" && !is && strings.HasPrefix(p.argv[0], "/") {
		return nil // it is not there
	}
	if is && s.not != nil && s.not.MatchString(p.argv[0]) {
		return nil
	}
	if !is {
		// The file goes before the name: /usr/sbin/apachectl of Debian is a link
		// to apache2ctl, which is another script than the one of the project.
		if start := d.starter(s, p.argv[0]); start != nil {
			if p.why != "" {
				return unclear("")
			}
			env := p.env
			if instance, ok := strings.CutPrefix(name, "apache2ctl-"); ok && env["APACHE_CONFDIR"] == "" {
				env = maps.Clone(env)
				if env == nil {
					env = map[string]string{}
				}
				env["APACHE_CONFDIR"] = "/etc/apache2-" + instance
			}
			argv, err := start(args, env)
			if err != nil {
				return unclear(err.Error())
			}
			if argv == nil {
				return nil
			}
			if s.Name == "postfix" {
				argv[0] = d.firstThere("/usr/lib/postfix/sbin/master", "/usr/libexec/postfix/master", "/usr/lib/postfix/master")
			}
			q := *p
			q.argv, q.env = argv, env
			if s.Name == "httpd" && p.envWhy != "" {
				q.why = p.envWhy
			}
			return d.parsed(s, &q)
		}
		// Its interpreter runs it.
		if rest, ok := s.interpreted(p.argv); ok || d.isScriptOf(s, file) {
			q := *p
			if !ok {
				rest = args
			}
			q.argv = append([]string{p.argv[0]}, rest...)
			return d.parsed(s, &q)
		}
		// Another program that gets this one as an argument.
		if !d.harmlessCommand(p.argv) && slices.ContainsFunc(args, func(a string) bool { return d.namesProgram(s, a, files) }) {
			return unclear("it is started by " + printable(name, 60) + ", which this engine does not follow")
		}
		// The text of a script that cannot be followed names it.
		if p.loose && s.named(p.text, files) {
			return unclear("")
		}
		return nil
	}
	return d.parsed(s, p)
}

// otherProgram reports whether a file with the name of the program is another
// one, as /usr/sbin/telnetd is a link to busybox on Alpine.
func (d *discovery) otherProgram(s *server, file string) bool { return file != "" && !s.isExe(file) }

func (d *discovery) namesProgram(s *server, arg string, files *programFiles) bool {
	if !strings.Contains(arg, "/") {
		return slices.Contains(s.words, arg)
	}
	return files.paths[arg] || s.isExe(arg) && !d.otherProgram(s, d.program(arg)) && d.program(arg) != "" || strings.Contains(arg, " ") && s.mentions(arg, files)
}

func (d *discovery) firstThere(candidates ...string) string {
	for _, c := range candidates {
		if d.program(c) != "" {
			return c
		}
	}
	return candidates[0]
}

// parsed takes the command line of a place apart. nil means that it does not
// start the program: a test of the configuration, a command to a running one.
func (d *discovery) parsed(s *server, p *place) *startPoint {
	out := &startPoint{place: *p, args: p.argv[1:]}
	out.exe = d.program(p.argv[0])
	if out.exe == "" && strings.HasPrefix(p.argv[0], "/") {
		return nil // it is not there, so nothing starts it
	}
	if out.exe == "" {
		out.exeWhy = "the program file is not found"
	}
	if p.why != "" {
		start, err := s.parse(out.args)
		if err == nil && start.idle {
			return nil
		}
		out.argsWhy = p.why
		return out
	}
	start, err := s.parse(out.args)
	if err != nil {
		out.argsWhy = err.Error()
		return out
	}
	if start.idle {
		return nil
	}
	out.start = start
	return out
}

// processesOf returns the main processes of a program, other processes that
// start it for connections, and why a process may have been missed.
func (d *discovery) processesOf(s *server, files *programFiles) (mine []*procEntry, wrappers []*startPoint, why string) {
	is := map[int]bool{}
	for _, pid := range d.table.pids {
		p := d.table.byPID[pid]
		if p.thread || p.zombie {
			continue
		}
		answer, reason := d.isProgram(s, p, files)
		if reason != "" && why == "" {
			why = reason
		}
		is[pid] = answer
	}
	for _, pid := range d.table.pids {
		p := d.table.byPID[pid]
		if is[pid] {
			if d.elsewhere(p) || is[p.ppid] && d.made(s, p, d.table.byPID[p.ppid]) {
				continue
			}
			mine = append(mine, p)
			continue
		}
		if len(p.argv) < 2 || harmless[path.Base(p.argv[0])] {
			continue
		}
		if (slices.ContainsFunc(p.argv[1:], func(a string) bool { return d.namesProgram(s, a, files) }) || d.scriptNames(s, p, files)) && !d.hasChild(is, pid) && !d.elsewhere(p) {
			// A server for others, such as "nc -lk -e /usr/sbin/sshd -i", or a
			// script that waits for connections.
			wrappers = append(wrappers, &startPoint{
				place: place{kind: model.StartProcess, name: p.comm, enabledWhy: "how the process " + printable(p.comm, 40) + " was started is not known",
					running: yes(), waits: true, envWhy: "it is started by another program"},
				argsWhy: "it is started by the running program " + printable(p.comm, 40) + ", which this engine does not follow", process: true})
		}
	}
	return mine, wrappers, why
}

// hasChild reports whether a process of the program descends from another
// process, which then only stands in front of it, as a shell does.
func (d *discovery) hasChild(is map[int]bool, pid int) bool {
	for other, yes := range is {
		if !yes {
			continue
		}
		for p, n := d.table.byPID[other], 0; p != nil && n < 50; p, n = d.table.byPID[p.ppid], n+1 {
			if p.ppid == pid {
				return true
			}
		}
	}
	return false
}

// isProgram reports whether a process runs the program. The reason is set when
// that cannot be told.
func (d *discovery) isProgram(s *server, p *procEntry, files *programFiles) (bool, string) {
	if _, ok := s.interpreted(p.argv); ok {
		return s.interpreter.MatchString(p.exe) || p.exe == "", ""
	}
	title := p.title()
	match := func(file string) bool {
		if s.not != nil && s.not.MatchString(firstField(title)) {
			return false
		}
		return s.isExe(file) || files.paths[file]
	}
	if p.exe != "" {
		if match(p.exe) || s.interpreter == nil && d.has(files, "/proc/"+strconv.Itoa(p.pid)+"/exe", p.id) {
			return s.not == nil || !s.not.MatchString(firstField(title)), ""
		}
		// A build of its own under another name shows in its title only.
		return s.title != nil && s.title.MatchString(title) && !s.titleConfig && len(p.argv) > 0 && p.titled() && !d.knownProgram(p.exe), ""
	}
	// This account is not told which file the process runs. Its name and its
	// command line are there for everybody to read.
	if p.argv == nil {
		return false, d.hidden(p)
	}
	word := firstField(title)
	if a := p.argv0(); strings.HasPrefix(a, "/") && (!p.titled() || strings.Contains(a, " ") && d.program(a) != "") {
		word = a // its name has a blank
	}
	word = strings.TrimSuffix(word, ":")
	if s.title != nil && s.title.MatchString(title) || s.child != nil && s.child.MatchString(p.raw) && s.child.String()[0] == '^' && !strings.HasPrefix(s.child.String(), `^\(`) {
		return true, ""
	}
	file := ""
	if strings.HasPrefix(word, "/") {
		file = d.program(word)
	}
	if file == "" {
		// The kernel takes the name from the file that was started.
		file = d.commandCalled(p.comm)
	}
	if file == "" {
		if s.isExe(p.comm) {
			return true, ""
		}
		return false, d.hidden(p)
	}
	base := path.Base(file)
	if match(file) {
		return true, ""
	}
	if ids := d.c.identify(d.ctx, []string{file}); s.interpreter == nil && d.has(files, file, ids[file]) {
		return true, ""
	}
	if name := base[:min(len(base), commLen)]; name == p.comm || path.Base(word)[:min(len(path.Base(word)), commLen)] == p.comm || d.isScript(file) {
		return false, ""
	}
	// A program that goes on as another one next to it: /usr/bin/pasta is pasta.avx2 on
	// most processors.
	if next := d.commandCalled(p.comm); next != "" && path.Dir(next) == path.Dir(file) {
		ids := d.c.identify(d.ctx, []string{next})
		return match(next) || s.interpreter == nil && d.has(files, next, ids[next]), ""
	}
	return false, d.hidden(p)
}

func (d *discovery) hidden(p *procEntry) string {
	if d.elsewhere(p) || p.comm == "(sd-pam)" || d.ofSSH(p) {
		return ""
	}
	return "this account is not told which program the process " + strconv.Itoa(p.pid) + " (" + printable(p.comm, 20) + ") runs"
}

// ofSSH reports whether a process is a part of OpenSSH 9.8 or later that serves one
// connection, sshd-session or its sshd-auth. The one that this scan came in by is always
// there. The program lies outside of the directories of commands, and the kernel tells
// nobody but root which file it runs. The name alone would be no proof: any account can
// give it to a process. So root has to run it, or a process that root runs under this
// name has started it.
func (d *discovery) ofSSH(p *procEntry) bool {
	named := func(p *procEntry) bool { return p != nil && (p.comm == "sshd-session" || p.comm == "sshd-auth") }
	root := func(p *procEntry) bool { return rootRE.Match(d.procFile(strconv.Itoa(p.pid), "status")) }
	parent := d.table.byPID[p.ppid]
	return named(p) && (root(p) || named(parent) && root(parent))
}

// rootRE matches the status of a process of which every account is root.
var rootRE = regexp.MustCompile(`(?m)^Uid:\s+0\s+0\s+0\s+0\s*$`)

// argv0 is the first word of the command line as it is there.
func (p *procEntry) argv0() string {
	if len(p.argv) == 0 {
		return ""
	}
	return p.argv[0]
}

func firstField(s string) string {
	word, _, _ := strings.Cut(s, " ")
	return word
}

// commandCalled finds a program in the directories of commands by the name of
// its process, which has at most 15 characters.
func (d *discovery) commandCalled(comm string) string {
	for _, dir := range d.commandNames() {
		for name, file := range dir {
			base := path.Base(name)
			if base == comm || len(comm) == commLen && strings.HasPrefix(base, comm) {
				return file
			}
		}
	}
	return ""
}

// knownProgram reports whether a file is one that the catalogue has under
// another name.
func (d *discovery) knownProgram(file string) bool {
	for _, s := range servers {
		if s.isExe(file) {
			return true
		}
	}
	return false
}

// made reports whether the main process of a server has started p for its
// work: it says so in its title, or it has the command line of its parent.
func (d *discovery) made(s *server, p, parent *procEntry) bool {
	if s.child != nil && s.child.MatchString(p.raw) && (s.title == nil || !s.title.MatchString(p.title()) || s.title.NumSubexp() == 0) {
		return true
	}
	return p.raw == parent.raw || p.title() == parent.title() && p.titled() && parent.titled()
}

const (
	// shortProcFile is what is read of cgroup and status. A batch of them stays
	// below DefaultMaxOutputBytes, and so below the time of a usual question.
	shortProcFile = 64 << 10
	// longProcFile is what is read of mountinfo, and of a status that is longer:
	// it names every group of the user.
	longProcFile = 2 << 20
)

// procFile returns a file of a process that everybody may read, nil when it
// cannot be read. The first question about cgroup or status reads both of all
// processes, because an account that is not told what they run has to ask about
// each of them, and a command for each is a load.
func (d *discovery) procFile(pid, name string) []byte {
	key, short := pid+"/"+name, name == "cgroup" || name == "status"
	if _, known := d.procFiles[key]; short && !known {
		d.readShortFiles(pid)
	}
	text, known := d.procFiles[key]
	if !known || short && len(text) == shortProcFile { // its end may be missing
		text = d.c.readProcs(d.ctx, []string{"/proc/" + key}, longProcFile)["/proc/"+key]
		d.procFiles[key] = text
	}
	return text
}

// readShortFiles reads cgroup and status of a process, and of every program in
// the table that nobody has asked about yet.
func (d *discovery) readShortFiles(pid string) {
	pids := []string{pid}
	if d.table != nil && pid != "self" { // "self" is asked for once, by itself
		for _, n := range d.table.pids {
			p, other := d.table.byPID[n], strconv.Itoa(n)
			if _, known := d.procFiles[other+"/cgroup"]; !known && other != pid && !p.thread && !p.zombie {
				pids = append(pids, other)
			}
		}
	}
	var files []string
	for _, p := range pids {
		files = append(files, "/proc/"+p+"/cgroup", "/proc/"+p+"/status")
	}
	got := d.c.readProcs(d.ctx, files, shortProcFile)
	for _, f := range files {
		d.procFiles[strings.TrimPrefix(f, "/proc/")] = got[f]
	}
}

var pidSpacesRE = regexp.MustCompile(`(?m)^NSpid:((?:\s+[0-9]+)+)\s*$`)

// engineRE matches the names that container engines give to their groups.
var engineRE = regexp.MustCompile(`lxc|machine|nspawn|libpod|docker|kubepods|containerd|crio`)

// belowOwn returns the groups of a process without the part that this engine is
// in as well. A target that is a container has the name of an engine in the group
// of every process.
func (d *discovery) belowOwn(groups string) string {
	var own []string
	for _, line := range strings.Split(string(d.procFile("self", "cgroup")), "\n") {
		if f := strings.SplitN(line, ":", 3); len(f) == 3 && f[2] != "/" {
			own = append(own, f[2])
		}
	}
	var out []string
	for _, line := range strings.Split(groups, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		for _, o := range own {
			if rest, ok := strings.CutPrefix(f[2], o); ok && (rest == "" || rest[0] == '/') {
				f[2] = rest
				break
			}
		}
		out = append(out, f[2])
	}
	return strings.Join(out, "\n")
}

// elsewhere reports whether a process belongs to a container on the target.
// The files that it names are inside of it.
func (d *discovery) elsewhere(p *procEntry) bool {
	if v, ok := d.inside[p.pid]; ok {
		return v
	}
	pid := strconv.Itoa(p.pid)
	container := func(pid string) string {
		if m := containerRE.FindSubmatch(d.procFile(pid, "cgroup")); m != nil {
			return string(m[1])
		}
		return ""
	}
	other := container(pid)
	out := other != "" && other != container("self")
	if !out {
		spaces := func(pid string) int {
			if m := pidSpacesRE.FindSubmatch(d.procFile(pid, "status")); m != nil {
				return len(strings.Fields(string(m[1])))
			}
			return 0
		}
		if n := spaces(pid); n > 1 && n > spaces("self") {
			out = engineRE.MatchString(d.belowOwn(string(d.procFile(pid, "cgroup"))))
		}
	}
	d.inside[p.pid] = out
	return out
}

var serviceRE = regexp.MustCompile(`/([^/\n]+\.service)(?:/[^\n]*)?$`)

// unitOf returns the system unit that a process belongs to, "" when it
// belongs to none.
func (d *discovery) unitOf(p *procEntry) string {
	for _, line := range strings.Split(string(d.procFile(strconv.Itoa(p.pid), "cgroup")), "\n") {
		if strings.Contains(line, "/user@") {
			return ""
		}
		if m := serviceRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			return m[1]
		}
	}
	return ""
}

// runs reports whether a process runs the program with the given name, by its
// program file and not only by its own name: a program that is started through a
// link with another name has the name of the link. The reason is set when that
// cannot be told for every process.
func (d *discovery) runs(name string) (bool, string) {
	s := &server{exe: names(regexp.QuoteMeta(name))}
	files := d.programFiles(s)
	reason := d.tableWhy
	for _, pid := range d.table.pids {
		p := d.table.byPID[pid]
		if p.thread || p.zombie {
			continue
		}
		is, why := d.isProgram(s, p, files)
		if is && !d.elsewhere(p) {
			return true, ""
		}
		if reason == "" {
			reason = why
		}
	}
	return false, reason
}

// join ties the running processes to the places that start them. One that
// belongs to no place becomes an instance of its own.
func (d *discovery) join(s *server, list *[]*startPoint, running []*procEntry, parents map[int]bool) {
	places := slices.Clone(*list)
	for _, p := range running {
		unit := ""
		if d.sd != nil {
			unit = d.unitOf(p)
		}
		args, argsWhy := d.argsOf(s, p)
		var match, hidden *startPoint
		for _, sp := range places {
			if sp.process || sp.argsWhy != "" {
				continue
			}
			if sp.made || d.under(p, parents) {
				if sp.made && d.under(p, parents) && (sp.unit == "" || sp.unit == unit) {
					match = sp
					break
				}
				continue
			}
			if sp.unit != "" && sp.unit != unit {
				if template, instance := splitInstance(unit); instance == "" || template != sp.unit {
					continue
				}
			}
			if s.interpreter == nil && sp.exe != "" && d.runsOther(s, p, sp.exe) {
				continue // the same options, and another build of the program
			}
			switch {
			case d.sameStart(s, sp, p, args, argsWhy):
				if match == nil || len(match.procs) > 0 && len(sp.procs) == 0 {
					match = sp
				}
			case argsWhy != "" && sp.unit != "" && args == nil && d.titleFits(s, sp, p):
				// The process hides its command line. The unit that it belongs
				// to says how it was started.
				hidden = sp
			}
		}
		if match == nil {
			match = hidden
		}
		if match != nil {
			match.procs = append(match.procs, p)
			continue
		}
		sp := &startPoint{place: place{kind: model.StartProcess, name: p.comm, unit: unit}, args: args, argsWhy: argsWhy, process: true, procs: []*procEntry{p}}
		sp.enabledWhy = "nothing that starts programs has this command line, so what started the process is not known"
		if unit != "" {
			sp.name = unit
			sp.enabledWhy = unit + " runs it with another command line than its files say"
		}
		sp.running = yes()
		if argsWhy == "" {
			start, err := s.parse(args)
			if err != nil {
				sp.argsWhy = err.Error()
			} else if start.idle {
				continue
			}
			sp.start = start
		}
		*list = append(*list, sp)
	}
	// A script that can start one command or another, depending on something
	// that this engine does not know, has shown which one it is.
	all := slices.Clone(*list)
	*list = slices.DeleteFunc(*list, func(sp *startPoint) bool {
		return len(sp.procs) == 0 && slices.ContainsFunc(all, func(o *startPoint) bool { return len(o.procs) > 0 && sp.insteadOf(&o.place) })
	})
	// Whether a place runs is known when every process is accounted for.
	loose := slices.ContainsFunc(*list, func(sp *startPoint) bool { return sp.process && len(sp.procs) > 0 })
	for _, sp := range *list {
		if sp.process || sp.running != nil || sp.waits {
			if sp.waits && len(sp.procs) > 0 && !sp.process {
				sp.running = yes()
			}
			continue
		}
		switch {
		case !d.c.live:
			sp.runningWhy = reasonOfflineRuntime
		case len(sp.procs) > 0:
			sp.running = yes()
		case d.table == nil:
			sp.runningWhy = d.tableWhy
		case sp.argsWhy != "" && loose:
			sp.runningWhy = "a process of the program runs, and whether it comes from here is not known"
		case d.table.why != "":
			sp.runningWhy = d.table.why
		default:
			sp.running = no()
		}
	}
}

// argsOf returns the arguments of a process, or why they are not known. nil
// arguments with a reason mean that the process has hidden them.
func (d *discovery) argsOf(s *server, p *procEntry) ([]string, string) {
	if p.argv == nil {
		return nil, "the command line of the process cannot be read"
	}
	if p.cut {
		data, err := d.c.t.ReadFile(d.ctx, "/proc/"+strconv.Itoa(p.pid)+"/cmdline", maxLaunchBytes)
		if err != nil {
			return nil, "the command line of the process is longer than this engine reads"
		}
		p.setArgs(data, false)
	}
	if args, ok := s.interpreted(p.argv); ok {
		return args, ""
	}
	title := p.title()
	if s.title == nil || !p.titled() || !s.title.MatchString(title) {
		if len(p.argv) == 0 {
			return nil, "the process has no command line"
		}
		// A title that was cut can have a rest of the old text behind it: sshd
		// started with "env -i" shows "sshd: /usr/sbin/sshd -f /etc/lon\0f\0". A path
		// with a blank in it is a name and no title.
		if strings.Contains(title, " ") && (p.titled() || s.title != nil && !strings.HasPrefix(title, "/")) {
			return nil, "the process has written over its command line"
		}
		return p.argv[1:], ""
	}
	if s.titleConfig || s.title.NumSubexp() == 0 || s.Name == "redis-server" || strings.HasPrefix(s.title.String(), `^smbd`) {
		return nil, "the process has written over its command line"
	}
	text := s.title.FindStringSubmatch(title)[1]
	if s.Name != "sshd" { // the title of sshd has an end that shows that it is whole
		if p.region == 0 {
			return nil, "the process has written over its command line, and this account cannot tell whether the end is missing"
		}
		// nginx leaves the last byte of the room free, and one more ends the text.
		if int64(len(title))+2 >= p.region {
			return nil, "the process has written over its command line, and the end is missing"
		}
	}
	return s.titleArgs(text)[1:], ""
}

// sameStart reports whether a process has the command line that a place would
// start.
func (d *discovery) sameStart(s *server, sp *startPoint, p *procEntry, args []string, argsWhy string) bool {
	if slices.Equal(sp.args, args) && argsWhy == "" {
		return true
	}
	// A title has the arguments with one space between two.
	if s.title != nil && !s.titleConfig && s.title.NumSubexp() == 1 {
		if m := s.title.FindStringSubmatch(p.title()); m != nil {
			return m[1] == strings.Join(append([]string{sp.argv[0]}, sp.args...), " ") ||
				strings.HasSuffix(m[1], " "+strings.Join(sp.args, " ")) && len(sp.args) > 0 && path.Base(firstField(m[1])) == path.Base(sp.argv[0]) &&
					len(m[1]) == len(firstField(m[1]))+1+len(strings.Join(sp.args, " "))
		}
	}
	return false
}

// runsOther reports whether a process runs another program file than the given
// one. An account that is not told goes by the command line.
func (d *discovery) runsOther(s *server, p *procEntry, file string) bool {
	own := p.exe
	if own == "" {
		word := p.argv0()
		if title := titleOf(s, p); title != "" {
			word = firstField(title)
		}
		own = d.program(word)
	}
	return own != "" && own != file
}

// titleFits reports whether the title of a process that hides its arguments
// speaks against a place.
func (d *discovery) titleFits(s *server, sp *startPoint, p *procEntry) bool {
	if s.titleConfig {
		config, err := d.configOf(s, sp.exe, sp.dir, sp.start, sp.env)
		return err == nil && len(config) == 1 && s.title.FindStringSubmatch(p.title())[1] == config[0]
	}
	return true
}

// complete fills in what follows from the start of an instance: the program
// file, the environment and the configuration file.
func (d *discovery) complete(s *server, sp *startPoint, files *programFiles) {
	if len(sp.procs) > 0 {
		p := sp.procs[0]
		switch {
		case p.exe != "":
			sp.exe, sp.exeWhy = p.exe, ""
		case sp.exe == "":
			sp.exeWhy = "this account is not told which file the process runs"
			if strings.HasPrefix(p.argv0(), "/") {
				if file := d.program(p.argv0()); file != "" {
					sp.exe, sp.exeWhy = file, ""
				}
			}
			if sp.exe == "" {
				if file := d.commandCalled(p.comm); file != "" {
					sp.exe, sp.exeWhy = file, ""
				}
			}
		}
		if sp.process {
			d.processEnvironment(s, sp, p)
			sp.dir = ""
			if dir, err := d.c.t.ReadLink(d.ctx, "/proc/"+strconv.Itoa(p.pid)+"/cwd"); err == nil && strings.HasPrefix(dir, "/") {
				sp.dir = dir
			}
			if s.titleConfig && sp.argsWhy != "" {
				if m := s.title.FindStringSubmatch(p.title()); m != nil && strings.HasPrefix(m[1], "/") {
					sp.config = []string{cleanAbs(m[1])}
				}
			}
		}
	}
	if sp.exe == "" && sp.exeWhy == "" {
		sp.exeWhy = "the command line is not known"
		if sp.argsWhy == "" {
			sp.exeWhy = "the program file is not found"
		}
	}
	sp.build = d.original(s, sp, files)
	mine := map[string]string{}
	for name, value := range sp.env {
		if s.readsVar(name) {
			mine[name] = value
		}
	}
	sp.env = mine
	if len(s.vars) == 0 {
		sp.envWhy = "" // it reads no variable that matters
	}
	switch {
	case sp.config != nil:
	case sp.argsWhy != "":
		sp.confWhy = sp.argsWhy
	case sp.envWhy != "":
		sp.confWhy = sp.envWhy
	case sp.exe == "":
		sp.confWhy = sp.exeWhy
	default:
		config, err := d.configOf(s, sp.build, sp.dir, sp.start, sp.env)
		if err != nil {
			sp.confWhy = confReason(err)
		}
		sp.config = config
	}
	if sp.confWhy == "" && len(sp.config) > 0 {
		sp.confWhy = sp.ownFiles
		if sp.confWhy == "" && sp.ownTmp && slices.ContainsFunc(sp.config, func(f string) bool {
			return strings.HasPrefix(f, "/tmp/") || strings.HasPrefix(f, "/var/tmp/")
		}) {
			sp.confWhy = "its configuration file is in a /tmp that only the service sees"
		}
		if sp.confWhy == "" {
			sp.confWhy = d.sameView(sp.procs, sp.config)
		}
	}
	if sp.confWhy == "" && len(sp.procs) > 0 {
		sp.confWhy = d.stale(sp, sp.files, "the files that say how it is started were changed")
	}
	if sp.confWhy != "" {
		sp.config = nil
	}
}

// original returns the program file that an instance is a copy of, or its own
// file. A copy has the same files compiled in.
func (d *discovery) original(s *server, sp *startPoint, files *programFiles) string {
	if sp.exe == "" || files.paths[sp.exe] && s.isExe(sp.exe) || s.interpreter != nil {
		return sp.exe
	}
	file := sp.exe
	id := d.c.identify(d.ctx, []string{file})[file]
	if len(sp.procs) > 0 && sp.procs[0].id.ino != 0 {
		file, id = "/proc/"+strconv.Itoa(sp.procs[0].pid)+"/exe", sp.procs[0].id
	}
	for i, o := range files.ids {
		if of := files.of[i]; !strings.HasPrefix(of, "/proc/") && (o.same(id) || o.size == id.size && d.begin(of) == d.begin(file) && d.begin(of) != "") {
			return of
		}
	}
	return sp.exe
}

// processEnvironment reads the variables of a process that the program looks
// at. Nothing else of the environment is kept.
func (d *discovery) processEnvironment(s *server, sp *startPoint, p *procEntry) {
	sp.env = map[string]string{}
	if len(s.vars) == 0 {
		return
	}
	file := "/proc/" + strconv.Itoa(p.pid) + "/environ"
	data, ok := d.c.readProcs(d.ctx, []string{file}, maxLaunchBytes)[file]
	if !ok {
		sp.envWhy = "this account cannot read the environment of the process"
		return
	}
	if s.title != nil && p.titled() && s.title.MatchString(p.title()) && s.Name != "sshd" && !strings.Contains(string(data), "=") {
		sp.envWhy = "the process has written over its environment"
		return
	}
	for _, v := range splitNUL(data) {
		if name, value, ok := strings.Cut(v, "="); ok && s.readsVar(name) {
			sp.env[name] = value
		}
	}
	d.c.hideVars(sp.env)
}

// stale returns why files say something else than a running process has read,
// "" when none of them was changed since it started.
func (d *discovery) stale(sp *startPoint, files []string, what string) string {
	since := int64(0)
	for _, p := range sp.procs {
		if p.start == 0 {
			return "" // the kernel does not tell when it started
		}
		if since == 0 || p.start < since {
			since = p.start
		}
	}
	if len(sp.procs) == 0 {
		return ""
	}
	var paths []string
	for _, f := range files {
		if !strings.HasPrefix(f, "/proc/") && !slices.Contains(paths, f) {
			paths = append(paths, f)
		}
	}
	for _, id := range d.c.identify(d.ctx, paths) {
		if id.changed() > since+changedSlack {
			return what + " after the program was started"
		}
	}
	return ""
}

// instance renders a start point.
func (d *discovery) instance(s *server, sp *startPoint, keys []string) model.Instance {
	out := model.Instance{Start: sp.kind, Name: printable(sp.name, 256)}
	unknown := func(part, reason string) {
		if reason = printable(reason, maxReasonLen); reason == "" {
			reason = "not collected"
		}
		out.Unknown = append(out.Unknown, model.UnknownFact{Path: part, Reason: reason})
	}
	enabled, enabledWhy := sp.enabled, sp.enabledWhy
	if (enabled == nil || !*enabled) && d.isAsked(sp) {
		if enabled != nil {
			enabledWhy = d.whoAsks(sp)
		}
		enabled = nil
	}
	if out.Enabled = enabled; enabled == nil {
		unknown(model.InstanceEnabled, enabledWhy)
	}
	if out.Running = sp.running; sp.running == nil {
		unknown(model.InstanceRunning, sp.runningWhy)
	}
	if sp.exe != "" && utf8Path(sp.exe) {
		out.Exe = sp.exe
	} else {
		unknown(model.InstanceExe, sp.exeWhy)
	}
	switch {
	case len(sp.procs) > 0 && sp.procs[0].exe != "":
		out.Replaced = model.Bool(slices.ContainsFunc(sp.procs, func(p *procEntry) bool { return d.replaced(p) || d.newerScript(s, p) }))
	case len(sp.procs) > 0 && sp.exe != "" && slices.ContainsFunc(sp.procs, func(p *procEntry) bool { return d.newer(sp.exe, p) }):
		out.Replaced = yes()
	case len(sp.procs) > 0 && sp.exe != "" && d.gone(sp.exe):
		out.Replaced = yes()
	case sp.running != nil && !*sp.running:
		out.Replaced = no()
	case len(sp.procs) == 0 && sp.running != nil:
		out.Replaced = no() // the next connection starts the program anew
	default:
		reason := sp.runningWhy
		if len(sp.procs) > 0 {
			reason = "this account is not told which file the process runs"
		}
		unknown(model.InstanceReplaced, reason)
	}
	if sp.argsWhy != "" {
		unknown(model.InstanceArgs, sp.argsWhy)
	} else {
		out.Args = append([]string{}, sp.start.shown...)
		if len(out.Args) > 250 {
			out.Args = out.Args[:250]
		}
		for i, a := range out.Args {
			out.Args[i] = printable(a, 1000)
		}
	}
	if sp.envWhy != "" {
		unknown(model.InstanceEnvironment, sp.envWhy)
	}
	if sp.confWhy != "" {
		unknown(model.InstanceConfig, sp.confWhy)
	} else {
		out.Config = append([]string{}, sp.config...)
		if slices.ContainsFunc(out.Config, func(f string) bool { return !utf8Path(f) }) {
			out.Config = nil
			unknown(model.InstanceConfig, "the name of its configuration file is not plain text")
		}
	}
	if listen, reason := d.listen(sp); reason != "" {
		unknown(model.InstanceListen, reason)
	} else {
		out.Listen = listen
	}
	if len(keys) == 0 {
		return out
	}
	if sp.settings.why != "" {
		unknown(model.InstanceSettings, sp.settings.why)
		return out
	}
	out.Settings = model.Settings{}
	for _, key := range keys {
		places, reason := cleanPlaces(key, sp.settings.places[key])
		if why := sp.settings.single[key]; why != "" {
			reason = why
		}
		if reason != "" {
			unknown(model.InstanceSetting(key), reason)
			continue
		}
		out.Settings[key] = places
	}
	return out
}

// utf8Path reports whether a path can stand in a document as it is.
func utf8Path(p string) bool { return len(p) <= 4096 && printable(p, 4096) == p }

// whoAsks says what starts a service that does not start on its own.
func (d *discovery) whoAsks(sp *startPoint) string {
	if u := d.sd; u != nil && u.units[sp.unit] != nil {
		for _, n := range u.units[sp.unit].names {
			if why := d.asker[strings.TrimSuffix(n, ".service")]; why != "" {
				return why
			}
		}
	}
	return "a script that starts on its own starts the service"
}

// isAsked reports whether a script starts the service of a start point.
func (d *discovery) isAsked(sp *startPoint) bool {
	if sp.process {
		return false
	}
	if sp.unit != "" {
		if d.sd == nil {
			return false
		}
		u := d.sd.units[sp.unit]
		if sp.kind == model.StartSocket {
			return d.asked[sp.name]
		}
		return u != nil && slices.ContainsFunc(u.names, func(n string) bool { return d.asked[strings.TrimSuffix(n, ".service")] })
	}
	return d.asked[strings.TrimSuffix(path.Base(sp.name), ".conf")]
}

// newer reports whether a program file was put there after a process of it has
// started. An account that is not told which file a process runs can see that.
func (d *discovery) newer(file string, p *procEntry) bool {
	id, ok := d.c.identify(d.ctx, []string{file})[file]
	return ok && p.start != 0 && id.changed() > p.start+changedSlack
}

// newerScript reports whether the script that an interpreter runs was changed
// after the process has started. An update of Webmin replaces miniserv.pl, and
// the program file of the process, perl, stays what it was.
func (d *discovery) newerScript(s *server, p *procEntry) bool {
	for _, arg := range p.argv {
		if s.isScript(arg) && strings.HasPrefix(arg, "/") {
			return d.newer(arg, p)
		}
	}
	return false
}

// gone reports whether a program file is not there any more, as after its package
// was removed. False also when nobody can say.
func (d *discovery) gone(file string) bool {
	found, _, err := d.c.exists(d.ctx, file)
	return err == nil && !found
}

// replaced reports whether the program file of a process is gone or another
// one stands in its place.
func (d *discovery) replaced(p *procEntry) bool {
	if p.deleted {
		return true
	}
	if ids := d.c.identify(d.ctx, []string{p.exe}); p.id.ino != 0 {
		if id, ok := ids[p.exe]; ok {
			return !id.same(p.id)
		}
	}
	return false
}

// listen returns the sockets that the processes of an instance listen on.
func (d *discovery) listen(sp *startPoint) ([]model.Listener, string) {
	if sp.running != nil && !*sp.running {
		return []model.Listener{}, ""
	}
	if len(sp.procs) == 0 {
		if sp.running == nil {
			return nil, sp.runningWhy
		}
		return nil, "another program listens for it"
	}
	out := []model.Listener{}
	procs := slices.Clone(sp.procs)
	for _, p := range sp.procs {
		// In some programs a process that the main one started listens.
		for _, pid := range d.table.pids {
			if c := d.table.byPID[pid]; c.ppid == p.pid && c.exe == p.exe && !c.zombie && len(procs) < len(sp.procs)+4 {
				procs = append(procs, c)
			}
		}
	}
	for _, p := range procs {
		pid := strconv.Itoa(p.pid)
		inodes, err := d.sockets(pid)
		if err != nil {
			return nil, "the sockets of the process cannot be read: " + cause(err)
		}
		if len(inodes) == 0 {
			continue
		}
		var tables []string
		for _, f := range procNetFiles {
			tables = append(tables, strings.Replace(f.path, "/proc/net/", "/proc/"+pid+"/net/", 1))
		}
		texts := d.c.readProcs(d.ctx, tables, 2<<20)
		if len(texts[tables[0]]) == 0 {
			return nil, "the sockets of the process cannot be read"
		}
		for i, f := range procNetFiles {
			data := texts[tables[i]]
			if len(data) >= 2<<20 {
				return nil, "the target has more sockets than this engine reads"
			}
			for _, line := range strings.Split(string(data), "\n") {
				f2 := strings.Fields(line)
				if len(f2) < 10 || f2[3] != f.state || !inodes[f2[9]] {
					continue
				}
				if l, ok := procNetAddress(f.proto, f2[1]); ok {
					out = append(out, l)
				}
			}
		}
	}
	return normalizeListeners(out), ""
}

// sockets returns the numbers of the sockets that a process has open.
func (d *discovery) sockets(pid string) (map[string]bool, error) {
	out := map[string]bool{}
	note := func(target string) {
		if inode, ok := strings.CutPrefix(target, "socket:["); ok {
			out[strings.TrimSuffix(inode, "]")] = true
		}
	}
	if r, ok := d.c.t.(interface {
		openFiles(ctx context.Context, pid string) ([]string, error)
	}); ok {
		targets, err := r.openFiles(d.ctx, pid)
		for _, target := range targets {
			note(target)
		}
		return out, err
	}
	dir := "/proc/" + pid + "/fd"
	entries, err := d.c.t.ReadDir(d.ctx, dir)
	if err != nil {
		return nil, err
	}
	if len(entries) > 20000 {
		return nil, errors.New("it has too many open files")
	}
	for _, e := range entries {
		if target, err := d.c.t.ReadLink(d.ctx, dir+"/"+e.Name); err == nil {
			note(target)
		}
	}
	return out, nil
}

// procNetAddress reads an address of /proc/net/tcp: hexadecimal, in words of
// the byte order of the machine.
func procNetAddress(proto, text string) (model.Listener, bool) {
	addr, port, ok := strings.Cut(text, ":")
	n, err1 := strconv.ParseUint(port, 16, 16)
	raw, err2 := hex.DecodeString(addr)
	if !ok || err1 != nil || err2 != nil || len(raw) != 4 && len(raw) != 16 {
		return model.Listener{}, false
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return model.Listener{Proto: proto, Address: net.IP(raw).String(), Port: int(n)}, true
}

// dropTwice leaves out start points that say the same: a unit whose three
// commands are three ways to the same start.
func dropTwice(list []*startPoint) []*startPoint {
	var out []*startPoint
	for _, sp := range list {
		if !slices.ContainsFunc(out, func(o *startPoint) bool {
			return o.kind == sp.kind && o.name == sp.name && o.argsWhy == sp.argsWhy && len(sp.procs) == 0 && len(o.procs) == 0 && o.exe == sp.exe &&
				(sp.argsWhy != "" || slices.Equal(o.args, sp.args) && fmt.Sprint(o.env) == fmt.Sprint(sp.env))
		}) {
			out = append(out, sp)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].kind != out[j].kind {
			return slices.Index(model.StartKinds(), out[i].kind) < slices.Index(model.StartKinds(), out[j].kind)
		}
		return out[i].name < out[j].name
	})
	return out
}
