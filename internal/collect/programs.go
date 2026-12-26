package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// Programs that no distribution packages: Confluence below /opt, a print server in a home
// directory, a web application, and the packages that a maker builds himself. The closed
// table in programtable.go says for each one how a process, a unit, a usual directory or
// the web server leads to its directory, which one file is read there, and which pattern
// is the version. Nothing else of the directory is read, and nothing is searched for.
//
// The rules:
//
//   - A directory counts when the file with the version, or another file that only this
//     program has, is in it. A directory that the account may not enter is unknown.
//   - A file that belongs to a package of the distribution is left to the rows of the
//     distribution.
//   - A link that leads out of the directory of the program is not followed.
//   - A process that runs in a container of the target names files that only the container
//     has. It is said, and the container is a target of its own.
//   - Command lines, units and configuration files can hold secrets. Only paths are taken
//     from them, and none of their text goes into a reason.
//
// The commands are few: the list of processes, two or three for the units, and about ten
// when a program is there, however many there are (programs_test.go counts them).

func init() {
	partReaders = append(partReaders, PartReader{Kind: model.PartProgram, Read: readPrograms})
}

const (
	// maxVersionBytes is what is read of a file with a version: its beginning.
	maxVersionBytes = 64 << 10
	// maxLogBytes is the longest log that is read.
	maxLogBytes = 1 << 20
	// maxPlaces bounds the directories that are looked at for all programs.
	maxPlaces = 1500
	// maxAncestors is how many directories above a path of a command line are looked at.
	maxAncestors = 6
	// maxWebDirs bounds the directories below one web root.
	maxWebDirs = 100
	// maxUnitFiles bounds the units and scripts that are read.
	maxUnitFiles = 120
)

// programEntry is one program of the closed table.
type programEntry struct {
	// name is the one that rows use, title the one for a person.
	name, title string
	// runs matches the command line of the process that is the program, and the text of a
	// unit or an init script that starts it. The directory is one of those above the paths
	// in it. Nil when no process tells.
	runs *regexp.Regexp
	// inside matches a server that can have this program inside, as Tomcat has. It leads to the
	// directory, and nothing is said when the program is not there.
	inside *regexp.Regexp
	// usual are the directories that the maker names in his documentation. The last part
	// may have a wildcard.
	usual []string
	// web is true for an application that a web server serves. It is looked for in the
	// directories that the configuration of the web server names.
	web bool
	// mark is a file that only this program has in this place. Empty: the first of files.
	mark string
	// files hold the version. The first one that is there counts.
	files []versionFile
	// packages are those of the maker.
	packages []makerPackage
	// shipped matches further packages that a maker builds. A file of one of them is
	// judged like one that no package has: no distribution has rows about it.
	shipped *regexp.Regexp
	// patches finds in the text of the file with the version the repairs that leave the
	// version as it was. Nil: the file does not name them, and nobody looks.
	patches func(text string) []string
	// part is true for a program that others bring along: in the directory of another
	// program of the table it is not reported, because nobody updates it alone.
	part bool
	// file is true when only the program file of the process leads to the directory, and
	// not everything that its command line names. Java is an example.
	file bool
}

// versionFile is a file that says which version a program has.
type versionFile struct {
	// file is its path below the directory. With inName the last part is a pattern as in
	// a shell, and only the names in its directory are read.
	file   string
	inName bool
	// of is what the file has to hold to be the one of this program. The sister products
	// of a maker have the same files. Nil: nothing else has this file.
	of *regexp.Regexp
	// version finds the version. Its groups are put together with dots.
	version *regexp.Regexp
	// form brings it into the form that the rows have. Nil: it is in it.
	form  func(string) string
	found string
	// ofSub is true when inName means the name of a directory.
	ofSub bool
	// member is the file inside of the archive that file is. The manifest stands at the
	// beginning of an archive of Java, so it is read without the rest.
	member string
	// ofDir is true when the name of the directory of the program is all that tells.
	ofDir bool
	// last is true for a log: the last line that fits counts, so the file is read as a
	// whole. One that is longer than maxLogBytes is unknown.
	last bool
}

// makerPackage is a package that the maker of a program builds.
type makerPackage struct {
	name *regexp.Regexp
	// version finds the version in the one of the package. A package whose version does
	// not match was built by somebody else, and the rows of the distribution decide.
	version *regexp.Regexp
	form    func(string) string
	// alone is true when no distribution has a package of this name. Then a version that
	// does not match is one that the engine does not know, and that is said.
	alone bool
}

// versionOf puts the groups of a match together: "16.7.2", or "22", "0" and "5".
func versionOf(re *regexp.Regexp, form func(string) string, text string) string {
	m := re.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	var parts []string
	for _, g := range m[1:] {
		if g != "" {
			parts = append(parts, g)
		}
	}
	v := strings.Join(parts, ".")
	if form != nil {
		v = form(v)
	}
	if len(v) > 64 || !programVersionRE.MatchString(v) {
		return ""
	}
	return v
}

// programVersionRE is what may be a version. A file of a target can hold anything.
var programVersionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_~-]{0,63}$`)

// programs is the state of one search.
type programs struct {
	s       *partSearch
	c       *collector
	ctx     context.Context
	kind    model.PartKind
	entries []*programEntry

	// dirs are the directories where a program may be, in the order they were found.
	dirs  map[*programEntry][]string
	runs  map[*programEntry]bool // a process of it runs on the target itself
	total int

	out     []model.Part
	unknown []model.UnknownFact
}

func newPrograms(ctx context.Context, t Transport, facts *model.Facts, kind model.PartKind) *programs {
	s := partSearchOf(ctx, t, facts)
	return &programs{s: s, c: s.c, ctx: ctx, kind: kind, dirs: map[*programEntry][]string{}, runs: map[*programEntry]bool{}}
}

func readPrograms(ctx context.Context, t Transport, facts *model.Facts, want func(string) bool) ([]model.Part, []model.UnknownFact, error) {
	p := newPrograms(ctx, t, facts, model.PartProgram)
	for i := range programTable {
		if want(programTable[i].name) {
			p.entries = append(p.entries, &programTable[i])
		}
	}
	if len(p.entries) == 0 {
		return nil, nil, nil
	}
	p.fromPackages()
	p.fromProcesses()
	p.fromUnits()
	p.fromUsual()
	p.fromWeb()
	p.look()
	return p.out, joinReasons(p.unknown), ctx.Err()
}

// joinReasons puts the reasons about one program together: a path is unknown once.
func joinReasons(list []model.UnknownFact) []model.UnknownFact {
	var out []model.UnknownFact
	for _, u := range list {
		i := slices.IndexFunc(out, func(o model.UnknownFact) bool { return o.Path == u.Path })
		if i < 0 {
			out = append(out, u)
		} else if len(out[i].Reason)+len(u.Reason) < maxReasonLen {
			out[i].Reason += "; " + u.Reason
		}
	}
	return out
}

// unsure notes that a program, or with an empty name all of them, could not be looked for.
func (p *programs) unsure(name, format string, args ...any) {
	u := model.UnknownFact{Path: model.UnknownParts(p.kind, name), Reason: printable(fmt.Sprintf(format, args...), maxReasonLen)}
	if !slices.Contains(p.unknown, u) {
		p.unknown = append(p.unknown, u)
	}
}

// add notes a directory where a program may be.
func (p *programs) add(e *programEntry, dir string) {
	dir = cleanAbs(dir)
	if dir == "/" || checkTargetPath(dir) != nil || slices.Contains(p.dirs[e], dir) || p.total >= maxPlaces {
		return
	}
	p.total++
	p.dirs[e] = append(p.dirs[e], dir)
}

// --- packages of makers --------------------------------------------------------------------

// fromPackages finds the programs that their makers ship as packages.
func (p *programs) fromPackages() {
	if p.c.facts.Pkg == nil {
		if slices.ContainsFunc(p.entries, func(e *programEntry) bool { return len(e.packages) > 0 }) {
			p.unsure("", "the list of packages cannot be read, so programs whose makers ship them as packages were not looked for")
		}
		return
	}
	names := sortedKeys(p.c.facts.Pkg)
	for _, e := range p.entries {
		for _, mp := range e.packages { // the first one that is there counts
			n := len(p.out)
			for _, name := range names {
				if !mp.name.MatchString(name) {
					continue
				}
				if v := versionOf(mp.version, mp.form, p.c.facts.Pkg[name].Version); v != "" {
					p.out = append(p.out, model.Part{Kind: model.PartProgram, Name: e.name, Version: v, Place: "the package " + name, Found: "metadata"})
				} else if mp.alone {
					p.out = append(p.out, model.Part{Kind: model.PartProgram, Name: e.name, Why: "the version of the package is written in a form that the engine does not know", Place: "the package " + name, Found: "metadata"})
				}
			}
			if len(p.out) > n {
				break
			}
		}
	}
}

// --- processes -----------------------------------------------------------------------------

// psProgramArgvs print the number and the full command line of every process.
var psProgramArgvs = [][]string{
	{"ps", "-e", "-ww", "-o", "pid=,args="},
	{"ps", "-o", "pid,args"},
}

var psArgsLineRE = regexp.MustCompile(`^\s*([0-9]+)\s+(\S.*)$`)

// commandLinesByPID returns the command line of every process that this account can see.
func (c *collector) commandLinesByPID(ctx context.Context) (map[string]string, error) {
	for _, argv := range psProgramArgvs {
		res, err := c.run(ctx, argv...)
		if errors.Is(err, ErrCommandNotFound) {
			break
		}
		if err != nil || res.ExitCode != 0 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		out := map[string]string{}
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			if m := psArgsLineRE.FindStringSubmatch(line); m != nil {
				out[m[1]] = m[2]
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	links, err := c.exeLinks(ctx)
	if err != nil {
		return nil, err
	}
	if len(links) == 0 || len(links) > maxTableProcs {
		return nil, fmt.Errorf("/proc lists %d processes", len(links))
	}
	var files []string
	for pid := range links {
		files = append(files, fmt.Sprintf("/proc/%d/cmdline", pid))
	}
	slices.Sort(files)
	out := map[string]string{}
	for file, data := range c.readProcs(ctx, files, maxTableArgs) {
		out[path.Base(path.Dir(file))] = strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
	}
	return out, ctx.Err()
}

func (p *programs) fromProcesses() {
	if !p.c.live || !slices.ContainsFunc(p.entries, func(e *programEntry) bool { return e.runs != nil || e.inside != nil }) {
		return
	}
	lines, err := p.s.processes(p.ctx)
	if err != nil {
		p.unsure("", "the processes cannot be listed, so programs in directories of their own were not looked for: %s", why(err))
		return
	}
	if _, ok := lines["1"]; !ok {
		p.unsure("", "this account cannot see the processes of others, so programs in directories of their own can be missing")
	}
	type hit struct {
		e   *programEntry
		pid string
	}
	var hits []hit
	pids := map[string]bool{}
	for _, pid := range sortedKeys(lines) {
		for _, e := range p.entries {
			if e.runs != nil && e.runs.MatchString(lines[pid]) || e.inside != nil && e.inside.MatchString(lines[pid]) {
				hits = append(hits, hit{e, pid})
				pids[pid] = true
			}
		}
	}
	if len(hits) == 0 {
		return
	}
	inside, links := p.s.about(p.ctx, sortedKeys(pids))
	for _, h := range hits {
		if inside[h.pid] {
			if h.e.inside != nil {
				continue // the reader of the libraries says that Java runs in a container
			}
			p.unsure(h.e.name, "a process of %s runs in a container of this machine, and its files are inside of it: scan the container as a target of its own", h.e.title)
			continue
		}
		p.runs[h.e] = h.e.inside == nil
		text := links[h.pid+"/exe"]
		if h.e.file {
			if first, _, _ := strings.Cut(lines[h.pid], " "); text == "" {
				text = first
			}
		} else {
			text = lines[h.pid] + " " + text + " " + links[h.pid+"/cwd"]
		}
		p.above(h.e, text)
	}
}

var procLinkRE = regexp.MustCompile(`^/proc/([0-9]+)/(exe|cwd) '/proc/[0-9]+/(?:exe|cwd)' -> '([^']*)'$`)

// procLinks returns the program file and the directory of processes, by "<pid>/exe" and
// "<pid>/cwd". An account without rights sees those of its own processes only.
func (c *collector) procLinks(ctx context.Context, pids []string) map[string]string {
	out := map[string]string{}
	var links []string
	for _, pid := range pids[:min(len(pids), bulkSize/2)] {
		links = append(links, "/proc/"+pid+"/exe", "/proc/"+pid+"/cwd")
	}
	put := func(pid, name, target string) {
		if target = strings.TrimSuffix(target, " (deleted)"); strings.HasPrefix(target, "/") {
			out[pid+"/"+name] = target
		}
	}
	if r, ok := c.t.(interface {
		linksOf(ctx context.Context, links []string) string
	}); ok {
		for _, line := range strings.Split(r.linksOf(ctx, links), "\n") {
			if m := procLinkRE.FindStringSubmatch(line); m != nil {
				put(m[1], m[2], m[3])
			}
		}
		return out
	}
	for _, l := range links {
		if target, err := c.t.ReadLink(ctx, l); err == nil {
			put(path.Base(path.Dir(l)), path.Base(l), target)
		}
	}
	return out
}

// linksOf prints where links lead with one command. Those that cannot be read are left out.
func (r remoteFS) linksOf(ctx context.Context, links []string) string {
	res, err := r.run(ctx, append([]string{"stat", "-c", "%n %N", "--"}, links...), DefaultCommandTimeout, 0)
	if err != nil {
		return ""
	}
	return string(res.Stdout)
}

// containerProcesses returns those of the processes that run in a container of the target.
func (c *collector) containerProcesses(ctx context.Context, pids []string) map[string]bool {
	d := &discovery{c: c, ctx: ctx, inside: map[int]bool{}, procFiles: map[string][]byte{}}
	files := []string{"/proc/self/cgroup", "/proc/self/status"}
	for _, pid := range pids {
		files = append(files, "/proc/"+pid+"/cgroup", "/proc/"+pid+"/status")
	}
	for i := 0; i < len(files); i += bulkSize {
		some := files[i:min(len(files), i+bulkSize)]
		got := c.readProcs(ctx, some, 16<<10)
		for _, f := range some {
			d.procFiles[strings.TrimPrefix(path.Dir(f), "/proc/")+"/"+path.Base(f)] = got[f]
		}
	}
	out := map[string]bool{}
	for _, pid := range pids {
		n := 0
		if _, err := fmt.Sscan(pid, &n); err == nil && d.elsewhere(&procEntry{pid: n}) {
			out[pid] = true
		}
	}
	return out
}

// pathInTextRE finds the absolute paths in a command line or in a script.
var pathInTextRE = regexp.MustCompile(`(?:^|[\s"'=:,;(\[])(/[A-Za-z0-9_.@+~/%-]{2,400})`)

// above notes the directories above every path in a text as places of a program.
func (p *programs) above(e *programEntry, text string) {
	for _, m := range pathInTextRE.FindAllStringSubmatch(text, 200) {
		dir := cleanAbs(m[1])
		for range maxAncestors {
			if notADirectoryOf[dir] {
				break
			}
			p.add(e, dir)
			dir = path.Dir(dir)
		}
	}
}

// notADirectoryOf are directories that hold no program themselves.
var notADirectoryOf = wordSet("/", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev", "/proc", "/sys", "/run", "/tmp", "/var", "/var/log", "/var/lib", "/var/run", "/var/tmp",
	"/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/share", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/local/share", "/home", "/opt", "/srv", "/mnt")

// --- units and scripts ---------------------------------------------------------------------

const (
	localUnits    = "/etc/systemd/system"
	builtUnits    = "/usr/local/lib/systemd/system"
	sysvInitDir   = "/etc/init.d"
	maxUnitLength = 128 << 10
)

// fromUnits reads the units and scripts that an installer or an administrator put there.
// Those of packages lie elsewhere and are links here.
func (p *programs) fromUnits() {
	var there []string
	dirs := []string{localUnits, builtUnits, sysvInitDir}
	p.c.look(p.ctx, dirs)
	for _, dir := range dirs {
		if fi, err := p.c.stat(p.ctx, dir); err == nil && fi.IsDir {
			there = append(there, dir)
		} else if err != nil && !isNotExist(err) {
			p.unsure("", "programs that a unit starts can be missing: %s", why(err))
		}
	}
	if len(there) == 0 {
		return
	}
	tree, err := p.c.listDirs(p.ctx, there)
	if err != nil {
		p.unsure("", "programs that a unit starts can be missing: %s", why(err))
		return
	}
	var files []string
	for _, dir := range there {
		for _, e := range tree[dir] {
			if e.IsDir || e.IsSymlink || dir != sysvInitDir && !strings.HasSuffix(e.Name, ".service") {
				continue
			}
			if dir == sysvInitDir && !scriptNameRE.MatchString(e.Name) {
				continue
			}
			if len(files) < maxUnitFiles {
				files = append(files, dir+"/"+e.Name)
			}
		}
	}
	p.c.prefetchSome(p.ctx, files)
	for _, file := range files {
		data, err := p.c.readFile(p.ctx, file, maxUnitLength)
		if err != nil {
			if !isNotExist(err) {
				p.unsure("", "a program that %s starts can be missing: %s", file, why(err))
			}
			continue
		}
		text := path.Base(file) + "\n" + withoutComments(string(data))
		for _, e := range p.entries {
			if e.runs != nil && e.runs.MatchString(text) {
				p.above(e, text)
			}
		}
	}
}

// listDirs lists directories, and returns none that is not there.
func (c *collector) listDirs(ctx context.Context, dirs []string) (map[string][]DirEntry, error) {
	out := map[string][]DirEntry{}
	r, bulk := c.t.(interface {
		listMany(ctx context.Context, dirs []string) map[string][]DirEntry
	})
	for i := 0; bulk && i < len(dirs); i += bulkSize / 2 {
		for dir, entries := range r.listMany(ctx, dirs[i:min(len(dirs), i+bulkSize/2)]) {
			out[dir] = entries
		}
	}
	for _, dir := range dirs {
		if _, ok := out[dir]; ok {
			continue
		}
		entries, err := c.readDir(ctx, dir)
		if err != nil && !isNotExist(err) {
			return nil, reasonFor(dir, err)
		}
		out[dir] = entries
	}
	return out, nil
}

func reasonFor(p string, err error) error { return fmt.Errorf("%s: %w", p, err) }

// listMany lists directories with one command. nil means that the output is not complete.
func (r remoteFS) listMany(ctx context.Context, dirs []string) map[string][]DirEntry {
	argv := append([]string{"find", "-H"}, dirs...)
	argv = append(argv, "-mindepth", "1", "-maxdepth", "1", "-exec", "stat", "-c", "%f %n", "--", "{}", "+")
	res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	return entriesOf(dirs, string(res.Stdout))
}

// entriesOf reads lines of a raw mode and a path. nil for a line of another form.
func entriesOf(dirs []string, text string) map[string][]DirEntry {
	out := map[string][]DirEntry{}
	for _, dir := range dirs {
		out[dir] = []DirEntry{}
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		mode, full, ok := strings.Cut(line, " ")
		var m uint32
		if _, err := fmt.Sscanf(mode, "%x", &m); !ok || err != nil || !strings.HasPrefix(full, "/") {
			return nil
		}
		dir, name := path.Split(full)
		dir = strings.TrimSuffix(dir, "/")
		if _, asked := out[dir]; !asked || name == "" {
			return nil
		}
		out[dir] = append(out[dir], DirEntry{Name: name, IsDir: m&sIFMT == sIFDIR, IsSymlink: m&sIFMT == sIFLNK})
	}
	for _, entries := range out {
		sortDirEntries(entries)
	}
	return out
}

// refused notes a directory of a program that nobody could look into. A target without the
// commands refuses every directory for one reason, and that is one sentence and not one for
// each program.
func (p *programs) refused(name, dir string, err error) {
	if errors.Is(err, ErrCommandNotFound) {
		p.unsure("", "the target has no command that lists a directory, so the directories of programs were not looked at")
		return
	}
	p.unsure(name, "%s: %s", hideHome(dir), cause(err))
}

// --- usual directories ---------------------------------------------------------------------

func (p *programs) fromUsual() {
	var parents []string
	for _, e := range p.entries {
		for _, dir := range e.usual {
			if !hasGlobMeta(dir) {
				p.add(e, dir)
			} else if parent := path.Dir(dir); !slices.Contains(parents, parent) {
				parents = append(parents, parent)
			}
		}
	}
	p.c.look(p.ctx, parents)
	var there []string
	denied := map[string]error{}
	for _, dir := range parents {
		if fi, err := p.c.stat(p.ctx, dir); err == nil && fi.IsDir {
			there = append(there, dir)
		} else if err != nil && !isNotExist(err) {
			denied[dir] = err
		}
	}
	tree, err := p.c.listDirs(p.ctx, there)
	if err != nil {
		// One of them cannot be listed. Each is asked on its own.
		tree = map[string][]DirEntry{}
		for _, dir := range there {
			if entries, err := p.c.readDir(p.ctx, dir); err == nil {
				tree[dir] = entries
			} else if !isNotExist(err) {
				denied[dir] = err
			}
		}
	}
	for _, e := range p.entries {
		for _, dir := range e.usual {
			if !hasGlobMeta(dir) {
				continue
			}
			parent := path.Dir(dir)
			if err := denied[parent]; err != nil {
				p.refused(e.name, parent, err)
			}
			for _, entry := range tree[parent] {
				if ok, _ := path.Match(path.Base(dir), entry.Name); ok && (entry.IsDir || entry.IsSymlink) {
					p.add(e, parent+"/"+entry.Name)
				}
			}
		}
	}
}

// --- web applications ----------------------------------------------------------------------

// Configuration of web servers: the main files, and the directories whose files they include by default.
// Debian: https://wiki.debian.org/Apache. Red Hat and nginx.org keep theirs in conf.d.
var (
	webFiles = []string{"/etc/nginx/nginx.conf", "/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/etc/httpd/conf/httpd.conf", "/usr/local/apache2/conf/httpd.conf", "/usr/local/nginx/conf/nginx.conf"}
	webDirs  = []string{"/etc/nginx/conf.d", "/etc/nginx/sites-enabled", "/etc/nginx/http.d", "/etc/apache2/sites-enabled", "/etc/apache2/conf-enabled", "/etc/apache2/conf.d", "/etc/apache2/vhosts.d",
		"/etc/httpd/conf.d", "/etc/httpd/vhosts.d", "/usr/local/apache2/conf/extra", "/usr/local/nginx/conf/conf.d"}
	// DocumentRoot and Alias of Apache, root and alias of nginx.
	webRootRE = regexp.MustCompile(`(?im)(?:^|[{;])[ \t]*(?:DocumentRoot|(?:Script)?Alias[ \t]+\S+|root|alias)[ \t]+["']?(/[A-Za-z0-9_.@+/-]{1,300})["']?[ \t]*(?:;|$)`)
)

// fromWeb looks for web applications in every directory that a web server serves: in the
// directory itself, in the one above it (Drupal keeps the program there) and in those
// directly below.
func (p *programs) fromWeb() {
	var apps []*programEntry
	for _, e := range p.entries {
		if e.web {
			apps = append(apps, e)
		}
	}
	if len(apps) == 0 {
		return
	}
	web := p.s.webPlaces(p.ctx)
	for _, reason := range web.missing {
		p.unsure("", "%s", reason)
	}
	for _, dir := range web.dirs {
		for _, e := range apps {
			p.add(e, dir)
		}
	}
}

// webPlaces are the directories where a web application can be.
type webPlaces struct {
	dirs    []string
	missing []string // why some can be missing
}

func (w *webPlaces) say(format string, args ...any) {
	if reason := fmt.Sprintf(format, args...); !slices.Contains(w.missing, reason) {
		w.missing = append(w.missing, reason)
	}
}

func (s *partSearch) webPlaces(ctx context.Context) *webPlaces {
	if s.web != nil {
		return s.web
	}
	w := &webPlaces{}
	s.web = w
	roots := w.roots(ctx, s.c)
	if len(roots) == 0 {
		return w
	}
	s.c.look(ctx, roots)
	var there []string
	for _, r := range roots {
		if fi, err := s.c.stat(ctx, r); err == nil && fi.IsDir {
			there = append(there, r)
		} else if err != nil && !isNotExist(err) {
			w.say("web applications can be missing: %s", why(err))
		}
	}
	tree, err := s.c.listDirs(ctx, there)
	if err != nil { // one of them cannot be listed, so each is asked on its own
		tree = map[string][]DirEntry{}
		for _, r := range there {
			if tree[r], err = s.c.readDir(ctx, r); err != nil {
				w.say("web applications can be missing: %s", reasonAt(r, err))
			}
		}
	}
	for _, r := range there {
		dirs := []string{r}
		if up := path.Dir(r); !notADirectoryOf[up] {
			dirs = append(dirs, up)
		}
		for _, entry := range tree[r] {
			if (entry.IsDir || entry.IsSymlink) && !strings.HasPrefix(entry.Name, ".") && len(dirs) < maxWebDirs {
				dirs = append(dirs, r+"/"+entry.Name)
			}
		}
		w.dirs = append(w.dirs, dirs...)
	}
	return w
}

// roots returns the directories that the configuration of a web server names.
func (w *webPlaces) roots(ctx context.Context, c *collector) []string {
	c.look(ctx, slices.Concat(webFiles, webDirs))
	var files, dirs []string
	for _, f := range webFiles {
		if fi, err := c.stat(ctx, f); err == nil && !fi.IsDir {
			files = append(files, f)
		} else if err != nil && !isNotExist(err) {
			w.say("web applications were not looked for in every place: %s", why(err))
		}
	}
	for _, d := range webDirs {
		if fi, err := c.stat(ctx, d); err == nil && fi.IsDir {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) > 0 {
		tree, err := c.listDirs(ctx, dirs)
		if err != nil {
			w.say("web applications were not looked for in every place: %s", why(err))
		}
		for _, d := range dirs {
			for _, e := range tree[d] {
				if !e.IsDir && !strings.HasPrefix(e.Name, ".") && len(files) < 200 {
					files = append(files, d+"/"+e.Name)
				}
			}
		}
	}
	c.prefetchSome(ctx, files)
	var roots []string
	for _, f := range files {
		data, err := c.readFile(ctx, f, DefaultMaxFileBytes)
		if err != nil {
			if !isNotExist(err) {
				w.say("web applications were not looked for in every place: %s", reasonAt(f, err))
			}
			continue
		}
		for _, m := range webRootRE.FindAllStringSubmatch(string(data), 500) {
			if dir := cleanAbs(m[1]); !notADirectoryOf[dir] && !slices.Contains(roots, dir) && len(roots) < 50 {
				roots = append(roots, dir)
			}
		}
	}
	return roots
}
