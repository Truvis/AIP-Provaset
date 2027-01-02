package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// What runs on a target (SPEC section 4, "running"): the programs with their packages,
// ports and accounts, which installed packages something uses, and what is known about those
// that nothing was seen to use. It is a look at /proc, at the units of systemd, at the jobs
// (starters.go), at the files of some packages (pkgfiles.go) and at the owners of files, some
// thirty commands whatever the number of processes.
//
// No command line is read, but for the first word of a process with the name busybox, which is
// the name of one of its programs (busyboxParts). Paths stay here: what leaves are the names of programs and
// packages, and the place of a program that no package brought, where the directory of a
// person is written as "~".

const (
	// runningTime bounds the look.
	runningTime = 150 * time.Second
	// maxUsedFiles is how many different files are looked up, and maxShownPrograms how many
	// programs a report has.
	maxUsedFiles     = 4000
	maxShownPrograms = 500
	maxShownPorts    = 500
	maxMapsBytes     = 256 << 10
	// maxSocketProcs is for a target without ss, where the open files of each process are
	// listed to find out who listens.
	maxSocketProcs = 40
)

// mapsProgram prints for each file /proc/<n>/maps its name behind "> ", and then every
// file of the system that is mapped there, once. Nothing below /home, /tmp or /root is
// printed. The kernel writes a line break in a name as \012.
const mapsProgram = `FNR==1{print "> " FILENAME;split("",s)}{i=index($0," /");if(i){p=substr($0,i+1);if(p~/^\/(usr|opt|lib|lib32|lib64|libx32|bin|sbin|etc|var\/lib|srv|snap)\// && !(p in s)){s[p];print p}}}`

const groupProgram = `{print FILENAME " " $0}`

// usedFileRE is the same choice for a target without awk.
var usedFileRE = regexp.MustCompile(`^/(?:usr|opt|lib|lib32|lib64|libx32|bin|sbin|etc|var/lib|srv|snap)/`)

// Running reads what runs on a target. wanted are the installed packages in which flaws were
// found, with those that were built from the same sources: about these the answer says why
// nobody knows whether they are used, or that they are not. It never fails: what could not be
// read stands in NotKnown. Nil is the answer for a target on which nothing runs. facts.Depends
// is filled in when it is missing.
func Running(ctx context.Context, t Transport, facts *model.Facts, wanted []string) *model.RunningFact {
	if !t.Live() {
		return nil
	}
	most := runningTime
	if end, ok := ctx.Deadline(); ok {
		most = min(most, time.Until(end)/3)
	}
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	r := &runLook{
		c: &collector{t: t, live: true, facts: &model.Facts{OS: facts.OS, Pkg: facts.Pkg, Depends: facts.Depends}}, ctx: ctx,
		byPID: map[int]*runs{}, owner: map[string]string{}, groups: map[string]*model.RunningProgram{}, uses: map[string]*model.PackageUse{}, access: map[string]*access{},
	}
	for _, name := range wanted {
		if _, installed := facts.Pkg[name]; installed && validPkgToken(name) {
			r.wanted = append(r.wanted, name)
		}
	}
	slices.Sort(r.wanted)
	r.programNames()
	about := r.lookFiles(ctx)
	r.processes(about)
	if len(r.byPID) == 0 && len(r.bins) == 0 {
		r.ports() // a target without the usual programs is asked no more
		return r.fact()
	}
	if len(r.bins) == 0 {
		r.unknown("the programs of this machine cannot be listed, so it is not known what its jobs start")
	}
	r.units()
	r.starters()
	r.moreUnits()
	r.anyAccount()
	r.capabilities()
	r.ports()
	r.owners() // what is used is known then, whatever becomes of the rest
	if len(r.wanted) > 0 {
		r.web = r.runsOne(webRE)
		r.packageLists()
		r.names()
		r.lastAccess(about)
		r.owners()
	}
	facts.Depends = r.c.facts.Depends
	return r.fact()
}

type runLook struct {
	c   *collector
	ctx context.Context
	why []string

	wanted []string
	// bins are the programs of the usual directories by their names, and usrMerged is true when
	// /bin is /usr/bin.
	bins      map[string][]string
	usrMerged bool
	boot      int64
	homes     []string // the directories of people
	// accountsSeen are the accounts of which the target has told the directory.
	accountsSeen map[string]bool

	byPID map[int]*runs
	// hidden is the number of programs that this account may not look into.
	hidden  int
	service map[string]*sdService
	setuid  []string
	free    []model.OpenPort // nobody knows whose
	// blind is true when the libraries of a program could not be read, and noPorts when nobody
	// knows which program has which port.
	blind, noPorts bool
	ownersHidden   bool // nobody knows which package a file belongs to
	// jobsHidden is true when not everything could be read that starts programs, and capsHidden
	// when nobody knows which programs have capabilities. capable are packages that may have.
	jobsHidden, capsHidden bool
	capable                []string

	begun       map[string]begin // program files that something starts
	scripts     []string         // files that start other programs
	more        []askUnit
	web         string            // the web server that runs
	webHidden   bool              // nobody knows which pages it gives to others
	noCron      bool              // its files start nothing, because it does not run
	named       map[string]string // programs that are named by something that starts on its own
	paths       map[string]string // files that it names by their paths
	followed    map[string]bool   // those of them that were looked through
	wantedNames []string

	lists         map[string]*packageFiles
	ownerOfWanted map[string]string   // programs of the wanted packages by their names
	wantedFiles   map[string]string   // all files of these packages
	config        map[string][]string // files below /etc, with those of these packages that brought them
	access        map[string]*access

	files  map[string]bool // to look up
	asked  map[string]bool // those that were
	owner  map[string]string
	groups map[string]*model.RunningProgram
	uses   map[string]*model.PackageUse
}

// runs is one process.
type runs struct {
	*procEntry
	account string
	unit    string
	inside  bool // of a container of the target
	// script is true when an interpreter or a shell runs it, and embeds when a server has an
	// interpreter in its memory. speaks is the language, and own are the files that can be the
	// script.
	script, embeds bool
	speaks         string
	own            []string
	files          []string
	ports          []model.OpenPort
	// old are those of files that are not the ones on the disk any more, and ownOld is true when
	// the program itself is among them. gone says that nothing is in its place.
	old          map[string]bool
	ownOld, gone bool
	// part is the program of busybox that runs, for a process that was started as "busybox httpd".
	part string
	// alike are files of packages that have the name of a process whose file nobody may see.
	alike []string
}

// slowTime is for a search over many files. On a disk that turns, and that has not read its
// directories since the machine started, one takes longer than any other question.
const slowTime = 45 * time.Second

// slow is collector.run for such a search.
func (r *runLook) slow(argv ...string) (*CommandResult, error) {
	if !commands[argv[0]] {
		return nil, fmt.Errorf("%w: command is not in the collector's list", errInvalidArgv)
	}
	if err := validateArgv(argv); err != nil {
		return nil, err
	}
	return r.c.t.Run(r.ctx, argv, slowTime)
}

func (r *runLook) unknown(format string, args ...any) {
	if s := printable(fmt.Sprintf(format, args...), maxReasonLen); !slices.Contains(r.why, s) {
		r.why = append(r.why, s)
	}
}

// need notes a file whose package has to be known.
func (r *runLook) need(file string) {
	if r.files == nil {
		r.files = map[string]bool{}
	}
	if file != "" && len(r.files) < maxUsedFiles {
		r.files[file] = true
	} else if file != "" && !r.files[file] {
		r.blind = true
		r.unknown("more than %d files are in use, and the rest was not looked up", maxUsedFiles)
	}
}

// --- processes ---------------------------------------------------------------------------

var pidFileRE = regexp.MustCompile(`^/proc/([0-9]+)/`)

func pidOf(file string) int {
	if m := pidFileRE.FindStringSubmatch(file); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// perProcess runs a command on one file of every process: with find, that is one command
// for all of them. ok is false when the target does not have it.
func (r *runLook) perProcess(name string, argv ...string) (string, bool) {
	args := append([]string{"find", "-H", "/proc", "-mindepth", "2", "-maxdepth", "2", "-name", name, "-exec"}, argv...)
	res, err := r.c.run(r.ctx, append(args, "{}", "+")...)
	if err != nil || len(res.Stdout) == 0 {
		return "", false // find says with its exit code that some files could not be read
	}
	return string(res.Stdout), true
}

func (r *runLook) processes(about map[string][]byte) {
	links, err := r.c.exeLinks(r.ctx)
	switch {
	case err != nil:
		r.blind = true
		r.unknown("the processes cannot be listed: %s", why(err))
		return
	case len(links) == 0:
		r.blind = true
		r.unknown("nothing is told about the processes")
		return
	case len(links) > maxTableProcs:
		r.blind = true
		r.unknown("more than %d processes run, and they were not looked at", maxTableProcs)
		return
	}
	if _, ok := links[1]; !ok {
		r.hides("")
	} else if hides, mayLook := r.limitsOf(about); hides && !mayLook {
		r.hides("")
	}
	pids := slices.Sorted(maps.Keys(links))
	boot := r.c.bootTime(r.ctx)
	r.boot = boot
	answered := map[int]bool{}
	_, remote := r.c.t.(processBulk)
	names := func(file string, of []int) []string {
		out := make([]string, len(of))
		for i, pid := range of {
			out[i] = "/proc/" + strconv.Itoa(pid) + "/" + file
		}
		return out
	}
	put := func(pid int, text string) {
		p := &procEntry{pid: pid}
		if _, known := links[pid]; !known || r.byPID[pid] != nil || !p.parseStat(text, boot) {
			return
		}
		if answered[pid] = true; p.thread || p.zombie {
			return
		}
		if r.c.t.Kind() == model.TransportLocal && pid == os.Getpid() {
			return
		}
		p.exe, p.deleted = strings.CutSuffix(links[pid], goneMark)
		if !strings.HasPrefix(p.exe, "/") {
			p.exe, p.deleted = "", false
		}
		if p.start < boot || p.start > time.Now().Add(24*time.Hour).Unix() {
			p.start = 0 // the machine says so, and it cannot be
		}
		r.byPID[pid] = &runs{procEntry: p, ownOld: p.deleted}
	}
	text, ok := "", false
	if remote {
		text, ok = r.perProcess("stat", "cat")
	}
	if ok {
		// One line for each process, and it begins with the number. The name of a process can
		// hold a line break, and what follows is then no line of this form.
		for line := range strings.SplitSeq(text, "\n") {
			word, _, _ := strings.Cut(line, " ")
			if pid, err := strconv.Atoi(word); err == nil {
				put(pid, line)
			}
		}
	} else {
		for file, data := range r.c.readProcs(r.ctx, names("stat", pids), 4096) {
			put(pidOf(file), string(data))
		}
	}
	// A process that was listed and says nothing has ended, or this account may not look at it.
	silent := slices.DeleteFunc(slices.Clone(pids), func(pid int) bool { return answered[pid] })
	if silent = r.still(r.ctx, silent[:min(len(silent), 2*bulkSize)]); len(silent) > 0 {
		r.hides("")
	}
	if len(r.byPID) == 0 {
		r.blind = true
		r.unknown("nothing is told about the processes")
		return
	}
	r.leaveOutOwn()
	r.accounts(slices.Sorted(maps.Keys(r.byPID)))
	if me, ok := r.c.t.(interface{ loginAs() string }); ok && me.loginAs() != "root" {
		for pid, p := range r.byPID {
			if p.account == me.loginAs() && slices.Contains([]string{"sshd", "sshd-session", "systemd", "(sd-pam)"}, p.comm) {
				delete(r.byPID, pid)
			}
		}
	}
	pids = slices.Sorted(maps.Keys(r.byPID))
	r.containers(remote, names("cgroup", pids))
	r.busyboxParts(pids)

	var open []int
	for _, pid := range pids {
		switch p := r.byPID[pid]; {
		case p.inside:
		case p.exe == "":
			r.hidden++
		default:
			open = append(open, pid)
			if !strings.HasPrefix(p.exe, "/snap/") {
				r.need(p.exe)
			}
		}
	}
	if r.hidden > 0 {
		r.unknown("this account may not look into %d of %d programs that run, so it is not known what they use", r.hidden, r.hidden+len(open))
	}
	r.mapped(remote, open, names)
	for _, pid := range open {
		r.language(r.byPID[pid])
	}
	r.replaced(open)
	r.byNames()
}

// partRE is the name of a program of busybox.
var partRE = regexp.MustCompile(`^[a-z0-9\[][a-z0-9_.+\[-]{0,19}$`)

// busyboxParts finds out which of its programs busybox runs, for a process that has the name of
// busybox itself. The name of the process says it for one that was started through a link. The
// word behind "busybox" is the one thing that is kept of the command line.
func (r *runLook) busyboxParts(pids []int) {
	var files []string
	for _, pid := range pids {
		if p := r.byPID[pid]; p != nil && !p.inside && p.comm == "busybox" && (p.exe == "" || path.Base(p.exe) == "busybox") {
			files = append(files, "/proc/"+strconv.Itoa(pid)+"/cmdline")
		}
	}
	for file, data := range r.c.readProcs(r.ctx, files, 64) {
		words := strings.SplitN(string(data), "\x00", 3)
		if len(words) == 3 && path.Base(words[0]) == "busybox" && partRE.MatchString(words[1]) {
			r.byPID[pidOf(file)].part = words[1]
		}
	}
}

// replaced finds out whether a new file is in the place of those that programs run from and that
// are not there any more. Without one nothing was updated, and the program cannot start again.
func (r *runLook) replaced(pids []int) {
	files := map[string]bool{}
	for _, pid := range pids {
		if p := r.byPID[pid]; p.ownOld && !strings.HasPrefix(p.exe, "/snap/") {
			files[p.exe] = true
		}
	}
	there := map[string]bool{}
	for some := range slices.Chunk(sortedKeys(files), bulkSize) {
		res, err := r.c.run(r.ctx, append(append([]string{"find", "-H"}, some...), "-maxdepth", "0", "-print")...)
		if err != nil {
			return // nobody knows, and then it is an update as usual
		}
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			there[line] = true
		}
	}
	for _, pid := range pids {
		p := r.byPID[pid]
		p.gone = files[p.exe] && p.ownOld && !there[p.exe]
	}
}

// byNames looks for the programs of processes whose file this account may not see. The name of a
// process is for everybody, and a program of a package that has it is most likely the one.
func (r *runLook) byNames() {
	var elsewhere []string
	of := map[string][]*runs{}
	for _, pid := range slices.Sorted(maps.Keys(r.byPID)) {
		p := r.byPID[pid]
		if p.inside || p.exe != "" || !programNameRE.MatchString(p.comm) {
			continue
		}
		if p.alike = r.namesakes(p.comm); len(p.alike) == 0 {
			if of[p.comm] == nil {
				elsewhere = append(elsewhere, p.comm)
			}
			of[p.comm] = append(of[p.comm], p)
		}
		for _, f := range p.alike {
			r.need(f)
		}
	}
	if len(elsewhere) == 0 || len(elsewhere) > bulkSize || !slices.ContainsFunc(slices.Collect(maps.Values(r.c.facts.Pkg)), func(p model.PkgFact) bool { return p.Manager == model.ManagerDpkg }) {
		return
	}
	// PostgreSQL and others have their programs in a directory of their own. dpkg has a list of
	// the files of each package.
	fits := func(name, comm string) bool { return name == comm || len(comm) == 15 && strings.HasPrefix(name, comm) }
	var patterns []string
	for _, comm := range elsewhere {
		q := regexp.QuoteMeta(comm)
		if len(comm) == 15 {
			q += "[A-Za-z0-9_.+-]*"
		}
		patterns = append(patterns, q)
	}
	res, err := r.c.run(r.ctx, "find", dpkgInfo, "-name", "*.list", "-exec", "grep", "-HxE", "-e", "(/usr)?/(lib|libexec)/[^ ]*/("+strings.Join(patterns, "|")+")", "--", "{}", "+")
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		_, file, ok := strings.Cut(strings.TrimPrefix(line, dpkgInfo+"/"), ".list:")
		if !ok || !strings.HasPrefix(file, "/") {
			continue
		}
		for _, comm := range elsewhere {
			if !fits(path.Base(file), comm) {
				continue
			}
			for _, p := range of[comm] {
				p.alike = append(p.alike, file)
			}
			r.need(file)
		}
	}
}

// namesakes are the programs of the usual directories with the name of a process. The kernel
// keeps 15 characters of a name.
func (r *runLook) namesakes(comm string) []string {
	found := slices.Clone(r.bins[comm])
	if len(found) == 0 && len(comm) == 15 {
		for _, other := range sortedKeys(r.bins) {
			if strings.HasPrefix(other, comm) {
				found = append(found, r.bins[other]...)
			}
		}
	}
	return found
}

// byName is the file that a process most likely runs, when all programs with its name come from
// one package.
func (r *runLook) byName(p *runs) string {
	file, pkg := "", ""
	for _, f := range p.alike {
		switch owner := r.owner[f]; {
		case owner == "":
		case pkg != "" && owner != pkg:
			return ""
		default:
			file, pkg = f, owner
		}
	}
	return file
}

// interpreters are programs that read other programs. What they read is not in their memory
// under its name. A library of one of them is in the memory of a server that runs scripts
// itself.
var interpreters = []struct {
	name    string
	re      *regexp.Regexp
	library string
}{
	{"python", regexp.MustCompile(`^(?:python|pypy)[0-9.]*[a-z]?$`), "libpython"}, {"perl", regexp.MustCompile(`^perl[0-9.]*$`), "libperl"}, {"ruby", regexp.MustCompile(`^(?:ruby|puma|unicorn)[0-9.]*$`), "libruby"},
	{"php", regexp.MustCompile(`^(?:php|php-fpm|php-cgi|lsphp)[0-9.]*$`), "libphp"}, {"node", regexp.MustCompile(`^(?:node|nodejs)[0-9.]*$`), "libnode"}, {"java", regexp.MustCompile(`^java$`), "libjvm"},
	{"erlang", regexp.MustCompile(`^(?:beam|beam\.smp|erl|escript)$`), "-"},
}

var anyShellRE = regexp.MustCompile(`^(?:sh|bash|dash|ash|ksh[0-9a-z]*|mksh|zsh[0-9.-]*|csh|tcsh|fish|busybox)$`)

// language finds out whether a process runs a program that it reads from a file, and looks
// for that file by the name of the process.
func (r *runLook) language(p *runs) {
	name := path.Base(p.exe)
	for _, x := range interpreters {
		switch {
		case x.re.MatchString(name):
			p.speaks, p.script = x.name, true
		case slices.ContainsFunc(p.files, func(f string) bool { return strings.HasPrefix(path.Base(f), x.library) }):
			p.speaks, p.embeds = x.name, true
		}
	}
	p.script = p.script || anyShellRE.MatchString(name)
	if !p.script || p.comm == "" || p.comm == name || anyShellRE.MatchString(p.comm) {
		return
	}
	for _, x := range interpreters {
		if x.re.MatchString(p.comm) {
			return
		}
	}
	p.own = r.namesakes(p.comm)
	for _, f := range p.own {
		r.need(f)
	}
}

// hides notes that not every process can be seen.
func (r *runLook) hides(string) {
	r.blind = true
	r.unknown("this machine hides the processes of others from this account, so it is not known what they use")
}

// leaveOutOwn takes out what this scan has started itself. BusyBox leaves the "timeout" that
// stands in front of every command behind for a moment. The server that holds the login of this
// scan open, and what systemd starts for that account, are there because of the scan too.
func (r *runLook) leaveOutOwn() {
	newest := int64(0)
	for _, p := range r.byPID {
		newest = max(newest, p.start)
	}
	for pid, p := range r.byPID {
		if p.comm == "timeout" && p.start > 0 && newest-p.start < 300 {
			delete(r.byPID, pid)
		}
	}
}

func (r *runLook) accounts(pids []int) {
	res, err := r.c.run(r.ctx, "find", "-H", "/proc", "-mindepth", "1", "-maxdepth", "1", "-name", "[0-9]*", "-exec", "stat", "-c", "%n %U %u", "--", "{}", "+")
	if err == nil {
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			f := strings.Fields(line)
			if len(f) != 3 {
				continue
			}
			if p := r.byPID[pidOf(f[0]+"/")]; p != nil {
				if p.account = printable(f[1], 64); f[1] == "UNKNOWN" {
					p.account = printable(f[2], 64)
				}
			}
		}
		return
	}
	for _, pid := range pids { // a target without find
		r.byPID[pid].account = printable(r.c.owner(r.ctx, strconv.Itoa(pid)), 64)
	}
}

// unitInGroupRE finds the service that a process belongs to in the name of its group.
var unitInGroupRE = regexp.MustCompile(`(?m)/([A-Za-z0-9:_.\\@-]{1,200}\.service)(?:/|$)`)

// containers finds out which processes are in a container of the target, and the service
// that the others belong to. The files of a container are not those of the target.
func (r *runLook) containers(remote bool, files []string) {
	groups := map[int]string{}
	text, ok := "", false
	if remote {
		text, ok = r.perProcess("cgroup", "awk", groupProgram)
	}
	if ok {
		for line := range strings.SplitSeq(text, "\n") {
			file, rest, _ := strings.Cut(line, " ")
			if pid := pidOf(file); pid > 0 {
				groups[pid] += rest + "\n"
			}
		}
	} else {
		for file, data := range r.c.readProcs(r.ctx, files, shortProcFile) {
			groups[pidOf(file)] = string(data)
		}
	}
	const self = "/proc/self/cgroup"
	own := map[string]bool{}
	for _, x := range containersIn(string(r.c.readProcs(r.ctx, []string{self}, shortProcFile)[self])) {
		own[x.key] = true
	}
	for pid, p := range r.byPID {
		text := groups[pid]
		p.inside = slices.ContainsFunc(containersIn(text), func(x groupContainer) bool { return !own[x.key] })
		if m := unitInGroupRE.FindAllStringSubmatch(text, -1); m != nil {
			// user@1000.service/app.slice/x.service: the innermost one started it.
			if name := m[len(m)-1][1]; !strings.HasPrefix(name, "user@") {
				p.unit = printable(name, 200)
			}
		}
	}
}

// mapped reads which files the processes have in their memory: the program, its libraries,
// and data that it maps.
func (r *runLook) mapped(remote bool, pids []int, names func(string, []int) []string) {
	add := func(p *runs, file string) {
		file, gone := strings.CutSuffix(file, goneMark)
		if gone && usedFileRE.MatchString(file) && (strings.Contains(file, ".so") || file == p.exe) {
			if p.deleted = true; p.old == nil {
				p.old = map[string]bool{}
			}
			p.old[file], p.ownOld = true, p.ownOld || file == p.exe
		}
		if printable(file, 4096) == file && !slices.Contains(p.files, file) {
			p.files = append(p.files, file)
			r.need(file)
		}
	}
	seen := map[int]bool{}
	oneByOne := func(pids []int) {
		for some := range slices.Chunk(pids, 10) {
			for file, data := range r.c.readProcs(r.ctx, names("maps", some), maxMapsBytes) {
				p := r.byPID[pidOf(file)]
				seen[p.pid] = len(data) > 0 && len(data) < maxMapsBytes
				for line := range strings.SplitSeq(string(data), "\n") {
					if at := strings.Index(line, " /"); at >= 0 && usedFileRE.MatchString(line[at+1:]) && !strings.HasPrefix(p.exe, "/snap/") {
						add(p, line[at+1:])
					}
				}
			}
		}
	}
	text, ok := "", false
	if remote {
		text, ok = r.perProcess("maps", "awk", mapsProgram)
	}
	if ok {
		var p *runs
		for line := range strings.SplitSeq(text, "\n") {
			if file, head := strings.CutPrefix(line, "> "); head {
				pid := pidOf(file)
				if p = r.byPID[pid]; p != nil && (p.inside || p.exe == "" || strings.HasPrefix(p.exe, "/snap/")) {
					p = nil
				}
				seen[pid] = true
			} else if p != nil && line != "" {
				add(p, line)
			}
		}
	} else {
		oneByOne(pids)
	}
	var unread []int
	for _, pid := range pids {
		if !seen[pid] {
			unread = append(unread, pid)
		}
	}
	// What has ended in the meantime was a moment's work, and its program counts all the same.
	// One that is just ending has given its memory back, and is asked once more.
	unread = r.still(r.ctx, unread)
	if len(unread) > 0 && len(unread) <= bulkSize {
		for _, data := range r.c.readProcs(r.ctx, names("stat", unread), 4096) {
			p := &procEntry{}
			if pid, _, _ := strings.Cut(string(data), " "); p.parseStat(string(data), r.boot) && p.zombie {
				n, _ := strconv.Atoi(pid)
				seen[n] = true
			}
		}
		oneByOne(slices.DeleteFunc(slices.Clone(unread), func(pid int) bool { return seen[pid] }))
		unread = r.still(r.ctx, slices.DeleteFunc(unread, func(pid int) bool { return seen[pid] }))
	}
	if closed := len(unread); closed > 0 {
		r.blind = true
		r.unknown("the libraries of %d of %d programs that run could not be read", closed, len(pids))
	}
}

// --- services ----------------------------------------------------------------------------

// sdService is what systemd says about a service that is no process yet, or whose process
// this account may not look into.
type sdService struct {
	exe      string // of ExecStart
	programs []string
	id       string
	words    string // all of its command lines. They stay here
	active   bool
	// ran is true when it has run since the machine started: the machine started it, or a person
	// who can do so again.
	ran   bool
	how   model.UseHow // HowStarts, HowScheduled, HowOnDemand, or "" for one that a person starts
	ports []model.OpenPort
}

var (
	unitProgramRE = regexp.MustCompile(`(?:^|\s)\{ path=(/[^ ]*) ;`)
	unitListenRE  = regexp.MustCompile(`(?:^|\s)(\S+):([0-9]{1,5}) \((Stream|Datagram)\)`)
)

func (s *sdService) started() bool { return s.active || s.ran || s.how != "" }

// unitProperties are asked for. A service can run other programs before and after the one that
// it is about.
const unitProperties = "--property=Id,ActiveState,UnitFileState,ExecStart,ExecStartPre,ExecStartPost,ExecCondition,ExecReload,ExecStop,ExecStopPost,ExecMainStartTimestampMonotonic,Triggers,Listen,Accept"

func (r *runLook) showUnits(names []string) (string, bool) {
	res, err := r.c.run(r.ctx, append([]string{"systemctl", "--no-pager", "show", unitProperties, "--"}, names...)...)
	if err != nil || res.ExitCode != 0 || len(res.Stdout) == 0 {
		return "", false
	}
	return string(res.Stdout), true
}

func (r *runLook) units() {
	if there, _, err := r.c.exists(r.ctx, systemdRunning); err != nil || !there {
		return
	}
	text, ok := r.showUnits([]string{"*.service", "*.socket", "*.timer", "*.path"})
	if !ok {
		r.blind = true
		r.unknown("systemd does not tell which services start on their own")
		return
	}
	r.service = map[string]*sdService{}
	r.readUnits(text, nil)
}

// readUnits reads an answer of systemctl. asked are the names that it was asked for, in the
// order of the answer: a name can be another one of a service.
func (r *runLook) readUnits(text string, asked []string) {
	type trigger struct {
		name  string
		how   model.UseHow
		ports []model.OpenPort
	}
	var triggers []trigger
	number := -1
	for block := range strings.SplitSeq(text, "\n\n") {
		number++
		u := map[string]string{}
		for line := range strings.SplitSeq(block, "\n") {
			key, value, _ := strings.Cut(line, "=")
			u[key] = strings.TrimSpace(u[key] + " " + value) // Listen has a line for each address
		}
		id, active := u["Id"], u["ActiveState"] == "active" || u["ActiveState"] == "reloading"
		enabled := strings.HasPrefix(u["UnitFileState"], "enabled")
		if strings.HasSuffix(id, ".service") {
			s := &sdService{id: id, active: active}
			for _, key := range []string{"ExecStart", "ExecStartPre", "ExecStartPost", "ExecCondition", "ExecReload", "ExecStop", "ExecStopPost"} {
				for _, m := range unitProgramRE.FindAllStringSubmatch(u[key], -1) {
					s.programs = append(s.programs, m[1])
				}
				s.words += u[key] + " "
			}
			if m := unitProgramRE.FindStringSubmatch(u["ExecStart"]); m != nil {
				s.exe = m[1]
			}
			if enabled {
				s.how = model.HowStarts
			}
			ran := u["ExecMainStartTimestampMonotonic"]
			s.ran = ran != "" && ran != "0"
			if r.service[id] == nil {
				r.service[id] = s
			}
			if number < len(asked) && r.service[asked[number]] == nil {
				r.service[asked[number]] = s
			}
			continue
		}
		if !active && !enabled {
			continue
		}
		t := trigger{how: model.HowStarts}
		switch {
		case strings.HasSuffix(id, ".timer"):
			t.how = model.HowScheduled
		case strings.HasSuffix(id, ".socket"):
			t.how = model.HowOnDemand
			for _, m := range unitListenRE.FindAllStringSubmatch(u["Listen"], -1) {
				if p, ok := unitPort(m[1], m[2], m[3]); ok {
					t.ports = append(t.ports, p)
				}
			}
			if u["Accept"] == "yes" {
				// A process for each connection, made from a template that systemd does not list.
				t.name = strings.TrimSuffix(id, ".socket") + "@connection.service"
				triggers = append(triggers, t)
			}
		}
		for _, name := range strings.Fields(u["Triggers"]) {
			t.name = name
			triggers = append(triggers, t)
		}
	}
	for _, t := range triggers {
		s := r.service[t.name]
		if s == nil {
			r.more = append(r.more, askUnit{name: t.name, begin: begin{how: t.how, by: "systemd", ports: t.ports}})
			continue
		}
		if s.how == "" || useOrder(t.how) < useOrder(s.how) || s.how == model.HowStarts {
			s.how = t.how
		}
		s.ports = append(s.ports, t.ports...)
	}
	for _, name := range sortedKeys(r.service) {
		if s := r.service[name]; s.started() {
			for _, program := range s.programs {
				r.need(program)
			}
		}
	}
}

func unitPort(address, port, kind string) (model.OpenPort, bool) {
	n, err := strconv.Atoi(port)
	address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	if err != nil || n < 1 || n > 65535 || net.ParseIP(address) == nil {
		return model.OpenPort{}, false // a socket of the machine alone has a path
	}
	return model.OpenPort{Proto: map[string]string{"Stream": "tcp", "Datagram": "udp"}[kind], Address: address, Port: n}, true
}

// setuidDirs are where programs lie that every account can start with the rights of root, or
// of a group.
var setuidDirs = []string{"/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib", "/bin", "/sbin", "/opt", "/usr/local", "/usr/games"}

func (r *runLook) anyAccount() {
	argv := append([]string{"find", "-H"}, setuidDirs...)
	res, err := r.slow(append(argv, "-maxdepth", "4", "-type", "f", "(", "-perm", "-4001", "-o", "-perm", "-2001", ")", "-print")...)
	if err != nil {
		r.capsHidden = true
		r.unknown("the programs that every account can start with the rights of another one could not be listed: %s", why(err))
		return
	}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		if strings.HasPrefix(line, "/") && printable(line, 4096) == line && len(r.setuid) < 500 {
			r.setuid = append(r.setuid, line)
			r.need(line)
		}
	}
}

// --- ports ---------------------------------------------------------------------------------

var ssPidRE = regexp.MustCompile(`,pid=([0-9]+),`)

func (r *runLook) ports() {
	res, err := r.c.run(r.ctx, ssArgv...)
	if err == nil && res.ExitCode != 0 {
		res, err = r.c.run(r.ctx, ssArgvNoHeader...)
	}
	if err != nil || res.ExitCode != 0 {
		r.portsWithoutSS()
		return
	}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		one, err := parseSS([]byte(line))
		if err != nil {
			r.noPorts = true
			r.unknown(model.PortsNotRead+": %s", why(err))
			return
		}
		for _, l := range one {
			port, taken := model.OpenPort{Proto: l.Proto, Address: l.Address, Port: l.Port}, false
			for _, m := range ssPidRE.FindAllStringSubmatch(line, -1) {
				pid, _ := strconv.Atoi(m[1])
				taken = r.listens(pid, port) || taken
			}
			if !taken {
				r.free = append(r.free, port)
			}
		}
	}
}

func (r *runLook) listens(pid int, port model.OpenPort) bool {
	p := r.byPID[pid]
	if p == nil {
		return false
	}
	if pid == 1 {
		for _, s := range r.service {
			if slices.Contains(s.ports, port) {
				return true // systemd listens in the place of this service
			}
		}
	}
	if !slices.Contains(p.ports, port) {
		p.ports = append(p.ports, port)
	}
	return true
}

var socketLinkRE = regexp.MustCompile(`^/proc/([0-9]+)/fd/[0-9]+ .*'socket:\[([0-9]+)\]'$`)

// portsWithoutSS reads the tables of the kernel, and the open files of the processes, for a
// small image.
func (r *runLook) portsWithoutSS() {
	of := map[string]model.OpenPort{} // by the number of the socket
	read := 0
	for _, f := range procNetFiles {
		data, err := r.c.t.ReadFile(r.ctx, f.path, DefaultMaxOutputBytes)
		if err != nil {
			continue
		}
		read++
		for line := range strings.SplitSeq(string(data), "\n") {
			x := strings.Fields(line)
			if len(x) < 10 || x[3] != f.state {
				continue
			}
			if l, ok := procNetAddress(f.proto, x[1]); ok {
				of[x[9]] = model.OpenPort{Proto: l.Proto, Address: l.Address, Port: l.Port}
			}
		}
	}
	if read == 0 {
		r.noPorts = true
		r.unknown(model.PortsNotRead)
		return
	}
	if len(of) == 0 {
		return
	}
	taken := map[string]bool{}
	var open []int
	for pid, p := range r.byPID {
		if !p.inside && p.exe != "" {
			open = append(open, pid)
		}
	}
	slices.Sort(open)
	if len(open) > maxSocketProcs {
		r.noPorts = true
		r.unknown("which program listens on a port is not known, because ss is not installed")
		open = nil
	}
	for i := 0; i < len(open); i += bulkSize {
		argv := []string{"find", "-H"}
		for _, pid := range open[i:min(len(open), i+bulkSize)] {
			argv = append(argv, "/proc/"+strconv.Itoa(pid)+"/fd")
		}
		res, err := r.c.run(r.ctx, append(argv, "-mindepth", "1", "-maxdepth", "1", "-exec", "stat", "-c", "%n %N", "--", "{}", "+")...)
		if err != nil {
			r.noPorts = true
			r.unknown("which program listens on a port is not known: %s", why(err))
			break
		}
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			if m := socketLinkRE.FindStringSubmatch(line); m != nil {
				if port, ok := of[m[2]]; ok {
					pid, _ := strconv.Atoi(m[1])
					taken[m[2]] = r.listens(pid, port) || taken[m[2]]
				}
			}
		}
	}
	for _, inode := range sortedKeys(of) {
		if !taken[inode] {
			r.free = append(r.free, of[inode])
		}
	}
}

// --- packages --------------------------------------------------------------------------------

// owners asks the package manager for the packages of all files that it was not asked for yet.
func (r *runLook) owners() {
	var files []string
	for _, f := range sortedKeys(r.files) {
		if !r.asked[f] {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return
	}
	if r.asked == nil {
		r.asked = map[string]bool{}
	}
	for _, f := range files {
		r.asked[f] = true
	}
	manager := ""
	for _, f := range r.c.facts.Pkg {
		manager = f.Manager
		break
	}
	if manager == model.ManagerDpkg {
		if owner, err := r.c.dpkgOwners(r.ctx, files); err == nil {
			maps.Copy(r.owner, owner)
			return
		}
	}
	owner, reason := r.c.owners(r.ctx, files)
	if maps.Copy(r.owner, owner); reason != "" {
		r.blind, r.ownersHidden = true, true
		r.unknown("which package a file belongs to cannot be read: %s", reason)
	}
}

const dpkgInfo = "/var/lib/dpkg/info"

// dpkgOwners looks files up in the lists that dpkg keeps, with one command for hundreds of
// them. "dpkg-query -S" takes fifty at a time and reads every list for each time, and it
// does not know that /lib is /usr/lib. A file that no list has is in no package.
func (c *collector) dpkgOwners(ctx context.Context, files []string) (map[string]string, error) {
	owner := map[string]string{}
	var patterns []string
	var one strings.Builder
	flush := func() {
		if one.Len() > 0 {
			patterns = append(patterns, "(/usr)?("+one.String()+")")
			one.Reset()
		}
	}
	byShort := map[string][]string{}
	for _, f := range files {
		short := strings.TrimPrefix(f, "/usr")
		byShort[short] = append(byShort[short], f)
		if len(byShort[short]) > 1 {
			continue
		}
		q := regexp.QuoteMeta(short)
		if len(q) > 1000 {
			continue
		}
		if one.Len()+len(q) > maxArgLen-64 {
			flush()
		}
		if one.Len() > 0 {
			one.WriteByte('|')
		}
		one.WriteString(q)
	}
	flush()
	const most = (maxCommandLine - 1024) / maxArgLen
	for len(patterns) > 0 {
		argv := []string{"find", dpkgInfo, "-name", "*.list", "-exec", "grep", "-HxE"}
		for _, p := range patterns[:min(len(patterns), most)] {
			argv = append(argv, "-e", p)
		}
		patterns = patterns[min(len(patterns), most):]
		res, err := c.run(ctx, append(argv, "--", "{}", "+")...)
		if err != nil {
			return nil, err
		}
		if s := string(res.Stderr); strings.Contains(s, "grep") {
			return nil, errors.New(firstLine(res.Stderr)) // it is not there, or does not know the pattern
		}
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			list, file, ok := strings.Cut(strings.TrimPrefix(line, dpkgInfo+"/"), ".list:")
			if !ok {
				continue
			}
			name, _, _ := strings.Cut(list, ":")
			for _, f := range byShort[strings.TrimPrefix(file, "/usr")] {
				if _, twice := owner[f]; !twice {
					owner[f] = name
				}
			}
		}
	}
	return owner, ctx.Err()
}

// --- the answer --------------------------------------------------------------------------------

// ofPersonRE matches the directory of a person in a path, wherever an administrator keeps
// these directories.
var ofPersonRE = regexp.MustCompile(`^(?:/[^/]+)*/(?:home[0-9]*|homes|[Uu]sers|people)/[^/]+(?:/|$)`)

// withoutPerson writes the directory of a person as "~", and leaves out everything between it
// and the name of the file. homes are those that the target names. account is set for one whose
// directory the target does not name: then its name in a path is taken for that directory.
func withoutPerson(file string, homes []string, account string) string {
	inside := func(dir string) bool { return strings.HasPrefix(file, dir+"/") }
	if slices.ContainsFunc(homes, inside) || ofPersonRE.MatchString(file) || len(account) > 2 && account != "root" && strings.Contains(path.Dir(file)+"/", "/"+account+"/") && !packaged(file) {
		return "~/" + path.Base(file)
	}
	return file
}

// template takes the instance out of the name of a service: it can be the address of a person.
func template(unit string) string {
	if name, _, ok := strings.Cut(unit, "@"); ok {
		return name + "@.service"
	}
	return unit
}

func (r *runLook) fact() *model.RunningFact {
	out := &model.RunningFact{Programs: []model.RunningProgram{}, Packages: []model.PackageUse{}}
	languages := map[string]bool{}
	use := func(pkg string, how model.UseHow, program string, reach model.Reach, old bool) {
		if pkg == "" {
			return
		}
		u := r.uses[pkg]
		if u == nil {
			u = &model.PackageUse{Package: pkg, How: how}
			r.uses[pkg] = u
		}
		if useOrder(how) < useOrder(u.How) {
			// What runs now says more than what can be started, and the names belong to it.
			u.How, u.Programs = how, nil
		}
		if how == u.How && program != "" && !slices.Contains(u.Programs, program) && len(u.Programs) < model.MaxUsers {
			u.Programs = append(u.Programs, program)
		}
		u.Reach, u.Old = model.Wider(u.Reach, reach), u.Old || old
	}
	group := func(name, with, file, account, unit string) *model.RunningProgram {
		pkg := r.owner[file]
		place := ""
		if pkg == "" && file != "" {
			unknown := account
			if r.accountsSeen[account] { // "app" has its home elsewhere, and /opt/app is no secret
				unknown = ""
			}
			place = printable(withoutPerson(file, r.homes, unknown), 300)
		}
		unit = template(unit)
		key := strings.Join([]string{name, with, pkg, place, account, unit}, "\x00")
		g := r.groups[key]
		if g == nil {
			g = &model.RunningProgram{Name: name, With: with, Package: pkg, Place: place, NoPackage: place != "" && !r.ownersHidden, Account: account, Unit: unit}
			if pkg != "" {
				g.Version = r.c.facts.Pkg[pkg].Version
			}
			r.groups[key] = g
		}
		return g
	}
	hasProcess := map[string]bool{} // units
	unitReach := map[string]model.Reach{}
	nameOf := map[int]string{}
	hiddenPorts := map[*model.RunningProgram]bool{}
	others := func(name string) {
		if out.OthersRun == "" {
			out.OthersRun = name
		}
	}
	for _, pid := range slices.Sorted(maps.Keys(r.byPID)) {
		p := r.byPID[pid]
		if p.inside {
			continue
		}
		file, name, byName := p.exe, printable(path.Base(p.exe), 64), false
		if file == "" {
			// The name is for everybody. When systemd says which program its service runs, that is
			// the file, for a process that has this name.
			name = printable(p.comm, 64)
			if s := r.service[p.unit]; s != nil && s.exe != "" && strings.HasPrefix(path.Base(s.exe), p.comm) {
				file, name = s.exe, printable(path.Base(s.exe), 64)
			} else if f := r.byName(p); f != "" {
				file, name, byName = f, printable(path.Base(f), 64), true
			}
		}
		if p.part != "" {
			name = p.part
		}
		if name == "" {
			continue
		}
		hasProcess[p.unit] = true
		if p.speaks != "" {
			languages[p.speaks] = true
		}
		with := ""
		if own := printable(p.comm, 64); p.exe != "" && p.part == "" && own != "" && !strings.HasPrefix(own, "(") && !strings.HasPrefix(name, own) {
			// It was started under another name: as a link to the file, or as a script.
			if p.script {
				with = name
			}
			name = own
		}
		script := ""
		for _, f := range p.own {
			if r.owner[f] != "" {
				script = f
			}
		}
		if s := r.service[p.unit]; script == "" && p.script && s != nil && r.owner[s.exe] != "" && !r.interpreter(s.exe) {
			script = s.exe
		}
		if script != "" {
			file, with = script, cmp.Or(with, path.Base(p.exe))
		}
		switch {
		case p.exe != "" && r.owner[p.exe] == "" && !r.ownersHidden:
			others(name)
		case p.part != "", path.Base(p.exe) == "busybox" && len(r.bins[p.comm]) > 0: // one of its own programs
		case p.embeds, p.script && script == "" && (p.speaks != "" || p.comm != path.Base(p.exe) && !anyShellRE.MatchString(p.comm)):
			others(name)
		}
		g := group(name, with, file, p.account, p.unit)
		hiddenPorts[g] = hiddenPorts[g] || p.exe == "" || r.noPorts
		g.ByName = g.ByName || byName && g.Package != ""
		g.Processes++
		nameOf[pid] = name
		if at := time.Unix(p.start, 0).UTC(); p.start > 0 && (g.Since.IsZero() || at.Before(g.Since)) {
			g.Since = at
		}
		g.Old, g.OldFile, g.Gone = g.Old || p.deleted, g.OldFile || p.ownOld, g.Gone || p.gone
		for _, port := range p.ports {
			if !slices.Contains(g.Ports, port) {
				g.Ports = append(g.Ports, port)
			}
		}
		unitReach[p.unit] = model.Wider(unitReach[p.unit], model.ReachOf(p.ports))
	}
	for _, unit := range sortedKeys(r.service) {
		s := r.service[unit]
		if !s.started() || s.id != unit { // another name of a service
			continue
		}
		how, reach := s.how, model.ReachOf(s.ports)
		if hasProcess[unit] {
			how, reach = model.HowRuns, unitReach[unit]
		}
		if how == "" {
			how = model.HowStarts // it has done its work since the machine started
		}
		for _, program := range s.programs {
			by := how
			if program != s.exe && how == model.HowRuns {
				by = model.HowStarts // it ran before or after the program of the service
			}
			use(r.owner[program], by, printable(path.Base(program), 64), reach, false)
		}
		if base := path.Base(s.exe); s.exe == "" || hasProcess[unit] || s.how == "" || base == "true" || base == "false" { // a service that only holds others together
			continue
		}
		g := group(printable(path.Base(s.exe), 64), "", s.exe, "", unit)
		g.Starts, g.Ports = s.how, append(g.Ports, s.ports...)
	}
	for _, file := range sortedKeys(r.begun) {
		b := r.begun[file]
		name, reach := printable(path.Base(file), 64), model.Reach("")
		if b.how == model.HowOnDemand {
			for i, port := range b.ports {
				if port.Address == "" {
					b.ports[i].Address = r.addressOf(port)
				}
			}
			b.ports = slices.DeleteFunc(b.ports, func(p model.OpenPort) bool { return p.Address == "" })
			if reach = model.ReachOf(b.ports); len(b.ports) == 0 {
				reach = model.ReachUnknown
			}
			if b.by != "systemd" { // its services are listed above
				if g := group(name, "", file, "", ""); g.Processes == 0 && g.Starts == "" {
					g.Starts, g.Ports = b.how, b.ports
				}
			}
		}
		use(r.owner[file], b.how, name, reach, false)
	}
	for _, key := range sortedKeys(r.groups) {
		g := r.groups[key]
		slices.SortFunc(g.Ports, comparePorts)
		g.Ports = slices.Compact(g.Ports)
		how, reach := model.HowRuns, g.Reach()
		if g.Processes == 0 {
			how = g.Starts
		}
		if hiddenPorts[g] && g.Processes > 0 && len(g.Ports) == 0 {
			g.PortsHidden = true
		}
		if reach == model.ReachNone && hiddenPorts[g] {
			reach = model.ReachUnknown // the account does not see whose port it is
		}
		use(g.Package, how, g.Name, reach, g.Old)
		out.Programs = append(out.Programs, *g)
	}
	for _, pid := range slices.Sorted(maps.Keys(r.byPID)) {
		p := r.byPID[pid]
		if p.inside || p.exe == "" {
			continue
		}
		// The reach of a library is that of the programs that have it in their memory.
		reach := model.ReachOf(p.ports)
		if reach == model.ReachNone && r.noPorts {
			reach = model.ReachUnknown
		}
		use(r.owner[p.exe], model.HowRuns, nameOf[p.pid], reach, false)
		for _, file := range p.files {
			use(r.owner[file], model.HowRuns, nameOf[p.pid], reach, p.old[file])
		}
	}
	for _, file := range r.setuid {
		use(r.owner[file], model.HowAnyAccount, printable(path.Base(file), 64), "", false)
	}
	for _, name := range sortedKeys(r.uses) {
		slices.Sort(r.uses[name].Programs)
		out.Packages = append(out.Packages, *r.uses[name])
	}
	slices.SortFunc(out.Programs, func(a, b model.RunningProgram) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Package, b.Package), strings.Compare(a.Account, b.Account), strings.Compare(a.Unit, b.Unit), strings.Compare(a.Place, b.Place))
	})
	if n := len(out.Programs); n > maxShownPrograms {
		r.unknown("%d programs run, and only the first %d are listed", n, maxShownPrograms)
		out.Programs = out.Programs[:maxShownPrograms]
	}
	slices.SortFunc(r.free, comparePorts)
	r.free = slices.Compact(r.free)
	if n := len(r.free); n > maxShownPorts { // those that the most people reach stay
		r.unknown("%d ports are open, and only %d of them are listed", n, maxShownPorts)
		place := func(p model.OpenPort) int { return slices.Index(model.Reaches(), model.ReachOf([]model.OpenPort{p})) }
		slices.SortStableFunc(r.free, func(a, b model.OpenPort) int { return place(a) - place(b) })
		r.free = r.free[:maxShownPorts]
		slices.SortFunc(r.free, comparePorts)
	}
	out.Ports = r.free
	out.Interpreters = sortedKeys(languages)
	if r.ctx.Err() != nil {
		r.blind = true
		r.unknown("it took too long to look at everything that runs")
	}
	out.NamedPackages = map[string]string{}
	for _, name := range sortedKeys(r.named) {
		for _, file := range r.bins[name] {
			if pkg := r.owner[file]; pkg != "" && out.NamedPackages[pkg] == "" {
				out.NamedPackages[pkg] = name
			}
		}
	}
	out.Looks, out.Named, out.Started, out.JobsHidden, out.Web = r.looks(), r.named, r.startedFiles(), r.jobsHidden, r.web
	out.Complete, out.NotKnown = !r.blind && r.hidden == 0, r.why
	return out
}

// interpreter reports whether a service runs an interpreter and not a script.
func (r *runLook) interpreter(file string) bool {
	name := path.Base(file)
	for _, x := range interpreters {
		if x.re.MatchString(name) {
			return true
		}
	}
	return anyShellRE.MatchString(name)
}

// addressOf is the address at which inetd listens for a program that it starts.
func (r *runLook) addressOf(port model.OpenPort) string {
	for _, p := range r.byPID {
		for _, x := range p.ports {
			if inetdRE.MatchString(p.comm) && x.Port == port.Port && x.Proto == port.Proto {
				return x.Address
			}
		}
	}
	return ""
}

func comparePorts(a, b model.OpenPort) int {
	return cmp.Or(a.Port-b.Port, strings.Compare(a.Proto, b.Proto), strings.Compare(a.Address, b.Address))
}
