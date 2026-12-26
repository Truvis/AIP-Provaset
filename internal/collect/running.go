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
// ports and accounts, and which installed packages something uses. It is one look at
// /proc, one at the units of systemd and one at the owners of files, some fifteen
// commands whatever the number of processes.
//
// No command line is read. Paths stay here: what leaves are the names of programs and
// packages, and the place of a program that no package brought, where the directory of a
// person is written as "~".

const (
	// runningTime bounds the look.
	runningTime = 90 * time.Second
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

// Running reads what runs on a target. It never fails: what could not be read stands in
// NotKnown. Nil is the answer for a target on which nothing runs.
func Running(ctx context.Context, t Transport, facts *model.Facts) *model.RunningFact {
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
		c: &collector{t: t, live: true, facts: &model.Facts{OS: facts.OS, Pkg: facts.Pkg}}, ctx: ctx,
		byPID: map[int]*runs{}, owner: map[string]string{}, groups: map[string]*model.RunningProgram{}, uses: map[string]*model.PackageUse{},
	}
	r.processes()
	r.units()
	r.anyAccount()
	r.ports()
	r.owners()
	return r.fact()
}

type runLook struct {
	c   *collector
	ctx context.Context
	why []string

	byPID map[int]*runs
	// hidden is the number of programs that this account may not look into.
	hidden  int
	service map[string]*sdService
	setuid  []string
	free    []model.OpenPort // nobody knows whose
	// blind is true when the libraries of a program could not be read, and noPorts when nobody
	// knows which program has which port.
	blind, noPorts bool
	files          map[string]bool // to look up
	owner          map[string]string
	groups         map[string]*model.RunningProgram
	uses           map[string]*model.PackageUse
}

// runs is one process.
type runs struct {
	*procEntry
	account string
	unit    string
	inside  bool // of a container of the target
	files   []string
	ports   []model.OpenPort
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

func (r *runLook) processes() {
	links, err := r.c.exeLinks(r.ctx)
	switch {
	case err != nil:
		r.blind = true
		r.unknown("the processes cannot be listed: %s", why(err))
		return
	case len(links) > maxTableProcs:
		r.blind = true
		r.unknown("more than %d processes run, and they were not looked at", maxTableProcs)
		return
	}
	pids := slices.Sorted(maps.Keys(links))
	boot := r.c.bootTime(r.ctx)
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
		if _, known := links[pid]; !known || r.byPID[pid] != nil || !p.parseStat(text, boot) || p.thread || p.zombie {
			return
		}
		if r.c.t.Kind() == model.TransportLocal && pid == os.Getpid() {
			return
		}
		p.exe, p.deleted = strings.CutSuffix(links[pid], goneMark)
		if !strings.HasPrefix(p.exe, "/") {
			p.exe, p.deleted = "", false
		}
		r.byPID[pid] = &runs{procEntry: p}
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
	if len(r.byPID) == 0 {
		r.blind = true
		r.unknown("nothing is told about the processes")
		return
	}
	pids = slices.Sorted(maps.Keys(r.byPID))
	r.accounts(pids)
	r.containers(remote, names("cgroup", pids))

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
			p.deleted = true
		}
		if printable(file, 4096) == file && !slices.Contains(p.files, file) {
			p.files = append(p.files, file)
			r.need(file)
		}
	}
	seen := map[int]bool{}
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
		for i := 0; i < len(pids); i += 10 {
			for file, data := range r.c.readProcs(r.ctx, names("maps", pids[i:min(len(pids), i+10)]), maxMapsBytes) {
				p := r.byPID[pidOf(file)]
				seen[p.pid] = len(data) < maxMapsBytes
				for line := range strings.SplitSeq(string(data), "\n") {
					if at := strings.Index(line, " /"); at >= 0 && usedFileRE.MatchString(line[at+1:]) && !strings.HasPrefix(p.exe, "/snap/") {
						add(p, line[at+1:])
					}
				}
			}
		}
	}
	closed := 0
	for _, pid := range pids {
		if !seen[pid] {
			closed++
		}
	}
	if closed > 0 {
		r.blind = true
		r.unknown("the libraries of %d of %d programs that run could not be read", closed, len(pids))
	}
}

// --- services ----------------------------------------------------------------------------

// sdService is what systemd says about a service that is no process yet, or whose process
// this account may not look into.
type sdService struct {
	exe    string
	active bool
	how    model.UseHow // HowStarts, HowOnDemand, or "" for one that a person starts
	ports  []model.OpenPort
}

var (
	unitProgramRE = regexp.MustCompile(`(?:^|\s)\{ path=(/[^ ]*) ;`)
	unitListenRE  = regexp.MustCompile(`(?:^|\s)(\S+):([0-9]{1,5}) \((Stream|Datagram)\)`)
)

func (r *runLook) units() {
	if there, _, err := r.c.exists(r.ctx, systemdRunning); err != nil || !there {
		return
	}
	res, err := r.c.run(r.ctx, "systemctl", "--no-pager", "show", "--property=Id,ActiveState,UnitFileState,ExecStart,Triggers,Listen", "--", "*.service", "*.socket", "*.timer", "*.path")
	if err != nil || res.ExitCode != 0 || len(res.Stdout) == 0 {
		r.blind = true
		r.unknown("systemd does not tell which services start on their own")
		return
	}
	r.service = map[string]*sdService{}
	type trigger struct {
		name  string
		how   model.UseHow
		ports []model.OpenPort
	}
	var triggers []trigger
	for block := range strings.SplitSeq(string(res.Stdout), "\n\n") {
		u := map[string]string{}
		for line := range strings.SplitSeq(block, "\n") {
			key, value, _ := strings.Cut(line, "=")
			u[key] = strings.TrimSpace(u[key] + " " + value) // Listen has a line for each address
		}
		id, active := u["Id"], u["ActiveState"] == "active" || u["ActiveState"] == "reloading"
		if strings.HasSuffix(id, ".service") {
			s := &sdService{active: active}
			if m := unitProgramRE.FindStringSubmatch(u["ExecStart"]); m != nil {
				s.exe = m[1]
			}
			if strings.HasPrefix(u["UnitFileState"], "enabled") {
				s.how = model.HowStarts
			}
			r.service[id] = s
			continue
		}
		if !active {
			continue
		}
		t := trigger{how: model.HowStarts}
		if strings.HasSuffix(id, ".socket") {
			t.how = model.HowOnDemand
			for _, m := range unitListenRE.FindAllStringSubmatch(u["Listen"], -1) {
				if p, ok := unitPort(m[1], m[2], m[3]); ok {
					t.ports = append(t.ports, p)
				}
			}
		}
		for _, name := range strings.Fields(u["Triggers"]) {
			t.name = name
			triggers = append(triggers, t)
		}
	}
	for _, t := range triggers {
		if s := r.service[t.name]; s != nil {
			s.how = t.how
			s.ports = append(s.ports, t.ports...)
		}
	}
	for _, name := range sortedKeys(r.service) {
		if s := r.service[name]; s.exe != "" && (s.active || s.how != "") {
			r.need(s.exe)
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

// setuidDirs are where packages put programs that every account can start with the rights
// of root.
var setuidDirs = []string{"/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib", "/bin", "/sbin"}

func (r *runLook) anyAccount() {
	argv := append([]string{"find", "-H"}, setuidDirs...)
	res, err := r.c.run(r.ctx, append(argv, "-maxdepth", "2", "-type", "f", "-perm", "-4001", "-print")...)
	if err != nil {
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
			r.unknown("the open ports cannot be read: %s", why(err))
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
		r.unknown("the open ports cannot be read")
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

// owners asks the package manager for the packages of all files.
func (r *runLook) owners() {
	files := sortedKeys(r.files)
	if len(files) == 0 {
		return
	}
	manager := ""
	for _, f := range r.c.facts.Pkg {
		manager = f.Manager
		break
	}
	if manager == model.ManagerDpkg {
		if owner, err := r.c.dpkgOwners(r.ctx, files); err == nil {
			r.owner = owner
			return
		}
	}
	owner, reason := r.c.owners(r.ctx, files)
	if r.owner = owner; reason != "" {
		r.blind = true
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

// ofPersonRE matches the directory of a person at the start of a path.
var ofPersonRE = regexp.MustCompile(`^(?:/usr|/export|/var)?/(?:home[0-9]?|Users)/[^/]+`)

func withoutPerson(p string) string { return ofPersonRE.ReplaceAllString(p, "~") }

// interpreters are programs that read other programs. What they read is not in their memory
// under its name.
var interpreters = []struct {
	name string
	re   *regexp.Regexp
}{
	{"python", regexp.MustCompile(`^(?:python|pypy)[0-9.]*[a-z]?$`)}, {"perl", regexp.MustCompile(`^perl[0-9.]*$`)}, {"ruby", regexp.MustCompile(`^(?:ruby|puma|unicorn)[0-9.]*$`)},
	{"php", regexp.MustCompile(`^(?:php|php-fpm|php-cgi|lsphp)[0-9.]*$`)}, {"node", regexp.MustCompile(`^(?:node|nodejs)[0-9.]*$`)}, {"java", regexp.MustCompile(`^java$`)},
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
		if order := []model.UseHow{model.HowRuns, model.HowOnDemand, model.HowStarts, model.HowAnyAccount}; slices.Index(order, how) < slices.Index(order, u.How) {
			u.How = how
		}
		if program != "" && !slices.Contains(u.Programs, program) && len(u.Programs) < model.MaxUsers {
			u.Programs = append(u.Programs, program)
		}
		u.Reach, u.Old = model.Wider(u.Reach, reach), u.Old || old
	}
	group := func(name, with, file, account, unit string) *model.RunningProgram {
		pkg := r.owner[file]
		place := ""
		if pkg == "" && file != "" {
			place = printable(withoutPerson(file), 300)
		}
		key := strings.Join([]string{name, with, pkg, place, account, unit}, "\x00")
		g := r.groups[key]
		if g == nil {
			g = &model.RunningProgram{Name: name, With: with, Package: pkg, Place: place, Account: account, Unit: unit}
			if pkg != "" {
				g.Version = r.c.facts.Pkg[pkg].Version
			}
			r.groups[key] = g
		}
		return g
	}
	hasProcess := map[string]bool{} // units
	nameOf := map[int]string{}
	hiddenPorts := map[*model.RunningProgram]bool{}
	for _, pid := range slices.Sorted(maps.Keys(r.byPID)) {
		p := r.byPID[pid]
		if p.inside {
			continue
		}
		file, name := p.exe, printable(path.Base(p.exe), 64)
		if file == "" {
			// The name is for everybody. When systemd says which program its service runs, that is
			// the file, for a process that has this name.
			name = printable(p.comm, 64)
			if s := r.service[p.unit]; s != nil && s.exe != "" && strings.HasPrefix(path.Base(s.exe), p.comm) {
				file, name = s.exe, printable(path.Base(s.exe), 64)
			}
		}
		if name == "" {
			continue
		}
		hasProcess[p.unit] = true
		language := ""
		for _, x := range interpreters {
			if x.re.MatchString(name) || x.name == "php" && slices.ContainsFunc(p.files, func(f string) bool { return strings.Contains(path.Base(f), "libphp") }) {
				language, languages[x.name] = x.name, true
			}
		}
		with := ""
		if own := printable(p.comm, 64); p.exe != "" && own != "" && !strings.HasPrefix(own, "(") && !strings.HasPrefix(name, own) {
			// It was started under another name: as a link to the file, or as a script.
			if language != "" {
				with = name
			}
			name = own
		}
		g := group(name, with, file, p.account, p.unit)
		hiddenPorts[g] = hiddenPorts[g] || p.exe == "" || r.noPorts
		g.Processes++
		nameOf[pid] = name
		if at := time.Unix(p.start, 0).UTC(); p.start > 0 && (g.Since.IsZero() || at.Before(g.Since)) {
			g.Since = at
		}
		g.Old = g.Old || p.deleted
		for _, port := range p.ports {
			if !slices.Contains(g.Ports, port) {
				g.Ports = append(g.Ports, port)
			}
		}
	}
	for _, unit := range sortedKeys(r.service) {
		s := r.service[unit]
		if s.exe == "" || hasProcess[unit] || !s.active && s.how == "" {
			continue
		}
		if s.active && s.how == "" {
			continue // it has done its work, and nothing starts it again
		}
		g := group(printable(path.Base(s.exe), 64), "", s.exe, "", unit)
		g.Starts, g.Ports = s.how, append(g.Ports, s.ports...)
	}
	for _, key := range sortedKeys(r.groups) {
		g := r.groups[key]
		slices.SortFunc(g.Ports, comparePorts)
		how, reach := model.HowRuns, g.Reach()
		if g.Processes == 0 {
			how = g.Starts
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
		for _, file := range p.files {
			use(r.owner[file], model.HowRuns, nameOf[p.pid], reach, false)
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
	out.Ports = r.free[:min(len(r.free), maxShownPorts)]
	out.Interpreters = sortedKeys(languages)
	if r.ctx.Err() != nil {
		r.blind = true
		r.unknown("it took too long to look at everything that runs")
	}
	out.Complete, out.NotKnown = !r.blind && r.hidden == 0, r.why
	return out
}

func comparePorts(a, b model.OpenPort) int {
	return cmp.Or(a.Port-b.Port, strings.Compare(a.Proto, b.Proto), strings.Compare(a.Address, b.Address))
}
