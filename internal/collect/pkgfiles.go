package collect

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// What kind of thing an installed package is, and when somebody last used it. That nothing
// was seen to use a package says something only when it is known what a use would look like:
// a process shows its program and its libraries, and it does not show which files of Python or
// PHP it has read. The time of the last access to a file shows that too. Only the lists of the
// package manager and the times are read, no file of a package is opened: opening one would
// change its time.

// lookKind is what a file of a package is.
type lookKind byte

const (
	kindNothing lookKind = iota // a manual, a header, a translation
	kindProgram
	kindLibrary // in a directory of the loader
	kindModule  // a shared library that a program loads by its name
	kindCode    // in a script language, or for a virtual machine
	kindData
	kindConfig
)

var (
	besideRE  = regexp.MustCompile(`^/usr/share/(?:doc|man|info|locale|lintian|bug|bash-completion|zsh|fish|icons|pixmaps|applications|metainfo|appdata|mime|licenses|gtk-doc|help|doc-base|menu|fonts|common-licenses|pkgconfig|aclocal|gir-1\.0|vala|cmake)(?:/|$)|^/(?:usr/)?(?:include|src|lib/debug|lib/\.build-id|share/man)(?:/|$)|\.(?:a|o|la|h|hh|hpp|pc|mo|po|gz|md|txt|html?|css|png|svg|gif|jpg|ko|ko\.[a-z]+)$`)
	binFileRE = regexp.MustCompile(`^/(?:usr/)?(?:local/)?(?:s?bin|games|libexec)/`)
	libFileRE = regexp.MustCompile(`^/(?:usr/)?(?:local/)?lib(?:32|64|x32)?/(?:[a-z0-9_]+-linux-[a-z0-9]+/)?[^/]+\.so(?:\.[0-9.]+)?$`)
	soFileRE  = regexp.MustCompile(`\.so(?:\.[0-9.]+)?$`)
	codeRE    = regexp.MustCompile(`\.(?:py|pyc|pyo|pl|pm|t|al|ph|php[0-9]?|phtml|inc|rb|erb|js|mjs|cjs|jar|war|ear|class|jsa|beam|ez|lua|tcl|tm|sh|bash|cgi|fcgi|el|elc|vim|awk|R|jsp|asp|aspx|dll|exe|wasm|scm|hs|go|ml|g)$`)
	webRE2    = regexp.MustCompile(`\.(?:php[0-9]?|phtml|cgi|fcgi|jsp|aspx?|js)$|/cgi-bin/|/www/|/htdocs/`)
	endingRE  = regexp.MustCompile(`\.[A-Za-z0-9_]+$`)
)

// kindOfFile says what a file of a package is, by its place and its name.
func kindOfFile(p string) lookKind {
	switch {
	case strings.HasPrefix(p, "/etc/"):
		return kindConfig
	case binFileRE.MatchString(p) && !soFileRE.MatchString(p):
		return kindProgram
	case libFileRE.MatchString(p):
		return kindLibrary
	case soFileRE.MatchString(p):
		return kindModule
	case codeRE.MatchString(p):
		return kindCode
	case besideRE.MatchString(p):
		return kindNothing
	case strings.HasPrefix(p, "/usr/share/") || strings.HasPrefix(p, "/var/"):
		return kindData
	case endingRE.MatchString(path.Base(p)):
		return kindData
	}
	return kindProgram // /usr/lib/git-core/git-daemon
}

// packageFiles is what the lists say about one package.
type packageFiles struct {
	files []string
	kinds [kindConfig + 1]bool
	web   []string // what a web server gives to others
}

// filesProgram prints the lists of some packages, without manuals and the like. dpkg lists a
// directory in front of what lies in it, and it is left out.
const filesProgram = `BEGIN{n=split(a" "b" "c" "d" "e" "f,w," ");for(i=1;i<=n;i++)want[w[i]]=1}` +
	`function out(){if(was!=""&&was!~/^\/usr\/share\/(doc|man|info|locale|lintian|bug|icons|help|gtk-doc|fonts|metainfo|applications)(\/|$)/&&was!~/^\/usr\/include/)print was;was=""}` +
	`FNR==1{out();f=FILENAME;sub(/.*\//,"",f);sub(/\.list$/,"",f);sub(/:.*/,"",f);on=f in want;if(on)print "> " f}` +
	`on{if(index($0,was"/")!=1)out();was=$0}END{out()}`

const maxPackageFiles = 400_000

// topDirs have directories and links alone. A package that brings an empty one has it in its list.
var topDirs = []string{"/", "/usr", "/var", "/var/lib", "/opt", "/srv"}

// packageLists reads the lists of files of the packages in which flaws were found.
func (r *runLook) packageLists() {
	r.lists = map[string]*packageFiles{}
	if len(r.wanted) == 0 {
		return
	}
	lines := 0
	add := func(pkg, file string) {
		l := r.lists[pkg]
		if l == nil {
			l = &packageFiles{}
			r.lists[pkg] = l
		}
		if lines++; file != "" && printable(file, 4096) == file && lines <= maxPackageFiles {
			l.files = append(l.files, r.merged(file))
		}
	}
	var err error
	switch r.manager() {
	case model.ManagerDpkg:
		err = r.dpkgFiles(add)
	case model.ManagerRPM:
		err = r.rpmFiles(add)
	case model.ManagerAPK:
		err = r.apkFiles(add)
	}
	if err != nil || lines > maxPackageFiles {
		r.lists = map[string]*packageFiles{}
		r.unknown("the files of the installed packages cannot be listed, so it is not known what a use of them would look like")
		return
	}
	r.ownerOfWanted, r.wantedFiles, r.config = map[string]string{}, map[string]string{}, map[string][]string{}
	for pkg, l := range r.lists {
		// A directory is listed like a file, and the files below it tell which one is none.
		parents := map[string]bool{}
		for _, f := range l.files {
			for d := path.Dir(f); d != "/" && !parents[d]; d = path.Dir(d) {
				parents[d] = true
			}
		}
		kept := l.files[:0]
		for _, f := range l.files {
			kind := kindOfFile(f)
			if parents[f] || kind == kindNothing || slices.Contains(topDirs, path.Dir(f)) {
				continue // "/lib64" in the list of a package is a directory or a link
			}
			l.kinds[kind] = true
			r.wantedFiles[f] = pkg
			if webRE2.MatchString(f) {
				l.web = append(l.web, f)
			}
			switch kind {
			case kindConfig:
				r.config[f] = append(r.config[f], pkg)
				continue
			case kindProgram:
				if binFileRE.MatchString(f) {
					r.ownerOfWanted[path.Base(f)] = pkg
					r.wantedNames = append(r.wantedNames, path.Base(f))
				}
			case kindModule:
				if strings.Contains(f, "/security/") {
					r.ownerOfWanted[path.Base(f)] = pkg
					r.wantedNames = append(r.wantedNames, path.Base(f)) // a module of PAM, which /etc/pam.d names
				}
			}
			kept = append(kept, f)
		}
		l.files = kept
	}
}

func (r *runLook) manager() string {
	for _, f := range r.c.facts.Pkg {
		return f.Manager
	}
	return ""
}

func (r *runLook) dpkgFiles(add func(pkg, file string)) error {
	names := slices.Clone(r.wanted)
	for len(names) > 0 {
		argv := []string{"find", dpkgInfo, "-name", "*.list", "-exec", "awk"}
		for _, v := range []string{"a", "b", "c", "d", "e", "f"} {
			n, size := 0, 0
			for n < len(names) && size+len(names[n])+1 < maxArgLen-8 {
				size += len(names[n]) + 1
				n++
			}
			if n > 0 {
				argv = append(argv, "-v", v+"="+strings.Join(names[:n], " "))
				names = names[n:]
			}
		}
		res, err := r.slow(append(argv, filesProgram, "{}", "+")...)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 || len(res.Stdout) == 0 {
			return errPkgDB
		}
		readLists(string(res.Stdout), add)
	}
	return nil
}

func readLists(text string, add func(pkg, file string)) {
	pkg := ""
	for line := range strings.SplitSeq(text, "\n") {
		if name, ok := strings.CutPrefix(line, "> "); ok {
			pkg = name
			add(pkg, "")
		} else if strings.HasPrefix(line, "/") && line != "/." {
			add(pkg, line)
		}
	}
}

// needsFormat has what each package needs and what it stands for: names, sonames and files.
const needsFormat = `[R\t%{=NAME}\t%{REQUIRENAME}\n][P\t%{=NAME}\t%{PROVIDENAME}\n]`

// rpmNeeds fills Facts.Depends.
func (r *runLook) rpmNeeds() error {
	res, err := r.c.runBig(r.ctx, maxPkgDBBytes, "rpm", "-qa", "--qf", needsFormat)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return errPkgDB
	}
	needs := map[string][]string{}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		f := strings.Split(line, "\t")
		switch {
		case len(f) != 3 || strings.HasPrefix(f[2], "rpmlib("):
		case f[0] == "R":
			needs[f[1]] = append(needs[f[1]], f[2])
		case f[2] != f[1]:
			needs[f[2]] = append(needs[f[2]], f[1])
		}
	}
	r.c.facts.Depends = needs
	return nil
}

func (r *runLook) rpmFiles(add func(pkg, file string)) error {
	if err := r.rpmNeeds(); err != nil {
		return err
	}
	for names := r.wanted; len(names) > 0; {
		n := min(len(names), bulkSize)
		res, err := r.c.runBig(r.ctx, maxPkgDBBytes, append([]string{"rpm", "-q", "--qf", `> %{NAME}\n[%{FILENAMES}\n]`, "--"}, names[:n]...)...)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return errPkgDB
		}
		readLists(string(res.Stdout), add)
		names = names[n:]
	}
	return nil
}

func (r *runLook) apkFiles(add func(pkg, file string)) error {
	var data []byte
	var err error
	for _, file := range apkInstalledFiles {
		if data, err = r.c.t.ReadFile(r.ctx, file, maxPkgDBBytes); err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	pkg, dir := "", ""
	needs := map[string][]string{}
	defer func() { r.c.facts.Depends = needs }()
	wanted := map[string]bool{}
	for _, name := range r.wanted {
		wanted[name] = true
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		switch value := line[2:]; line[0] {
		case 'P':
			if pkg = value; wanted[pkg] {
				add(pkg, "")
			}
		case 'D', 'p': // what it needs, and what it stands for: "so:libssl.so.3=3"
			for _, word := range strings.Fields(value) {
				if at := strings.IndexAny(word, "<>=~"); at > 0 {
					word = word[:at]
				}
				if line[0] == 'D' {
					needs[pkg] = append(needs[pkg], word)
				} else {
					needs[word] = append(needs[word], pkg)
				}
			}
		case 'F':
			dir = "/" + value
		case 'R':
			if wanted[pkg] {
				add(pkg, path.Join(dir, value))
			}
		}
	}
	return nil
}

// --- the last access -----------------------------------------------------------------------------

const (
	day = 24 * 60 * 60
	// unusedDays is for how long nobody may have touched the files of a package.
	unusedDays = 30
	// The kernel writes the time of an access when the last one is older than the last change of
	// the file, or older than a day (relatime, as every distribution mounts). So a use can be a
	// day younger than the time that stands there, and no more.
	relatime = day
	// A package that was read while it was installed, by ldconfig or by a trigger, and never
	// after that day, is not in use either.
	whileInstalled, sinceInstalled = 60 * 60, 8 * day

	maxRoots = 45
)

// diskFormats are the file systems that keep the time of an access as described above. Of
// others, such as the layers of a container, nobody knows. Tried on a real kernel with ext4, XFS and
// Btrfs: starting a program, loading a library by its name and reading a file each move the time.
var diskFormats = []string{"ext2", "ext3", "ext4", "xfs", "btrfs"}

// accessed is the last access to one file.
type accessed struct {
	file string
	at   int64
}

// lastAccess finds out which files of the packages were used in the last weeks. Nothing is
// noted where the machine does not keep the times.
func (r *runLook) lastAccess(files map[string][]byte) {
	now := r.clock(files)
	if now == 0 || len(r.lists) == 0 {
		return
	}
	// A program that began long ago can have read a file of code long ago.
	days := int64(unusedDays + 1)
	for _, p := range r.byPID {
		if p.script && p.start > 0 {
			days = max(days, (now-p.start)/day+2)
		}
	}
	mounts := readMounts(string(files[ownMountsFile]))
	flat, deep := map[string]bool{}, map[string]bool{}
	told := map[string]bool{}
	for pkg, l := range r.lists {
		told[pkg] = true
		for _, f := range l.files {
			dir := path.Dir(f)
			if !mounts.keeps(dir) {
				told[pkg] = false
			}
			if slices.Contains(binDirs, dir) || libFileRE.MatchString(dir+"/x.so") {
				flat[dir] = true
			} else {
				deep[dir] = true
			}
		}
	}
	// The scan runs this program now, so its time has to say so.
	proof := ""
	for _, f := range r.bins["find"] {
		if mounts.keeps(path.Dir(f)) {
			proof = f
			flat[path.Dir(f)] = true
			break
		}
	}
	if proof == "" {
		return
	}
	seen := map[string]accessed{}
	good := true
	ask := func(roots []string, more ...string) {
		if len(roots) == 0 || !good {
			return
		}
		// "-used" compares the last access with the last change. The three together are every file
		// that was read after it came, and on a machine that is a few days old that is a small part.
		argv := slices.Concat([]string{"find", "-H"}, roots, more, []string{"-type", "f", "-atime", "-" + strconv.FormatInt(days, 10), "(", "-used", "+0", "-o", "-used", "-1", "-o", "-used", "1", ")", "-printf", `%A@ %C@ %p\n`})
		res, err := r.slow(argv...)
		// A directory that is not there has no file. Everything else that find could not do means that
		// a file can be missing in its answer.
		if err != nil {
			good = false
			r.unknown("when the files of packages were last used could not be found out: %s", why(err))
			return
		}
		if denied, other := complaints(res); denied || other {
			good = false
			return
		}
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			at, rest, _ := strings.Cut(line, " ")
			changed, file, ok := strings.Cut(rest, " ")
			if !ok {
				continue
			}
			a, a1, err1 := stamp(at)
			c, c1, err2 := stamp(changed)
			if err1 != nil || err2 != nil {
				good = false
				return
			}
			if a < c || a == c && a1 <= c1 {
				continue // nobody has read it since it came
			}
			if a-c < whileInstalled && now-a > sinceInstalled {
				continue
			}
			seen[file] = accessed{file, a}
		}
	}
	ask(sortedKeys(flat), "-maxdepth", "1")
	if x, ok := seen[proof]; !good || !ok || now-x.at > relatime+600 {
		return // the times stand still here
	}
	for roots := range slices.Chunk(fewer(sortedKeys(deep), maxRoots), maxRoots) {
		ask(roots)
	}
	if !good || r.ctx.Err() != nil {
		return
	}
	// Python reads the compiled file below the directory of the source, and no list has it.
	compiled := map[string]accessed{}
	for _, x := range seen {
		if dir, name, ok := strings.Cut(x.file, "/__pycache__/"); ok {
			name, _, _ = strings.Cut(name, ".")
			if key := dir + "/" + name + ".py"; x.at > compiled[key].at {
				compiled[key] = x
			}
		}
	}
	for pkg, l := range r.lists {
		if !told[pkg] {
			continue
		}
		t := &access{}
		note := func(x accessed) {
			if x.at > t.last.at {
				t.last = x
			}
		}
		for _, f := range l.files {
			note(seen[f])
			note(compiled[f])
		}
		r.access[pkg] = t
	}
}

// access is what the times say about one package. last is empty when nobody has touched it.
type access struct{ last accessed }

// stamp reads "1767300000.1234567890" as find writes it.
func stamp(s string) (seconds int64, rest string, err error) {
	whole, rest, _ := strings.Cut(s, ".")
	seconds, err = strconv.ParseInt(whole, 10, 64)
	return seconds, rest, err
}

// clock is the time on the target.
func (r *runLook) clock(files map[string][]byte) int64 {
	up, _, _ := strings.Cut(string(files[uptimeFile]), " ")
	seconds, err := strconv.ParseFloat(up, 64)
	if err != nil || r.boot == 0 {
		return 0
	}
	return r.boot + int64(seconds)
}

var beforeMergeRE = regexp.MustCompile(`^/(?:s?bin|lib|lib32|lib64|libx32)(?:/|$)`)

// merged gives a file or a directory the name that it has on a system where /bin is /usr/bin.
// The lists of dpkg still have the old one.
func (r *runLook) merged(name string) string {
	if r.usrMerged && beforeMergeRE.MatchString(name) {
		return "/usr" + name
	}
	return name
}

// fewer puts directories together until there are at most n. Outside of /usr it keeps them
// apart: /var has the disks of containers and the data of everybody.
func fewer(dirs []string, n int) []string {
	for depth := 8; ; depth-- {
		set := map[string]bool{}
		for _, d := range dirs {
			parts, keep := strings.Split(d, "/"), depth
			if !strings.HasPrefix(d, "/usr/") {
				keep = max(depth, 6)
			}
			set[strings.Join(parts[:min(len(parts), keep)], "/")] = true
		}
		var out []string
		for _, d := range sortedKeys(set) {
			if !slices.ContainsFunc(out, func(o string) bool { return strings.HasPrefix(d, o+"/") }) {
				out = append(out, d)
			}
		}
		if len(out) <= n || depth <= 3 {
			return out
		}
	}
}

// mount is one line of /proc/self/mountinfo.
type mount struct {
	at    string
	keeps bool
}

type mounts []mount

func readMounts(text string) mounts {
	var out mounts
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Fields(line)
		dash := slices.Index(f, "-")
		if dash < 6 || len(f) < dash+4 {
			continue
		}
		options := strings.Split(f[5]+","+f[dash+3], ",")
		out = append(out, mount{at: f[4], keeps: slices.Contains(diskFormats, f[dash+1]) && !slices.Contains(options, "noatime") && !slices.Contains(options, "ro")})
	}
	return out
}

// keeps reports whether the times of accesses below a directory can be believed. The last
// one of several mounts at one place counts.
func (m mounts) keeps(dir string) bool {
	best, keeps := -1, false
	for _, x := range m {
		if (x.at == "/" || x.at == dir || strings.HasPrefix(dir, x.at+"/")) && len(x.at) >= best {
			best, keeps = len(x.at), x.keeps
		}
	}
	return keeps
}

// --- rights that lie in a file ----------------------------------------------------------------------

// capabilities finds the programs that have rights of their own without being setuid.
func (r *runLook) capabilities() {
	res, err := r.slow(append([]string{"getcap", "-r"}, setuidDirs...)...)
	if err == nil {
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			file, _, ok := strings.Cut(strings.Replace(line, " = ", " ", 1), " ")
			if ok && strings.HasPrefix(file, "/") && printable(file, 4096) == file {
				r.setuid = append(r.setuid, file)
				r.need(file)
			}
		}
		return
	}
	// Without the program: no package of Debian brings a file with such rights, a script of the
	// package gives them after the installation.
	if r.manager() == model.ManagerDpkg {
		res, err := r.c.run(r.ctx, "find", dpkgInfo, "-name", "*.postinst", "-exec", "grep", "-l", "setcap", "{}", "+")
		denied, other := false, false
		if err == nil {
			denied, other = complaints(res)
		}
		if err == nil && !denied && !other {
			for line := range strings.SplitSeq(string(res.Stdout), "\n") {
				if name, ok := strings.CutSuffix(path.Base(line), ".postinst"); ok {
					name, _, _ = strings.Cut(name, ":")
					r.capable = append(r.capable, name)
				}
			}
			return
		}
	}
	r.capsHidden = true
	r.unknown("which programs have rights of their own (capabilities) cannot be read, because getcap is not installed")
}

// looks puts together what is known about the packages in which flaws were found.
func (r *runLook) looks() map[string]model.PackageLook {
	out := map[string]model.PackageLook{}
	for _, pkg := range r.wanted {
		l := r.lists[pkg]
		if l == nil {
			out[pkg] = model.PackageLook{}
			continue
		}
		x := model.PackageLook{Read: true, Programs: l.kinds[kindProgram], Libraries: l.kinds[kindLibrary], Modules: l.kinds[kindModule], Code: l.kinds[kindCode], Data: l.kinds[kindData], Web: len(l.web) > 0, Served: r.served(l.web),
			RightsHidden: r.capsHidden || slices.Contains(r.capable, pkg)}
		for _, f := range l.files {
			by := r.paths[f]
			if by == "" && r.ownerOfWanted[path.Base(f)] == pkg {
				by = r.named[path.Base(f)]
			}
			if by != "" {
				x.NamedBy = by
				break
			}
		}
		if t := r.access[pkg]; t != nil {
			x.Told = true
			if t.last.at > 0 {
				x.LastFile, x.LastUsed = printable(path.Base(t.last.file), 64), time.Unix(t.last.at, 0).UTC().Truncate(day*time.Second)
			}
		}
		out[pkg] = x
	}
	return out
}

// served reports whether something below /etc, or a link in a place of a web server, leads to
// one of the files. Only names with three parts count: that Apache may read all of /usr/share
// stands in its configuration on every Debian.
func (r *runLook) served(files []string) bool {
	return r.webHidden || slices.ContainsFunc(files, func(f string) bool {
		for dir := f; strings.Count(dir, "/") > 2; dir = path.Dir(dir) {
			if r.paths[dir] != "" {
				return true
			}
		}
		return false
	})
}

// lookFiles are the small files about the scan account and the clock.
func (r *runLook) lookFiles(ctx context.Context) map[string][]byte {
	return r.c.readProcs(ctx, []string{ownMountsFile, ownStatusFile, uptimeFile}, 1<<20)
}
