package collect

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// Libraries that an application brings along: the jars of a Java application, Python
// packages of an environment, node_modules, and what Composer installed. They are looked
// for below the applications that run and below the directories of the web server, and
// nowhere else: nobody searches the whole disk.
//
// Names tell nearly everything, so nearly nothing is read. A jar is called
// struts2-core-2.5.25.jar, a Python package leaves litellm-1.83.6.dist-info behind, and the
// names inside of a war or of a Spring Boot archive stand at its end. A jar that somebody
// renamed is not recognised.
//
// A library that no running process has open is only a possibility (model.Part.Open).

func init() {
	for kind, read := range map[model.PartKind]func(*libraries){
		model.PartMaven: (*libraries).maven, model.PartPyPI: (*libraries).python, model.PartNPM: (*libraries).node, model.PartComposer: (*libraries).composer,
	} {
		partReaders = append(partReaders, PartReader{Kind: kind, Read: func(ctx context.Context, t Transport, facts *model.Facts, want func(string) bool) ([]model.Part, []model.UnknownFact, error) {
			l := &libraries{programs: *newPrograms(ctx, t, facts, kind), want: want, lines: map[string]string{}, links: map[string]string{}, place: map[int]string{}}
			read(l)
			return l.finish()
		}})
	}
	slices.SortFunc(partReaders, func(a, b PartReader) int { return strings.Compare(string(a.Kind), string(b.Kind)) })
}

const (
	// maxAppDirs bounds the applications of one kind, maxAppDepth how deep their jars lie.
	maxAppDirs  = 20
	maxAppDepth = 8
	// maxModules bounds the places of node_modules, which cost only a look.
	maxModules = 200
	// maxNames is the longest list of names from one search.
	maxNames = 4 << 20
	// maxJars bounds the libraries of one directory with applications, and of a whole target
	// there are maxAppDirs of them.
	maxJars = 1000
	// maxArchives bounds the archives whose names are read, and maxDirectory the end of one.
	maxArchives  = 20
	maxDirectory = 1 << 20
	// maxLockBytes is the longest list of Composer that is read.
	maxLockBytes = 4 << 20
)

// libraries is the state of one search. It uses the ways of programs to the directories.
type libraries struct {
	programs
	want func(string) bool
	// lines are the processes of the target itself, not those in containers.
	lines map[string]string
	links map[string]string
	place map[int]string // where a part really lies, by its number
}

// libraryRunsRE matches the processes that load libraries of a kind.
var libraryRunsRE = map[model.PartKind]*regexp.Regexp{
	model.PartMaven: regexp.MustCompile(`^(?:/\S*/)?(?:java|jsvc(?:\.exec)?)(?:\s|$)`),
	model.PartPyPI:  regexp.MustCompile(`^(?:/\S*/)?(?:python[0-9.]*|gunicorn|uvicorn|celery)(?:\s|:|$)|^/\S+/bin/\S+`),
	// Next.js calls its process "next-server (v15.2.2)":
	// https://github.com/vercel/next.js/blob/v15.2.2/packages/next/src/server/lib/start-server.ts
	model.PartNPM: regexp.MustCompile(`^(?:/\S*/)?(?:node|nodejs|bun)(?:\s|$)|node_modules/|^next-server`),
}

// namesItsPlaceRE matches a command line that leads to the libraries without the working
// directory of the process.
var namesItsPlaceRE = map[model.PartKind]*regexp.Regexp{
	model.PartPyPI: regexp.MustCompile(`(?:^|\s)/\S+/bin/\S+`),
	model.PartNPM:  regexp.MustCompile(`^\S+(?:\s.*)?\s/\S+`),
}

// processesOf reads the processes of a kind that run on the target itself.
func (l *libraries) processesOf(kind model.PartKind) {
	if !l.c.live {
		return
	}
	all, err := l.s.processes(l.ctx)
	if err != nil {
		l.unsure("", "the processes cannot be listed, so the libraries of what runs were not looked for: %s", why(err))
		return
	}
	if _, ok := all["1"]; !ok {
		l.unsure("", "this account cannot see the processes of others, so the libraries of what they run can be missing")
	}
	pids := map[string]bool{}
	for pid, line := range all {
		if libraryRunsRE[kind].MatchString(line) {
			pids[pid] = true
		}
	}
	if len(pids) == 0 {
		return
	}
	inside, links, left := l.s.about(l.ctx, byAge(pids))
	if left > 0 {
		l.unsure("", "%d processes can have libraries, and only the first %d were looked at", len(pids), len(pids)-left)
	}
	elsewhere := 0
	for _, pid := range byAge(pids)[:len(pids)-left] {
		if inside[pid] {
			elsewhere++
			continue
		}
		l.lines[pid] = all[pid]
	}
	l.links = links
	lost := 0
	for pid, line := range l.lines {
		// Of Java the open files tell too, so maven asks itself which process leads nowhere.
		if kind != model.PartMaven && links[pid+"/cwd"] == "" && !namesItsPlaceRE[kind].MatchString(line) {
			lost++
		}
	}
	if lost > 0 {
		l.unsure("", "this account is not told the working directory of processes (%d), so their libraries were not looked for", lost)
	}
	if elsewhere > 0 {
		l.unsure("", "%d processes run in containers of this machine, and their libraries are inside of them. Each container is another machine: "+model.ScanTheContainer, elsewhere)
	}
}

// found adds a library. place is where it is, real the file on the disk that holds it.
func (l *libraries) found(name, version, place, real, how string, open *bool) {
	if !l.want(name) {
		return
	}
	part := model.Part{Kind: l.kind, Name: name, Version: libraryVersion(version), Place: hideHome(place), Found: how, Open: open}
	if part.Version == "" {
		part.Why = "its version is written in a form that the engine does not know"
		if version == "" {
			part.Why = "the file says no version"
			if how == "file-name" {
				part.Why = "its name says no version"
			}
		}
	}
	l.place[len(l.out)] = real
	l.out = append(l.out, part)
}

// finish asks whose files they are.
func (l *libraries) finish() ([]model.Part, []model.UnknownFact, error) {
	var files []string
	for i := range l.out {
		if packaged(l.place[i]) {
			files = append(files, l.place[i])
		}
	}
	owners, why := l.c.owners(l.ctx, files)
	for i := range l.out {
		if !packaged(l.place[i]) {
			continue
		}
		if l.out[i].Package = owners[l.place[i]]; l.out[i].Package == "" && why != "" {
			l.out[i].Version, l.out[i].Why = "", "whether it belongs to a package of the distribution is not known: "+why
		}
	}
	return l.out, joinReasons(l.unknown), l.ctx.Err()
}

// libraryVersion brings a version into the form of the rows. The words behind a finished
// release of Java mean nothing: 3.1.6.RELEASE is 3.1.6.
func libraryVersion(v string) string {
	v = strings.TrimPrefix(v, "v")
	for _, word := range []string{".RELEASE", ".Final", ".GA", "-GA", ".release"} {
		v = strings.TrimSuffix(v, word)
	}
	if !programVersionRE.MatchString(v) || v[0] < '0' || v[0] > '9' {
		return ""
	}
	return v
}

// --- Java ----------------------------------------------------------------------------------

// mavenGroups are the artifacts that rows speak about, with their groups: the name of a jar
// has no group. "_2.12" behind the name of an artifact is the version of Scala.
var mavenGroups = map[string]string{
	"struts": "struts", "struts-core": "org.apache.struts", "struts2-core": "org.apache.struts", "struts2-rest-plugin": "org.apache.struts", "struts2-struts1-plugin": "org.apache.struts",
	"spring-data-commons": "org.springframework.data", "spring-cloud-config-server": "org.springframework.cloud", "spring-cloud-gateway-server": "org.springframework.cloud",
	"spring-cloud-gateway-core":     "org.springframework.cloud", // its name before 3.0
	"spring-cloud-function-context": "org.springframework.cloud", "gs-main": "org.geoserver", "gs-wfs": "org.geoserver", "gs-wms": "org.geoserver", "gs-ows": "org.geoserver", "jt-jiffle-language": "it.geosolutions.jaiext.jiffle",
	"solr-core": "org.apache.solr", "flink-runtime": "org.apache.flink", "flink-dist": "org.apache.flink", "kylin-server-base": "org.apache.kylin", "spark-core": "org.apache.spark",
	"rocketmq-broker": "org.apache.rocketmq", "rocketmq-namesrv": "org.apache.rocketmq", "hugegraph-core": "org.apache.hugegraph", "primefaces": "org.primefaces", "zk": "org.zkoss.zk",
	"jasperreports": "net.sf.jasperreports", "richfaces-impl": "org.richfaces.framework", "richfaces-core-impl": "org.richfaces.core", "jboss-seam": "org.jboss.seam",
	"xwiki-platform-legacy-oldcore": "org.xwiki.platform", "xwiki-platform-oldcore": "org.xwiki.platform", "log4j-core": "org.apache.logging.log4j", "spring-beans": "org.springframework",
	"shiro-core": "org.apache.shiro", "xstream": "com.thoughtworks.xstream", "activemq-client": "org.apache.activemq", "activemq-broker": "org.apache.activemq",
}

var jarNameRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*?)(?:_2\.1[0-9])?(?:-([0-9][0-9A-Za-z._-]*?))?\.jar$`)

// jar takes the name of a jar apart. ok is false when rows cannot speak about it.
func (l *libraries) jar(name string) (id, version string, ok bool) {
	m := jarNameRE.FindStringSubmatch(name)
	if m == nil {
		return "", "", false
	}
	group, known := mavenGroups[m[1]]
	id = group + ":" + m[1]
	return id, m[2], known && l.want(id)
}

// javaHomes are the properties that name the directory of a server of Java.
var javaHomes = []string{"catalina.base", "catalina.home", "jetty.base", "jetty.home", "jboss.home.dir", "jboss.server.home.dir", "solr.solr.home", "geoserver.home"}

// javaServers are the directories of servers that may be there and not run.
var javaServers = []string{"/usr/local/tomcat", "/opt/tomcat", "/var/lib/tomcat9", "/var/lib/tomcat10", "/var/lib/tomcats"}

var (
	// relativeJarRE matches an archive that a command line names from the working directory.
	relativeJarRE = regexp.MustCompile(`^(?:[A-Za-z0-9_.@+-]+/)*[A-Za-z0-9_@+-][A-Za-z0-9_.@+-]*\.[jw]ar$`)
	// anyJarRE matches a directory of which every archive counts, "/opt/shop/lib/*":
	// https://docs.oracle.com/en/java/javase/17/docs/specs/man/java.html ("Class Path")
	anyJarRE  = regexp.MustCompile(`^/?(?:[A-Za-z0-9_.@+~%-]+/)*\*$`)
	homeDirRE = regexp.MustCompile(`^(?:/root|(?:/usr|/export|/var)?/home[0-9]?/[^/]+)$`)
)

// wide reports whether a directory holds much more than one application. It is not searched.
func wide(dir string) bool { return notADirectoryOf[dir] || homeDirRE.MatchString(dir) }

func (l *libraries) maven() {
	l.processesOf(model.PartMaven)
	var roots []string
	of := map[string][]string{} // directory -> the processes that lead to it
	led := 0                    // how often a process led to a directory
	see := func(pid, dir string) {
		if dir = cleanAbs(dir); wide(dir) || checkTargetPath(dir) != nil {
			return
		}
		if led++; of[dir] == nil {
			roots = append(roots, dir)
		}
		if !slices.Contains(of[dir], pid) {
			of[dir] = append(of[dir], pid)
		}
	}
	archiveOf := func(pid, jar string) {
		if jar = cleanAbs(jar); wide(path.Dir(jar)) {
			see(pid, jar) // "java -jar /app.jar"
		} else {
			see(pid, path.Dir(jar))
		}
	}
	gone := map[string]string{} // archives that a process has open and that are not there any more
	nowhere, closed := 0, 0
	for _, pid := range byAge(l.lines) {
		if l.ctx.Err() != nil {
			return
		}
		line, before := l.lines[pid], led
		for _, m := range pathInTextRE.FindAllStringSubmatch(line, -1) {
			if archiveRE.MatchString(m[1]) {
				archiveOf(pid, m[1])
			}
		}
		cwd := l.links[pid+"/cwd"]
		for _, word := range classPath(line) {
			switch {
			case !anyJarRE.MatchString(word):
				if cwd != "" && relativeJarRE.MatchString(word) {
					// The working directory can be one full of data, so it is searched only when an archive in it is named.
					archiveOf(pid, cwd+"/"+word)
				}
				continue
			case word == "*" && !strings.Contains(line, " -cp ") && !strings.Contains(line, " -classpath ") && !strings.Contains(line, " --class-path"):
				continue // "*" can mean anything
			}
			dir := strings.TrimSuffix(word, "*")
			if !strings.HasPrefix(dir, "/") {
				if cwd == "" {
					continue // counted below when nothing else leads anywhere
				}
				dir = cwd + "/" + dir
			}
			if dir = cleanAbs(dir); wide(dir) {
				l.unsure("", "a process of Java takes its libraries from %s as a whole, which is not searched", hideHome(dir))
			}
			see(pid, dir)
		}
		// What Java got in its environment or in a file with arguments stands in no command line.
		// The archives that it has open say it, and also which ones were replaced since.
		open, err := l.s.archives(l.ctx, pid)
		for _, f := range open {
			name, isGone := strings.CutSuffix(f, goneMark)
			if isGone {
				gone[name] = pid
			}
			archiveOf(pid, name)
		}
		for _, name := range javaHomes {
			if dir := javaProperty(strings.Fields(line), name); strings.HasPrefix(dir, "/") {
				see(pid, dir)
			}
		}
		if led == before && !isNotExist(err) { // one that is not there any more has ended
			if nowhere++; err != nil {
				closed++
			}
		}
	}
	switch {
	case closed > 0:
		l.unsure("", "%d processes of Java name no directory with libraries, and this account is not told which files they have open, so their libraries were not looked for", closed)
	case nowhere > 0:
		l.unsure("", "%d processes of Java name no directory with libraries and have none open, so their libraries were not looked for", nowhere)
	}
	l.c.look(l.ctx, javaServers)
	named := roots
	roots = nil
	for _, dir := range javaServers {
		if ok, isDir, _ := l.c.exists(l.ctx, dir); ok && isDir {
			if of[dir] == nil {
				see("", dir)
			} else {
				roots = append(roots, dir)
			}
		}
	}
	// What the machine has at its usual places comes first, and then the oldest processes. A
	// directory in another one of the list is searched with it.
	roots = uniqueStrings(append(roots, named...)...)
	roots = slices.DeleteFunc(roots, func(dir string) bool { return len(l.above(of, path.Dir(dir))) > 0 })
	if len(roots) > maxAppDirs {
		l.unsure("", "applications of Java are in %d directories, and only the first %d were looked at", len(roots), maxAppDirs)
		roots = roots[:maxAppDirs]
	}
	if len(roots) == 0 {
		return
	}
	names, err := l.c.namesBelow(l.ctx, roots, maxAppDepth, "*.jar", "*.war", "*.ear")
	// A running process still has the old library, whatever lies on the disk now.
	for _, f := range sortedKeys(gone) {
		if id, version, ok := l.jar(path.Base(f)); ok {
			l.found(id, version, f+" (replaced since, and a running process still uses it)", f, "file-name", model.Bool(true))
		}
	}
	if err != nil {
		l.unsure("", "not every library of the applications can be listed: %s", hideHome(why(err)))
	}
	type hit struct{ id, version, place, file string }
	var hits []hit
	var archives []string
	there := map[string]bool{}
	for _, f := range names {
		there[path.Dir(path.Dir(path.Dir(f)))] = true // x of x/WEB-INF/lib/a.jar
	}
	most := map[string]int{}
	for _, f := range names {
		if l.ctx.Err() != nil {
			return
		}
		base := path.Base(f)
		id, version, ok := l.jar(base)
		switch {
		case ok:
			root := roots[max(0, slices.IndexFunc(roots, func(r string) bool { return f == r || strings.HasPrefix(f, r+"/") }))]
			if most[root]++; most[root] > maxJars {
				l.unsure("", "%s has more than %d libraries that can have a flaw, and only the first ones were compared", hideHome(root), maxJars)
				continue
			}
			hits = append(hits, hit{id, version, f, f})
		case strings.HasSuffix(f, ".jar") && l.started(f), !strings.HasSuffix(f, ".jar") && !there[strings.TrimSuffix(f, path.Ext(f))]:
			// "java -jar app.jar" can hold its libraries, and so does a war that no server has unpacked.
			archives = append(archives, f)
		}
	}
	if len(archives) > maxArchives {
		l.unsure("", "there are %d archives, and only the first %d were looked into", len(archives), maxArchives)
		archives = archives[:maxArchives]
	}
	real := map[string]string{}
	if len(archives) > 0 {
		real = l.c.whereTheyLie(l.ctx, archives)
	}
	for _, a := range archives {
		if path.Ext(real[a]) != path.Ext(a) {
			l.unsure("", "%s is a link to another file, and was not read", hideHome(a))
			continue
		}
		inner, err := l.c.archiveNames(l.ctx, real[a])
		if err != nil {
			l.unsure("", "%s cannot be looked into: %s", hideHome(a), why(err))
		}
		for _, name := range inner {
			if id, version, ok := l.jar(path.Base(name)); ok {
				hits = append(hits, hit{id, version, a + "!/" + name, a})
			} else if strings.HasSuffix(name, ".war") && strings.HasSuffix(a, ".ear") {
				l.unsure("", "%s holds %s, and an archive in an archive is not opened", hideHome(a), path.Base(name))
			}
		}
	}
	// Only the processes that can have one of them open are asked.
	open, silent := map[string]bool{}, false
	var ask []string
	asked := map[string]bool{}
	for _, h := range hits {
		if dir := path.Dir(h.file); h.file != h.place || !asked[dir] {
			asked[dir] = h.file == h.place
			ask = append(ask, l.above(of, h.file)...)
		}
	}
	for _, pid := range uniqueStrings(ask...) {
		if pid == "" {
			continue // a directory that no process leads to
		}
		files, err := l.s.open(l.ctx, pid)
		silent = silent || err != nil && !isNotExist(err)
		for _, f := range files {
			open[f] = true
		}
	}
	for _, h := range hits {
		var is *bool
		if open[h.file] {
			is = model.Bool(true)
		} else if !silent && l.c.live {
			is = model.Bool(false)
		}
		l.found(h.id, h.version, h.place, h.file, "file-name", is)
	}
}

// above returns the processes that lead to a file or to one of the directories above it.
func (l *libraries) above(of map[string][]string, file string) (pids []string) {
	for ; len(file) > 1; file = path.Dir(file) {
		pids = append(pids, of[file]...)
	}
	return pids
}

var startedJarRE = regexp.MustCompile(`\s-jar\s+(\S+)`)

// started reports whether a process runs the archive as its program.
func (l *libraries) started(file string) bool {
	for _, line := range l.lines {
		if m := startedJarRE.FindStringSubmatch(line); m != nil && path.Base(m[1]) == path.Base(file) {
			return true
		}
	}
	return false
}

// openFilesOf returns the files that a process has open, as far as this account is told.
func (c *collector) openFilesOf(ctx context.Context, pid string) ([]string, error) {
	if r, ok := c.t.(interface {
		openFiles(ctx context.Context, pid string) ([]string, error)
	}); ok {
		return r.openFiles(ctx, pid)
	}
	dir := "/proc/" + pid + "/fd"
	entries, err := c.t.ReadDir(ctx, dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if to, err := c.t.ReadLink(ctx, dir+"/"+e.Name); err == nil {
			out = append(out, to)
		}
	}
	return out, nil
}

// namesBelow lists the files below directories whose names match one of the patterns.
func (c *collector) namesBelow(ctx context.Context, roots []string, depth int, patterns ...string) ([]string, error) {
	if !c.live {
		return c.walkNames(ctx, roots, depth, patterns)
	}
	argv := append([]string{"find", "-H"}, roots...)
	argv = append(argv, "-maxdepth", strconv.Itoa(depth))
	for i, p := range patterns {
		if i > 0 {
			argv = append(argv, "-o")
		}
		argv = append(argv, "-name", p)
	}
	res, err := c.runBig(ctx, maxNames, argv...)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if strings.HasPrefix(line, "/") && utf8Path(line) {
			out = append(out, line)
		}
	}
	// find goes on when it may not enter a directory, and says so at the end.
	return out, findError(string(res.Stderr))
}

// findErrorRE matches what find of findutils and of BusyBox say about a path. On the
// machine of the scanner itself the program names itself with its directory.
var findErrorRE = regexp.MustCompile(`^(?:/\S*/)?find: ['‘]?(/[^'’\n]*?)['’]?: (.+)$`)

// findError says what find could not look into, nil when that is nothing. A directory that
// is not there, as a command line can name one, holds no library.
func findError(text string) error {
	for _, line := range strings.Split(text, "\n") {
		m := findErrorRE.FindStringSubmatch(strings.TrimSpace(line))
		switch {
		case strings.TrimSpace(line) == "" || m != nil && m[2] == "No such file or directory":
		case m != nil && m[2] == "Permission denied":
			return &os.PathError{Op: "find", Path: m[1], Err: os.ErrPermission}
		default:
			return errors.New(firstLine([]byte(line)))
		}
	}
	return nil
}

// walkNames is namesBelow for a file system without commands.
func (c *collector) walkNames(ctx context.Context, roots []string, depth int, patterns []string) ([]string, error) {
	const most = 20_000
	var out []string
	seen := 0
	var walk func(dir string, left int) error
	walk = func(dir string, left int) error {
		entries, err := c.t.ReadDir(ctx, dir)
		if err != nil {
			return reasonFor(dir, err)
		}
		for _, e := range entries {
			if seen++; seen > most {
				return errors.New("there are more than " + strconv.Itoa(most) + " files")
			}
			full := dir + "/" + e.Name
			switch {
			case slices.ContainsFunc(patterns, func(p string) bool { ok, _ := path.Match(p, e.Name); return ok }):
				out = append(out, full)
			case e.IsDir && left > 1:
				if err := walk(full, left-1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, r := range roots {
		if err := walk(r, depth); err != nil {
			return out, err
		}
	}
	return out, nil
}

// archiveNames returns the names of the files in a zip archive. They stand at its end.
func (c *collector) archiveNames(ctx context.Context, file string) ([]string, error) {
	if model.DeniedPath(file) {
		return nil, errDenied
	}
	fi, err := c.stat(ctx, file)
	if err != nil {
		return nil, err
	}
	if fi.IsDir || fi.Special {
		return nil, errNotRegular
	}
	var end []byte
	n := min(fi.Size, maxDirectory)
	if o, ok := c.t.(fileOpener); ok {
		r, size, err := o.openFile(ctx, file)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		if s, ok := r.(io.Seeker); ok {
			if _, err := s.Seek(max(0, size-n), io.SeekStart); err != nil {
				return nil, err
			}
		}
		if end, err = io.ReadAll(io.LimitReader(r, n)); err != nil {
			return nil, err
		}
	} else {
		res, err := c.runBig(ctx, n+1024, "tail", "-c", strconv.FormatInt(n, 10), "--", file)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, toolError("read", file, res)
		}
		end = res.Stdout
	}
	return directoryNames(end, fi.Size)
}

// directoryNames reads the list of files at the end of a zip archive of the given size.
func directoryNames(end []byte, size int64) ([]string, error) {
	at := bytes.LastIndex(end, []byte("PK\x05\x06"))
	if at < 0 || len(end) < at+22 {
		return nil, errors.New("it is no archive that can be read")
	}
	start := int64(binary.LittleEndian.Uint32(end[at+16:])) - (size - int64(len(end)))
	if start < 0 {
		return nil, fmt.Errorf("the list of its files is longer than %d bytes: %w", maxDirectory, ErrTooLarge)
	}
	var out []string
	list := end[min(start, int64(at)):at]
	for len(list) >= 46 && string(list[:4]) == "PK\x01\x02" {
		name, extra, comment := int(binary.LittleEndian.Uint16(list[28:])), int(binary.LittleEndian.Uint16(list[30:])), int(binary.LittleEndian.Uint16(list[32:]))
		if len(list) < 46+name+extra+comment {
			break
		}
		if text := string(list[46 : 46+name]); utf8Path(text) {
			out = append(out, text)
		}
		list = list[46+name+extra+comment:]
	}
	if len(list) > 0 || len(out) != int(binary.LittleEndian.Uint16(end[at+10:])) {
		return out, errors.New("the list of its files is damaged")
	}
	return out, nil
}

// --- Python --------------------------------------------------------------------------------

var distInfoRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._]*)-([0-9][0-9A-Za-z.+!_]*)\.dist-info$`)

func (l *libraries) python() {
	l.processesOf(model.PartPyPI)
	var libs []string
	see := func(env string) {
		if dir := cleanAbs(env) + "/lib"; !slices.Contains(libs, dir) && checkTargetPath(dir) == nil {
			libs = append(libs, dir)
		}
	}
	for _, pid := range byAge(l.lines) {
		for _, m := range pathInTextRE.FindAllStringSubmatch(l.links[pid+"/exe"]+" "+l.lines[pid], -1) {
			// <environment>/bin/python, <environment>/bin/langflow
			if env, name := path.Dir(path.Dir(m[1])), path.Base(path.Dir(m[1])); name == "bin" && env != "/" && env != "/usr" {
				see(env)
			}
		}
		// "python app.py" in an environment that was switched on names only the program of the system.
		if dir := l.links[pid+"/cwd"]; dir != "" && dir != "/" {
			for _, name := range []string{"/.venv", "/venv", "/env"} {
				see(dir + name)
			}
		}
	}
	see("/usr/local")
	libs = uniqueStrings(append([]string{"/usr/local/lib", "/usr/local/lib64"}, libs...)...) // lib64: Red Hat, for packages with compiled parts
	l.c.look(l.ctx, libs)
	libs = slices.DeleteFunc(libs, func(dir string) bool { ok, isDir, _ := l.c.exists(l.ctx, dir); return !ok || !isDir })
	if len(libs) == 0 {
		return
	}
	if len(libs) > maxAppDirs {
		l.unsure("", "there are %d environments of Python, and only the first %d were looked at", len(libs), maxAppDirs)
		libs = libs[:maxAppDirs]
	}
	// lib/python3.12/site-packages/<name>-<version>.dist-info
	names, err := l.c.namesBelow(l.ctx, libs, 3, "*.dist-info")
	if err != nil {
		l.unsure("", "not every Python package can be listed: %s", hideHome(why(err)))
	}
	for _, f := range names {
		m := distInfoRE.FindStringSubmatch(path.Base(f))
		if m == nil {
			continue
		}
		if l.ctx.Err() != nil {
			return
		}
		// https://packaging.python.org/en/latest/specifications/name-normalization/
		name := strings.ToLower(regexp.MustCompile(`[-_.]+`).ReplaceAllString(m[1], "-"))
		if !l.want(name) {
			continue
		}
		env := path.Dir(path.Dir(path.Dir(path.Dir(f))))
		var open *bool
		for _, line := range l.lines {
			if strings.Contains(line+" ", env+"/bin/"+name+" ") || strings.HasPrefix(line, env+"/bin/") && strings.Contains(line+" ", " -m "+strings.ReplaceAll(name, "-", "_")+" ") {
				open = model.Bool(true) // the process runs the program of this package
			}
		}
		l.found(name, m[2], path.Dir(f)+"/"+name, f, "file-name", open)
	}
}

// --- Node.js -------------------------------------------------------------------------------

// npmNames are the packages that rows speak about. Each one is looked for by its name,
// because a node_modules holds hundreds of others.
var npmNames = []string{"next", "vite", "vite-plus", "n8n", "mongo-express", "systeminformation", "strapi", "@strapi/strapi", "@strapi/plugin-users-permissions", "@react-native-community/cli-server-api", "@react-native-community/cli",
	"react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel", "eslint-config-prettier", "@tanstack/react-router", "@tanstack/router-core", "@tanstack/history"}

var npmVersionRE = regexp.MustCompile(`(?m)^\s*"version":\s*"([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)"`)

func (l *libraries) node() {
	l.processesOf(model.PartNPM)
	var modules []string
	see := func(dir string) {
		for range maxAncestors {
			if dir == "/" {
				return
			}
			if len(modules) >= maxModules {
				l.unsure("", "there are more than %d directories where packages of Node.js can be, and only these were looked at", maxModules)
				return
			}
			m := dir + "/node_modules"
			if path.Base(dir) == "node_modules" {
				m = dir
			}
			if !slices.Contains(modules, m) {
				modules = append(modules, m)
			}
			dir = path.Dir(dir)
		}
	}
	for _, pid := range byAge(l.lines) {
		for _, m := range pathInTextRE.FindAllStringSubmatch(l.lines[pid], -1) {
			see(path.Dir(cleanAbs(m[1])))
		}
		if dir := l.links[pid+"/cwd"]; dir != "" {
			see(dir)
		}
	}
	for _, dir := range []string{"/usr/lib/node_modules", "/usr/local/lib/node_modules"} {
		if !slices.Contains(modules, dir) {
			modules = append(modules, dir)
		}
	}
	l.c.look(l.ctx, modules)
	var files []string
	for _, m := range modules {
		if ok, isDir, err := l.c.exists(l.ctx, m); err != nil {
			l.unsure("", "%s cannot be looked into: %s", hideHome(m), cause(err))
		} else if ok && isDir {
			for _, name := range npmNames {
				if l.want(name) {
					files = append(files, m+"/"+name+"/package.json")
				}
			}
		}
	}
	l.c.look(l.ctx, files)
	files = slices.DeleteFunc(files, func(f string) bool { ok, isDir, _ := l.c.exists(l.ctx, f); return !ok || isDir })
	// pnpm keeps the packages elsewhere and puts links into node_modules.
	files, real := l.ofTheirOwn(files, func(f string) string { return "/" + path.Base(path.Dir(f)) + "/package.json" })
	texts := l.c.beginnings(l.ctx, sortedValues(real), func(string) int64 { return maxVersionBytes })
	for _, f := range files {
		name := f[strings.LastIndex(f, "/node_modules/")+len("/node_modules/") : len(f)-len("/package.json")]
		version := ""
		if m := npmVersionRE.FindSubmatch(texts[real[f]].value); m != nil {
			version = string(m[1])
		}
		dir := path.Dir(f)
		var open *bool
		for pid, line := range l.lines {
			if strings.Contains(line, dir+"/") || strings.Contains(line+" ", "/.bin/"+name+" ") || strings.Contains(line+" ", "/bin/"+name+" ") || name == "next" && l.links[pid+"/cwd"]+"/node_modules/next" == dir && strings.HasPrefix(line, "next-server") {
				open = model.Bool(true)
			}
		}
		l.found(name, version, dir, real[f], "manifest", open)
	}
}

func sortedValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return uniqueStrings(out...)
}

// ofTheirOwn follows links. It leaves out a file that another one of the list is too, and one
// that is a link to something else than its name says.
func (l *libraries) ofTheirOwn(files []string, tail func(string) string) (own []string, real map[string]string) {
	real = l.c.whereTheyLie(l.ctx, files)
	seen := map[string]bool{}
	for _, f := range files {
		to := real[f]
		if !strings.HasSuffix(to, tail(f)) || model.DeniedPath(to) {
			l.unsure("", "%s is a link to another file, and was not read", hideHome(f))
			delete(real, f)
		} else if !seen[to] {
			seen[to] = true
			own = append(own, f)
		}
	}
	return own, real
}

// --- Composer ------------------------------------------------------------------------------

// composerDir is where Composer installs: https://getcomposer.org/doc/06-config.md#vendor-dir
const composerDir = "vendor"

var composerRE = regexp.MustCompile(`"name":\s*"([a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*)",\s*"version":\s*"([^"]{1,60})"`)

func (l *libraries) composer() {
	web := l.s.webPlaces(l.ctx)
	for _, reason := range web.missing {
		l.unsure("", "%s", reason)
	}
	var files []string
	for _, dir := range web.dirs {
		if web.can(dir, []string{composerDir}) {
			files = append(files, dir+"/"+composerDir+"/composer/installed.json")
		}
	}
	l.c.look(l.ctx, files)
	files = slices.DeleteFunc(files, func(f string) bool {
		ok, isDir, err := l.c.exists(l.ctx, f)
		if err != nil {
			l.unsure("", "%s: %s", hideHome(f), cause(err))
		}
		return !ok || isDir
	})
	files, real := l.ofTheirOwn(files, func(string) string { return "/composer/installed.json" })
	for _, f := range files {
		to := real[f]
		data, err := l.c.readFile(l.ctx, to, maxLockBytes)
		if err != nil {
			l.unsure("", "%s: %s", hideHome(f), cause(err))
			continue
		}
		for _, m := range composerRE.FindAllSubmatch(data, -1) {
			l.found(string(m[1]), string(m[2]), path.Dir(path.Dir(f))+"/"+string(m[1]), to, "lock-file", nil)
		}
	}
}
