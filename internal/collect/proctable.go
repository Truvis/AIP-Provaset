package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// This file reads the running processes for the fact instances: which program
// file each one runs, whatever its name is, with its parent, its arguments and
// the time of its start. The older process snapshot in proc.go knows names
// only.

const (
	// maxTableProcs bounds the processes that are looked at.
	maxTableProcs = 6000
	// maxTableArgs is what is read of each command line. The ones that
	// matter are read again in full.
	maxTableArgs = 16 << 10
	// kernelThread is the flag of a process without a program (PF_KTHREAD).
	kernelThread = 0x00200000
	// clockTicks is the unit of process times. It is 100 on every
	// architecture that Linux distributions support.
	clockTicks = 100
)

// fileID tells whether two paths are the same file.
type fileID struct {
	dev, ino uint64
	size     int64
	mtime    int64
	ctime    int64 // when the content, the name or the rights changed last
	dir      bool
}

func (a fileID) same(b fileID) bool { return a.ino != 0 && a.ino == b.ino && a.dev == b.dev }

// changed is when a file became what it is now. Programs that copy or move a file
// into place can give it any time of modification. The kernel alone sets the
// other one.
func (a fileID) changed() int64 { return max(a.mtime, a.ctime) }

// procEntry is one process.
type procEntry struct {
	pid, ppid int
	comm      string
	thread    bool // of the kernel
	zombie    bool
	start     int64 // seconds since 1970, 0 when it is not known
	// region is the room that the process has for its title, 0 when this
	// account is not told.
	region int64
	// exe is the program file, "" when this account is not told. deleted is
	// true when the file is gone.
	exe     string
	deleted bool
	id      fileID // of the program file, zero when it is not known
	// argv is the command line, nil when it cannot be read. raw is its text.
	argv []string
	raw  string
	cut  bool // raw is longer than what was read
}

// procTable is every process of the target.
type procTable struct {
	byPID map[int]*procEntry
	pids  []int
	// why is the reason that the table misses processes, "" when it does not.
	why string
}

// processBulk is implemented by transports for which looking at every process
// on its own takes long.
type processBulk interface {
	// exeLinks returns the program file of every process, "" for one that this
	// account is not told. Every process that can be seen has an entry.
	exeLinks(ctx context.Context) (map[int]string, error)
	// headMany returns the first n bytes of files under /proc. A file that is
	// gone is left out. nil means that the output could not be told apart.
	headMany(ctx context.Context, paths []string, n int64) map[string][]byte
}

// identityReader is implemented by transports that tell the identity of files.
// Links are followed. A path without an answer is left out.
type identityReader interface {
	identify(ctx context.Context, paths []string) map[string]fileID
}

// identify looks at files. What it finds is remembered, but for those under
// /proc.
func (c *collector) identify(ctx context.Context, paths []string) map[string]fileID {
	out := map[string]fileID{}
	var ask []string
	for _, p := range paths {
		if id, ok := c.memo.ids[p]; ok {
			if id != (fileID{}) {
				out[p] = id
			}
		} else {
			ask = append(ask, p)
		}
	}
	r, ok := c.t.(identityReader)
	if !ok || len(ask) == 0 {
		return out
	}
	found := r.identify(ctx, ask)
	if c.memo.ids == nil {
		c.memo.ids = map[string]fileID{}
	}
	for _, p := range ask {
		id, ok := found[p]
		if ok {
			out[p] = id
		}
		if remembers(p) {
			c.memo.ids[p] = id
		}
	}
	return out
}

// look finds out with few commands whether paths are there, so that stat and
// exists answer from memory.
func (c *collector) look(ctx context.Context, paths []string) {
	r, ok := c.t.(interface {
		lookAt(ctx context.Context, paths []string) (there map[string]FileInfo, missing, denied []string)
	})
	if !ok {
		return
	}
	var ask []string
	twice := make(map[string]bool, len(paths))
	for _, p := range paths {
		if _, known := c.memo.stats[p]; !known && !twice[p] && p == cleanAbs(p) && remembers(p) {
			twice[p] = true
			ask = append(ask, p)
		}
	}
	if len(ask) == 0 {
		return
	}
	there, missing, denied := r.lookAt(ctx, ask)
	if c.memo.stats == nil {
		c.memo.stats = map[string]answer[FileInfo]{}
	}
	for p, fi := range there {
		c.memo.stats[p] = answer[FileInfo]{value: fi}
	}
	for _, p := range missing {
		c.memo.stats[p] = answer[FileInfo]{err: &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}}
	}
	for _, p := range denied {
		c.memo.stats[p] = answer[FileInfo]{err: &fs.PathError{Op: "stat", Path: p, Err: fs.ErrPermission}}
	}
}

// lookMany returns what stat says about paths, and those that are not there. A
// path without a clear answer is in neither.
func (r remoteFS) lookMany(ctx context.Context, paths []string) (map[string]FileInfo, []string) {
	there, missing, _ := r.lookAt(ctx, paths)
	return there, missing
}

// lookAt is lookMany and also returns the paths in a directory that the account may not enter.
func (r remoteFS) lookAt(ctx context.Context, paths []string) (there map[string]FileInfo, missing, denied []string) {
	there = map[string]FileInfo{}
	for len(paths) > 0 && ctx.Err() == nil {
		batch := paths[:min(len(paths), bulkSize)]
		paths = paths[len(batch):]
		res, err := r.run(ctx, append([]string{"stat", "-L", "-c", "%s %f %n", "--"}, batch...), DefaultCommandTimeout, 0)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			f := strings.SplitN(line, " ", 3)
			if len(f) != 3 || !slices.Contains(batch, f[2]) {
				continue
			}
			size, err1 := strconv.ParseInt(f[0], 10, 64)
			mode, err2 := strconv.ParseUint(f[1], 16, 32)
			if err1 == nil && err2 == nil {
				there[f[2]] = FileInfo{Size: size, Mode: fileModeOf(uint32(mode)), IsDir: uint32(mode)&sIFMT == sIFDIR, Special: uint32(mode)&sIFMT != sIFDIR && uint32(mode)&sIFMT != sIFREG}
			}
		}
		for _, line := range strings.Split(string(res.Stderr), "\n") {
			if m := notThereRE.FindStringSubmatch(line); m != nil && slices.Contains(batch, m[1]) {
				missing = append(missing, m[1])
			} else if m := deniedRE.FindStringSubmatch(line); m != nil && slices.Contains(batch, m[1]) {
				denied = append(denied, m[1])
			}
		}
	}
	return there, missing, denied
}

// deniedRE matches what the two say about a path that this account cannot look at.
var deniedRE = regexp.MustCompile(`^stat: (?:cannot statx?|can't stat) '([^']*)': Permission denied$`)

// notThereRE matches what stat of coreutils and of BusyBox say about a path
// that is not there.
var notThereRE = regexp.MustCompile(`^stat: (?:cannot statx?|can't stat) '([^']*)': (?:No such file or directory|Not a directory)$`)

// processTable reads all processes.
func (c *collector) processTable(ctx context.Context) (*procTable, error) {
	links, err := c.exeLinks(ctx)
	if err != nil {
		return nil, err
	}
	if len(links) == 0 {
		return nil, errors.New("/proc lists no process")
	}
	if len(links) > maxTableProcs {
		return nil, fmt.Errorf("more than %d processes", maxTableProcs)
	}
	t := &procTable{byPID: map[int]*procEntry{}}
	var pids []int
	for pid := range links {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	name := func(pid int, file string) string { return "/proc/" + strconv.Itoa(pid) + "/" + file }
	paths := func(pids []int, file string) []string {
		out := make([]string, len(pids))
		for i, pid := range pids {
			out[i] = name(pid, file)
		}
		return out
	}
	boot := c.bootTime(ctx)
	stats := c.readProcs(ctx, paths(pids, "stat"), 4096)
	var programs []int
	for _, pid := range pids {
		data, ok := stats[name(pid, "stat")]
		if !ok {
			// It ended, or this account may not look at it.
			if _, err := c.t.ReadFile(ctx, name(pid, "stat"), 4096); err != nil && !isNotExist(err) {
				t.why = "this account cannot look at the process " + strconv.Itoa(pid)
			}
			continue
		}
		p := &procEntry{pid: pid}
		if !p.parseStat(string(data), boot) {
			t.why = "/proc has a process whose state this engine cannot read"
			continue
		}
		p.exe, p.deleted = strings.CutSuffix(links[pid], " (deleted)")
		if !strings.HasPrefix(p.exe, "/") {
			p.exe, p.deleted = "", false
		}
		t.byPID[pid] = p
		t.pids = append(t.pids, pid)
		if !p.thread && !p.zombie {
			programs = append(programs, pid)
		}
	}
	if len(t.pids) == 0 {
		return nil, errors.New("/proc tells nothing about its processes")
	}
	lines := c.readProcs(ctx, paths(programs, "cmdline"), maxTableArgs)
	ids := c.identify(ctx, paths(slices.DeleteFunc(slices.Clone(programs), func(pid int) bool { return t.byPID[pid].exe == "" }), "exe"))
	for _, pid := range programs {
		p := t.byPID[pid]
		if data, ok := lines[name(pid, "cmdline")]; ok {
			p.setArgs(data, len(data) >= maxTableArgs)
		}
		p.id = ids[name(pid, "exe")]
	}
	if t.byPID[1] == nil {
		t.why = "this account cannot see every process: process 1 is not visible"
	}
	return t, ctx.Err()
}

func (p *procEntry) setArgs(data []byte, cut bool) {
	p.raw, p.cut = string(data), cut
	p.argv = []string{}
	if len(data) > 0 {
		p.argv = strings.Split(strings.TrimSuffix(p.raw, "\x00"), "\x00")
	}
}

// title returns the text that a process has written over its command line, or
// its command line when that is one text.
func (p *procEntry) title() string {
	text, _, _ := strings.Cut(p.raw, "\x00")
	return text
}

// titled reports whether the command line is a single text, as a title is. A
// program without arguments looks the same.
func (p *procEntry) titled() bool {
	return strings.Trim(strings.TrimPrefix(p.raw, p.title()), "\x00") == ""
}

// parseStat reads /proc/<pid>/stat. The name of the process can hold anything,
// also a ")".
func (p *procEntry) parseStat(text string, boot int64) bool {
	open, end := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 0 || end < open {
		return false
	}
	p.comm = text[open+1 : end]
	f := strings.Fields(text[end+1:])
	if len(f) < 20 {
		return false
	}
	p.zombie = f[0] == "Z" || f[0] == "X"
	p.ppid, _ = strconv.Atoi(f[1])
	flags, _ := strconv.ParseUint(f[6], 10, 64)
	p.thread = flags&kernelThread != 0
	if ticks, err := strconv.ParseInt(f[19], 10, 64); err == nil && boot > 0 {
		p.start = boot + ticks/clockTicks
	}
	if len(f) > 48 {
		from, err1 := strconv.ParseInt(f[45], 10, 64)
		to, err2 := strconv.ParseInt(f[48], 10, 64)
		if err1 == nil && err2 == nil && from > 0 && to > from {
			p.region = to - from
		}
	}
	return true
}

var bootTimeRE = regexp.MustCompile(`(?m)^btime ([0-9]+)$`)

// bootTime returns when the machine started, 0 when that is not known.
func (c *collector) bootTime(ctx context.Context) int64 {
	if m := bootTimeRE.FindSubmatch(c.readProcs(ctx, []string{"/proc/stat"}, 1<<20)["/proc/stat"]); m != nil {
		n, _ := strconv.ParseInt(string(m[1]), 10, 64)
		return n
	}
	return 0
}

func (c *collector) exeLinks(ctx context.Context) (map[int]string, error) {
	if r, ok := c.t.(processBulk); ok {
		if links, err := r.exeLinks(ctx); err == nil {
			return links, nil
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	entries, err := c.t.ReadDir(ctx, "/proc")
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name)
		if err != nil || !e.IsDir {
			continue
		}
		if len(out) > maxTableProcs {
			return nil, fmt.Errorf("more than %d processes", maxTableProcs)
		}
		target, err := c.t.ReadLink(ctx, "/proc/"+e.Name+"/exe")
		if err != nil {
			target = ""
		}
		out[pid] = target
	}
	return out, nil
}

// readProcs reads files under /proc, in batches where that is faster. A file
// that cannot be read is left out.
func (c *collector) readProcs(ctx context.Context, paths []string, n int64) map[string][]byte {
	out := map[string][]byte{}
	bulk, ok := c.t.(processBulk)
	for len(paths) > 0 && ctx.Err() == nil {
		batch := paths[:min(len(paths), bulkSize)]
		paths = paths[len(batch):]
		if ok {
			if got := bulk.headMany(ctx, batch, n); got != nil {
				for p, data := range got {
					out[p] = data
				}
				continue
			}
		}
		for _, p := range batch {
			data, err := c.t.ReadFile(ctx, p, 4<<20)
			if err == nil {
				out[p] = data[:min(int64(len(data)), n)]
			}
		}
	}
	return out
}

// exeLinkRE matches a line of "stat -c '%n %N'": the name, and then the link and
// where it leads, each in quotes. A target with a quote or a line break in it is
// written in another way and does not match. BusyBox prints nothing for %N when
// the link cannot be read, and the name tells which one that is.
var exeLinkRE = regexp.MustCompile(`^/proc/([0-9]+)/exe (?:'/proc/[0-9]+/exe'(?: -> '([^']*)')?)?$`)

// exeLinks implements processBulk with one command. Links that cannot be read
// make the command fail, and it prints the others all the same.
func (r remoteFS) exeLinks(ctx context.Context) (map[int]string, error) {
	argv := []string{"find", "-H", "/proc", "-mindepth", "2", "-maxdepth", "2", "-name", "exe", "-exec", "stat", "-c", "%n %N", "--", "{}", "+"}
	res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	var odd []int
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if line == "" {
			continue
		}
		m := exeLinkRE.FindStringSubmatch(line)
		if m == nil {
			// The rest of a name with a line break says nothing. The process
			// itself is read on its own.
			if m := regexp.MustCompile(`^/proc/([0-9]+)/exe ["']`).FindStringSubmatch(line); m != nil {
				pid, _ := strconv.Atoi(m[1])
				odd = append(odd, pid)
			}
			continue
		}
		pid, _ := strconv.Atoi(m[1])
		if _, twice := out[pid]; twice {
			odd = append(odd, pid) // somebody has put a line of this form into a name
			continue
		}
		out[pid] = m[2]
	}
	if len(out) == 0 {
		return nil, errors.New("find lists no process")
	}
	for _, pid := range odd {
		target, err := r.ReadLink(ctx, "/proc/"+strconv.Itoa(pid)+"/exe")
		if err != nil {
			target = ""
		}
		out[pid] = target
	}
	return out, nil
}

// headMany implements processBulk with "head -v". The headings must be those of
// the files that were asked for, each at most once and in order. A process
// that writes a heading into its own title only makes the batch useless.
func (r remoteFS) headMany(ctx context.Context, paths []string, n int64) map[string][]byte {
	argv := append([]string{"head", "-v", "-c", strconv.FormatInt(n, 10), "--"}, paths...)
	res, err := r.run(ctx, argv, DefaultCommandTimeout, int64(len(paths))*(n+128))
	if err != nil {
		return nil
	}
	if len(paths) == 1 {
		if body, ok := strings.CutPrefix(string(res.Stdout), "==> "+paths[0]+" <==\n"); ok {
			return map[string][]byte{paths[0]: []byte(body)}
		}
		return map[string][]byte{}
	}
	type mark struct{ from, to, index int }
	index := map[string]int{}
	for i, p := range paths {
		index[p] = i
	}
	text := string(res.Stdout)
	var marks []mark
	for at := 0; at < len(text); {
		if at == 0 && strings.HasPrefix(text, "==> ") || strings.HasPrefix(text[at:], "\n==> ") {
			start := at
			if text[at] == '\n' {
				at++
			}
			line, _, ok := strings.Cut(text[at:], "\n")
			if name, closed := strings.CutSuffix(strings.TrimPrefix(line, "==> "), " <=="); ok && closed {
				i, asked := index[name]
				if !asked || len(marks) > 0 && marks[len(marks)-1].index >= i {
					return nil
				}
				marks = append(marks, mark{start, at + len(line) + 1, i})
				at += len(line)
				continue
			}
		}
		next := strings.IndexByte(text[at+1:], '\n')
		if next < 0 {
			break
		}
		at += 1 + next
	}
	out := map[string][]byte{}
	for i, m := range marks {
		end := len(text)
		if i+1 < len(marks) {
			end = marks[i+1].from
		}
		out[paths[m.index]] = []byte(text[m.to:max(m.to, end)])
	}
	return out
}

// identify implements identityReader with "stat".
func (r remoteFS) identify(ctx context.Context, paths []string) map[string]fileID {
	out := map[string]fileID{}
	for len(paths) > 0 && ctx.Err() == nil {
		batch := paths[:min(len(paths), bulkSize)]
		paths = paths[len(batch):]
		var argv []string
		for _, p := range batch {
			if checkTargetPath(p) == nil && validateArgv([]string{"stat", p}) == nil {
				argv = append(argv, p)
			}
		}
		if len(argv) == 0 {
			continue
		}
		res, err := r.run(ctx, append([]string{"stat", "-L", "-c", "%d %i %s %Y %Z %f %n", "--"}, argv...), DefaultCommandTimeout, 0)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			f := strings.SplitN(line, " ", 7)
			if len(f) != 7 || !slices.Contains(argv, f[6]) {
				continue
			}
			var id fileID
			id.dev, _ = strconv.ParseUint(f[0], 10, 64)
			id.ino, _ = strconv.ParseUint(f[1], 10, 64)
			id.size, _ = strconv.ParseInt(f[2], 10, 64)
			id.mtime, _ = strconv.ParseInt(f[3], 10, 64)
			id.ctime, _ = strconv.ParseInt(f[4], 10, 64)
			mode, _ := strconv.ParseUint(f[5], 16, 32)
			id.dir = mode&sIFMT == sIFDIR
			out[f[6]] = id
		}
	}
	return out
}

func identityOf(fi fs.FileInfo) fileID {
	id := fileID{size: fi.Size(), mtime: fi.ModTime().Unix(), dir: fi.IsDir()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		id.dev, id.ino, id.ctime = uint64(st.Dev), st.Ino, st.Ctim.Sec
	}
	return id
}

func (l *localTransport) identify(ctx context.Context, paths []string) map[string]fileID {
	out := map[string]fileID{}
	for _, p := range paths {
		if checkTargetPath(p) == nil {
			if fi, err := os.Stat(p); err == nil {
				out[p] = identityOf(fi)
			}
		}
	}
	return out
}

func (r *rootfsTransport) identify(ctx context.Context, paths []string) map[string]fileID {
	out := map[string]fileID{}
	for _, p := range paths {
		if rel, err := r.resolve(p, true); err == nil {
			if fi, err := r.root.Lstat(rel); err == nil {
				out[p] = identityOf(fi)
			}
		}
	}
	return out
}

// listTree returns the entries of directories that are there, and those of the
// directories in them as far as one command tells.
func (c *collector) listTree(ctx context.Context, dirs []string) (map[string][]DirEntry, error) {
	out := map[string][]DirEntry{}
	if r, ok := c.t.(interface {
		listTwo(ctx context.Context, dirs []string) map[string][]DirEntry
	}); ok && len(dirs) > 0 {
		if out = r.listTwo(ctx, dirs); out == nil {
			out = map[string][]DirEntry{}
		}
	}
	for _, dir := range dirs {
		if _, ok := out[dir]; !ok {
			entries, err := c.readDir(ctx, dir)
			if err != nil && !isNotExist(err) {
				return nil, fmt.Errorf("%s: %w", dir, err)
			}
			out[dir] = entries
		}
	}
	return out, nil
}

// listTwo lists directories and the directories in them with one command. nil
// means that the output is not complete.
func (r remoteFS) listTwo(ctx context.Context, dirs []string) map[string][]DirEntry {
	argv := append([]string{"find", "-H"}, dirs...)
	argv = append(argv, "-mindepth", "1", "-maxdepth", "2", "-exec", "stat", "-c", "%f %n", "--", "{}", "+")
	res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	out := map[string][]DirEntry{}
	for _, dir := range dirs {
		out[dir] = []DirEntry{}
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if line == "" {
			continue
		}
		mode, full, ok := strings.Cut(line, " ")
		m, err := strconv.ParseUint(mode, 16, 32)
		if !ok || err != nil || !strings.HasPrefix(full, "/") {
			return nil
		}
		dir, name := path.Split(full)
		dir = strings.TrimSuffix(dir, "/")
		if _, known := out[dir]; !known {
			return nil // find prints a directory before what is in it
		}
		e := DirEntry{Name: name, IsDir: uint32(m)&sIFMT == sIFDIR, IsSymlink: uint32(m)&sIFMT == sIFLNK}
		out[dir] = append(out[dir], e)
		if e.IsDir && slices.Contains(dirs, dir) {
			if _, known := out[full]; !known {
				out[full] = []DirEntry{}
			}
		}
	}
	for _, entries := range out {
		sortDirEntries(entries)
	}
	return out
}

// readLinks returns where links lead, as they are written. Every path must be a
// link.
func (c *collector) readLinks(ctx context.Context, paths []string) (map[string]string, error) {
	out := map[string]string{}
	bulk, ok := c.t.(interface {
		readLinkMany(ctx context.Context, paths []string) []string
	})
	for len(paths) > 0 {
		batch := paths[:min(len(paths), bulkSize)]
		paths = paths[len(batch):]
		if ok && len(batch) > 1 {
			if targets := bulk.readLinkMany(ctx, batch); targets != nil {
				for i, p := range batch {
					out[p] = targets[i]
				}
				continue
			}
		}
		for _, p := range batch {
			target, err := c.t.ReadLink(ctx, p)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			out[p] = target
		}
	}
	return out, nil
}

// openFiles returns what the files that a process has open are links to.
func (r remoteFS) openFiles(ctx context.Context, pid string) ([]string, error) {
	argv := []string{"find", "-H", "/proc/" + pid + "/fd", "-mindepth", "1", "-maxdepth", "1", "-exec", "stat", "-c", "%N", "--", "{}", "+"}
	res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(res.Stderr), "ermission denied") { // for the directory or for one of the links
		return nil, &fs.PathError{Op: "readdir", Path: "/proc/" + pid + "/fd", Err: fs.ErrPermission}
	}
	var out []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if _, target, ok := strings.Cut(line, "' -> '"); ok {
			out = append(out, strings.TrimSuffix(target, "'"))
		}
	}
	if len(out) == 0 && res.ExitCode != 0 {
		return nil, toolError("readdir", "/proc/"+pid+"/fd", res)
	}
	return out, nil
}

func (r remoteFS) readLinkMany(ctx context.Context, paths []string) []string {
	res, err := r.run(ctx, append([]string{"readlink", "--"}, paths...), DefaultCommandTimeout, 0)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	out := strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n")
	if len(out) != len(paths) || slices.Contains(out, "") {
		return nil
	}
	return out
}

// prefetchSome reads files that are about to be read one after the other. Unlike
// prefetch it does not mind files that are not there or are no plain files.
func (c *collector) prefetchSome(ctx context.Context, paths []string) {
	if _, ok := c.t.(bulkReader); !ok {
		return
	}
	var plain []string
	ids := c.identify(ctx, paths)
	for _, p := range paths {
		if id, ok := ids[p]; ok && !id.dir && id.size > 0 {
			plain = append(plain, p)
		}
	}
	c.prefetch(ctx, plain)
}

// parseUTC reads a time as systemctl prints it.
func parseUTC(s string) (int64, error) {
	t, err := time.Parse("2006-01-02 15:04:05", s)
	return t.Unix(), err
}
