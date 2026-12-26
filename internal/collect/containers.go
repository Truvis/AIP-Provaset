package collect

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
)

// The software in a container is not that of the machine, and this engine does
// not read it. A machine that runs containers must not look as if everything on it
// was checked, so the scan counts them. It needs no right and no command that the
// other collectors do not have: the list of processes, and the group (cgroup) of
// each, which every account may read. Docker is never asked, because access to its
// socket or its group is the same as root.
//
// How each engine names the group, with sources: testdata/containers.

const (
	// containerTime bounds the search. Everything that a verdict needs was read
	// before it begins.
	containerTime = time.Minute
	// kthreadd starts every other thread of the kernel.
	kthreadd = 2
)

// Last is Extend for the last questions of a scan, and says which containers run
// on the target. Both need the list of processes, which is then read once. The
// answer is nil for a target that does not run.
//
// A machine that is too slow to list its processes is not an error: the facts are
// whole without the containers. A connection that ends is one, as at any other
// command.
func Last(ctx context.Context, t Transport, facts *model.Facts, reqs []model.FactRequest) (*model.Containers, error) {
	const caller = "collecting facts"
	if facts == nil {
		return nil, errors.New("collect.Last: no facts to extend")
	}
	if err := checkCall(caller, ctx, t, reqs); err != nil {
		return nil, err
	}
	c := &collector{t: t, live: t.Live(), facts: facts}
	if err := c.serve(caller, ctx, reqs); err != nil {
		return nil, err
	}
	out := c.containers(ctx)
	if err := c.lost(ctx); err != nil && !errors.Is(err, ErrNoLongerAnswers) {
		return nil, fmt.Errorf("%s: %w", caller, err)
	}
	return out, nil
}

// containers counts the containers that the groups of the processes show.
func (c *collector) containers(ctx context.Context) *model.Containers {
	if !c.live {
		return nil
	}
	most := containerTime
	if end, ok := ctx.Deadline(); ok {
		most = min(most, time.Until(end)/3) // the detections need the rest
	}
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()

	found := &finder{c: c, ctx: ctx, by: map[string]string{}, own: map[string]bool{}}
	found.look()
	out := &model.Containers{Engines: []model.ContainerEngine{}}
	for _, key := range sortedKeys(found.by) {
		out.Add(found.by[key])
	}
	if out.Unknown = printable(found.why, maxReasonLen); ctx.Err() != nil {
		out.Unknown = "it took too long to look at every process"
	}
	return out
}

// finder looks for containers.
type finder struct {
	c   *collector
	ctx context.Context
	by  map[string]string // the engine of each container
	own map[string]bool   // those that the target itself is in
	why string            // why there can be more
}

func (f *finder) doubt(format string, args ...any) {
	if f.why == "" {
		f.why = fmt.Sprintf(format, args...)
	}
}

func groupFile(pid int) string { return "/proc/" + strconv.Itoa(pid) + "/cgroup" }

func (f *finder) look() {
	pids := f.programs()
	if len(pids) == 0 {
		return
	}
	const self = "/proc/self/cgroup"
	mine := string(f.read(self)[self])
	if strings.TrimSpace(mine) == "" {
		reason := "it is empty"
		if _, err := f.c.t.ReadFile(f.ctx, self, shortProcFile); err != nil {
			reason = cause(err)
		}
		f.doubt("the group of a process (%s) cannot be read: %s", self, reason)
		return
	}
	for _, x := range containersIn(mine) {
		f.own[x.key] = true
	}
	var files []string
	for _, pid := range pids {
		files = append(files, groupFile(pid))
	}
	groups := f.read(files...)

	var gone []string
	unsure := map[int][]groupContainer{}
	for i, pid := range pids {
		text, ok := groups[files[i]]
		if !ok {
			gone = append(gone, files[i])
			continue
		}
		if len(text) >= shortProcFile {
			f.doubt("the group of the process %d is too long to read", pid)
		}
		list := containersIn(string(text))
		for _, x := range list {
			switch {
			case f.own[x.key]:
			case x.unsure:
				unsure[pid] = append(unsure[pid], x)
			default:
				f.by[x.key] = x.engine
			}
		}
		if len(list) == 0 && engineOf(string(text)) != "" {
			unsure[pid] = nil // an engine, or a container without a name of its own
		}
	}
	f.decide(unsure, groups)
	if n := f.stillThere(gone); n > 0 {
		f.doubt("the groups of %d of %d processes cannot be read", n, len(pids))
	}
}

// decide looks at the number spaces of processes whose group does not say whether
// they are in a container. A virtual machine has a group like that of a container,
// and so has the engine itself. Neither has numbers of its own.
func (f *finder) decide(unsure map[int][]groupContainer, groups map[string][]byte) {
	if len(unsure) == 0 {
		return
	}
	const self = "/proc/self/status"
	files := []string{self}
	for _, pid := range slices.Sorted(maps.Keys(unsure)) {
		files = append(files, "/proc/"+strconv.Itoa(pid)+"/status")
	}
	status := f.read(files...)
	spaces := func(file string) []string {
		if m := pidSpacesRE.FindSubmatch(status[file]); m != nil {
			return strings.Fields(string(m[1]))
		}
		return nil
	}
	mine := max(len(spaces(self)), 1)
	begun, part := map[string]bool{}, map[string]bool{} // by engine
	for _, pid := range slices.Sorted(maps.Keys(unsure)) {
		file := "/proc/" + strconv.Itoa(pid) + "/status"
		if _, ok := status[file]; !ok {
			continue // it ended
		}
		numbers := spaces(file)
		inside := len(numbers) > mine
		if len(unsure[pid]) > 0 {
			for _, x := range unsure[pid] {
				// Kernels before 4.1 do not tell the numbers. The name decides then.
				if inside || numbers == nil {
					f.by[x.key] = x.engine
				}
			}
			continue
		}
		if !inside {
			continue
		}
		// The first process of each number space has the number 1 there.
		engine := engineOf(string(groups[groupFile(pid)]))
		if len(numbers) == mine+1 && numbers[mine] == "1" {
			f.by["process "+strconv.Itoa(pid)], begun[engine] = engine, true
		} else {
			part[engine] = true
		}
	}
	for engine := range part {
		if !begun[engine] {
			f.by["a part of "+engine] = engine
		}
	}
}

// programs lists the processes that are no threads of the kernel. A part of a
// machine can have thousands of those, and none is in a container.
func (f *finder) programs() []int {
	var out []int
	if d := f.c.found; d != nil && d.table != nil {
		if d.table.why != "" {
			f.doubt("%s", d.table.why)
		}
		for _, pid := range d.table.pids {
			if p := d.table.byPID[pid]; !p.thread && !p.zombie {
				out = append(out, pid)
			}
		}
		return f.few(out)
	}
	parent, err := f.parents()
	if err != nil {
		f.doubt("the processes cannot be listed: %s", why(err))
		return nil
	}
	if _, ok := parent[1]; !ok {
		f.doubt("this account cannot see every process: process 1 is not visible")
	}
	threads := false
	if _, ok := parent[kthreadd]; ok {
		const file = "/proc/2/stat"
		var p procEntry
		threads = p.parseStat(string(f.read(file)[file]), 0) && p.thread
	}
	for _, pid := range slices.Sorted(maps.Keys(parent)) {
		if !threads || pid != kthreadd && parent[pid] != kthreadd {
			out = append(out, pid)
		}
	}
	return f.few(out)
}

// few keeps the number of commands within bounds.
func (f *finder) few(pids []int) []int {
	if len(pids) > maxTableProcs {
		f.doubt("only %d of %d processes were looked at", maxTableProcs, len(pids))
		return pids[:maxTableProcs]
	}
	return pids
}

// parents returns the parent of every process, 0 for one that is not told.
func (f *finder) parents() (map[int]int, error) {
	out := map[int]int{}
	res, err := f.c.run(f.ctx, psParentsArgv...)
	if err == nil && res.ExitCode == 0 {
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			x := strings.Fields(line)
			if len(x) == 0 {
				continue
			}
			if len(x) != 2 || !isDigits(x[0]) || !isDigits(x[1]) {
				clear(out)
				break
			}
			pid, _ := strconv.Atoi(x[0])
			out[pid], _ = strconv.Atoi(x[1])
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	entries, dirErr := f.c.t.ReadDir(f.ctx, "/proc")
	if errors.Is(err, ErrCommandNotFound) && errors.Is(dirErr, ErrCommandNotFound) {
		return nil, errors.New("neither ps nor find is installed there") // a small image
	}
	if dirErr != nil {
		return nil, dirErr
	}
	for _, e := range entries {
		if e.IsDir && isDigits(e.Name) {
			pid, _ := strconv.Atoi(e.Name)
			out[pid] = 0
		}
	}
	if len(out) == 0 {
		return nil, errors.New("/proc lists no process")
	}
	return out, nil
}

// read reads files below /proc. The fact instances may have read some of them.
func (f *finder) read(files ...string) map[string][]byte {
	out := map[string][]byte{}
	var ask []string
	for _, name := range files {
		if d := f.c.found; d != nil && d.procFiles[strings.TrimPrefix(name, "/proc/")] != nil {
			out[name] = d.procFiles[strings.TrimPrefix(name, "/proc/")]
			continue
		}
		ask = append(ask, name)
	}
	maps.Copy(out, f.c.readProcs(f.ctx, ask, shortProcFile))
	return out
}

// stillThere counts the files that are there and could not be read. The others
// belonged to processes that have ended.
func (f *finder) stillThere(files []string) int {
	if len(files) == 0 || f.ctx.Err() != nil {
		return 0
	}
	if r, ok := f.c.t.(interface {
		lookMany(ctx context.Context, paths []string) (map[string]FileInfo, []string)
	}); ok {
		_, missing := r.lookMany(f.ctx, files)
		return len(files) - len(missing)
	}
	n := 0
	for _, name := range files {
		if _, err := f.c.t.Stat(f.ctx, name); !isNotExist(err) {
			n++
		}
	}
	return n
}

// groupContainer is a container that a group names.
type groupContainer struct {
	// key is the same for every process of the container, and another one for each
	// container of the machine.
	key, engine string
	// unsure is true when a virtual machine can have such a name too.
	unsure bool
}

var (
	// longIDRE matches the 64 digits that Docker, Podman and the engines of
	// Kubernetes give to a container, and what stands before them: "docker-" in a
	// scope of systemd, "kubepods-besteffort-pod12.slice:cri-containerd:" where an
	// engine was told to use systemd and does not.
	longIDRE = regexp.MustCompile(`^(?:.*[:-]|)([0-9a-f]{64})(?:\.scope)?$`)
	// machineRE matches the scope that systemd makes for a machine, which can be a
	// container or a virtual machine.
	machineRE = regexp.MustCompile(`^machine-(.+)\.scope$`)
	nspawnRE  = regexp.MustCompile(`^systemd-nspawn@.+\.service$`)
)

// containersIn returns the containers that a process is in, the outermost first,
// from its file /proc/<pid>/cgroup. An old kernel has a line for each hierarchy,
// and they need not agree. One of them decides: that of version 2, then that of
// systemd, then the first that names a container.
func containersIn(file string) []groupContainer {
	var lines [3][]string
	for _, line := range strings.Split(file, "\n") {
		x := strings.SplitN(line, ":", 3)
		if len(x) != 3 || strings.HasSuffix(x[2], " (deleted)") { // of a zombie, and the group is gone
			continue
		}
		at := 2
		switch {
		case x[0] == "0" && x[1] == "":
			at = 0
		case x[1] == "name=systemd":
			at = 1
		}
		lines[at] = append(lines[at], x[2])
	}
	for _, group := range slices.Concat(lines[0], lines[1], lines[2]) {
		if list := containersOf(group); len(list) > 0 {
			return list
		}
	}
	return nil
}

// containersOf returns the containers in the name of one group.
func containersOf(group string) (out []groupContainer) {
	parts := strings.Split(group, "/")
	from := 0 // behind the last container
	add := func(i int, key, engine string, unsure bool) {
		out = append(out, groupContainer{key, engine, unsure})
		from = i + 1
	}
	for i := 0; i < len(parts); i++ {
		part, here := parts[i], strings.Join(parts[:i+1], "/")
		next := ""
		if i+1 < len(parts) {
			next = parts[i+1]
		}
		if m := longIDRE.FindStringSubmatch(part); m != nil {
			// The number is the same in every hierarchy, and for the process that
			// watches the container.
			add(i, m[1], engineOfID(strings.Join(parts[from:i], "/"), strings.TrimSuffix(part, ".scope")), false)
			continue
		}
		switch name, _ := strings.CutPrefix(part, "lxc.payload."); {
		case name != part && name != "":
			add(i, here, model.EngineLXC, false)
		case part == "lxc" && next != "": // the pattern lxc/%n of older versions, and Proxmox
			add(i+1, here+"/"+next, model.EngineLXC, false)
			i++
		case nspawnRE.MatchString(part):
			add(i, here, model.EngineNspawn, false)
		case machineRE.MatchString(part):
			switch m := machineRE.FindStringSubmatch(part)[1]; {
			case strings.HasPrefix(m, `qemu\x2d`): // libvirt
				return out
			case strings.HasPrefix(m, `lxc\x2d`):
				add(i, here, model.EngineLibvirt, false)
			default:
				add(i, here, model.EngineNspawn, next != "payload")
			}
		case i > 0 && parts[i-1] == "machine.slice" && strings.HasSuffix(part, ".scope") && !strings.HasPrefix(part, "libpod-"):
			// nspawn that does not register its machine
			add(i, here, model.EngineNspawn, next != "payload")
		}
	}
	return out
}

// engineOfID names the engine of a container that has a long number. before is the
// group around it, part the name with the number.
func engineOfID(before, part string) string {
	name := part[:len(part)-64]
	kube := strings.Contains(before, "kubepods") || strings.Contains(name, "kubepods")
	last := name
	if i := strings.LastIndex(strings.TrimRight(name, ":-"), ":"); i >= 0 {
		last = name[i+1:]
	}
	engine := ""
	switch {
	case strings.HasPrefix(last, "docker"):
		engine = model.EngineDocker
	case strings.HasPrefix(last, "libpod"):
		engine = model.EnginePodman
	case strings.HasPrefix(last, "crio"):
		engine = model.EngineCRIO
	case strings.HasPrefix(last, "cri-containerd"), strings.HasPrefix(last, "nerdctl"):
		engine = model.EngineContainerd
	case name == "" && (before == "docker" || strings.HasSuffix(before, "/docker")):
		engine = model.EngineDocker
	}
	if kube {
		return map[string]string{model.EngineDocker: model.EngineKubeDocker, model.EngineCRIO: model.EngineKubeCRIO, model.EngineContainerd: model.EngineKubeContainerd, "": model.EngineKubernetes, model.EnginePodman: model.EnginePodman}[engine]
	}
	if engine == "" {
		return model.EngineNotKnown
	}
	return engine
}

// groupWords are the words of engines in groups that have no number, in the order
// of the search. The processes of an engine itself have them too.
var groupWords = []struct{ word, engine string }{
	{"kubepods", model.EngineKubernetes}, {"libpod", model.EnginePodman}, {"podman", model.EnginePodman}, {"docker", model.EngineDocker}, {"buildkit", model.EngineNotKnown},
	{"crio", model.EngineCRIO}, {"containerd", model.EngineContainerd}, {"nspawn", model.EngineNspawn}, {"lxc", model.EngineLXC},
}

func engineOf(group string) string {
	for _, w := range groupWords {
		if strings.Contains(group, w.word) {
			return w.engine
		}
	}
	return ""
}
