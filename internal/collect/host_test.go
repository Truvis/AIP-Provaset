package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// A fakeProc is one process of a fixture. Its files below /proc have the form
// that the kernel gives them.
type fakeProc struct {
	pid, ppid int
	comm, exe string   // exe may end in " (deleted)"
	argv      []string // a single text for a process that has written a title
	uid       int
	unit      string // of its control group
	start     int64  // seconds after bootTime
	room      int64  // for a title, 0 for more than enough
	mounts    string // "" for those of everybody
	environ   string
	listen    []int // tcp ports
	hidden    bool  // this account is not told which program it runs
	thread    bool
	cgroup    string // in place of unit
	spaces    string // the line NSpid of status
}

// fakeBoot is when every fixture host was started.
const fakeBoot = 1790000000

const fakeMounts = "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n22 21 0:20 / /proc rw - proc proc rw\n23 21 0:25 / /run rw - tmpfs tmpfs rw\n"

// withProcs adds processes to the files of a tree. Process 1 is systemd when
// no other one has the number.
func withProcs(files map[string]string, procs ...fakeProc) map[string]string {
	out := map[string]string{
		"/proc/stat":           "cpu 1 2 3\nbtime " + strconv.Itoa(fakeBoot) + "\n",
		"/proc/self/cgroup":    "0::/user.slice/user-0.slice/session-1.scope\n",
		"/proc/self/mountinfo": fakeMounts,
		"/proc/self/status":    "Name:\tstat\nNSpid:\t999\n",
	}
	for k, v := range files {
		out[k] = v
	}
	first := false
	for _, p := range procs {
		first = first || p.pid == 1
	}
	if !first {
		procs = append(procs, fakeProc{pid: 1, comm: "systemd", exe: "/usr/lib/systemd/systemd", argv: []string{"/sbin/init"}})
	}
	inode := 5000
	for _, p := range procs {
		dir := "/proc/" + strconv.Itoa(p.pid) + "/"
		flags := 4194560
		if p.thread {
			flags = kernelThread
		}
		room := p.room
		if room == 0 {
			room = 4000
		}
		first, last := int64(1000), 1000+room
		if p.hidden {
			first, last = 0, 0 // the kernel does not tell others where they are
		}
		out[dir+"stat"] = fmt.Sprintf("%d (%s) S %d %d %d 0 -1 %d 0 0 0 0 0 0 0 0 20 0 1 0 %d 10493952 369 18446744073709551615 1 1 1 0 0 0 0 1073745920 402745863 1 0 0 17 0 0 0 0 0 0 1 1 1 %d %d %d %d 0\n",
			p.pid, p.comm, p.ppid, p.pid, p.pid, flags, p.start*clockTicks, first, first, first, last)
		line := ""
		for _, a := range p.argv {
			line += a + "\x00"
		}
		out[dir+"cmdline"] = line
		out[dir+"comm"] = p.comm + "\n"
		if !p.hidden && p.exe != "" {
			out[dir+"exe"] = "-> " + p.exe
		}
		group := p.cgroup
		if group == "" {
			group = "0::/init.scope\n"
			if p.unit != "" {
				group = "0::/system.slice/" + p.unit + "\n"
			}
		}
		out[dir+"cgroup"] = group
		out[dir+"mountinfo"] = p.mounts
		if p.mounts == "" {
			out[dir+"mountinfo"] = fakeMounts
		}
		spaces := p.spaces
		if spaces == "" {
			spaces = strconv.Itoa(p.pid)
		}
		out[dir+"status"] = strings.TrimSuffix(statusOf(p.uid), "\n") + "\nNSpid:\t" + spaces + "\n"
		if !p.hidden {
			out[dir+"environ"] = p.environ
			out[dir+"fd/"] = ""
		}
		table := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
		for i, port := range p.listen {
			inode++
			out[dir+"fd/"+strconv.Itoa(i+3)] = fmt.Sprintf("-> socket:[%d]", inode)
			table += fmt.Sprintf("   %d: 00000000:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0 100 0 0 10 0\n", i, port, inode)
		}
		out[dir+"net/tcp"] = table
	}
	return out
}

// fakeHost is a live target with the files and processes of a tree. A process
// cannot be read by another account than root when hidden is set.
func fakeHost(t *testing.T, files map[string]string, cmds map[string]fakeCmd) *fakeTransport {
	t.Helper()
	root := writeTree(t, files)
	// Files are older than every process, unless a test says something else.
	setTimes(t, root, fakeBoot-1000)
	return liveTree(t, root, cmds)
}

func setTimes(t *testing.T, root string, at int64) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err == nil && e.Type()&os.ModeSymlink == 0 {
			touch(t, p, at)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func instReq(program string, keys ...string) model.FactRequest {
	return model.FactRequest{Fact: model.FactInstances, Name: program, Keys: model.Keys(keys...)}
}

func touch(t *testing.T, file string, at int64) {
	t.Helper()
	when := time.Unix(at, 0)
	if err := os.Chtimes(file, when, when); err != nil {
		t.Fatal(err)
	}
}

// notEmpty gives an empty file one line end. The programs read both the same
// way. An empty file of an offline target is unknown, because it can be the
// place of a file that is mounted there.
func notEmpty(files map[string]string) {
	for p, text := range files {
		if text == "" && !strings.HasSuffix(p, "/") {
			files[p] = "\n"
		}
	}
}
