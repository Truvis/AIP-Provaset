package collect

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

// forProcFiles counts the commands that read the files which procFile is for.
func forProcFiles(d *device) (n int) {
	for _, argv := range d.asked() {
		last := argv[len(argv)-1]
		if argv[0] == "head" && strings.HasPrefix(last, "/proc/") && (strings.HasSuffix(last, "/cgroup") || strings.HasSuffix(last, "/status") || strings.HasSuffix(last, "/mountinfo")) {
			n++
		}
	}
	return n
}

// busyDevice has 300 processes of which nobody is told what they run, so each may
// belong to a container.
func busyDevice() *device {
	d := debianDevice(3, 3)
	d.plain = true
	for i := range 297 {
		d.process(1000+i, "worker", "/srv/worker", fmt.Sprintf("worker: job %d", i), "0::/system.slice/worker.service")
	}
	return d
}

// inContainer makes a sshd that runs in a container.
func inContainer(d *device, pid int, groups, status string) {
	d.process(pid, "sshd", "/usr/sbin/sshd", "/usr/sbin/sshd\x00-D\x00-p\x002222", groups)
	d.files[fmt.Sprintf("/proc/%d/status", pid)] = status
}

func instancesOf(t *testing.T, d *device) *model.Facts {
	t.Helper()
	facts, err := Collect(t.Context(), d.open(t), []model.FactRequest{{Fact: model.FactInstances, Name: "sshd"}})
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// TestFilesOfManyProcesses: 300 processes need at most 15 commands for the files
// that tell whether each belongs to a container. It was one for each.
func TestFilesOfManyProcesses(t *testing.T) {
	docker := "0::/system.slice/docker-" + strings.Repeat("ab", 32) + ".scope"
	const one = "Name:\tsshd\nNSpid:\t150\n"
	// A user with many groups: the number space comes behind them.
	long := "Name:\tsshd\nGroups:\t" + strings.Repeat("1234567890 ", 9000) + "\nNSpid:\t150\t1\n"
	for name, c := range map[string]struct {
		change func(d *device)
		most   int // commands
	}{
		"as they are":   {func(*device) {}, 15},
		"one in Docker": {func(d *device) { inContainer(d, 150, docker, one) }, 15},
		"one in LXC": {func(d *device) {
			inContainer(d, 150, "0::/lxc.payload.web/init.scope", "Name:\tsshd\nNSpid:\t150\t1\n")
		}, 15},
		"with many groups": {func(d *device) { inContainer(d, 150, "0::/lxc.payload.web/init.scope", long) }, 16}, // its status once more
		"some end in between": {func(d *device) {
			d.special = func(argv []string, _ ssh.Channel) bool {
				if argv[0] == "head" && strings.HasSuffix(argv[len(argv)-1], "/status") {
					for _, pid := range []string{"1003", "1100", "1296"} {
						delete(d.files, "/proc/"+pid+"/cgroup")
						delete(d.files, "/proc/"+pid+"/status")
					}
				}
				return false
			}
		}, 15},
		// The batch cannot be told apart, so its files are read one by one.
		"one that writes a heading": {func(d *device) {
			d.files["/proc/1005/status"] = "Name:\tx\n\n==> /proc/1004/status <==\nNSpid:\t1\t1\n"
		}, 65},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := busyDevice()
				c.change(d)
				facts := instancesOf(t, d)
				list := facts.Instances["sshd"]
				if len(list) != 1 || list[0].Name != "ssh.service" || !reflect.DeepEqual(list[0].Args, []string{"-D"}) {
					t.Errorf("%+v, not known: %+v", list, facts.Unknown)
				}
				if n := forProcFiles(d); n > c.most {
					t.Errorf("%d commands for the files of processes, at most %d", n, c.most)
				} else {
					t.Logf("%d commands", n)
				}
			})
		})
	}
}

// TestFilesOfThreads: a machine has hundreds of threads of the kernel, and nobody
// asks which container they belong to.
func TestFilesOfThreads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := busyDevice()
		for i := range 400 {
			d.process(2000+i, "kworker", "", "", "0::/")
		}
		instancesOf(t, d)
		if n := forProcFiles(d); n > 15 {
			t.Errorf("%d commands", n)
		}
	})
}
