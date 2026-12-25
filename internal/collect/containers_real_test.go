package collect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

// realContainers names an image of lab/fixtures with an SSH server. The test needs
// Docker and is off without it:
//
//	PROVASET_CONTAINERS_LAB=provaset-lab/ssh-vuln:lab go test ./internal/collect -run TestRealContainers -v
const realContainers = "PROVASET_CONTAINERS_LAB"

// TestRealContainers logs in as an ordinary account and compares the number of
// containers with that of "docker ps". The machine is a container that sees the
// processes of the host, so it is one of those that it finds and must not count
// itself. Then it is a container like others, and finds none.
func TestRealContainers(t *testing.T) {
	image := os.Getenv(realContainers)
	if image == "" {
		t.Skip(realContainers + " does not name an image")
	}
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).Output()
		if err != nil {
			t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(out))
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	start := func(name string, args ...string) string {
		t.Helper()
		name = "provaset-cont-v1-" + name + "-" + strconv.Itoa(os.Getpid())
		t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
		docker(append([]string{"run", "-d", "--rm", "--name", name, "--memory", "128m"}, args...)...)
		return name
	}
	machine := func(name string, args ...string) Transport {
		t.Helper()
		name = start(name, append(args, image)...)
		docker("exec", name, "sh", "-c", `install -d -m 700 -o labscan -g labscan /home/labscan/.ssh &&
			echo "restrict `+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))+`" > /home/labscan/.ssh/authorized_keys &&
			chown labscan: /home/labscan/.ssh/authorized_keys && chmod 600 /home/labscan/.ssh/authorized_keys`)
		address := docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
		var tr Transport
		for range 100 { // the server needs a moment
			tr, err = Open("ssh://labscan@"+address, OpenOptions{SSHSigner: key, SSHHostKey: func(context.Context, string, string, []byte) error { return nil }})
			if err == nil {
				t.Cleanup(func() { tr.Close() })
				return tr
			}
			time.Sleep(200 * time.Millisecond)
		}
		logs, _ := exec.Command("docker", "logs", "--tail", "5", name).CombinedOutput()
		t.Fatalf("%v\n%s", err, logs)
		return nil
	}
	for _, name := range []string{"one", "two"} {
		start(name, "--entrypoint", "sleep", image, "600")
	}

	host := machine("host", "--pid", "host")
	running := func() []string { return strings.Fields(docker("ps", "-q", "--no-trunc")) }
	self := docker("inspect", "-f", "{{.Id}}", "provaset-cont-v1-host-"+strconv.Itoa(os.Getpid()))
	for try := 1; ; try++ { // others start and end containers here too
		before, got := running(), last(t, host)
		found := &finder{c: &collector{t: host, live: true}, ctx: t.Context(), by: map[string]string{}, own: map[string]bool{}}
		found.look()
		if after := running(); try < 20 && (!slices.Equal(before, after) || got.Count != len(found.by)) {
			time.Sleep(time.Second)
			continue
		}
		var extra []string
		for key := range found.by {
			if !slices.Contains(before, key) {
				extra = append(extra, key)
			}
		}
		t.Logf("docker ps has %d with the machine itself. Not in its list: %q. %s", len(before), extra, got.Text())
		for _, id := range before {
			if (found.by[id] == model.EngineDocker) != (id != self) {
				t.Errorf("the container %s: %q", id, found.by[id])
			}
		}
		// A step of a build is a container that "docker ps" does not show.
		if slices.ContainsFunc(extra, func(key string) bool { return !strings.HasPrefix(key, "process ") }) || got.Count != len(before)-1+len(extra) || got.Unknown != "" {
			t.Errorf("%+v", got)
		}
		break
	}
	if got := last(t, machine("guest")); got.Open() {
		t.Errorf("a container that sees nothing but itself: %+v", got)
	}
}
