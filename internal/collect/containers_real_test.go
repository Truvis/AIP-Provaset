package collect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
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
	running := func() int { return len(strings.Fields(docker("ps", "-q", "--no-trunc"))) }
	same := false
	for try := 0; try < 20 && !same; try++ {
		// Others start and end containers here too. A step of a build is a container
		// that "docker ps" does not show.
		before, got, after := running(), last(t, host), running()
		t.Logf("docker ps has %d and then %d with the machine itself. %s", before, after, got.Text())
		if got.Count < 2 || got.Unknown != "" || len(got.Engines) != 1 || got.Engines[0].Name != model.EngineDocker {
			t.Fatalf("%+v", got)
		}
		if same = got.Count == before-1 && before == after; !same {
			time.Sleep(time.Second)
		}
	}
	if !same {
		t.Error("never the number of docker ps")
	}
	if got := last(t, machine("guest")); got.Open() {
		t.Errorf("a container that sees nothing but itself: %+v", got)
	}
}
