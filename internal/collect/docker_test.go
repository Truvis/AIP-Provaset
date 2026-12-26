package collect

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// fakeDockerScript stands in for the docker CLI. It never talks to a Docker
// daemon. "inspect" answers from the container name, and "exec" applies the
// -e options and runs the command on this machine. Every invocation is
// logged with one argument per line, so a test can see the exact argv the
// transport built.
const fakeDockerScript = `#!/bin/sh
log="$0.log"
{ printf 'CALL\n'; printf 'ARG %s\n' "$@"; } >> "$log"
case "$1" in
inspect)
	last=""
	for a in "$@"; do last="$a"; done
	case "$last" in
	running*) echo true ;;
	stopped*) echo false ;;
	*) echo "Error: No such object: $last" >&2; exit 1 ;;
	esac
	;;
exec)
	shift
	while [ "$1" = "-e" ]; do
		export "$2"
		shift 2
	done
	case "$1" in
	running-gone) echo "Error response from daemon: container abc is not running" >&2; exit 1 ;;
	esac
	shift
	if ! command -v "$1" >/dev/null 2>&1; then
		echo "OCI runtime exec failed: exec: \"$1\": executable file not found in \$PATH" >&2
		exit 127
	fi
	exec "$@"
	;;
*)
	echo "unexpected docker command: $1" >&2
	exit 64
	;;
esac
`

func fakeDocker(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "docker")
	if err := os.WriteFile(p, []byte(fakeDockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// dockerCalls returns the logged invocations, each a list of arguments.
func dockerCalls(t *testing.T, docker string) [][]string {
	t.Helper()
	data, err := os.ReadFile(docker + ".log")
	if err != nil {
		return nil
	}
	var calls [][]string
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "CALL" {
			calls = append(calls, nil)
			continue
		}
		if arg, ok := strings.CutPrefix(line, "ARG "); ok && len(calls) > 0 {
			calls[len(calls)-1] = append(calls[len(calls)-1], arg)
		}
	}
	return calls
}

func TestOpenDockerValidatesTheName(t *testing.T) {
	docker := fakeDocker(t)
	bad := []string{
		"", "-it", "--privileged", "a b", "a;id", "a$(id)", "a`id`", "a'b", "a\"b", "a\nb",
		"../x", "a/b", "name with space", strings.Repeat("a", 129), ".hidden",
	}
	for _, name := range bad {
		tr, err := Open("docker:"+name, OpenOptions{DockerPath: docker})
		if !errors.Is(err, ErrUnsupportedTarget) || tr != nil {
			t.Errorf("Open(docker:%q) = %v, want ErrUnsupportedTarget", name, err)
		}
	}
	if calls := dockerCalls(t, docker); len(calls) != 0 {
		t.Errorf("the docker CLI was started for an invalid name: %q", calls)
	}
}

func TestOpenDockerChecksTheContainer(t *testing.T) {
	docker := fakeDocker(t)
	if _, err := Open("docker:stopped-1", OpenOptions{DockerPath: docker}); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Errorf("stopped container: %v", err)
	}
	if _, err := Open("docker:missing-1", OpenOptions{DockerPath: docker}); err == nil || !strings.Contains(err.Error(), "No such object") {
		t.Errorf("missing container: %v", err)
	}
	if _, err := Open("docker:running-1", OpenOptions{DockerPath: filepath.Join(t.TempDir(), "no-docker")}); !errors.Is(err, ErrCommandNotFound) {
		t.Errorf("missing CLI: %v", err)
	}
	calls := dockerCalls(t, docker)
	want := []string{"inspect", "--type", "container", "--format", "{{.State.Running}}", "stopped-1"}
	if len(calls) == 0 || strings.Join(calls[0], "\x00") != strings.Join(want, "\x00") {
		t.Errorf("inspect argv = %q, want %q", calls, want)
	}
}

func TestDockerTransport(t *testing.T) {
	docker := fakeDocker(t)
	tr, err := Open("docker:running-1", OpenOptions{DockerPath: docker})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if tr.Kind() != model.TransportDocker || tr.ID() != "running-1" || !tr.Live() {
		t.Errorf("kind %q id %q live %v", tr.Kind(), tr.ID(), tr.Live())
	}

	// argv goes to "docker exec" one argument at a time. No shell joins or
	// splits it.
	nasty := "a; echo INJECTED && `id` $(id) 'q' \"d\" *"
	res, err := tr.Run(bg, []string{"printf", "%s", nasty}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != nasty {
		t.Errorf("stdout = %q", res.Stdout)
	}
	calls := dockerCalls(t, docker)
	last := calls[len(calls)-1]
	want := []string{"exec", "-e", "LC_ALL=C", "-e", "LANG=C", "-e", "TZ=UTC", "-e", "PATH=" + commandPath, "running-1", "timeout", "-s", "KILL", "10", "printf", "%s", nasty}
	if strings.Join(last, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("docker argv:\n got %q\nwant %q", last, want)
	}

	res, err = tr.Run(bg, []string{"false"}, 10*time.Second)
	if err != nil || res.ExitCode != 1 {
		t.Errorf("non-zero exit: %+v, %v", res, err)
	}
	if _, err = tr.Run(bg, []string{"provaset-no-such-command"}, 10*time.Second); !errors.Is(err, ErrCommandNotFound) {
		t.Errorf("missing command: %v", err)
	}
	if _, err = tr.Run(bg, []string{"printf", "a\nb"}, time.Second); !errors.Is(err, errInvalidArgv) {
		t.Errorf("newline in argv: %v", err)
	}
	if _, err = tr.Run(bg, []string{"sleep", "20"}, 300*time.Millisecond); err == nil {
		t.Error("timeout did not stop the command")
	}

	// File access through the same four tools as over SSH.
	root := writeTree(t, map[string]string{"etc/app.conf": "Key value\n", "etc/link": "-> app.conf"})
	data, err := tr.ReadFile(bg, filepath.Join(root, "etc/link"), 100)
	if err != nil || string(data) != "Key value\n" {
		t.Errorf("ReadFile: %q, %v", data, err)
	}
	if _, err = tr.ReadFile(bg, filepath.Join(root, "etc/app.conf"), 3); !errors.Is(err, ErrTooLarge) {
		t.Errorf("cap: %v", err)
	}
	if _, err = tr.Stat(bg, filepath.Join(root, "nope")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat missing: %v", err)
	}
	entries, err := tr.ReadDir(bg, filepath.Join(root, "etc"))
	if err != nil || len(entries) != 2 || !entries[1].IsSymlink {
		t.Errorf("ReadDir: %+v, %v", entries, err)
	}
}

// A failure of the docker CLI itself must not look like the result of the
// command.
func TestDockerDaemonErrorIsNotACommandResult(t *testing.T) {
	docker := fakeDocker(t)
	tr, err := Open("docker:running-gone", OpenOptions{DockerPath: docker})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.Run(bg, []string{"true"}, 10*time.Second)
	if err == nil {
		t.Fatalf("daemon error returned as a result: %+v", res)
	}
	if !strings.Contains(err.Error(), "is not running") {
		t.Errorf("err = %v", err)
	}
}
