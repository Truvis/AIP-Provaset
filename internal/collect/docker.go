package collect

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"provaset/internal/model"
)

// containerNameRE is Docker's own rule for container names. It also covers
// container ids. A name cannot start with "-", so it can never be read as an
// option of the docker CLI.
var containerNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// dockerTransport runs read-only commands in a running container with
// "docker exec". It is meant for the lab. The docker CLI is started directly
// with an argv. No shell is involved on the scanner side or in the
// container.
type dockerTransport struct {
	docker    string
	container string
	limit     timeLimit
	remoteFS
	log *model.Tracer
}

func (d *dockerTransport) tracer() *model.Tracer { return d.log }

func openDocker(name string, opts OpenOptions) (Transport, error) {
	if !containerNameRE.MatchString(name) {
		return nil, fmt.Errorf("docker container name %q is not a valid container name: %w", printable(name, 64), ErrUnsupportedTarget)
	}
	docker := opts.DockerPath
	if docker == "" {
		docker = "docker"
	}
	bin, err := exec.LookPath(docker)
	if err != nil {
		return nil, fmt.Errorf("docker CLI %q: %w", docker, ErrCommandNotFound)
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return nil, fmt.Errorf("docker CLI: %w", err)
	}
	d := &dockerTransport{docker: bin, container: name, log: opts.Trace}
	d.remoteFS = remoteFS{run: d.run}

	timeout := opts.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultConnectTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// "docker inspect" only reads the container's state.
	cmd := exec.CommandContext(ctx, bin, "inspect", "--type", "container", "--format", "{{.State.Running}}", name)
	out, err := cmd.Output()
	if err != nil {
		detail := ""
		if exit, ok := err.(*exec.ExitError); ok {
			detail = ": " + output(exit.Stderr)
		}
		return nil, fmt.Errorf("docker container %s cannot be inspected%s", name, detail)
	}
	if strings.TrimSpace(string(out)) != "true" {
		return nil, fmt.Errorf("docker container %s is not running", name)
	}
	return d, nil
}

func (d *dockerTransport) Kind() string { return model.TransportDocker }
func (d *dockerTransport) ID() string   { return d.container }
func (d *dockerTransport) Live() bool   { return true }
func (d *dockerTransport) Close() error { return nil }

func (d *dockerTransport) Run(ctx context.Context, argv []string, timeout time.Duration) (*CommandResult, error) {
	return d.run(ctx, argv, timeout, 0)
}

func (d *dockerTransport) runCapped(ctx context.Context, argv []string, maxOut int64) (*CommandResult, error) {
	return d.run(ctx, argv, DefaultCommandTimeout, maxOut)
}

// execPrefix is the fixed start of every command line:
//
//	docker exec -e LC_ALL=C -e LANG=C -e PATH=... <container>
func (d *dockerTransport) execPrefix() []string {
	prefix := []string{d.docker, "exec"}
	for _, e := range commandEnv {
		prefix = append(prefix, "-e", e)
	}
	return append(prefix, d.container)
}

func (d *dockerTransport) run(ctx context.Context, argv []string, timeout time.Duration, maxOut int64) (*CommandResult, error) {
	return through(ctx, d, argv, maxOut, func() (*CommandResult, error) {
		begin := time.Now()
		res, err := d.limit.run(ctx, argv, timeout, maxOut, d.send)
		ran(d.log, begin, argv, res, err)
		return res, err
	})
}

func (d *dockerTransport) send(ctx context.Context, prefix, argv []string, timeout time.Duration, maxOut int64) (*CommandResult, error) {
	res, err := runLocal(ctx, argv, append(d.execPrefix(), prefix...), timeout, maxOut)
	if err != nil {
		return nil, fmt.Errorf("docker %s: %w", d.container, err)
	}
	if err := exitToError(argv, res.ExitCode); err != nil {
		return nil, fmt.Errorf("docker %s: %w", d.container, err)
	}
	// The docker CLI reports its own failures on stderr with exit code 1,
	// which would otherwise look like the command's result.
	if res.ExitCode != 0 {
		msg := string(res.Stderr)
		if strings.HasPrefix(msg, "Error response from daemon:") || strings.HasPrefix(msg, "Error: No such container:") ||
			strings.Contains(msg, "Cannot connect to the Docker daemon") {
			return nil, fmt.Errorf("docker %s: %s", d.container, output(res.Stderr))
		}
	}
	return res, nil
}

var _ Transport = (*dockerTransport)(nil)
