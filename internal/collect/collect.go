// Package collect gathers typed facts from a target with read-only
// collectors (docs/SPEC.md section 4).
//
// A Transport gives access to one target. Collectors are written against the
// Transport interface only, so they are tested with fixture directory trees
// and recorded command output, without a network.
//
// Rules every transport and collector follows:
//
//   - Read-only. No transport writes to, or changes the state of, a target.
//   - No shell. Commands are fixed argv lists inside this package. Content
//     supplies only validated parameters (model.FactRequest.Validate), which
//     are passed as separate argv elements after "--" where the tool allows
//     it, or used as file paths.
//   - Content cannot introduce a command. A request names a fact from the
//     closed catalogue and nothing else.
//   - A source that is missing a tool, times out, is truncated by the size
//     cap or is only partly readable makes the fact unknown, with a reason.
//     It never makes the fact empty.
//   - No raw file content leaves a collector. kv yields parsed keys and
//     tokens, file yields metadata.
//   - The rootfs transport resolves symbolic links inside its root and never
//     follows one out of it. After resolving a link, collectors check the
//     resolved path against model.DeniedPath again.
//
// collect imports model and nothing else from vscan.
package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"

	"vscan/internal/model"
)

// Sentinel errors a Transport returns, wrapped. A file or directory that
// does not exist is reported with fs.ErrNotExist, missing permission with
// fs.ErrPermission.
var (
	// ErrOffline: Run was called on a transport that has no running system
	// (rootfs).
	ErrOffline = errors.New("transport is offline: no commands can run")
	// ErrTooLarge: a file is larger than the cap given to ReadFile. The
	// partial content is not returned.
	ErrTooLarge = errors.New("file exceeds the size cap")
	// ErrCommandNotFound: argv[0] does not exist on the target.
	ErrCommandNotFound = errors.New("command not found on the target")
	// ErrUnsupportedTarget: Open does not know the target form. http:// and
	// https:// targets are probe-only and are not opened here.
	ErrUnsupportedTarget = errors.New("unsupported target")
)

// Defaults used by collectors.
const (
	DefaultCommandTimeout = 15 * time.Second
	DefaultMaxFileBytes   = 1 << 20 // 1 MB per configuration file
	DefaultMaxOutputBytes = 8 << 20 // 8 MB of command output
)

// CommandResult is the outcome of a command that started and exited.
type CommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// FileInfo is the metadata Stat returns.
type FileInfo struct {
	Size  int64
	Mode  fs.FileMode // permission bits plus setuid, setgid and sticky
	IsDir bool
}

// DirEntry is one name in a directory listing.
type DirEntry struct {
	Name      string
	IsDir     bool
	IsSymlink bool
}

// Transport is read-only access to one target. Implementations: local (the
// machine or container the scanner runs in), rootfs (a mounted filesystem,
// offline), ssh and docker.
//
// All paths are absolute paths on the target. Methods are safe to call from
// one goroutine at a time.
type Transport interface {
	// Kind is the transport name: model.TransportLocal, TransportRootfs,
	// TransportSSH or TransportDocker.
	Kind() string
	// ID identifies the target in facts and reports: a host name, a
	// container name or the rootfs path. It never contains a secret.
	ID() string
	// Live reports whether the target is a running system. When it is false
	// Run always fails with ErrOffline and runtime facts are unknown.
	Live() bool
	// Run executes argv on the target without a shell and waits at most
	// timeout. A command that ran and exited non-zero is not an error: the
	// exit code is in the result. Errors are for commands that could not
	// run (ErrOffline, ErrCommandNotFound), timed out
	// (context.DeadlineExceeded) or produced more than
	// DefaultMaxOutputBytes.
	Run(ctx context.Context, argv []string, timeout time.Duration) (*CommandResult, error)
	// ReadFile returns the whole file. It fails with ErrTooLarge, and
	// returns no data, when the file is larger than maxBytes.
	ReadFile(ctx context.Context, path string, maxBytes int64) ([]byte, error)
	// Stat describes the file path points to, following symbolic links.
	Stat(ctx context.Context, path string) (FileInfo, error)
	// ReadDir lists a directory, sorted by name.
	ReadDir(ctx context.Context, path string) ([]DirEntry, error)
	// ReadLink returns the target of a symbolic link as stored. It fails
	// when path is not a symbolic link.
	ReadLink(ctx context.Context, path string) (string, error)
	// Close releases the connection. It is safe to call more than once.
	Close() error
}

// OpenOptions configures Open. Secrets never appear here as values: the SSH
// key is named by file, or comes from the agent.
type OpenOptions struct {
	// SSHKeyFile is the private key file for ssh:// targets. Empty means
	// use the agent at SSH_AUTH_SOCK.
	SSHKeyFile string
	// SSHKnownHostsFile is the known_hosts file the host key is checked
	// against. Required for ssh:// unless SSHInsecureHostKey is set.
	SSHKnownHostsFile string
	// SSHInsecureHostKey disables host key checking. For labs only. Open
	// writes a warning to Warn when it is set.
	SSHInsecureHostKey bool
	// ConnectTimeout bounds connection set-up. Zero means 15 seconds.
	ConnectTimeout time.Duration
	// DockerPath is the docker CLI to use for docker: targets. Empty means
	// "docker" from PATH.
	DockerPath string
	// Warn receives warnings. Nil means they are dropped.
	Warn io.Writer
}

// Open returns a Transport for a target:
//
//	local:                     the machine or container the scanner runs in
//	rootfs:/path               a mounted filesystem, offline facts only
//	ssh://user@host[:port]     key from SSHKeyFile or the agent
//	docker:<container>         lab use, needs the docker CLI
//
// It returns an error wrapping ErrUnsupportedTarget for anything else,
// including http:// and https:// targets, which are probe-only.
func Open(target string, opts OpenOptions) (Transport, error) {
	return nil, fmt.Errorf("collect.Open(%q): %w", target, model.ErrNotImplemented)
}

// Collect gathers os and pkg, which are always collected, and every
// requested fact. Requests are de-duplicated by FactRequest.ID. Each request
// is checked with ValidateRequest first, and an invalid request is an
// error: nothing is collected for a set that contains one.
//
// A fact that cannot be collected is listed in Facts.Unknown under its
// canonical path with a reason, and collection goes on. Two kv requests for
// one path with different formats make that path unknown. The returned
// document has Target filled in and is normalised (Facts.Normalize).
//
// The error is for failures that leave nothing to report: an invalid
// request or a cancelled context.
func Collect(ctx context.Context, t Transport, reqs []model.FactRequest) (*model.Facts, error) {
	for _, r := range reqs {
		if err := ValidateRequest(r); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("collect.Collect: %w", model.ErrNotImplemented)
}

// ValidateRequest checks a fact request against the closed catalogue and the
// path allowlist. It is the engine-side enforcement of SPEC section 4 and
// runs before anything touches a target. The rules live in
// model.FactRequest.Validate so that the lint uses the same ones.
func ValidateRequest(r model.FactRequest) error {
	if err := r.Validate(); err != nil {
		return fmt.Errorf("invalid fact request: %w", err)
	}
	return nil
}
