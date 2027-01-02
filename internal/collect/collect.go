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
// collect imports model and nothing else from provaset.
package collect

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strings"
	"time"

	"provaset/internal/model"
)

// Sentinel errors a Transport returns, wrapped. A file or directory that
// does not exist is reported with fs.ErrNotExist, missing permission with
// fs.ErrPermission.
var (
	// ErrOffline: Run was called on a transport that has no running system
	// (rootfs).
	ErrOffline = errors.New("transport is offline: no commands can run")
	// ErrTooLarge: a file is larger than the cap given to ReadFile, or a
	// command wrote more output than the cap. The partial content is not
	// returned.
	ErrTooLarge = errors.New("size cap exceeded")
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
	// Special is true for what is neither a plain file nor a directory: a pipe, a device.
	// Reading one can wait for ever.
	Special bool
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
	// DefaultMaxOutputBytes (ErrTooLarge).
	Run(ctx context.Context, argv []string, timeout time.Duration) (*CommandResult, error)
	// ReadFile returns the whole file. It fails with ErrTooLarge, and
	// returns no data, when the file is larger than maxBytes. Only regular
	// files are read.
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

// OpenOptions configures Open. The command line names its SSH key by file or
// takes it from the agent. A program that keeps keys itself passes a signer.
// Such a value can hold a private key, so never print the options.
type OpenOptions struct {
	// SSHKeyFile is the private key file for ssh:// targets. Empty means
	// use the agent at SSH_AUTH_SOCK. The passphrase of an encrypted key is
	// read from the environment variable PROVASET_SSH_KEY_PASSPHRASE.
	SSHKeyFile string
	// SSHKnownHostsFile is the known_hosts file the host key is checked
	// against. Required for ssh:// unless SSHInsecureHostKey is set.
	SSHKnownHostsFile string
	// SSHInsecureHostKey disables host key checking. For labs only. Open
	// writes a warning to Warn when it is set.
	SSHInsecureHostKey bool
	// SSHSigner authenticates with a key that the caller holds. SSHKeyFile
	// and the agent are then not looked at.
	SSHSigner crypto.Signer
	// SSHHostKey decides about the host key instead of the known_hosts file,
	// which is then not read. It runs before authentication, and an error
	// ends the connection: the server learns neither the user name nor a key.
	// The error of Open wraps it. key is in SSH wire format, keyType is for
	// example "ssh-ed25519". ctx ends after ConnectTimeout. It cannot be
	// combined with SSHInsecureHostKey.
	SSHHostKey func(ctx context.Context, hostPort, keyType string, key []byte) error
	// SSHHostKeyTypes narrows what the server is asked for to these key
	// types, so that a server with several keys presents the one on record.
	// It is for SSHHostKey only. Empty means every plain key type. Host
	// certificates are never asked for with SSHHostKey.
	SSHHostKeyTypes []string
	// Dial opens the TCP connection of an ssh:// target. Nil means a plain
	// connection. A caller that limits where the scanner may connect to
	// checks the address here.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// ConnectTimeout bounds connection set-up. Zero means 15 seconds.
	ConnectTimeout time.Duration
	// Rest is the longest pause between two commands on an ssh:// target. The
	// pause is 7/3 of the time that the last command took, so that the machine
	// works for the scan during at most 30 % of its time. Zero means one second
	// at most. Below zero there is no pause: for a scan that somebody wants to be over
	// soon, and for tests.
	Rest time.Duration
	// Gentle makes the pause 9 times as long as the last command, from 50 milliseconds to
	// 10 seconds, so that the machine works for the scan during a tenth of its time. Once
	// these pauses add up to GentleFor, the usual ones follow, so that a scan with many
	// questions still comes to its end. Zero means five minutes. It changes nothing when
	// Rest is below zero.
	Gentle    bool
	GentleFor time.Duration
	// SSHKeyName is the name under which the caller keeps the key of SSHSigner.
	// The log has it. Nothing else of a key is ever written down.
	SSHKeyName string
	// Trace takes the log of this connection. Nil writes nothing.
	Trace *model.Tracer
	// DockerPath is the docker CLI to use for docker: targets. Empty means
	// "docker" from PATH.
	DockerPath string
	// Warn receives warnings. Nil means they are dropped.
	Warn io.Writer
}

// Target prefixes Open understands.
const (
	targetLocal  = "local:"
	targetRootfs = "rootfs:"
	targetSSH    = "ssh://"
	targetDocker = "docker:"
)

// Open returns a Transport for a target:
//
//	local:                     the machine or container the scanner runs in
//	rootfs:/path               a mounted filesystem, offline facts only
//	ssh://user@host[:port]     key from SSHKeyFile or the agent
//	docker:<container>         lab use, needs the docker CLI
//
// It returns an error wrapping ErrUnsupportedTarget for anything else,
// including http:// and https:// targets, which are probe-only.
//
// Error messages never repeat the user-info part of an ssh:// target, so a
// password typed there by mistake is not echoed.
func Open(target string, opts OpenOptions) (Transport, error) {
	switch {
	case target == targetLocal || target == "local":
		return openLocal(opts)
	case strings.HasPrefix(target, targetRootfs):
		return openRootfs(strings.TrimPrefix(target, targetRootfs), opts)
	case strings.HasPrefix(target, targetSSH):
		return openSSH(target, opts)
	case strings.HasPrefix(target, targetDocker):
		return openDocker(strings.TrimPrefix(target, targetDocker), opts)
	}
	return nil, fmt.Errorf("target %q: %w", redactTarget(target), ErrUnsupportedTarget)
}

// CheckTarget checks the form of a target that Open understands, without
// touching the target: no connection is made and no path is looked up. A
// caller can refuse a typing mistake before it scans anything. The error
// wraps ErrUnsupportedTarget and never repeats the user-info part of a
// target.
func CheckTarget(target string) error {
	bad := func(why string) error {
		return fmt.Errorf("target %q: %s: %w", redactTarget(target), why, ErrUnsupportedTarget)
	}
	switch {
	case target == targetLocal || target == "local":
		return nil
	case strings.HasPrefix(target, targetRootfs):
		p := strings.TrimPrefix(target, targetRootfs)
		if p == "" || strings.ContainsRune(p, 0) {
			return bad("no usable path, expected rootfs:/path")
		}
		return nil
	case strings.HasPrefix(target, targetSSH):
		_, err := parseSSHTarget(target)
		return err
	case strings.HasPrefix(target, targetDocker):
		if !containerNameRE.MatchString(strings.TrimPrefix(target, targetDocker)) {
			return bad("not a valid container name, expected docker:<container>")
		}
		return nil
	}
	return bad("expected " + TargetForms)
}

// TargetForms lists the target forms Open understands, for error messages.
const TargetForms = "local:, rootfs:/path, ssh://user@host[:port] or docker:<container>"

// Understands reports whether a target starts like one of TargetForms.
func Understands(target string) bool {
	return target == "local" || target == targetLocal || strings.HasPrefix(target, targetRootfs) ||
		strings.HasPrefix(target, targetSSH) || strings.HasPrefix(target, targetDocker)
}

// RedactTarget returns a target without the user-info part of its URL, for
// use in a message.
func RedactTarget(target string) string { return redactTarget(target) }

// redactTarget removes everything between "://" and the last "@" of a
// target so that credentials are never echoed.
func redactTarget(target string) string {
	i := strings.Index(target, "://")
	if i < 0 {
		return target
	}
	rest := target[i+3:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndex(rest[:end], "@"); at >= 0 {
		return target[:i+3] + "<redacted>@" + rest[at+1:]
	}
	return target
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
