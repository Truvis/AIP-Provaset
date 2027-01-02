package collect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"provaset/internal/model"
	"provaset/internal/onelogin"
)

// PassphraseEnv names the environment variable that holds the passphrase of
// an encrypted SSH private key file. Secrets are never taken from the
// command line.
const PassphraseEnv = "PROVASET_SSH_KEY_PASSPHRASE"

// Host key errors. All of them stop the connection before any command is
// sent.
var (
	// ErrHostKeyUnknown: the host has no entry in the known_hosts file.
	ErrHostKeyUnknown = errors.New("ssh host key is not in the known_hosts file")
	// ErrHostKeyMismatch: the host has an entry and offered a different key.
	ErrHostKeyMismatch = errors.New("ssh host key does not match the known_hosts file")
	// ErrHostKeyRevoked: the offered key is marked @revoked.
	ErrHostKeyRevoked = errors.New("ssh host key is revoked")
)

const defaultConnectTimeout = 15 * time.Second

// sshTarget is a parsed ssh://user@host[:port] target.
type sshTarget struct {
	user string
	host string
	port string
}

func (t sshTarget) hostPort() string { return net.JoinHostPort(t.host, t.port) }

// id is the host, with the port when it is not 22. It never includes the
// user name.
func (t sshTarget) id() string {
	if t.port == "22" {
		return t.host
	}
	return t.hostPort()
}

// parseSSHTarget accepts exactly ssh://user@host[:port]. A password in the
// URL is refused, because secrets are not accepted on the command line, and
// the error does not repeat it.
func parseSSHTarget(target string) (sshTarget, error) {
	bad := func(why string) (sshTarget, error) {
		return sshTarget{}, fmt.Errorf("ssh target %q: %s: %w", redactTarget(target), why, ErrUnsupportedTarget)
	}
	u, err := url.Parse(target)
	if err != nil {
		return bad("not a valid URL")
	}
	if u.Scheme != "ssh" {
		return bad("scheme is not ssh")
	}
	if u.User == nil || u.User.Username() == "" {
		return bad("no user name, expected ssh://user@host[:port]")
	}
	if _, has := u.User.Password(); has {
		return bad("a password in the target is not accepted, use a key file or the agent")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return bad("a path, query or fragment is not accepted")
	}
	user := u.User.Username()
	if len(user) > 255 {
		return bad("user name is too long")
	}
	for i := 0; i < len(user); i++ {
		if user[i] <= 0x20 || user[i] > 0x7e {
			return bad("user name has a character outside printable ASCII")
		}
	}
	host := u.Hostname()
	if host == "" || len(host) > 253 {
		return bad("no host name")
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == ':' || c == '%'
		if !ok {
			return bad("host name has a character that is not allowed")
		}
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return bad("port is not a number from 1 to 65535")
	}
	return sshTarget{user: user, host: host, port: strconv.Itoa(n)}, nil
}

// hostAddr is a net.Addr with a fixed host:port text. The known_hosts check
// is always done against the name the user asked for.
type hostAddr string

func (a hostAddr) Network() string { return "tcp" }
func (a hostAddr) String() string  { return string(a) }

// hostKeyPolicy returns the host key callback for a connection and the host
// key algorithms to ask the server for.
//
// With a known_hosts file the callback accepts only a key (or a certificate
// signed by a listed authority) recorded for the host, and the algorithm
// list is narrowed to the key types on record, so that a server holding
// several keys presents the one that can be checked.
//
// With SSHHostKey the caller decides, and no file is read.
//
// With SSHInsecureHostKey every key is accepted and a warning is written to
// opts.Warn. With none of them, the connection is refused.
func hostKeyPolicy(opts OpenOptions, hostPort string) (ssh.HostKeyCallback, []string, error) {
	if opts.SSHHostKey != nil {
		if opts.SSHInsecureHostKey {
			return nil, nil, errors.New("SSHInsecureHostKey and SSHHostKey contradict each other: the host key is either checked or not")
		}
		types := opts.SSHHostKeyTypes
		if len(types) == 0 {
			types = plainHostKeyTypes
		}
		var algos []string
		for _, t := range types {
			if !slices.Contains(plainHostKeyTypes, t) {
				return nil, nil, fmt.Errorf("%q is not a type of host key that can be asked for", t)
			}
			algos = append(algos, plainAlgorithms(t)...)
		}
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			ctx, cancel := context.WithTimeout(context.Background(), opts.connectTimeout())
			defer cancel()
			if err := opts.SSHHostKey(ctx, hostPort, key.Type(), key.Marshal()); err != nil {
				return fmt.Errorf("%s offered %s key %s: %w", hostPort, key.Type(), ssh.FingerprintSHA256(key), err)
			}
			return nil
		}, algos, nil
	}
	if len(opts.SSHHostKeyTypes) > 0 {
		return nil, nil, errors.New("SSHHostKeyTypes has no effect without SSHHostKey")
	}
	if opts.SSHInsecureHostKey {
		if opts.Warn != nil {
			fmt.Fprintf(opts.Warn, "warning: SSH host key checking is disabled for %s. The connection can be intercepted. Use this option only in a lab.\n", hostPort)
		}
		return ssh.InsecureIgnoreHostKey(), nil, nil
	}
	if opts.SSHKnownHostsFile == "" {
		return nil, nil, errors.New("no known_hosts file given: the host key cannot be checked (the insecure option exists for labs only)")
	}
	check, err := knownhosts.New(opts.SSHKnownHostsFile)
	if err != nil {
		return nil, nil, fmt.Errorf("known_hosts file %s: %w", opts.SSHKnownHostsFile, err)
	}
	file := opts.SSHKnownHostsFile
	callback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		err := check(hostPort, hostAddr(hostPort), key)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		var revoked *knownhosts.RevokedError
		switch {
		case errors.As(err, &revoked):
			return fmt.Errorf("%s: %s key %s is marked revoked in %s: %w",
				hostPort, key.Type(), ssh.FingerprintSHA256(key), file, ErrHostKeyRevoked)
		case errors.As(err, &keyErr) && len(keyErr.Want) == 0:
			return fmt.Errorf("%s offered %s key %s and has no entry in %s: %w",
				hostPort, key.Type(), ssh.FingerprintSHA256(key), file, ErrHostKeyUnknown)
		case errors.As(err, &keyErr):
			return fmt.Errorf("%s offered %s key %s, which is not the key recorded in %s line %d. The host may have been reinstalled, or the connection may be intercepted: %w",
				hostPort, key.Type(), ssh.FingerprintSHA256(key), keyErr.Want[0].Filename, keyErr.Want[0].Line, ErrHostKeyMismatch)
		}
		return fmt.Errorf("%s: host key check failed: %w", hostPort, err)
	}
	return callback, knownHostKeyAlgorithms(check, hostPort), nil
}

// plainHostKeyTypes are the types of host key that are no certificate, in the
// order they are asked for.
var plainHostKeyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}

// plainAlgorithms are the signature algorithms for one of these types. An RSA
// key can sign with three.
func plainAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

// knownHostKeyAlgorithms asks the known_hosts database which key types it
// holds for a host. It offers the database a key that cannot match and reads
// the list of recorded keys from the refusal. An empty result means the
// database has no plain key for the host (it may still have a certificate
// authority), and the algorithm list is then left at the library default.
func knownHostKeyAlgorithms(check ssh.HostKeyCallback, hostPort string) []string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil
	}
	probe, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(check(hostPort, hostAddr(hostPort), probe), &keyErr) {
		return nil
	}
	var algos []string
	seen := map[string]bool{}
	add := func(names ...string) {
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				algos = append(algos, n)
			}
		}
	}
	for _, known := range keyErr.Want {
		switch t := known.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			add(plainAlgorithms(t)...)
			add(ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01)
		default:
			add(t, t+"-cert-v01@openssh.com")
		}
	}
	return algos
}

// sshAuth returns the authentication method: the signer of the caller, else
// the key file when one is named, else the agent. The returned closer
// releases the agent connection.
//
// Whatever the server answers, a login is sent once (package onelogin).
func sshAuth(opts OpenOptions) (ssh.AuthMethod, io.Closer, error) {
	once := &onelogin.Once{}
	if opts.SSHSigner != nil {
		signer, err := ssh.NewSignerFromSigner(opts.SSHSigner)
		if err != nil {
			// The library's message names the type of the key and no part of it.
			return nil, nil, fmt.Errorf("ssh key: %w", err)
		}
		return ssh.PublicKeys(once.Signers(signer)...), nil, nil
	}
	if opts.SSHKeyFile != "" {
		fi, err := os.Stat(opts.SSHKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("ssh key file: %w", err)
		}
		if fi.Size() > 1<<20 {
			return nil, nil, fmt.Errorf("ssh key file %s is larger than 1 MB", opts.SSHKeyFile)
		}
		if fi.Mode().Perm()&0o077 != 0 && opts.Warn != nil {
			fmt.Fprintf(opts.Warn, "warning: SSH key file %s is readable by other users (mode %04o).\n", opts.SSHKeyFile, fi.Mode().Perm())
		}
		pemBytes, err := os.ReadFile(opts.SSHKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("ssh key file: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(pemBytes)
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			pass := os.Getenv(PassphraseEnv)
			if pass == "" {
				return nil, nil, fmt.Errorf("ssh key file %s is encrypted: put the passphrase in the environment variable %s or use the agent", opts.SSHKeyFile, PassphraseEnv)
			}
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(pass))
		}
		if err != nil {
			// The library's message never contains key material.
			return nil, nil, fmt.Errorf("ssh key file %s: %w", opts.SSHKeyFile, err)
		}
		return ssh.PublicKeys(once.Signers(signer)...), nil, nil
	}
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, errors.New("no SSH key file given and SSH_AUTH_SOCK is not set: there is nothing to authenticate with")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil, fmt.Errorf("ssh agent: %w", err)
	}
	return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		list, err := agent.NewClient(conn).Signers()
		return once.Signers(list...), err
	}), conn, nil
}

// sshClientConfig builds the client configuration for one target.
func sshClientConfig(t sshTarget, opts OpenOptions) (*ssh.ClientConfig, io.Closer, error) {
	callback, algos, err := hostKeyPolicy(opts, t.hostPort())
	if err != nil {
		return nil, nil, err
	}
	auth, closer, err := sshAuth(opts)
	if err != nil {
		return nil, nil, err
	}
	return &ssh.ClientConfig{
		User:              t.user,
		Auth:              []ssh.AuthMethod{auth},
		HostKeyCallback:   callback,
		HostKeyAlgorithms: algos,
		Timeout:           opts.connectTimeout(),
		ClientVersion:     "SSH-2.0-provaset",
	}, closer, nil
}

func (o OpenOptions) connectTimeout() time.Duration {
	if o.ConnectTimeout <= 0 {
		return defaultConnectTimeout
	}
	return o.ConnectTimeout
}

// sshTransport runs read-only commands over one SSH connection. Each command
// is a separate exec request. File access goes through remoteFS.
type sshTransport struct {
	id     string
	user   string
	client *ssh.Client
	closer io.Closer
	limit  timeLimit
	remoteFS
	closeOnce sync.Once
	closeErr  error

	// line knows when the connection has ended. See lost.go.
	line *watched
	// hello is how the server began. See hello.go.
	hello *helloTap
	mu    sync.Mutex
	lost  error // why no further command can work
	late  int   // questions in a row that passed their time limit

	// maxRest is the longest rest, 0 for none, and next the moment before which
	// no command is sent. See rest.go.
	maxRest time.Duration
	next    time.Time
	gentle  time.Duration // what is left of the gentle pauses

	log *model.Tracer
}

func (s *sshTransport) tracer() *model.Tracer { return s.log }

func openSSH(target string, opts OpenOptions) (Transport, error) {
	t, err := parseSSHTarget(target)
	if err != nil {
		return nil, err
	}
	cfg, closer, err := sshClientConfig(t, opts)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", t.id(), err)
	}
	begin := time.Now()
	conn, err := dialTCP(t.hostPort(), opts)
	TraceDial(opts.Trace, model.TraceSteps, begin, t.hostPort(), conn, err)
	if err != nil {
		if closer != nil {
			closer.Close()
		}
		return nil, fmt.Errorf("ssh %s: %w", t.id(), err)
	}
	watch := watchLogin(opts.Trace, opts.SSHKeyName, cfg)
	tr, err := connectSSH(conn, t, cfg)
	if err != nil {
		watch.ended(nil, err)
		if closer != nil {
			closer.Close()
		}
		return nil, fmt.Errorf("%w", err)
	}
	tr.closer = closer
	tr.maxRest, tr.gentle = opts.maxRest(), opts.gentleFor()
	tr.log = opts.Trace
	watch.ended(tr.client.Conn, nil)
	return tr, nil
}

// dialTCP opens the connection within the connect timeout.
func dialTCP(address string, opts OpenOptions) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opts.connectTimeout())
	defer cancel()
	dial := opts.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", address)
	if err == nil && conn == nil {
		return nil, errors.New("the dial function returned no connection")
	}
	return conn, err
}

// connectSSH performs the handshake on an established connection. It is
// separate from openSSH so that tests can drive it over a socket pair.
func connectSSH(conn net.Conn, t sshTarget, cfg *ssh.ClientConfig) (*sshTransport, error) {
	if cfg.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	}
	line := &watched{Conn: conn, ended: make(chan struct{})}
	first := &greeted{Conn: line}
	cc, chans, reqs, err := ssh.NewClientConn(first, t.hostPort(), cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh %s: %w", t.id(), err)
	}
	_ = conn.SetDeadline(time.Time{})
	tr := &sshTransport{id: t.id(), user: t.user, client: ssh.NewClient(cc, chans, reqs), line: line, hello: &first.hello, limit: timeLimit{patient: true}}
	tr.remoteFS = remoteFS{run: tr.run}
	go func() { // SSH can end before TCP does: a message that says so, or a damaged one
		_ = tr.client.Wait()
		line.end()
	}()
	return tr, nil
}

func (s *sshTransport) Kind() string { return model.TransportSSH }
func (s *sshTransport) ID() string   { return s.id }

// loginAs is the account of the login.
func (s *sshTransport) loginAs() string { return s.user }
func (s *sshTransport) Live() bool      { return true }

func (s *sshTransport) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.client.Close()
		if s.closer != nil {
			s.closer.Close()
		}
	})
	return s.closeErr
}

func (s *sshTransport) Run(ctx context.Context, argv []string, timeout time.Duration) (*CommandResult, error) {
	return s.run(ctx, argv, timeout, 0)
}

func (s *sshTransport) runCapped(ctx context.Context, argv []string, maxOut int64) (*CommandResult, error) {
	return s.run(ctx, argv, DefaultCommandTimeout, maxOut)
}

// run is the one way in which a command goes to the machine. What keeps the
// machine from harm and the scan from a wrong picture belongs here.
func (s *sshTransport) run(ctx context.Context, argv []string, timeout time.Duration, maxOut int64) (*CommandResult, error) {
	return through(ctx, s, argv, maxOut, func() (*CommandResult, error) { return s.limit.run(ctx, argv, timeout, maxOut, s.send) })
}

func (s *sshTransport) send(ctx context.Context, prefix, argv []string, timeout time.Duration, maxOut int64) (*CommandResult, error) {
	line, err := shellCommand(argv, prefix...)
	if err != nil {
		return nil, err
	}
	if err := s.rest(ctx); err != nil {
		return nil, err
	}
	if err := s.Lost(); err != nil {
		return nil, fmt.Errorf("ssh %s: %s: %w", s.id, argv[0], err)
	}
	begin := time.Now()
	res, err := s.ask(ctx, argv, line, timeout, maxOut)
	s.worked(time.Since(begin))
	err = s.settle(ctx, err)
	ran(s.log, begin, argv, res, err)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ask sends one exec request. The command line was built by shellCommand
// from a validated argv, every word single-quoted. Output is capped and the
// command is killed when the cap or the timeout is reached.
//
// Whoever allows more output than DefaultMaxOutputBytes asks for something long: a
// list of packages, a program file, many files at once. Over a slow line that
// takes longer than any time limit for a question. Its timeout counts from the
// last byte that came, and longestAnswer ends it in any case.
func (s *sshTransport) ask(ctx context.Context, argv []string, line string, timeout time.Duration, maxOut int64) (*CommandResult, error) {
	long := isLong(maxOut)
	runCtx, end := context.WithCancelCause(ctx)
	defer end(nil)
	late := func(after time.Duration, what string) *time.Timer {
		return time.AfterFunc(after, func() { end(fmt.Errorf("%s %s: %w", what, after, context.DeadlineExceeded)) })
	}
	moved := func() {}
	if long {
		silence := late(timeout, "not a byte for")
		defer silence.Stop()
		defer late(longestAnswer, "not at its end after").Stop()
		moved = func() { silence.Reset(timeout) }
	} else {
		defer late(timeout, "no result after").Stop()
	}

	sess, err := s.newSession(runCtx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("ssh %s: new session: %w", s.id, ofLine(err))
	}
	defer sess.Close()
	limit := outputCap(maxOut)
	tooLarge := func() { end(ErrTooLarge) }
	stdout := &capBuffer{limit: limit, onOver: tooLarge}
	stderr := &capBuffer{limit: limit, onOver: tooLarge}
	sess.Stdout = moving{stdout, moved}
	sess.Stderr = moving{stderr, moved}
	if err := s.start(runCtx, sess, line); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("ssh %s: %s: %w", s.id, argv[0], ofLine(err))
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-runCtx.Done():
		go func() {
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		if !stdout.Over() && !stderr.Over() {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("ssh %s: %s: %w", s.id, argv[0], context.Cause(runCtx))
		}
	}
	if stdout.Over() || stderr.Over() {
		return nil, fmt.Errorf("ssh %s: %s: output larger than %d bytes: %w", s.id, argv[0], limit, ErrTooLarge)
	}
	res := &CommandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	var exitErr *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case waitErr == nil:
	case errors.As(waitErr, &exitErr):
		if exitErr.Signal() != "" {
			return nil, fmt.Errorf("ssh %s: %s: signal %s: %w", s.id, argv[0], printable(exitErr.Signal(), 16), errKilled)
		}
		res.ExitCode = exitErr.ExitStatus()
	case errors.As(waitErr, &missing):
		return nil, fmt.Errorf("ssh %s: %s: the command ended without a status: %w", s.id, argv[0], ofLine(waitErr))
	default:
		return nil, fmt.Errorf("ssh %s: %s: %w", s.id, argv[0], ofLine(waitErr))
	}
	if err := exitToError(argv, res.ExitCode); err != nil {
		return nil, fmt.Errorf("ssh %s: %w", s.id, err)
	}
	return res, nil
}

// start sends the exec request and waits for the server's answer. A server
// that accepts the session and never answers would hold the call for ever,
// because a pending request is only released when the connection ends. So
// the whole connection is closed when ctx ends first. A server that takes
// this long to say yes or no is not going to serve the next command.
func (s *sshTransport) start(ctx context.Context, sess *ssh.Session, line string) error {
	done := make(chan error, 1)
	go func() { done <- sess.Start(line) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			s.silent()
		}
		s.Close()
		return fmt.Errorf("the server did not answer the exec request: %w", context.Cause(ctx))
	}
}

// newSession opens a session channel and gives up when ctx ends, so a
// server that stops answering cannot hold a collection for ever.
func (s *sshTransport) newSession(ctx context.Context) (*ssh.Session, error) {
	type result struct {
		sess *ssh.Session
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		sess, err := s.client.NewSession()
		ch <- result{sess, err}
	}()
	select {
	case r := <-ch:
		return r.sess, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.sess != nil {
				r.sess.Close()
			}
		}()
		return nil, context.Cause(ctx)
	}
}

// moving tells of every piece of an answer that arrives.
type moving struct {
	io.Writer
	moved func()
}

func (m moving) Write(p []byte) (int, error) {
	m.moved()
	return m.Writer.Write(p)
}

// compile-time check that the file methods come from remoteFS.
var _ Transport = (*sshTransport)(nil)
