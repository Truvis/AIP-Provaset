package engine

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/brand"
	"provaset/internal/collect"
	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/probe"
	"provaset/internal/scan"
)

// connection is one attempt to reach a machine. The scanner reports a failure
// as text. What the hooks saw tells its cause, so that no text has to be
// guessed at.
type connection struct {
	kind    core.AccessKind
	windows bool // a Windows machine over SSH

	mu        sync.Mutex
	dialed    bool  // a TCP connection was made
	dialErr   error // the last attempt that failed
	keyErr    error // HostKeys.Verify refused
	verified  bool  // the host key is the approved one
	signErr   error // the stored key could not be used
	keyName   string
	log       *model.Tracer // for the connections to a web address
	dials     int
	entered   bool // logged in
	collected bool // the facts were read
}

func (c *connection) set(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f()
}

// errorKind says why a scan of the machine ended with this error.
func (c *connection) errorKind(text string) core.ErrorKind {
	c.mu.Lock()
	defer c.mu.Unlock()
	late := strings.HasPrefix(text, "not finished within")
	switch {
	case errors.Is(c.keyErr, core.ErrHostKeyChanged), errors.Is(c.keyErr, core.ErrHostKeyNotApproved):
		return core.ErrorHostKey
	case c.keyErr != nil, c.signErr != nil:
		return core.ErrorOther // a problem of the console and not of the machine
	case !c.dialed && c.dialErr != nil:
		return core.ErrorUnreachable
	case c.kind == core.AccessWeb:
		if late {
			return core.ErrorTimeout
		}
		if !c.dialed || c.dialErr != nil {
			return core.ErrorUnreachable
		}
		return core.ErrorOther
	case c.kind != core.AccessSSH:
		break
	case !c.dialed:
		return core.ErrorOther
	case strings.Contains(text, collect.ErrNotUnix.Error()), strings.Contains(text, collect.ErrNotWindows.Error()):
		// The first line of the server is that of a switch or of Windows. It was
		// told nothing, and there is a connection.
		return core.ErrorPlatform
	case !c.verified:
		// Something answers and is no SSH server, or it hangs up.
		return core.ErrorUnreachable
	case !c.entered:
		return core.ErrorLogin
	}
	switch {
	case late, strings.Contains(text, collect.ErrNoLongerAnswers.Error()):
		return core.ErrorTimeout
	case c.windows:
		// The login worked, and no document came that counts. The text says why.
		return core.ErrorNoFacts
	case strings.Contains(text, collect.ErrConnectionLost.Error()):
		return core.ErrorUnreachable
	case strings.Contains(text, "nothing on the target could be identified"):
		// No /etc/os-release and no command to read it with: whatever this is,
		// it is no Linux distribution that Provaset knows.
		if strings.Contains(text, "does not exist") || strings.Contains(text, "not installed on the target") {
			return core.ErrorPlatform
		}
		return core.ErrorNoFacts
	}
	return core.ErrorOther
}

// words replaces the text of the scanner when the console itself ended the
// connection, and when a person needs other words than a log. What else the
// machine or the network said stays as it is.
func (c *connection) words(text string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var e *core.Error
	switch {
	case errors.As(c.keyErr, &e), !c.dialed && errors.As(c.dialErr, &e):
		return e.Message
	case c.signErr != nil:
		return "The stored SSH key could not be used: " + c.signErr.Error()
	case strings.HasSuffix(text, ": "+collect.ErrNotUnix.Error()), strings.HasSuffix(text, ": "+collect.ErrNotWindows.Error()):
		// The words about the handshake in front of it help nobody.
		if i := strings.Index(text, "the server says "); i >= 0 {
			text = strings.TrimSuffix(strings.TrimSuffix(text, ": "+collect.ErrNotUnix.Error()), ": "+collect.ErrNotWindows.Error())
			text = strings.Replace(text, "Windows has a way of its own, ssh+windows://", "Remove this machine and add it as a Windows machine", 1)
			return "The" + text[i+len("the"):] + "."
		}
	case c.windows && c.entered:
		// "ssh 192.0.2.7: the machine has no facts to give: its task ..."
		if _, what, ok := strings.Cut(text, ": "); ok && strings.HasPrefix(text, "ssh ") {
			return strings.ToUpper(what[:1]) + what[1:] + "."
		}
	}
	if strings.HasPrefix(text, "not finished within") {
		return text
	}
	// core.TroubleOf takes the word "refused" for a closed port, so it must not
	// be in here.
	const counts = " Nothing of this scan counts, and all findings stay as they were."
	switch {
	case strings.Contains(text, collect.ErrNoLongerAnswers.Error()):
		return "The connection was lost while the machine was being read: it no longer answered." + counts
	case strings.Contains(text, collect.ErrConnectionLost.Error()):
		return "The connection was lost while the machine was being read." + counts
	}
	return text
}

// dial is the dial function of a connection. Every connection to a machine
// goes through the Dialer, which checks the address that it dials.
//
// The connection ends with work, the context of whoever wanted it. The scanner
// connects and logs in without a context, so a machine that answers late would
// still get a login seconds after somebody had cancelled its scan.
func (e *Engine) dial(work context.Context, c *connection) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(work, cancel)()
		begin := time.Now()
		conn, err := e.opts.Dialer.DialContext(ctx, network, address)
		level := model.TraceNormal
		c.set(func() {
			if c.dialErr = err; err == nil {
				c.dialed = true
			}
			if c.dials++; c.dials == 1 {
				level = model.TraceSteps // the others are to the same place
			}
		})
		if c.kind == core.AccessWeb { // over SSH the transport writes it down
			collect.TraceDial(c.log, level, begin, address, conn, err)
		}
		if err != nil {
			return nil, err
		}
		return &boundConn{Conn: conn, free: context.AfterFunc(work, func() { conn.Close() })}, nil
	}
}

// boundConn is a connection that a context closes, until somebody else does.
type boundConn struct {
	net.Conn
	free func() bool
}

func (c *boundConn) Close() error {
	c.free()
	return c.Conn.Close()
}

var self = core.System("engine")

// rest is the pause between two commands. Zero is that of the scanner: a machine
// works for a scan during at most 30 % of its time. The tests of this package
// switch it off, because most of them ask the machine that they run on.
var rest time.Duration

// connect prepares the way to a machine: its key, the check of its host key
// and the rules for addresses. Nothing is sent before the scanner opens the
// transport. An error means that there is no way, and it is the machine or the
// console that somebody has to look at.
func (e *Engine) connect(ctx context.Context, m core.Machine) (*connection, scan.Options, error) {
	return e.connectWith(ctx, m, core.CareNormal)
}

// connectWith is connect with the care of a scan.
func (e *Engine) connectWith(ctx context.Context, m core.Machine, care core.CareProfile) (*connection, scan.Options, error) {
	c := &connection{kind: m.Kind, windows: m.Windows()}
	opts := scan.Options{Concurrency: 1, NoThreatReports: e.opts.Content.noThreatReports.Load(), TargetTimeout: e.opts.MachineTimeout, Now: e.now, Warn: &logWriter{log: e.log, machine: m.Name},
		OnStep: func(_ string, s scan.Step) {
			c.set(func() { c.entered, c.collected = true, s >= scan.StepCheck })
		}}
	if err := e.allowed(m); err != nil {
		return c, opts, err
	}
	switch m.Kind {
	case core.AccessWeb:
		// The settings of the client that the scanner makes on its own. A
		// transport with a dial function of its own speaks HTTP/1.1 only.
		opts.HTTPClient = &http.Client{Transport: &http.Transport{DialContext: e.dial(ctx, c), Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxConnsPerHost: 1,
			TLSHandshakeTimeout: e.opts.connect, ResponseHeaderTimeout: e.opts.connect, MaxResponseHeaderBytes: probe.MaxHeaderBytes}}
	case core.AccessSSH:
		signer, err := e.signer(ctx, c, m)
		if err != nil {
			return c, opts, err
		}
		types, err := e.hostKeyTypes(ctx, m)
		if err != nil {
			return c, opts, err
		}
		opts.Open = collect.OpenOptions{SSHSigner: signer, SSHKeyName: c.keyName, SSHHostKeyTypes: types, ConnectTimeout: e.opts.connect, Dial: e.dial(ctx, c),
			SSHHostKey: func(ctx context.Context, _, keyType string, key []byte) error {
				err := e.opts.HostKeys.Verify(ctx, self, m.ID, keyType, key)
				c.set(func() { c.keyErr, c.verified = err, err == nil })
				return err
			}}
		e.restWith(&opts.Open, care)
	}
	return c, opts, nil
}

// restWith sets the pauses between two questions. Gentle ones get a third of the time that a
// machine has, so that they are never the reason why its scan does not end.
func (e *Engine) restWith(o *collect.OpenOptions, care core.CareProfile) {
	o.Rest, o.Gentle, o.GentleFor = rest, care == core.CareCareful, e.opts.MachineTimeout/3
	if care == core.CareThorough {
		o.Rest = -1
	}
}

// allowed holds the kinds of targets against section 5 of the contract once
// more: a target that reached the database in another way is not opened.
func (e *Engine) allowed(m core.Machine) error {
	kind, path := "", ""
	switch u, err := url.Parse(m.Target); {
	case err != nil:
	case u.Scheme == "ssh", u.Scheme == "ssh+windows":
		kind = string(core.AccessSSH)
	case u.Scheme == "http", u.Scheme == "https":
		kind = string(core.AccessWeb)
	default:
		if p, ok := strings.CutPrefix(m.Target, "rootfs:"); ok {
			kind, path = string(core.AccessRootfs), p
		}
	}
	switch {
	case kind == "" || kind != string(m.Kind):
		return &core.Error{Code: core.CodeForbidden, Message: "This console does not open targets of this kind."}
	case kind == string(core.AccessRootfs) && !slices.Contains(e.opts.Mounts, path):
		return &core.Error{Code: core.CodeForbidden, Message: "This mount is not in the configuration of the console, or no longer."}
	}
	return nil
}

// signer signs the login with the stored key of the machine. The private key is
// decrypted for the moment of the signature and wiped after it. The server
// asks for one only after its host key was approved, so the key of a machine
// that shows a wrong one stays closed.
func (e *Engine) signer(ctx context.Context, c *connection, m core.Machine) (crypto.Signer, error) {
	if m.CredentialID == "" {
		return nil, errNoKey
	}
	cred, err := e.opts.Credentials.Get(ctx, self, m.CredentialID)
	if err != nil {
		return nil, err
	}
	c.keyName = cred.Name
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cred.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("the public half of the key %s cannot be read: %w", cred.Name, err)
	}
	holder, ok := public.(ssh.CryptoPublicKey)
	if !ok {
		return nil, fmt.Errorf("the key %s has the type %s, which cannot log in", cred.Name, public.Type())
	}
	return &storedKey{public: holder.CryptoPublicKey(), use: func(f func(crypto.Signer) error) error {
		err := e.opts.Credentials.Use(ctx, self, m.CredentialID, func(private, passphrase []byte) error { return withKey(private, passphrase, f) })
		if err != nil {
			c.set(func() { c.signErr = err })
		}
		return err
	}}, nil
}

// record puts the log of a run into everything that writes one.
func (j *job) record(c *connection, opts *scan.Options) {
	if j.log == nil {
		return
	}
	log := j.log.Tracer()
	c.log = log
	opts.Trace = func(string) *model.Tracer { return log }
	if w, ok := opts.Warn.(*logWriter); ok {
		w.run = j.log
	}
}

// levelOf is the level of the log for one machine: the usual one of the console, what
// somebody has chosen for the scan, or everything while a person looks at the
// machine.
func levelOf(ctx context.Context, rd core.Reader, s core.Scan, m core.Machine, now time.Time) core.LogLevel {
	level := core.LogNormal
	if x, err := rd.Setting(ctx, core.SettingLogLevel); err == nil && string(x.Value) == `"`+string(core.LogSteps)+`"` {
		level = core.LogSteps
	}
	if s.LogLevel != "" {
		level = s.LogLevel
	}
	watches, err := rd.LogWatches(ctx, now)
	if err == nil && slices.ContainsFunc(watches, func(w core.LogWatch) bool { return w.Machine.ID == m.ID }) {
		level = core.LogEverything
	}
	return level
}

// Log implements core.Engine: the log of a machine that is being scanned now.
func (e *Engine) Log(_ context.Context, scanID string, position, after int) (*core.LiveLog, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r := e.runs[scanID]; r != nil {
		if j := r.running[position]; j != nil {
			return j.log.Live(after), nil
		}
	}
	return nil, nil
}

var errNoKey = &core.Error{Code: core.CodeConflict, Message: "No SSH key was chosen for this machine."}

// withKey parses a private key for the time of f.
func withKey(private, passphrase []byte, f func(crypto.Signer) error) error {
	var raw any
	var err error
	if len(passphrase) > 0 {
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(private, passphrase)
	} else {
		raw, err = ssh.ParseRawPrivateKey(private)
	}
	if err != nil {
		// The text of the library has no part of the key in it. It is left out
		// all the same: it helps nobody.
		return errors.New("the stored key cannot be read")
	}
	if k, ok := raw.(*ed25519.PrivateKey); ok {
		defer clear(*k)
	}
	signer, ok := raw.(crypto.Signer)
	if !ok {
		return errors.New("the stored key cannot sign")
	}
	return f(signer)
}

// storedKey is a crypto.Signer whose private half is not in memory.
type storedKey struct {
	public crypto.PublicKey
	use    func(func(crypto.Signer) error) error
}

func (k *storedKey) Public() crypto.PublicKey { return k.public }

func (k *storedKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	err = k.use(func(s crypto.Signer) (err error) {
		signature, err = s.Sign(rand, digest, opts)
		return err
	})
	return signature, err
}

// keyTypes are the types of host key that are asked for, in this order.
var keyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}

// hostKeyTypes puts the types of the approved keys first, so that a server with
// several keys shows the one on record. The others follow: a server that no
// longer has the approved type must show what it has, or nobody would see that
// its key has changed.
func (e *Engine) hostKeyTypes(ctx context.Context, m core.Machine) ([]string, error) {
	var keys []core.HostKey
	if err := e.opts.Store.View(ctx, func(r core.Reader) (err error) { keys, err = r.HostKeysOf(ctx, m.ID); return err }); err != nil {
		return nil, err
	}
	var out []string
	add := func(t string) {
		if slices.Contains(keyTypes, t) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	for _, k := range keys {
		if k.State == core.HostKeyTrusted {
			add(k.Type)
		}
	}
	for _, t := range keyTypes {
		add(t)
	}
	return out, nil
}

// errKeySeen ends the handshake of FetchHostKey.
var errKeySeen = errors.New("the host key was read")

// FetchHostKey implements core.Engine. The connection ends before the login:
// the machine learns no account name and sees no key.
func (e *Engine) FetchHostKey(ctx context.Context, m core.Machine) (core.HostKey, error) {
	if err := e.allowed(m); err != nil {
		return core.HostKey{}, err
	}
	u, err := url.Parse(m.Target)
	if err != nil || m.Kind != core.AccessSSH {
		return core.HostKey{}, core.Conflictf("%s is not reached over SSH, so it has no host key.", m.Name)
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	types, err := e.hostKeyTypes(ctx, m)
	if err != nil {
		return core.HostKey{}, err
	}
	release, err := place(ctx, e.fetches)
	if err != nil {
		return core.HostKey{}, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, e.opts.connect)
	defer cancel()
	conn, err := e.opts.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		if e := (*core.Error)(nil); errors.As(err, &e) {
			return core.HostKey{}, err
		}
		return core.HostKey{}, &core.Error{Code: core.CodeUnavailable, Message: m.Name + " does not answer: " + core.Visible(err.Error(), 300), Err: err}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	var seen ssh.PublicKey
	config := &ssh.ClientConfig{User: "provaset", ClientVersion: "SSH-2.0-" + brand.Command, Timeout: e.opts.connect,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error { seen = key; return errKeySeen }}
	for _, t := range types {
		if t == ssh.KeyAlgoRSA { // one key, three ways to sign with it
			config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		}
		config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, t)
	}
	c, _, _, err := ssh.NewClientConn(conn, u.Host, config)
	if err == nil {
		c.Close()
		return core.HostKey{}, errors.New("a connection was opened without a check of the host key")
	}
	if seen == nil {
		return core.HostKey{}, &core.Error{Code: core.CodeUnavailable, Message: m.Name + " answers, and not like an SSH server: " + core.Visible(err.Error(), 300), Err: err}
	}
	now := e.now()
	return core.HostKey{Machine: m.Ref(), Type: seen.Type(), Key: seen.Marshal(), Fingerprint: ssh.FingerprintSHA256(seen), FirstSeenAt: now, LastSeenAt: now}, nil
}

// CollectFacts implements core.Engine.
func (e *Engine) CollectFacts(ctx context.Context, m core.Machine, det *model.Detection) (*model.Facts, error) {
	if m.Kind == core.AccessWeb {
		return nil, core.Conflictf("%s is a web address. No facts can be read from it.", m.Name)
	}
	release, err := place(ctx, e.people)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, e.interactiveTimeout())
	defer cancel()
	c, opts, err := e.connect(ctx, m)
	if err != nil {
		return nil, err
	}
	facts, err := e.opts.facts(ctx, m.Target, []*model.Detection{det}, opts)
	if err != nil {
		kind := c.errorKind(err.Error())
		return nil, &core.Error{Code: core.CodeUnavailable, Message: m.Name + " could not be read. " + core.ErrorKindLabel(kind) + ": " + core.Visible(err.Error(), 300), Err: err}
	}
	return facts, nil
}

// place waits for a free place. These are not the places of the scans, so
// nobody who sits in front of a page waits behind a scan of all machines.
func place(ctx context.Context, places chan struct{}) (release func(), err error) {
	select {
	case places <- struct{}{}:
		return func() { <-places }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// interactiveTimeout is how long a person waits at most. The web server gives
// up on an answer after two minutes.
func (e *Engine) interactiveTimeout() time.Duration {
	return min(e.opts.MachineTimeout, 90*time.Second)
}
