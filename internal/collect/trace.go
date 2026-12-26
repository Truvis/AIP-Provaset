package collect

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

// The log of a collection (model.TraceEvent). The hooks stand in the one function
// of each transport through which everything goes, and not in a wrapper around
// Transport: a wrapper would hide bulkReader and cappedRunner, and a scan would
// then read each file with commands of its own.
//
// With no tracer each hook is one comparison with nil.

// logs is implemented by every transport of this package.
type logs interface{ tracer() *model.Tracer }

func tracerOf(t Transport) *model.Tracer {
	if l, ok := t.(logs); ok {
		return l.tracer()
	}
	return nil
}

// shownArgs is how many arguments of a batch the usual level has.
const shownArgs = 12

// ran writes down a command. The output is not in it, only how much there was.
func ran(log *model.Tracer, begin time.Time, argv []string, res *CommandResult, err error) {
	if !log.On(model.TraceNormal) {
		return
	}
	e := model.TraceEvent{Stage: model.StageRead, Event: model.TraceCommand, Result: model.TraceRead, Argv: argv}
	if len(argv) > shownArgs && !log.On(model.TraceEverything) {
		e.Argv, e.More = argv[:shownArgs], len(argv)-shownArgs
	}
	switch {
	case err != nil:
		e.Result, e.Why = resultOf(err), whyWord(err)
	case res != nil:
		e.Exit, e.Out, e.Err = res.ExitCode, int64(len(res.Stdout)), int64(len(res.Stderr))
		if res.ExitCode != 0 {
			e.Result, e.Why = model.TraceFailed, saidWhy(res.Stderr)
			if e.Why == model.WhyNotThere {
				e.Result = model.TraceAbsent
			}
		}
	}
	log.Add(model.TraceNormal, begin, e)
}

// looked writes down a look at the file system of a transport that has no
// commands. What only asks whether something is there belongs to the highest
// level.
func looked(log *model.Tracer, kind string, begin time.Time, p string, bytes, count int, err error) {
	level := model.TraceEverything
	if kind == model.TraceFile || kind == model.TraceDir {
		level = model.TraceNormal
	}
	if !log.On(level) {
		return
	}
	e := model.TraceEvent{Stage: model.StageRead, Event: kind, Result: model.TraceRead, Path: p, Out: int64(bytes), Count: count}
	if err != nil {
		e.Result, e.Why = resultOf(err), whyWord(err)
	}
	log.Add(level, begin, e)
}

// saidWhy finds a known cause in what a program wrote to its standard error.
// Nothing else of it is kept, at no level: it can quote a line of a file.
func saidWhy(stderr []byte) string {
	text := strings.ToLower(string(stderr[:min(len(stderr), 4096)]))
	for _, x := range []struct{ word, why string }{
		{"permission denied", model.WhyPermission}, {"operation not permitted", model.WhyPermission}, {"must be root", model.WhyPermission}, {"access denied", model.WhyPermission},
		{"no such file or directory", model.WhyNotThere}, {"not a directory", model.WhyNotThere}, {"no such container", model.WhyNotThere},
		{"command not found", model.WhyNotInstalled}, {"too many levels of symbolic links", model.WhyLinkLoop},
		{"has not been booted with systemd", model.WhyNotRunning}, {"failed to connect to bus", model.WhyNotRunning}, {"is not running", model.WhyNotRunning},
		{"syntax error", model.WhySyntax}, {"unknown directive", model.WhySyntax}, {"bad configuration option", model.WhySyntax}, {"unknown option", model.WhySyntax}, {"invalid option", model.WhySyntax},
		{"unrecognized option", model.WhySyntax},
	} {
		if strings.Contains(text, x.word) {
			return x.why
		}
	}
	return model.WhyExit
}

// resultOf is the result of something that did not work.
func resultOf(err error) string {
	switch {
	case isNotExist(err), errors.Is(err, ErrCommandNotFound):
		return model.TraceAbsent // a scanner has to look in many places
	case errors.Is(err, context.DeadlineExceeded):
		return model.TraceTimeout
	case errors.Is(err, context.Canceled):
		return model.TraceCancelled
	}
	return model.TraceFailed
}

// whyWord is cause as a word of the closed list.
func whyWord(err error) string {
	switch {
	case errors.Is(err, ErrConnectionLost):
		return model.WhyLost
	case errors.Is(err, ErrOffline):
		return model.WhyOffline
	case errors.Is(err, ErrCommandNotFound):
		return model.WhyNotInstalled
	case errors.Is(err, ErrTooLarge):
		return model.WhyTooLarge
	case errors.Is(err, errDenied):
		return model.WhyDenied
	case errors.Is(err, errLinkLeaves):
		return model.WhyLinkLeaves
	case errors.Is(err, errSymlinkLoop):
		return model.WhyLinkLoop
	case errors.Is(err, errNotRegular):
		return model.WhyNoFile
	case errors.Is(err, fs.ErrPermission):
		return model.WhyPermission
	case errors.Is(err, context.DeadlineExceeded):
		return model.WhyTimeout
	case errors.Is(err, context.Canceled):
		return model.WhyCancelled
	case isNotExist(err):
		return model.WhyNotThere
	case errors.Is(err, errInvalidArgv):
		return model.WhySyntax
	}
	return model.CauseOf(err.Error())
}

// whyDial says why no connection was made. An error can know it itself: that of a
// dial function which refuses an address by a rule.
func whyDial(err error) string {
	var own interface{ TraceWhy() string }
	var name *net.DNSError
	var late interface{ Timeout() bool }
	switch {
	case errors.As(err, &own) && own.TraceWhy() != "":
		return own.TraceWhy()
	case errors.As(err, &name):
		return model.WhyNoName
	case errors.Is(err, syscall.ECONNREFUSED):
		return model.WhyRefused
	case errors.Is(err, context.Canceled):
		return model.WhyCancelled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &late) && late.Timeout():
		return model.WhyNoAnswer
	}
	return model.WhyNoAnswer
}

// TraceDial writes down that a connection was made, or why there is none. It is
// exported for a caller that dials for a web address, which no transport of this
// package does.
func TraceDial(log *model.Tracer, level model.TraceLevel, begin time.Time, address string, conn net.Conn, err error) {
	if !log.On(level) {
		return
	}
	e := model.TraceEvent{Stage: model.StageConnect, Event: model.TraceDial, Result: model.TraceOK, Addr: address}
	if err != nil {
		if e.Result, e.Why = model.TraceFailed, whyDial(err); e.Why == model.WhyNoAnswer {
			e.Result = model.TraceTimeout
		}
	} else if a := conn.RemoteAddr(); a != nil {
		e.Addr = a.String() // the one that the name led to
	}
	log.Add(level, begin, e)
}

// ---------- SSH ----------

// login follows one handshake, whose parts the library does not tell apart: the
// check of the host key ends the first one.
type login struct {
	log   *model.Tracer
	key   string // the name of the stored key
	begin time.Time
	// from is when the host key had been checked, and refused whether it was no.
	from    time.Time
	refused bool
}

// watchLogin writes down what happens in a handshake with cfg.
func watchLogin(log *model.Tracer, key string, cfg *ssh.ClientConfig) *login {
	if log == nil {
		return nil
	}
	l := &login{log: log, key: key, begin: time.Now()}
	check := cfg.HostKeyCallback
	cfg.HostKeyCallback = func(host string, addr net.Addr, key ssh.PublicKey) error {
		begin := l.begin
		err := check(host, addr, key)
		l.from = time.Now()
		e := model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHostKey, Result: model.TraceOK, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), State: "trusted"}
		if err != nil {
			l.refused = true
			e.Result, e.State, e.Why = model.TraceRefused, "refused", model.WhyKeyWaits
			var own interface{ TraceWhy() string }
			switch {
			case errors.As(err, &own) && own.TraceWhy() != "":
				e.Why = own.TraceWhy()
			case errors.Is(err, ErrHostKeyMismatch), errors.Is(err, ErrHostKeyRevoked):
				e.Why = model.WhyKeyChanged
			}
			if e.Why == model.WhyKeyChanged {
				e.State = "changed"
			}
		}
		l.log.Add(model.TraceSteps, begin, e)
		return err
	}
	return l
}

// ended writes down how the handshake came out.
func (l *login) ended(conn ssh.Conn, err error) {
	if l == nil || l.refused {
		return // the line about the host key says it
	}
	late := err != nil && (errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "i/o timeout"))
	if l.from.IsZero() && err != nil { // there never was a host key
		e := model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHostKey, Result: model.TraceFailed, Why: model.WhyNoSSH}
		if late {
			e.Result, e.Why = model.TraceTimeout, model.WhyTimeout
		}
		l.log.Add(model.TraceSteps, l.begin, e)
		return
	}
	e := model.TraceEvent{Stage: model.StageLogin, Event: model.TraceLogin, Result: model.TraceOK, Key: l.key}
	switch {
	case err == nil:
		e.Server = model.TraceText(string(conn.ServerVersion()), 80)
	case late:
		e.Result, e.Why = model.TraceTimeout, model.WhyTimeout
	case strings.Contains(err.Error(), "unable to authenticate"):
		e.Result, e.Why = model.TraceRefused, model.WhyKeyRefused
	default:
		e.Result, e.Why = model.TraceFailed, model.WhyLost
	}
	l.log.Add(model.TraceSteps, l.from, e)
	if a, ok := conn.(ssh.AlgorithmsConnMetadata); ok && err == nil && l.log.On(model.TraceEverything) {
		n := a.Algorithms()
		l.log.Add(model.TraceEverything, l.begin, model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHandshake, Result: model.TraceOK, KeyType: n.HostKey,
			Reads: []string{"kex " + n.KeyExchange, "out " + n.Write.Cipher, "in " + n.Read.Cipher}})
	}
}

// ---------- facts ----------

// FactName is the name of a request in a log and on the page of the access: the
// fact, with a dot and what it is about when that is a file or a program.
func FactName(r model.FactRequest) string {
	if p := r.Param(); p != "" {
		return r.Fact + "." + p
	}
	return r.Fact
}

// begun remembers the state before a request.
type begun struct {
	at      time.Time
	unknown int
	end     func() (int, time.Duration)
}

// beginFact is called before a request is served.
func (c *collector) beginFact(name string) begun {
	if c.log == nil {
		return begun{}
	}
	return begun{time.Now(), len(c.facts.Unknown), c.log.Begin(name)}
}

// endFact writes down what became of the request.
func (c *collector) endFact(b begun, name string, r model.FactRequest) {
	if c.log == nil {
		return
	}
	commands, rest := b.end()
	e := model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: name, Result: model.TraceRead, Commands: commands, Rest: rest.Milliseconds()}
	var there bool
	e.Count, there = countFact(c.facts, r)
	if !there {
		e.Result, e.Why = model.TraceAbsent, model.WhyNotThere
	}
	if fresh := c.facts.Unknown[min(b.unknown, len(c.facts.Unknown)):]; len(fresh) > 0 {
		e.Result, e.Why = model.TraceUnknown, model.CauseOf(fresh[0].Reason)
		e.Msg = fresh[0].Reason
		for _, u := range fresh[:min(len(fresh), 10)] {
			e.Missing = append(e.Missing, u.Path)
		}
	}
	c.log.Add(model.TraceSteps, b.at, e)
}

// hideVars keeps the values of variables with a telling name out of the log. The
// values of no variable are written down anywhere, but a path can be made of them.
func (c *collector) hideVars(env map[string]string) {
	if c.log == nil {
		return
	}
	for name, value := range env {
		if namesSecret(name) {
			c.log.Hide(value)
		}
	}
}

// fromMemory writes down that a file was not read a second time.
func (c *collector) fromMemory(p string, size int) {
	if c.log.On(model.TraceEverything) {
		c.log.Add(model.TraceEverything, time.Now(), model.TraceEvent{Stage: model.StageRead, Event: model.TraceFile, Result: model.TraceRead, Path: p, Out: int64(size), State: "memory"})
	}
}

// countFact counts what a fact has. there is false when the target does not have
// the thing at all, which is an answer too.
func countFact(f *model.Facts, r model.FactRequest) (n int, there bool) {
	some := func(n int) (int, bool) { return n, n > 0 }
	switch r.Fact {
	case model.FactOS:
		return 1, f.OS != nil
	case model.FactPkg:
		return some(len(f.Pkg))
	case model.FactUnit:
		u, ok := f.Unit[r.Name]
		return 1, ok && (u.Enabled == nil || *u.Enabled || u.Active == nil || *u.Active)
	case model.FactListeners:
		return len(f.Listeners), true
	case model.FactSSHD:
		return some(len(f.SSHD))
	case model.FactNginx:
		if f.Nginx == nil {
			return 0, false
		}
		return len(f.Nginx.Directives), true
	case model.FactKV:
		for key := range f.KV[r.Path] {
			if !strings.Contains(key, ".") {
				n++ // a key in a section is there twice
			}
		}
		return some(n)
	case model.FactFile:
		return 1, f.File[r.Path].Exists
	case model.FactSysctl:
		_, ok := f.Sysctl[r.Key]
		return 1, ok
	case model.FactProc:
		return 1, f.Proc[r.Name].Running
	case model.FactProduct:
		_, ok := f.Product[r.Name]
		return 1, ok
	case model.FactKernel:
		return 1, f.Kernel != nil
	case model.FactKmod:
		_, ok := f.Kmod[moduleName(r.Name)]
		return 1, ok
	case model.FactHTTPD:
		return 1, f.HTTPD != nil
	case model.FactPHP:
		return 1, f.PHP != nil
	case model.FactInstances:
		return some(len(f.Instances[r.Name]))
	case model.FactIni:
		return some(len(f.Ini[r.Path]))
	case model.FactDirectives:
		return some(len(f.Directives[r.Path]))
	case model.FactXMLConf:
		return some(len(f.XMLConf[r.Path]))
	case model.FactJSONConf:
		return some(len(f.JSONConf[r.Path]))
	case model.FactYAMLConf:
		return some(len(f.YAMLConf[r.Path]))
	}
	return 0, true
}

// output is what a program wrote, for a reason: between double quotes, so that
// model.WithoutQuotes can take it out where nobody should read it.
func output(b []byte) string {
	return `"` + strings.ReplaceAll(firstLine(b), `"`, "'") + `"`
}
