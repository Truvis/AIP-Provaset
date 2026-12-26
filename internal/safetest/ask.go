package safetest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"provaset/internal/model"
)

// Target is one service on one device: outside:HOST:PORT/SERVICE. The service is
// always named, because a question for one service is not harmless on another.
type Target struct {
	Host    string
	Port    int
	Service string
}

// Prefix begins a target of this package.
const Prefix = "outside:"

// ErrTarget: the target has another form or a port that is never touched.
var ErrTarget = errors.New("invalid target for harmless tests")

// ParseTarget reads outside:HOST:PORT/SERVICE.
func ParseTarget(text string) (Target, error) {
	bad := func(why string) (Target, error) {
		return Target{}, fmt.Errorf("%w: %s (want outside:HOST:PORT/SERVICE, with a service of %s)", ErrTarget, why, strings.Join(Services(), ", "))
	}
	rest, ok := strings.CutPrefix(text, Prefix)
	if !ok {
		return bad("it does not begin with outside:")
	}
	address, service, ok := strings.Cut(rest, "/")
	if !ok || !slices.Contains(Services(), service) {
		return bad("it names no service")
	}
	host, digits, err := net.SplitHostPort(address)
	if err != nil {
		return bad("it has no host and port")
	}
	port, err := strconv.Atoi(digits)
	if err != nil || port < 1 || port > 65535 {
		return bad("it has no port")
	}
	if NeverPort(port) {
		return bad(fmt.Sprintf("port %d belongs to controllers or printers and is never touched", port))
	}
	if _, err := netip.ParseAddr(host); err != nil && !plainHost(host) {
		return bad("the host is no name and no address")
	}
	return Target{Host: host, Port: port, Service: service}, nil
}

func plainHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return host[0] != '-'
}

func (t Target) String() string {
	return Prefix + net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) + "/" + t.Service
}

// Options configures Open.
type Options struct {
	// Rules decide whether the device may be asked. Nil asks nobody.
	Rules *Rules
	// Compare compares versions of a project. Pass vercmp.Compare.
	Compare model.CompareFunc
	// Dial opens the one connection of a question. Nil dials directly. It gets the
	// address that the rules were asked about, never a name.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Resolve finds the address of a name. Nil asks the system.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Gate counts the connections. Nil is the one of this process.
	Gate *Gate
}

// Session asks one service. An answer is kept, so that several tests with the same
// question cost the device one connection.
type Session struct {
	target  Target
	address netip.Addr
	opts    Options
	allowed Decision
	answers map[string]kept
	heard   bool // the service has answered on this port before
	// Asked is the number of connections that were opened.
	Asked int
	// Gone is set when the service had answered and took no connection any more.
	Gone bool
}

// ErrGone: the service answered a question, and at the next one nobody was there.
var ErrGone = errors.New("the service answered before and takes no connection now. It may limit how often somebody may connect, or it has stopped. Have a look at it. Nothing more is asked of this device for now")

type kept struct {
	answer Answer
	err    error
}

// Open finds the address of a target and asks the rules about it. Nothing is sent to
// the device. A session that is not allowed answers every test with not_asked.
func Open(ctx context.Context, target Target, opts Options) (*Session, error) {
	if opts.Resolve == nil {
		opts.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if opts.Dial == nil {
		opts.Dial = (&net.Dialer{}).DialContext
	}
	if opts.Gate == nil {
		opts.Gate = everybody
	}
	s := &Session{target: target, opts: opts, answers: map[string]kept{}}
	if NeverPort(target.Port) {
		return nil, fmt.Errorf("%w: port %d is never touched", ErrTarget, target.Port)
	}
	address, err := netip.ParseAddr(target.Host)
	if err != nil {
		if opts.Rules == nil { // not even the name server is asked
			s.allowed = opts.Rules.Decide(address)
			return s, nil
		}
		found, err := opts.Resolve(ctx, target.Host)
		if err != nil || len(found) == 0 {
			return nil, fmt.Errorf("%s has no address: %v", target.Host, err)
		}
		address = found[0]
		// A name with several addresses can be several devices. Each has to be allowed.
		for _, a := range found {
			if d := opts.Rules.Decide(a); !d.Allowed {
				address = a
			}
		}
	}
	s.address = address.Unmap()
	s.allowed = opts.Rules.Decide(s.address)
	return s, nil
}

// Allowed is what the rules said about the device.
func (s *Session) Allowed() Decision { return s.allowed }

// Understands reports whether a test is for the service of this session.
func (s *Session) Understands(t *model.SafeTest) bool {
	return t != nil && slices.Contains(servicesOf(t.Service), s.target.Service)
}

// Test asks the questions of one detection and says what the answers mean. The
// finding is nil unless the outcome is seen. err is set only when the test breaks a
// rule or the context ended.
func (s *Session) Test(ctx context.Context, det *model.Detection) (model.SafeTestResult, *model.Finding, error) {
	out := model.SafeTestResult{Detection: det.ID, Outcome: model.SafeNotAsked, Answers: []model.FactValue{}}
	if issues := Lint(det); len(issues) > 0 {
		return out, nil, fmt.Errorf("%s: %w: %s", det.ID, ErrUnsafe, errorsOf(issues))
	}
	t := det.SafeTest
	if !s.Understands(t) {
		return out, nil, fmt.Errorf("%s: %w: its test is for the service %s", det.ID, ErrUnsafe, "of another kind")
	}
	if !s.allowed.Allowed {
		out.Reason = s.allowed.Reason
		return out, nil, nil
	}
	answers := map[string]Answer{}
	for _, q := range t.Questions {
		answer, err := s.ask(ctx, q)
		if ctx.Err() != nil {
			return out, nil, ctx.Err()
		}
		switch {
		case errors.Is(err, ErrBudget), errors.Is(err, ErrSilent):
			out.Reason = err.Error()
			if len(answers) > 0 {
				out.Outcome = model.SafeNoAnswer
			}
			return out, nil, nil
		case err != nil:
			out.Outcome, out.Reason = model.SafeNoAnswer, clean(err.Error(), 300)
			return out, nil, nil
		}
		answers[q.ID] = answer
		// A test that cannot succeed any more asks nothing more.
		if t, _, _ := holds(&t.Flawed, answers, s.opts.Compare); t == no && det.SafeTest.Repaired == nil {
			break
		}
	}
	return s.judge(det, answers, out)
}

func (s *Session) judge(det *model.Detection, answers map[string]Answer, out model.SafeTestResult) (model.SafeTestResult, *model.Finding, error) {
	t := det.SafeTest
	flawed, seen, way := holds(&t.Flawed, answers, s.opts.Compare)
	repaired, proof, _ := holds(t.Repaired, answers, s.opts.Compare)
	switch {
	case flawed == yep && repaired == yep:
		// Both cannot be. The test is wrong, and a flaw that may be there counts.
		out.Outcome, out.Answers = model.SafeSeen, seen
		out.Reason = "The answers fit a flawed service and a repaired one. The test contradicts itself, so the flaw counts as possible."
		f := s.finding(det, seen, false)
		return out, &f, nil
	case flawed == yep:
		out.Outcome, out.Answers = model.SafeSeen, seen
		out.Reason = "The service answers like a flawed one."
		f := s.finding(det, seen, onlyBehaviour(t, way.All) && oneAnswer(way.All) && way.Decides != "")
		return out, &f, nil
	case repaired == yep:
		out.Outcome, out.Answers = model.SafeRepaired, proof
		out.Reason = "This service on this port gives an answer that only a repaired one gives. Other services of the device, other servers behind the same address and programs of the same package are not covered, and no finding is taken away."
	case flawed == unknown:
		out.Outcome, out.Reason = model.SafeNoAnswer, "The service answered, and not what the test needs to know."
	default:
		out.Outcome, out.Reason = model.SafeNotSeen, "The answers are not those of a flawed service. That proves nothing: "+clean(t.CannotTell[0], 300)
	}
	return out, nil, nil
}

// Notes of a finding.
const (
	noteSeen      = "Seen by a harmless test: the service was asked a question that any client may ask, and nothing was changed."
	noteBehaviour = "What the service offers is the flaw itself, by the words of the source."
	noteAnnounced = "The version is what the service says of itself. A distribution can have repaired it without another number. Confirm it with a login."
	noteNotProven = "The answer fits a flawed service, and no source says that it decides."
	noteTLS       = "The certificate of the service was not checked."
	noteWho       = "This is what answers at %s port %d. When a load balancer or a proxy stands there, it can be the one that answers, and the servers behind it have to be looked at one by one."
)

func (s *Session) finding(det *model.Detection, seen []model.FactValue, decides bool) model.Finding {
	f := model.Finding{
		ID: det.ID, Title: det.Title, Verdict: model.VerdictPotential, Basis: model.BasisHarmlessTest, Confidence: model.ConfidenceHarmlessTest,
		Severity: det.Severity, Priority: det.Severity.Label, Tier: det.Validation.Tier, KEV: det.KEV, Reviewed: det.Provenance.Reviewed(),
		Evidence: seen, References: slices.Clone(det.References), Notes: []string{noteSeen},
	}
	if !f.Priority.Valid() {
		f.Priority, f.Severity.Label = model.LevelUnknown, model.LevelUnknown
	}
	announced := false
	for _, v := range seen {
		if strings.HasSuffix(v.Path, ".version") {
			if text, ok := v.Value.(string); ok {
				announced, f.InstalledVersion = true, text
			}
		}
	}
	switch {
	case decides:
		f.Verdict = model.VerdictExposed
		f.Notes = append(f.Notes, noteBehaviour)
	case announced:
		f.Notes = append(f.Notes, noteAnnounced)
	default:
		f.Notes = append(f.Notes, noteNotProven)
	}
	f.Notes = append(f.Notes, fmt.Sprintf(noteWho, s.address, s.target.Port))
	if s.target.Service == ServiceHTTPS || s.target.Service == ServiceTLS {
		f.Notes = append(f.Notes, noteTLS)
	}
	for _, text := range det.SafeTest.CannotTell {
		f.Notes = append(f.Notes, "It cannot tell: "+clean(text, 300))
	}
	f.Normalize()
	return f
}

// key names a question by what it does, whatever a test calls it.
func key(q model.SafeQuestion) string {
	out := q.Kind + " " + q.Name
	if q.HTTP != nil {
		out += fmt.Sprintf(" %q", []string{q.HTTP.Method, q.HTTP.Path, q.HTTP.VersionFrom, q.HTTP.Version})
	}
	if q.TLS != nil {
		out += fmt.Sprintf(" %q", []string{q.TLS.Version, q.TLS.Ciphers})
	}
	return out
}

// ask opens one connection for one question, or gives the answer of before.
func (s *Session) ask(ctx context.Context, q model.SafeQuestion) (Answer, error) {
	name := key(q)
	if old, ok := s.answers[name]; ok {
		return old.answer, old.err
	}
	answer, err := s.connect(ctx, q)
	s.answers[name] = kept{answer, err}
	return answer, err
}

func (s *Session) connect(ctx context.Context, q model.SafeQuestion) (answer Answer, err error) {
	leave, err := s.opts.Gate.enter(ctx, s.address.String())
	if err != nil {
		return nil, err
	}
	answered := false
	defer func() { leave(answered) }()
	defer func() { // a mistake in reading an answer ends the question and not the scan
		if r := recover(); r != nil {
			answer, err = nil, fmt.Errorf("%w: reading it failed: %v", ErrNoAnswer, r)
		}
	}()
	short, cancel := context.WithTimeout(ctx, Patience)
	defer cancel()
	s.Asked++
	conn, err := s.opts.Dial(short, "tcp", net.JoinHostPort(s.address.String(), strconv.Itoa(s.target.Port)))
	if err != nil && s.heard && ctx.Err() == nil {
		s.Gone = true // one question more than it could take, for all we know. It counts as silent
		return nil, noAnswer(ErrGone)
	}
	if err != nil {
		// A closed port is an answer of the device: it lives, and another service of it may be asked.
		answered = errors.Is(err, syscall.ECONNREFUSED)
		return nil, noAnswer(err)
	}
	defer conn.Close()
	patience := Patience
	if q.Kind == KindGreeting {
		patience = Listening
	}
	w, err := newWire(conn, time.Now().Add(patience))
	if err != nil {
		return nil, noAnswer(err)
	}
	switch q.Kind + " " + q.Name {
	case KindSSH + " ":
		answer, err = askSSH(w)
	case KindTLS + " ":
		answer, err = askTLS(w, *q.TLS, s.target.Host)
	case KindHTTP + " ":
		answer, err = askHTTP(short, w, *q.HTTP, s.target.Service, s.target.Host, s.target.Port)
	case KindGreeting + " smtp":
		answer, err = askSMTP(w)
	case KindGreeting + " openwire":
		answer, err = askOpenWire(w)
	case KindDatabase + " mongodb-hello":
		answer, err = askMongoHello(w)
	case KindDatabase + " mongodb-version":
		answer, err = askMongoVersion(w)
	default:
		return nil, fmt.Errorf("%w: no question is of the kind %q", ErrUnsafe, q.Kind)
	}
	// Silent means that not one byte came back. A service that talks nonsense is alive.
	answered = err == nil || w.read > 0
	s.heard = s.heard || answered
	return answer, err
}
