// Package sweep finds the devices on a network and reads their greetings
// (docs/PLATFORMS.md, stage 3 and section 3.7).
//
// It sends four things and nothing else: a ping of 8 bytes, a TCP connection
// that is closed again, and on some of these connections one question of the
// closed table in package greet. Whatever it does is written to a journal
// before the answer is known. It knows three profiles of care, keeps an even
// pace, goes through the addresses in random order, looks for the kind of a
// device before it asks anything, and stops by itself when devices fall silent.
//
// Ports 9100 and 515 of a printer never get a byte, and the contact with a
// device ends at once when a port of a controller is open.
package sweep

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"provaset/internal/outside/greet"
)

// Pinger sends echo requests. OpenPing makes one.
type Pinger interface {
	Send(to netip.Addr) error
	// Replies gives the addresses that answered, until Close.
	Replies() <-chan netip.Addr
	Close() error
}

// Neighbour is what the kernel knows about an address of an own segment.
type Neighbour struct {
	// Card is the address of the network card (MAC). It can be from a while ago.
	Card net.HardwareAddr
	// There: a card has answered just now. Gone: the kernel has asked three times
	// and nobody answered. Neither: nothing is known, for example because the
	// entry is old or the kernel is still asking.
	There, Gone bool
}

// Dialer opens connections and knows the rules of the configuration. It is
// core.Dialer of the console.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Allowed(addr netip.Addr) error
}

// Plan is what a run may do.
type Plan struct {
	Addresses []netip.Addr
	Profile   Profile
	// Ports are those that a person has chosen. Empty means the list of the
	// profile.
	Ports []int
	// NoFirewall: a person has said that no firewall lies on the way, which
	// allows NormalRate.
	NoFirewall bool
}

// Options are the parts of a run. Only Dialer and Found are needed.
type Options struct {
	Dialer Dialer
	// Ping is nil where the machine does not allow it. TCP is used then. The
	// caller closes it.
	Ping Pinger
	// Neighbours reads the table of neighbours, nil means that there is none.
	Neighbours func() (map[netip.Addr]Neighbour, error)
	// Segments are the networks of the own interfaces.
	Segments []netip.Prefix
	// Found gets each device when the contact with it has ended, also when the
	// run was stopped. It is called by one goroutine at a time.
	Found func(Host)
	// Journal gets every contact right before it is made and, with the same
	// number, again when its result is known. A ping without an answer comes
	// once. It is called by one goroutine at a time.
	Journal func(Contact)
	// Progress gets how many addresses are settled. It is called by one
	// goroutine at a time.
	Progress func(settled int, step Step)
	// Judge says what a device is, from its answers. nil means that only the
	// ports are looked at.
	Judge func(Host) Kind
	// Timeout is how long a connection may take to open. 0 means two seconds.
	Timeout time.Duration
	// Faster divides every pause, for tests against a network that exists in
	// memory. 0 means the limits of the contract, and nothing else is ever used
	// outside of tests.
	Faster int
}

// Step says what a run does at the moment.
type Step string

const (
	Finding Step = "finding" // who is there
	Looking Step = "looking" // what it is
)

// Sign says how a device was noticed.
type Sign string

const (
	SignPing    Sign = "ping"      // it answered a ping
	SignPort    Sign = "port"      // it took a connection
	SignRefused Sign = "refused"   // it, or a firewall in its name, refused one
	SignCard    Sign = "neighbour" // its network card answered in the own segment
)

// Ending says why the contact with a device ended before its time.
type Ending string

const (
	EndIndustrial Ending = "industrial" // a port of a controller is open
	EndErrors     Ending = "errors"     // three errors in a row
	EndSilent     Ending = "silent"     // it answered before and does not any more
	EndStopped    Ending = "stopped"    // the run was stopped
)

// Host is one device as this run has seen it.
type Host struct {
	Address netip.Addr
	Signs   []Sign
	Card    net.HardwareAddr
	// Open are the ports that took a connection, Closed is how many refused,
	// and Quiet how many gave no answer, which a firewall does.
	Open          []int
	Closed, Quiet int
	Answers       []PortAnswer
	Kind          Kind
	// KindFrom says what the kind was read from: "port 502" or "answers".
	KindFrom string
	Ending   Ending
	SeenAt   time.Time
}

// PortAnswer is an answer with the port that gave it.
type PortAnswer struct {
	Port int `json:"port"`
	greet.Answer
}

// Contact is a line of the journal: one thing that was sent to one address.
type Contact struct {
	N    int       `json:"n"`
	At   time.Time `json:"at"`
	To   string    `json:"to"`
	Port int       `json:"port,omitempty"` // 0 for a ping
	// What is "ping", "connect", or the name of a question on the connection
	// before it.
	What string `json:"what"`
	// Bytes is how much was sent inside of the connection. For a ping it is the
	// data in it.
	Bytes int `json:"bytes"`
	// Result is empty while it is not known.
	Result string `json:"result,omitempty"`
}

// Results of a contact.
const (
	ResultAnswer   = "answer"
	ResultOpen     = "open"
	ResultRefused  = "refused"
	ResultNothing  = "no answer"
	ResultBroken   = "broken off"
	ResultNotSent  = "not sent"
	whatPing       = "ping"
	whatConnect    = "connect"
	pingBytes      = 8
	pingWait       = time.Second
	neighbourWait  = 3200 * time.Millisecond // the kernel asks three times, a second apart
	defaultTimeout = 2 * time.Second
)

// Result is what a whole run did.
type Result struct {
	// Hosts is how many devices answered, Settled how many addresses are
	// done, Contacts how many lines the journal has.
	Hosts, Settled, Contacts int
	// Untried counts addresses that this machine could not send to. Nothing is
	// known about them.
	Untried int
	// Silent is how many devices answered before and are silent now.
	Silent int
}

// ErrSilent ends a run in which too many devices fell silent.
var ErrSilent = errors.New("devices that answered before are silent now")

// localError is a fault of this machine that makes every further answer wrong.
type localError struct{ err error }

func (e *localError) Error() string {
	return "this machine can not open more connections: " + e.err.Error()
}
func (e *localError) Unwrap() error { return e.err }

type run struct {
	Options
	plan   Plan
	pace   *pace
	cancel context.CancelCauseFunc

	mu      sync.Mutex // guards what follows and the calls to the caller
	hosts   map[netip.Addr]*host
	waiting map[netip.Addr]chan struct{}
	result  Result
	step    Step
}

// host is a device during a run. Only one goroutine works on it at a time,
// but the replies to pings arrive from another one.
type host struct {
	Host
	alive    bool
	free     bool // its place in the own segment is empty
	untried  bool
	local    bool
	tried    map[int]string    // port to result
	last     time.Time         // the end of the last contact
	errors   int               // in a row
	pinged   bool              // it answered a ping
	pong     func(string, int) // writes the answer to the last ping down
	asked    map[int]bool
	settled  bool
	finished bool
}

// Run does a run. It returns when every connection is closed. The error is nil
// when the run got to its end, ErrSilent when it stopped by itself, and the
// cause of ctx when somebody else stopped it.
func Run(ctx context.Context, plan Plan, o Options) (Result, error) {
	if plan.Profile == ListsOnly || !slices.Contains(Profiles(), plan.Profile) {
		return Result{}, fmt.Errorf("sweep: nothing may be sent with the profile %q", plan.Profile)
	}
	if o.Dialer == nil || o.Found == nil {
		return Result{}, errors.New("sweep: a dialer and a receiver are needed")
	}
	if o.Timeout == 0 {
		o.Timeout = defaultTimeout
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	r := &run{Options: o, plan: plan, cancel: cancel, hosts: map[netip.Addr]*host{}, waiting: map[netip.Addr]chan struct{}{}, step: Finding}
	var order []*host
	allLocal := len(plan.Addresses) > 0
	for _, a := range plan.Addresses {
		a = a.Unmap()
		if r.hosts[a] != nil || !a.IsValid() || o.Dialer.Allowed(a) != nil {
			continue
		}
		h := &host{Host: Host{Address: a}, tried: map[int]string{}, asked: map[int]bool{}, local: slices.ContainsFunc(o.Segments, func(s netip.Prefix) bool { return s.Contains(a) })}
		allLocal = allLocal && h.local
		r.hosts[a] = h
		order = append(order, h)
	}
	// No segment gets all contacts at once.
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	r.pace = newPace(time.Second / time.Duration(plan.rate(allLocal)*max(1, o.Faster)))

	var listening sync.WaitGroup
	if o.Ping != nil {
		stop := make(chan struct{})
		listening.Go(func() { r.replies(stop) })
		defer listening.Wait()
		defer close(stop)
	}
	r.find(ctx, order)
	r.look(ctx, order)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result, context.Cause(ctx)
}

// replies notes who answers a ping.
func (r *run) replies(stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case a, ok := <-r.Ping.Replies():
			if !ok {
				return
			}
			var pong func(string, int)
			r.mu.Lock()
			if h := r.hosts[a]; h != nil {
				h.pinged = true
				h.sign(SignPing)
				pong, h.pong = h.pong, nil
			}
			if w := r.waiting[a]; w != nil {
				close(w)
				delete(r.waiting, a)
			}
			r.mu.Unlock()
			if pong != nil {
				pong(ResultAnswer, pingBytes)
			}
		}
	}
}

// sign notes how a device was noticed. On the loopback network this machine
// answers itself for every address, so there only an open port counts.
func (h *host) sign(s Sign) {
	if h.Address.IsLoopback() && s != SignPort {
		return
	}
	h.alive = true
	if !slices.Contains(h.Signs, s) {
		h.Signs = append(h.Signs, s)
	}
	if h.SeenAt.IsZero() {
		h.SeenAt = time.Now()
	}
}

// find asks every address whether somebody is there.
func (r *run) find(ctx context.Context, order []*host) {
	if slices.ContainsFunc(order, func(h *host) bool { return h.local }) {
		// The kernel soon forgets that nobody has an address. Who looks often
		// saves every free address a second try.
		stop := make(chan struct{})
		var watching sync.WaitGroup
		watching.Go(func() {
			tick := time.NewTicker(time.Second / time.Duration(max(1, r.Faster)))
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					r.neighbours()
				}
			}
		})
		defer watching.Wait()
		defer close(stop)
	}
	open := func(h *host) bool { // nothing is known about it by now
		r.mu.Lock()
		defer r.mu.Unlock()
		return !h.alive && !h.free && !h.untried
	}
	silent := func() []*host {
		r.mu.Lock()
		defer r.mu.Unlock()
		return slices.DeleteFunc(slices.Clone(order), func(h *host) bool { return h.alive || h.free || h.untried })
	}
	if r.Ping != nil {
		for range 2 { // one repeat
			sent := false
			for _, h := range silent() {
				if h.Address.Is4() && open(h) {
					if r.pingOne(ctx, h) != nil && ctx.Err() != nil {
						return
					}
					sent = true
				}
			}
			if !sent {
				break
			}
			wait := pingWait
			if slices.ContainsFunc(order, func(h *host) bool { return h.local }) {
				wait = neighbourWait
			}
			if r.rest(ctx, wait) != nil {
				return
			}
			r.neighbours()
		}
	}
	ports := lifePorts
	if len(r.plan.Ports) > 0 {
		ports = kindFirst(r.plan.Ports) // what the person has chosen, and all of it
	}
	for i, port := range ports {
		var work sync.WaitGroup
		for _, h := range silent() {
			work.Go(func() {
				if r.hold(ctx, h) != nil || r.pace.wait(ctx) != nil {
					return
				}
				if open(h) {
					r.open(ctx, h, port)
				}
				if i == len(ports)-1 && ctx.Err() == nil {
					r.settle(h, false)
				}
			})
		}
		work.Wait()
		if ctx.Err() != nil {
			return
		}
		r.neighbours()
	}
}

// neighbours takes over what the kernel has learned about the own segment.
func (r *run) neighbours() {
	if r.Neighbours == nil {
		return
	}
	table, err := r.Neighbours()
	if err != nil {
		return // then nothing is known, and TCP decides
	}
	r.mu.Lock()
	var free []*host
	for a, n := range table {
		h := r.hosts[a]
		// What stood in the table before this run has asked says nothing about
		// now.
		if h == nil || !h.local || h.last.IsZero() {
			continue
		}
		if len(n.Card) > 0 {
			h.Card = n.Card
		}
		if n.There {
			h.free = false
			h.sign(SignCard)
		} else if n.Gone && !h.alive {
			h.free = true
			free = append(free, h)
		}
	}
	r.mu.Unlock()
	for _, h := range free {
		r.settle(h, false)
	}
}

// settle counts an address that is done. A device is done when it was looked
// at, any other address when nobody answered there.
func (r *run) settle(h *host, looked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h.settled || h.alive && !looked {
		return
	}
	h.settled = true
	r.result.Settled++
	if h.untried && !h.alive {
		r.result.Untried++
	}
	if r.Progress != nil {
		r.Progress(r.result.Settled, r.step)
	}
}

func (r *run) rest(ctx context.Context, d time.Duration) error {
	return sleep(ctx, d/time.Duration(max(1, r.Faster)))
}

// write puts a contact into the journal and returns the function that adds the
// result.
func (r *run) write(h *host, port int, what string, bytes int) func(result string, sent int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.result.Contacts++
	c := Contact{N: r.result.Contacts, At: time.Now().UTC(), To: h.Address.String(), Port: port, What: what, Bytes: bytes}
	if r.Journal != nil {
		r.Journal(c)
	}
	return func(result string, sent int) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if c.Result, c.Bytes = result, sent; r.Journal != nil {
			r.Journal(c)
		}
	}
}

// pingOne sends one echo request at the pace of the run and does not wait.
func (r *run) pingOne(ctx context.Context, h *host) error {
	if err := r.pace.wait(ctx); err != nil {
		return err
	}
	if err := r.Dialer.Allowed(h.Address); err != nil { // the last check
		return err
	}
	done := r.write(h, 0, whatPing, pingBytes)
	r.mu.Lock()
	h.pong, h.last = done, time.Now()
	r.mu.Unlock()
	err := r.Ping.Send(h.Address)
	if err != nil {
		done(ResultNotSent, 0)
	}
	return err
}

// here asks a device that answered before whether it still does. It says true
// when there is no way to ask.
func (r *run) here(ctx context.Context, h *host) bool {
	r.mu.Lock()
	pinged, tried := h.pinged, maps.Clone(h.tried)
	r.mu.Unlock()
	if pinged {
		for range 2 {
			if r.hold(ctx, h) != nil {
				return true
			}
			answer := make(chan struct{})
			r.mu.Lock()
			r.waiting[h.Address] = answer
			r.mu.Unlock()
			if r.pingOne(ctx, h) != nil {
				return true
			}
			select {
			case <-answer:
				return true
			case <-ctx.Done():
				return true
			case <-time.After(pingWait):
			}
		}
		return false
	}
	// A port that refused is cheaper for the device than one that opens.
	for _, want := range []string{ResultRefused, ResultOpen} {
		for port, result := range tried {
			if result != want {
				continue
			}
			for range 2 {
				if r.hold(ctx, h) != nil || r.pace.wait(ctx) != nil {
					return true
				}
				conn, result, _ := r.connect(ctx, h, port)
				if conn != nil {
					greet.Leave(conn)
				}
				if ctx.Err() != nil || result == ResultRefused || result == ResultOpen {
					return true
				}
			}
			return false
		}
	}
	return true
}

// hold waits until the device has had its pause.
func (r *run) hold(ctx context.Context, h *host) error {
	r.mu.Lock()
	since := time.Since(h.last)
	r.mu.Unlock()
	return sleep(ctx, HostPause/time.Duration(max(1, r.Faster))-since)
}

// connect opens one connection and writes it down. The caller has waited for
// its moment.
func (r *run) connect(ctx context.Context, h *host, port int) (net.Conn, string, error) {
	done := r.write(h, port, whatConnect, 0)
	dial, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	conn, err := r.Dialer.DialContext(dial, "tcp", netip.AddrPortFrom(h.Address, uint16(port)).String())
	result := ResultOpen
	switch {
	case err == nil:
	case errors.Is(err, syscall.ECONNREFUSED):
		result = ResultRefused
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE), errors.Is(err, syscall.ENOBUFS), errors.Is(err, syscall.ENOMEM), errors.Is(err, syscall.EADDRNOTAVAIL):
		// An answer from here on would say "nobody is there" about devices
		// that were never asked.
		result = ResultNotSent
		r.cancel(&localError{err})
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.ENETUNREACH), r.Dialer.Allowed(h.Address) != nil:
		// Without a way to the network nothing has left this machine. "Nobody is
		// there" would be a lie.
		result = ResultNotSent
	case errors.Is(err, syscall.ECONNRESET):
		result = ResultBroken
	case ctx.Err() != nil:
		result = ResultNothing
	default:
		result = ResultNothing
	}
	r.mu.Lock()
	h.last = time.Now()
	r.mu.Unlock()
	done(result, 0)
	return conn, result, err
}

// touch gives the device its pause, waits for a moment of the run, and opens a
// port.
func (r *run) touch(ctx context.Context, h *host, port int) string {
	if r.hold(ctx, h) != nil || r.pace.wait(ctx) != nil {
		return ""
	}
	return r.open(ctx, h, port)
}

// open opens a port of a device, listens there when servers of this port speak
// first, and closes it. The caller has waited.
func (r *run) open(ctx context.Context, h *host, port int) string {
	conn, result, _ := r.connect(ctx, h, port)
	if ctx.Err() != nil {
		if conn != nil {
			conn.Close()
		}
		return ""
	}
	r.mu.Lock()
	h.tried[port] = result
	switch result {
	case ResultOpen:
		h.sign(SignPort)
		h.Open = append(h.Open, port)
	case ResultRefused:
		h.sign(SignRefused)
		h.Closed++
	case ResultNotSent:
		h.untried = !h.alive
	default:
		h.Quiet++
	}
	r.mu.Unlock()
	if conn == nil {
		return result
	}
	if slices.Contains(quietPorts, port) {
		greet.Leave(conn)
	} else if !r.ask(ctx, h, port, greet.Listen, conn) {
		result = ResultBroken
	}
	r.mu.Lock()
	h.last = time.Now()
	r.mu.Unlock()
	return result
}

// counting counts what a question sends.
type counting struct {
	net.Conn
	sent int
}

func (c *counting) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent += n
	return n, err
}

// CloseWrite is what greet.Leave looks for.
func (c *counting) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}

// ask puts a question on an open connection and ends it. It says false when
// the connection broke, which counts as an error of the device.
func (r *run) ask(ctx context.Context, h *host, port int, q greet.Question, conn net.Conn) bool {
	c := &counting{Conn: conn}
	defer greet.Leave(c)
	var done func(string, int)
	if q != greet.Listen { // listening sends nothing
		done = r.write(h, port, string(q), 0)
	}
	heard, err := greet.Ask(ctx, q, c, netip.AddrPortFrom(h.Address, uint16(port)))
	result := ResultAnswer
	switch {
	case errors.Is(err, greet.ErrNoAnswer):
		result = ResultNothing
	case err != nil:
		result = ResultBroken
	}
	if done != nil {
		done(result, c.sent)
	}
	r.mu.Lock()
	for _, a := range heard.Answers {
		h.Answers = append(h.Answers, PortAnswer{port, a})
	}
	r.mu.Unlock()
	return result != ResultBroken
}
