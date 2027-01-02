package sweep

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"provaset/internal/outside/greet"
)

// Kind is what a device is. The list is closed.
type Kind string

const (
	Unknown        Kind = ""
	Server         Kind = "server"
	Computer       Kind = "computer" // Windows, or a machine for a person
	Virtualisation Kind = "virtualisation"
	Management     Kind = "management" // the board that manages a server
	Printer        Kind = "printer"
	Camera         Kind = "camera"
	Phone          Kind = "phone"
	Network        Kind = "network" // switch, router, access point
	Firewall       Kind = "firewall"
	Storage        Kind = "storage"
	Power          Kind = "power"
	Industrial     Kind = "industrial"
)

// Kinds are all there are, without Unknown.
func Kinds() []Kind {
	return []Kind{Server, Computer, Virtualisation, Management, Printer, Camera, Phone, Network, Firewall, Storage, Power, Industrial}
}

// strong says whether a device of this kind bears more than the careful look.
func (k Kind) strong() bool { return k == Server || k == Computer || k == Virtualisation }

// kindOfPorts reads the kind from what is open. It is a rule about usual
// ports and no proof.
func kindOfPorts(open []int) (Kind, string) {
	has := func(p int) bool { return slices.Contains(open, p) }
	for _, p := range open {
		if slices.Contains(IndustrialPorts(), p) {
			return Industrial, fmt.Sprint("port ", p)
		}
	}
	for _, p := range PrinterPorts() {
		if has(p) {
			return Printer, fmt.Sprint("port ", p)
		}
	}
	switch {
	case has(554):
		return Camera, "port 554"
	case has(5060):
		return Phone, "port 5060"
	case has(3389):
		return Computer, "port 3389"
	case has(445) && has(135):
		return Computer, "ports 135 and 445"
	}
	return Unknown, ""
}

// judge sets the kind. What a device says about itself goes before a port,
// except for a controller.
func (r *run) judge(h *host) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h.Kind, h.KindFrom = kindOfPorts(h.Open)
	if h.Kind == Industrial || r.Judge == nil {
		return
	}
	if k := r.Judge(h.Host); k != Unknown {
		h.Kind, h.KindFrom = k, "answers"
	}
}

// look goes to every device that was found.
func (r *run) look(ctx context.Context, order []*host) {
	r.mu.Lock()
	r.step = Looking
	var there []*host
	for _, h := range order {
		if h.alive {
			there = append(there, h)
		}
	}
	r.result.Hosts = len(there)
	r.mu.Unlock()
	places := make(chan struct{}, hostsAtOnce)
	var work sync.WaitGroup
	for _, h := range there {
		select {
		case places <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			// What was found until now is told, although nobody looked.
			r.finish(h, EndStopped)
			continue
		}
		work.Go(func() {
			defer func() { <-places }()
			ending := r.visit(ctx, h)
			if ctx.Err() != nil && ending == "" {
				ending = EndStopped
			}
			r.finish(h, ending)
		})
	}
	work.Wait()
	for _, h := range order {
		if ctx.Err() == nil {
			r.settle(h, false)
		}
	}
}

// finish hands a device to the caller and looks at how many fell silent.
func (r *run) finish(h *host, ending Ending) {
	r.mu.Lock()
	h.Ending = ending
	slices.Sort(h.Open)
	r.Found(h.Host)
	if ending == EndSilent {
		r.result.Silent++
		if r.result.Silent*100 > r.result.Hosts*SilentShare {
			r.cancel(ErrSilent)
		}
	}
	r.mu.Unlock()
	if ending != EndStopped {
		r.settle(h, true)
	}
}

// visit looks at one device: controllers first, then the kind, then at most one
// question that fits, and more only on a server in the profile Normal.
func (r *run) visit(ctx context.Context, h *host) Ending {
	for {
		if end, stop := r.list(ctx, h); stop {
			return end
		}
		before := h.Kind
		if end, stop := r.question(ctx, h, r.fitting(h)); stop {
			return end
		}
		// What looked like a printer can be a server that prints. Then the rest
		// of the list is worth a look.
		if r.judge(h); before != Printer || !h.Kind.strong() {
			break
		}
	}
	if r.plan.Profile == Normal && len(r.plan.Ports) == 0 && h.Kind.strong() {
		if end, stop := r.server(ctx, h); stop {
			return end
		}
	}
	if ctx.Err() == nil && !r.here(ctx, h) {
		return EndSilent
	}
	return ""
}

// list tries the ports of the careful list, or those that a person has chosen,
// and sets the kind.
func (r *run) list(ctx context.Context, h *host) (Ending, bool) {
	chosen := len(r.plan.Ports) > 0
	ports := carefulPorts
	if chosen {
		ports = kindFirst(r.plan.Ports)
	}
	for _, port := range ports {
		if r.judge(h); h.Kind == Industrial {
			return EndIndustrial, true
		}
		if h.tried[port] != "" || r.spare(h, port, chosen) {
			continue
		}
		if end, stop := r.count(ctx, h, r.touch(ctx, h, port)); stop {
			return end, true
		}
	}
	if r.judge(h); h.Kind == Industrial {
		return EndIndustrial, true
	}
	return "", false
}

// spare says which ports are left alone once the kind of a device is known.
func (r *run) spare(h *host, port int, chosen bool) bool {
	switch {
	case slices.Contains(PrinterPorts(), port) && slices.ContainsFunc(PrinterPorts(), func(p int) bool { return slices.Contains(h.Open, p) }):
		return true // it is known that this one prints, and port 9100 is better left alone
	case chosen:
		return false
	case h.Kind == Printer:
		return true
	case h.Kind == Camera:
		return port != 443 && port != 80
	case h.Kind == Phone:
		return port != 443 && port != 80 && port != 22
	case port == 135: // belongs to Windows together with 445
		return !slices.Contains(h.Open, 445)
	}
	return false
}

// count notes errors of a device. Three in a row end the contact, unless the
// device still answers and only a firewall swallows what is not allowed.
func (r *run) count(ctx context.Context, h *host, result string) (Ending, bool) {
	switch result {
	case "": // the run has ended
		return "", true
	case ResultOpen, ResultRefused, ResultAnswer:
		h.errors = 0
		return "", false
	case ResultNotSent:
		return "", false
	}
	if h.errors++; h.errors < MaxErrors {
		return "", false
	}
	if result != ResultNothing || !r.canAsk(h) {
		return EndErrors, true
	}
	if !r.here(ctx, h) {
		return EndSilent, true
	}
	h.errors = 0
	return "", false
}

// canAsk says whether there is a way to see that a device is still there.
func (r *run) canAsk(h *host) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h.pinged {
		return true
	}
	for _, result := range h.tried {
		if result == ResultRefused || result == ResultOpen {
			return true
		}
	}
	return false
}

type portQuestion struct {
	port int
	q    greet.Question
}

// fitting is the one question for this kind of device. Nothing fits is a good
// answer.
func (r *run) fitting(h *host) []portQuestion {
	has := func(p int) bool { return slices.Contains(h.Open, p) && !h.asked[p] }
	switch h.Kind {
	case Industrial, Phone:
		return nil
	case Printer:
		if has(631) {
			return []portQuestion{{631, greet.Printer}}
		}
		return nil
	}
	for _, p := range h.Open {
		if slices.Contains(webBehind, p) && has(p) {
			return []portQuestion{{p, greet.WebTLS}}
		}
	}
	for _, p := range h.Open {
		if slices.Contains(webPorts, p) && has(p) {
			return []portQuestion{{p, greet.Web}}
		}
	}
	return nil
}

// question connects once more for each question and asks it.
func (r *run) question(ctx context.Context, h *host, list []portQuestion) (Ending, bool) {
	for _, x := range list {
		if r.hold(ctx, h) != nil || r.pace.wait(ctx) != nil {
			return "", true
		}
		h.asked[x.port] = true
		conn, result, _ := r.connect(ctx, h, x.port)
		if ctx.Err() != nil {
			if conn != nil {
				conn.Close()
			}
			return "", true
		}
		if conn != nil && !r.ask(ctx, h, x.port, x.q, conn) {
			result = ResultBroken
		}
		r.mu.Lock()
		h.last = time.Now()
		r.mu.Unlock()
		if end, stop := r.count(ctx, h, result); stop {
			return end, true
		}
	}
	return "", false
}

// server tries the long list on a machine that was recognised as a server or a
// computer, two connections at a time, and asks every web server on it.
func (r *run) server(ctx context.Context, h *host) (Ending, bool) {
	own := newPace(ServerPause / time.Duration(max(1, r.Faster)))
	places := make(chan struct{}, ServerAtOnce)
	var work sync.WaitGroup
	var end Ending
	var ended bool
	var mu sync.Mutex // guards end, ended and the errors of h
	over := func() bool { mu.Lock(); defer mu.Unlock(); return ended }
	one := func(f func() string) {
		if own.wait(ctx) != nil || r.pace.wait(ctx) != nil {
			return
		}
		places <- struct{}{}
		work.Go(func() {
			defer func() { <-places }()
			if over() {
				return
			}
			result := f()
			mu.Lock()
			defer mu.Unlock()
			if !ended {
				end, ended = r.count(ctx, h, result)
			}
		})
	}
	ports := slices.DeleteFunc(slices.Clone(serverPorts), func(p int) bool { return h.tried[p] != "" })
	for _, port := range ports {
		if over() || ctx.Err() != nil {
			break
		}
		one(func() string { return r.open(ctx, h, port) })
	}
	work.Wait()
	if ended || ctx.Err() != nil {
		return end, true
	}
	for _, port := range slices.Clone(h.Open) {
		q := greet.Web
		switch {
		case h.asked[port]:
			continue
		case slices.Contains(webBehind, port):
			q = greet.WebTLS
		case slices.Contains(tlsPorts, port):
			q = greet.Certificate
		case !slices.Contains(webPorts, port):
			continue
		}
		if over() || ctx.Err() != nil {
			break
		}
		one(func() string {
			conn, result, _ := r.connect(ctx, h, port)
			if conn != nil && !r.ask(ctx, h, port, q, conn) {
				result = ResultBroken
			}
			return result
		})
	}
	work.Wait()
	return end, ended || ctx.Err() != nil
}
