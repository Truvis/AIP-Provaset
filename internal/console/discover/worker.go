package discover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/model"
)

const (
	// saveEvery is how often the numbers of a run are stored for the page.
	saveEvery = time.Second
	// lookupAtOnce is how many questions to the name server are open at the
	// same time, and lookupTime how long one may take.
	lookupAtOnce = 16
	lookupTime   = 3 * time.Second
	// knownTime is how long a run may take to find the addresses of the
	// machines in the list. A name server that is down must not stop it.
	knownTime = 30 * time.Second
)

// Worker searches the networks of the queue, one after the other. It has to
// run for the life of the console.
func (s *Service) Worker() core.Worker { return worker{s} }

type worker struct{ s *Service }

var _ core.Preparer = worker{}

func (worker) Name() string { return "discovery" }

// Prepare marks runs that the end of the process before cut off. They do not
// go on: nobody may be there any more who wanted them.
func (w worker) Prepare(ctx context.Context) error {
	return w.s.store.Update(ctx, func(tx core.Tx) error {
		_, err := tx.InterruptDiscoveries(ctx, w.s.time())
		return err
	})
}

func (w worker) Run(ctx context.Context) error {
	for {
		id, run := w.s.next(ctx)
		if id != "" {
			if err := w.s.search(run, ctx, id); err != nil && ctx.Err() == nil {
				w.s.log.Error("discovery", "run", id, "error", err)
			}
			w.s.done()
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-w.s.wake:
		}
	}
}

// next takes the oldest run out of the queue.
func (s *Service) next(ctx context.Context) (id string, run context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.waiting) == 0 || ctx.Err() != nil {
		return "", nil
	}
	id, s.waiting = s.waiting[0], s.waiting[1:]
	s.running = id
	// A stop of everything ends the run like a cancel.
	run, s.cancel = s.gate.Hold(ctx)
	return id, run
}

func (s *Service) done() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancel()
	s.running, s.cancel = "", nil
}

// search does one run. run ends when somebody cancels it, life when the
// console ends.
func (s *Service) search(run, life context.Context, id string) (err error) {
	d, err := get(life, s, func(r core.Reader) (core.Discovery, error) { return r.Discovery(life, id) })
	if err != nil {
		return err
	}
	d.State, d.StartedAt = core.DiscoveryRunning, s.time()
	if err := s.store.Update(life, func(tx core.Tx) error { return tx.UpdateDiscovery(life, d) }); err != nil {
		return err
	}
	log := runlog.New(core.RunLog{Kind: core.LogDiscovery, ObjectID: d.ID, Name: d.Network, Engine: model.EngineVersion, StartedAt: d.StartedAt, Level: core.LogNormal})
	failure := s.connect(run, &d, log)
	switch {
	case failure == nil:
		d.State = core.DiscoveryCompleted
	case life.Err() != nil:
		d.State = core.DiscoveryInterrupted
	case run.Err() != nil:
		d.State = core.DiscoveryCancelled
	default:
		d.State, d.Error = core.DiscoveryFailed, core.AsError(failure).Message
		s.log.Error("discovery", "run", id, "error", failure)
	}
	d.FinishedAt = s.time()
	// The end of a run is stored although the console is about to end.
	last, cancel := context.WithTimeout(context.WithoutCancel(life), 3*time.Second)
	defer cancel()
	return s.store.Update(last, func(tx core.Tx) error {
		if err := tx.UpdateDiscovery(last, d); err != nil {
			return err
		}
		if err := tx.SaveRunLog(last, logOf(d, log)); err != nil {
			return err
		}
		e := core.System("discovery").Entry(d.FinishedAt, actionEnd, object(d))
		e.Details = map[string]string{"state": string(d.State), "addresses": strconv.Itoa(d.Done), "answered": strconv.Itoa(d.Found)}
		if d.State != core.DiscoveryCompleted {
			e.Outcome = core.OutcomeFailed
		}
		return tx.AddAudit(last, e)
	})
}

// logOf makes the log of a search that has ended.
func logOf(d core.Discovery, log *runlog.Recorder) core.RunLogRecord {
	end := runlog.End{}
	switch d.State {
	case core.DiscoveryFailed:
		end.Result, end.Cause, end.Error = core.LogFailed, string(core.ErrorOther), d.Error
	case core.DiscoveryCancelled, core.DiscoveryInterrupted:
		end.Result = core.LogCancelled
	}
	rec := log.Record(end)
	if d.State != core.DiscoveryFailed {
		rec.What = fmt.Sprintf("%d of %s answered, %d are not in the list of machines", d.Found, core.Plural(d.Done, "address", "addresses"), d.New)
	}
	return rec
}

// connect tries every port of every address with an even pause between two
// tries. It changes the numbers of d and stores them and the hosts as it goes.
func (s *Service) connect(ctx context.Context, d *core.Discovery, log *runlog.Recorder) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the search failed: %v", r)
		}
	}()
	network, err := netip.ParsePrefix(d.Network)
	if err != nil {
		return err
	}
	known := s.knownMachines(ctx)
	// Somebody can have left out an address while the run waited.
	left, err := s.leftOut(ctx)
	if err != nil {
		return err
	}
	d.Total, d.LeftOut = s.count(network, left)

	var mu sync.Mutex // guards the numbers and found
	var found []core.DiscoveredHost
	var wg sync.WaitGroup
	save := func() error {
		mu.Lock()
		now, list := *d, found
		found = nil
		mu.Unlock()
		store := context.WithoutCancel(ctx)
		return s.store.Update(store, func(tx core.Tx) error {
			if err := tx.AddDiscoveredHosts(store, list); err != nil {
				return err
			}
			return tx.UpdateDiscovery(store, now)
		})
	}
	pace := time.NewTicker(time.Second / time.Duration(s.rate))
	defer pace.Stop()
	saved := time.Now()
	for addr := range s.addresses(network) {
		if left[addr.Unmap()] {
			continue
		}
		var open []int
		var ports sync.WaitGroup
		begin := time.Now()
		for _, port := range d.Ports {
			select {
			case <-ctx.Done():
			case <-pace.C:
			}
			if ctx.Err() != nil {
				break
			}
			ports.Go(func() {
				if s.answers(ctx, addr, port) {
					mu.Lock()
					open = append(open, port)
					mu.Unlock()
				}
			})
		}
		if ctx.Err() != nil {
			// An address that was not tried to the end is not done.
			ports.Wait()
			break
		}
		wg.Go(func() {
			ports.Wait()
			if ctx.Err() != nil && len(open) == 0 {
				return
			}
			var host *core.DiscoveredHost
			if len(open) > 0 {
				slices.Sort(open)
				host = &core.DiscoveredHost{DiscoveryID: d.ID, Address: addr.String(), OpenPorts: open, SeenAt: s.time()}
				look, cancel := context.WithTimeout(ctx, lookupTime)
				// The answer comes from whoever runs that part of the DNS.
				host.Name = core.Visible(strings.TrimSuffix(s.reverse(look, addr), "."), 253)
				cancel()
				host.Machine = known.at(addr, host.Name)
				log.Step(begin, model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHost, Result: model.TraceOK, Addr: host.Address, Reads: portNames(open)})
			}
			mu.Lock()
			defer mu.Unlock()
			d.Done++
			if host != nil {
				d.Found++
				if host.Machine == nil {
					d.New++
				}
				found = append(found, *host)
			}
		})
		if time.Since(saved) >= saveEvery {
			if err := save(); err != nil {
				wg.Wait()
				return err
			}
			saved = time.Now()
		}
	}
	wg.Wait()
	return errors.Join(save(), ctx.Err())
}

func portNames(ports []int) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = "port " + strconv.Itoa(p)
	}
	return out
}

// answers opens a connection and closes it. Nothing is sent.
func (s *Service) answers(ctx context.Context, addr netip.Addr, port int) bool {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	conn, err := s.dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String())
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// inventory knows the machines of the list by address and by name.
type inventory struct {
	byAddress map[netip.Addr]core.MachineRef
	byName    map[string]core.MachineRef
}

// at finds the machine at an address. The name of the address counts too: a
// machine that was added by its name is the same one when the name server is
// asked the other way round.
func (i inventory) at(addr netip.Addr, name string) *core.MachineRef {
	if m, ok := i.byAddress[addr.Unmap()]; ok {
		return &m
	}
	if m, ok := i.byName[strings.ToLower(name)]; ok && name != "" {
		return &m
	}
	return nil
}

// knownMachines asks for the addresses of all machines. One whose name leads
// nowhere now is compared by its name.
func (s *Service) knownMachines(ctx context.Context) inventory {
	out := inventory{map[netip.Addr]core.MachineRef{}, map[string]core.MachineRef{}}
	page := core.Page{Limit: core.MaxPageSize}
	for {
		l, err := get(ctx, s, func(r core.Reader) (core.List[core.Machine], error) {
			return r.Machines(ctx, core.MachineFilter{}, core.SortMachineName, core.Ascending, page)
		})
		if err != nil {
			if ctx.Err() == nil {
				s.log.Error("discovery: the list of machines", "error", err)
			}
			return out
		}
		for _, m := range l.Items {
			host := hostOf(m)
			if addr, err := netip.ParseAddr(host); err == nil {
				out.byAddress[addr.Unmap()] = m.Ref()
			} else if host != "" {
				out.byName[strings.ToLower(host)] = m.Ref()
			}
		}
		if l.Next == "" {
			break
		}
		page.Cursor = l.Next
	}
	ctx, cancel := context.WithTimeout(ctx, knownTime)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	places := make(chan struct{}, lookupAtOnce)
	for host, ref := range out.byName {
		select {
		case places <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-places }()
			look, stop := context.WithTimeout(ctx, lookupTime)
			defer stop()
			for _, addr := range s.forward(look, host) {
				mu.Lock()
				if _, taken := out.byAddress[addr.Unmap()]; !taken {
					out.byAddress[addr.Unmap()] = ref
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return out
}

// hostOf is the host in the target of a machine, a name or an address.
func hostOf(m core.Machine) string {
	if m.Kind != core.AccessSSH && m.Kind != core.AccessWeb {
		return ""
	}
	u, err := url.Parse(m.Target)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Hostname(), ".")
}
