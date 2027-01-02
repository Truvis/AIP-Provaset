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
	"provaset/internal/outside/sweep"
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
		id, run, wait := w.s.next(ctx)
		if id != "" {
			if err := w.s.search(run, ctx, id); err != nil && ctx.Err() == nil {
				w.s.log.Error("discovery", "run", id, "error", err)
			}
			w.s.done()
			continue
		}
		var opens <-chan time.Time
		if wait > 0 {
			opens = time.After(min(wait, time.Minute)) // the clock can be set
		}
		select {
		case <-ctx.Done():
			return nil
		case <-w.s.wake:
		case <-opens:
		}
	}
}

// next takes the oldest run out of the queue whose network may be searched now.
// When all have to wait, it says for how long.
func (s *Service) next(ctx context.Context) (id string, run context.Context, wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return "", nil, 0
	}
	now := s.now()
	for i, w := range s.waiting {
		if left := w.from.Sub(now); left > 0 {
			if wait == 0 || left < wait {
				wait = left
			}
			continue
		}
		s.waiting = slices.Delete(s.waiting, i, i+1)
		s.running = w.id
		// A stop of everything ends the run like a cancel.
		run, s.cancel = s.gate.Hold(ctx)
		return w.id, run, 0
	}
	return "", nil, wait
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
	d.State, d.StartedAt, d.Step = core.DiscoveryRunning, s.time(), core.DiscoveryFinding
	if err := s.store.Update(life, func(tx core.Tx) error { return tx.UpdateDiscovery(life, d) }); err != nil {
		return err
	}
	log := runlog.New(core.RunLog{Kind: core.LogDiscovery, ObjectID: d.ID, Name: d.Network, Engine: model.EngineVersion, StartedAt: d.StartedAt, Level: core.LogNormal})
	failure := s.sweep(run, &d, log)
	d.Step = ""
	switch {
	case failure == nil:
		d.State = core.DiscoveryCompleted
	case life.Err() != nil:
		d.State, d.Stop = core.DiscoveryInterrupted, core.StopEnded
	case run.Err() != nil:
		d.State, d.Stop = core.DiscoveryCancelled, core.StopPerson
	case errors.Is(failure, sweep.ErrSilent):
		d.State, d.Stop = core.DiscoveryFailed, core.StopSilent
		what := "1 device that answered before is silent now, and that can be because of the search. Look at it"
		if d.Silent != 1 {
			what = fmt.Sprintf("%d devices that answered before are silent now, and that can be because of the search. Look at them", d.Silent)
		}
		d.Error = "The search stopped by itself. " + what + " before you search this network again."
	case errors.Is(failure, errHours):
		d.State, d.Stop = core.DiscoveryFailed, core.StopHours
		d.Error = "The hours in which this network may be searched were over before the search was done. Search it again, or a smaller part of it."
	default:
		d.State, d.Stop, d.Error = core.DiscoveryFailed, core.StopFault, core.AsError(failure).Message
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
		if s.keep > 0 {
			if _, err := tx.DeleteDiscoveryRecords(last, d.FinishedAt.Add(-s.keep)); err != nil {
				return err
			}
		}
		e := core.System("discovery").Entry(d.FinishedAt, actionEnd, object(d))
		e.Details = map[string]string{"state": string(d.State), "addresses": strconv.Itoa(d.Done), "answered": strconv.Itoa(d.Found),
			"name": d.Name, "profile": string(d.Profile), "contacts": strconv.Itoa(d.Contacts)}
		if d.Stop != "" {
			e.Details["stopped"] = string(d.Stop)
		}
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

func portNames(ports []int) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = "port " + strconv.Itoa(p)
	}
	return out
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
