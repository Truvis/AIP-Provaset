package discover

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/model"
	"provaset/internal/outside/recognise"
	"provaset/internal/outside/sweep"
)

// errHours ends a run when the hours of its network are over.
var errHours = errors.New("the hours of the network are over")

// journal collects what was sent until it is stored. A line is written when its
// result is known, or when nothing can come any more.
type journal struct {
	part    int
	open    map[int]sweep.Contact
	written []sweep.Contact
	total   int
}

// late is after how long a contact without a result has none. A ping gets no
// more than a second, and every connection says how it ended.
const late = 15 * time.Second

func (j *journal) add(c sweep.Contact) {
	if _, there := j.open[c.N]; !there && c.Result != "" {
		return // the answer to a ping that was written off
	}
	if j.total = max(j.total, c.N); c.Result == "" {
		j.open[c.N] = c
		return
	}
	delete(j.open, c.N)
	j.written = append(j.written, c)
}

// take returns the lines that are ready as a part of the record.
func (j *journal) take(id string, all bool) (*core.DiscoveryRecord, error) {
	for n, c := range j.open {
		if all || time.Since(c.At) > late {
			c.Result = sweep.ResultNothing
			delete(j.open, n)
			j.written = append(j.written, c)
		}
	}
	if len(j.written) == 0 {
		return nil, nil
	}
	slices.SortFunc(j.written, func(a, b sweep.Contact) int { return cmp.Compare(a.N, b.N) })
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	e := json.NewEncoder(z)
	for _, c := range j.written {
		if err := e.Encode(c); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	r := &core.DiscoveryRecord{DiscoveryID: id, Part: j.part, Lines: len(j.written), Packed: packed.Bytes()}
	j.part++
	j.written = nil
	return r, nil
}

// sweep does the search of a run. It changes the numbers of d and stores them,
// the devices and the record as it goes.
func (s *Service) sweep(ctx context.Context, d *core.Discovery, log *runlog.Recorder) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the search failed: %v", r)
		}
	}()
	of, network, err := s.parse(core.NewDiscovery{Network: d.Network})
	if err != nil {
		return err
	}
	open, change := of.open(s.now())
	if !open {
		return errHours
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if !change.IsZero() {
		end := time.AfterFunc(change.Sub(s.now()), func() { cancel(errHours) })
		defer end.Stop()
	}
	// Somebody can have left out an address while the run waited.
	left, err := s.leftOut(ctx)
	if err != nil {
		return err
	}
	s.countOf(d, of, network, left)
	plan := sweep.Plan{Profile: of.Profile, Ports: d.Ports, NoFirewall: of.NoFirewall}
	for addr, ok := range s.addresses(of, network) {
		if ok && !left[addr.Unmap()] {
			plan.Addresses = append(plan.Addresses, addr)
		}
	}
	rules := s.rules()
	d.Rules = rules.Len()
	ping, perr := s.ping()
	if d.Ping = perr == nil; d.Ping {
		defer ping.Close()
	} else {
		ping = nil
		s.log.Info("discovery: this machine may not send pings, so TCP is used alone", "reason", perr)
	}
	known := s.knownMachines(ctx)

	var mu sync.Mutex // guards the numbers, found and lines
	var found []core.DiscoveredHost
	lines := journal{open: map[int]sweep.Contact{}}
	save := func(all bool) error {
		mu.Lock()
		record, err := lines.take(d.ID, all)
		d.Contacts = lines.total
		now, list := *d, found
		found = nil
		mu.Unlock()
		if err != nil {
			return err
		}
		store := context.WithoutCancel(ctx)
		return s.store.Update(store, func(tx core.Tx) error {
			if err := tx.AddDiscoveredHosts(store, list); err != nil {
				return err
			}
			if record != nil {
				if err := tx.AddDiscoveryRecord(store, *record); err != nil {
					return err
				}
			}
			return tx.UpdateDiscovery(store, now)
		})
	}
	// A record that cannot be stored ends the search: nothing is sent that
	// nobody can look up.
	saver := make(chan struct{})
	var side sync.WaitGroup
	var failed error
	side.Go(func() {
		tick := time.NewTicker(saveEvery)
		defer tick.Stop()
		for {
			select {
			case <-saver:
				return
			case <-tick.C:
				if err := save(false); err != nil {
					failed = err
					cancel(err)
					return
				}
			}
		}
	})
	// Names are looked up beside the search, and not by its goroutines.
	places := make(chan struct{}, lookupAtOnce)
	var names sync.WaitGroup
	result, failure := s.run(ctx, plan, sweep.Options{
		Dialer: s.dialer, Ping: ping, Neighbours: sweep.ReadNeighbours, Segments: s.segments(), Judge: rules.Kind,
		Found: func(h sweep.Host) {
			begin := time.Now()
			names.Go(func() {
				places <- struct{}{}
				defer func() { <-places }()
				look, stop := context.WithTimeout(ctx, lookupTime)
				defer stop()
				// The answer comes from whoever runs that part of the DNS.
				name := core.Visible(strings.TrimSuffix(s.reverse(look, h.Address), "."), 253)
				host := deviceOf(d.ID, h, rules, name)
				host.Machine = known.at(h.Address, name)
				log.Step(begin, model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHost, Result: model.TraceOK, Addr: host.Address, Reads: portNames(host.OpenPorts)})
				mu.Lock()
				defer mu.Unlock()
				d.Found++
				if host.Machine == nil {
					d.New++
				}
				if host.Known {
					d.Recognised++
				}
				found = append(found, host)
			})
		},
		Journal: func(c sweep.Contact) { mu.Lock(); lines.add(c); mu.Unlock() },
		Progress: func(settled int, step sweep.Step) {
			mu.Lock()
			d.Done, d.Step = settled, core.DiscoveryStep(step)
			mu.Unlock()
		},
	})
	names.Wait()
	close(saver)
	side.Wait()
	mu.Lock()
	d.Done, d.Silent, d.Untried = result.Settled, result.Silent, result.Untried
	mu.Unlock()
	return errors.Join(failure, failed, save(true))
}

// deviceOf turns a device of a run into what the store keeps.
func deviceOf(id string, h sweep.Host, rules *recognise.Rules, name string) core.DiscoveredHost {
	v := rules.Recognise(h)
	value := func(x recognise.Value) core.DeviceValue {
		return core.DeviceValue{Text: x.Text, Grade: string(x.Grade), Source: x.Source, Rule: x.Rule}
	}
	out := core.DiscoveredHost{DiscoveryID: id, Address: h.Address.String(), Name: name, OpenPorts: h.Open, SeenAt: h.SeenAt.UTC().Truncate(time.Millisecond),
		DeviceDetails: core.DeviceDetails{Known: v.Known(), Kind: value(v.Kind), Maker: value(v.Maker), Product: value(v.Product), Version: value(v.Version), Disagree: v.Disagree,
			Programs: []core.DeviceProgram{}, Answers: []core.DeviceAnswer{}, Signs: []string{}, Card: h.Card.String(), CardNote: cardNote(h.Card), Ending: string(h.Ending)}}
	for _, r := range v.Programs {
		out.Programs = append(out.Programs, core.DeviceProgram(r))
	}
	for _, a := range h.Answers {
		out.Answers = append(out.Answers, core.DeviceAnswer{Port: a.Port, Service: a.Service, Fields: a.Fields})
	}
	for _, x := range h.Signs {
		out.Signs = append(out.Signs, string(x))
	}
	return out
}

// cardNote says when the address of a card is no lasting sign of a device
// (docs/research/platforms/outside.md section 8.2).
func cardNote(card net.HardwareAddr) string {
	switch {
	case len(card) != 6:
		return ""
	case bytes.HasPrefix(card, []byte{0, 0, 0x5e, 0, 1}), bytes.HasPrefix(card, []byte{0, 0, 0x5e, 0, 2}):
		return "shared"
	case card[0]&2 != 0:
		return "random"
	}
	return ""
}
