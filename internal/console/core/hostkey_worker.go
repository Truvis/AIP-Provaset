package core

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

const (
	// fetchAtOnce is how many machines are asked for their host key at the
	// same time. It is little work and mostly waiting.
	fetchAtOnce = 32
	// fetchTick is how often the worker looks for machines without a key.
	fetchTick = time.Minute
	// fetchAgain is how long it waits after a machine did not answer.
	fetchAgain = time.Hour
	// fetchGrace leaves a new machine to the person who is adding it.
	fetchGrace = 30 * time.Second
)

// HostKeyWorker fetches the host key of machines that were added and never
// showed one, for example those of an import. It does not log in, and what it
// finds waits for approval like any other key.
type HostKeyWorker struct {
	service *HostKeyService
	log     *slog.Logger
	wake    chan struct{}

	mu   sync.Mutex
	next map[string]time.Time // machine to the earliest next try
	// halted is when the worker last saw that everything is stopped.
	halted time.Time
}

var _ Worker = (*HostKeyWorker)(nil)

// NewHostKeyWorker makes the worker. log may be nil.
func NewHostKeyWorker(service *HostKeyService, log *slog.Logger) *HostKeyWorker {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &HostKeyWorker{service: service, log: log, wake: make(chan struct{}, 1), next: map[string]time.Time{}}
}

func (w *HostKeyWorker) Name() string { return "host keys" }

// Wake makes the worker look now, for all machines that it has not tried
// yet. It never blocks.
func (w *HostKeyWorker) Wake() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *HostKeyWorker) Run(ctx context.Context) error {
	tick := time.NewTicker(fetchTick)
	defer tick.Stop()
	for grace := fetchGrace; ; {
		if err := w.round(ctx, grace); err != nil && ctx.Err() == nil {
			w.log.Error("host keys could not be fetched", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			grace = fetchGrace
		case <-w.wake:
			grace = 0
		}
	}
}

// round asks every machine that is due. While everything is stopped it asks
// none. The end of a stop starts nothing, so the machines from before it are not
// due for the usual pause. A person can ask each of them at once.
func (w *HostKeyWorker) round(ctx context.Context, grace time.Duration) error {
	s := w.service
	if s.gate.Stopped() != nil {
		w.mu.Lock()
		w.halted = s.now()
		w.mu.Unlock()
		return nil
	}
	enabled := true
	var machines []Machine
	if err := s.store.View(ctx, func(r Reader) (err error) {
		machines, err = r.SelectedMachines(ctx, MachineSelection{Filter: &MachineFilter{Kind: AccessSSH, HostKey: HostKeyNone, Enabled: &enabled}})
		return err
	}); err != nil {
		return err
	}
	now := s.now()
	waiting := map[string]bool{}
	slots := make(chan struct{}, fetchAtOnce)
	var wg sync.WaitGroup
	for _, m := range machines {
		waiting[m.ID] = true
		w.mu.Lock()
		if at := w.halted.Add(fetchAgain); !w.halted.IsZero() && !m.CreatedAt.After(w.halted) && at.After(w.next[m.ID]) {
			w.next[m.ID] = at
		}
		due := !now.Before(w.next[m.ID]) && now.Sub(m.CreatedAt) >= grace
		if due {
			w.next[m.ID] = now.Add(fetchAgain)
		}
		w.mu.Unlock()
		if !due {
			continue
		}
		if s.gate.Stopped() != nil {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Go(func() {
			defer func() { <-slots }()
			defer func() {
				if p := recover(); p != nil {
					w.log.Error("panic while a host key was fetched", "machine", m.ID, "panic", p)
				}
			}()
			w.fetch(ctx, m)
		})
	}
	wg.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	for id := range w.next {
		if !waiting[id] {
			delete(w.next, id)
		}
	}
	return nil
}

func (w *HostKeyWorker) fetch(ctx context.Context, m Machine) {
	s, p := w.service, System("host keys")
	k, err := s.fetch(ctx, m)
	if err == nil {
		_, err = s.see(ctx, p, m.ID, k.Type, k.Key, "")
	}
	if ctx.Err() != nil || errors.Is(err, ErrNotImplemented) || errors.Is(err, ErrStopped) {
		return // this says nothing about the machine
	}
	if err != nil {
		w.log.Info("a host key could not be fetched", "machine", m.ID, "error", err)
	}
	// The page /access shows a machine that does not answer. A machine that was
	// scanned before is not in this list, so nothing else is overwritten.
	unreachable := err != nil
	if was := m.Access.Level == AccessNone && m.Access.ErrorKind == ErrorUnreachable; was == unreachable || !m.LastScanAt.IsZero() {
		return
	}
	state := AccessState{}
	if unreachable {
		state, _ = NextAccess(m.Access, AccessRead{ErrorKind: ErrorUnreachable}, s.now())
	}
	if err := s.store.Update(ctx, func(tx Tx) error {
		if _, err := live(ctx, tx, m.ID); err != nil {
			return err
		}
		return tx.SetAccess(ctx, m.ID, state)
	}); err != nil && ctx.Err() == nil {
		w.log.Error("the access of a machine could not be stored", "machine", m.ID, "error", err)
	}
}
