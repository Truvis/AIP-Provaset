package core

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// HostKeyService implements HostKeys. Nothing is trusted because it was seen
// first: every key waits for a person, and Verify refuses a connection until
// somebody has decided.
type HostKeyService struct {
	UnimplementedHostKeys
	store    Store
	notifier Notifier
	now      func() time.Time
	engine   Engine
	gate     *Gate
}

// NewHostKeyService makes the service. The engine needs it and it needs the
// engine, so the engine comes later with SetEngine. now may be nil.
func NewHostKeyService(store Store, notifier Notifier, now func() time.Time) *HostKeyService {
	return &HostKeyService{store: store, notifier: notifier, now: clock(now), engine: UnimplementedEngine{}}
}

// SetEngine is for the wiring at start, before anything runs.
func (s *HostKeyService) SetEngine(e Engine) { s.engine = e }

// SetGate is for the wiring too. Without a gate nothing is ever stopped.
func (s *HostKeyService) SetGate(g *Gate) { s.gate = g }

// fetch asks a machine for its host key. What a stop has cut off is the error
// of the stop, and never one of the machine.
func (s *HostKeyService) fetch(ctx context.Context, m Machine) (HostKey, error) {
	ctx, done := s.gate.Hold(ctx)
	defer done()
	if err := StoppedBy(ctx); err != nil {
		return HostKey{}, err
	}
	k, err := s.engine.FetchHostKey(ctx, m)
	if stopped := StoppedBy(ctx); err != nil && stopped != nil {
		return HostKey{}, stopped
	}
	return k, err
}

const (
	// maxWaitingKeys bounds the keys of one machine that wait. A load balancer
	// has a few machines behind one address. A machine that shows a new key
	// every time must not fill the database.
	maxWaitingKeys = 10
	// touchHostKeyEvery bounds how often it is written that a trusted key was
	// seen again.
	touchHostKeyEvery = time.Hour
	// maxReason is the longest reason for a decision.
	maxReason = 500
)

// live returns a machine that was not deleted.
func live(ctx context.Context, r Reader, id string) (Machine, error) {
	m, err := r.Machine(ctx, id)
	if err == nil && m.Removed() {
		err = NotFoundf("This machine does not exist, or no longer.")
	}
	return m, err
}

func (s *HostKeyService) List(ctx context.Context, p Principal, machineID string) ([]HostKey, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	if err := checkID(machineID, "machine"); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]HostKey, error) {
		if _, err := live(ctx, r, machineID); err != nil {
			return nil, err
		}
		return r.HostKeysOf(ctx, machineID)
	})
}

// Get returns one key of a machine that is still there.
func (s *HostKeyService) Get(ctx context.Context, p Principal, keyID string) (HostKey, error) {
	if err := p.Require(RoleViewer); err != nil {
		return HostKey{}, err
	}
	if err := checkID(keyID, "host key"); err != nil {
		return HostKey{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (HostKey, error) {
		k, err := r.HostKey(ctx, keyID)
		if err != nil {
			return k, err
		}
		_, err = live(ctx, r, k.Machine.ID)
		return k, err
	})
}

func (s *HostKeyService) Waiting(ctx context.Context, p Principal, page Page) (List[HostKey], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[HostKey]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[HostKey], error) { return r.WaitingHostKeys(ctx, page) })
}

func (s *HostKeyService) Fetch(ctx context.Context, p Principal, machineID string) (HostKey, error) {
	if err := p.Require(RoleOperator); err != nil {
		return HostKey{}, err
	}
	if err := checkID(machineID, "machine"); err != nil {
		return HostKey{}, err
	}
	var m Machine
	if err := s.store.View(ctx, func(r Reader) (err error) { m, err = live(ctx, r, machineID); return err }); err != nil {
		return HostKey{}, err
	}
	if m.Kind != AccessSSH {
		return HostKey{}, Conflictf("%s is not reached over SSH, so it has no host key.", m.Name)
	}
	k, err := s.fetch(ctx, m)
	if err != nil {
		return HostKey{}, err
	}
	return s.see(ctx, p, m.ID, k.Type, k.Key, ActionHostKeyFetch)
}

// see stores that a machine has shown a key. A key that nobody knows waits,
// and when the machine has a trusted one already, it is a changed key: that is
// recorded, and whoever wants to know is told.
func (s *HostKeyService) see(ctx context.Context, p Principal, machineID, keyType string, key []byte, action Action) (HostKey, error) {
	fingerprint, err := readHostKey(keyType, key)
	if err != nil {
		return HostKey{}, &Error{Code: CodeUnavailable, Message: "The machine answered with a host key that cannot be read.", Err: err}
	}
	now := s.now()
	var stored HostKey
	err = s.store.Update(ctx, func(tx Tx) error {
		m, err := live(ctx, tx, machineID)
		if err != nil {
			return err
		}
		keys, err := tx.HostKeysOf(ctx, machineID)
		if err != nil {
			return err
		}
		known := slices.ContainsFunc(keys, func(k HostKey) bool { return k.Fingerprint == fingerprint })
		if !known && count(keys, func(k HostKey) bool { return k.State == HostKeyPending }) >= maxWaitingKeys {
			return Conflictf("%s has shown %d different host keys that nobody has decided about. Look at what answers at its address before you go on.", m.Name, maxWaitingKeys)
		}
		var isNew bool
		stored, isNew, err = tx.SeeHostKey(ctx, HostKey{ID: NewID(), Machine: m.Ref(), Type: keyType, Key: key, Fingerprint: fingerprint, LastSeenAt: now})
		if err != nil {
			return err
		}
		trusted, changed := trustedKey(keys)
		if !isNew {
			changed = false
		}
		if changed {
			action = ActionHostKeyChanged
		} else if action == "" {
			if !isNew {
				return nil
			}
			action = ActionHostKeyFetch
		}
		e := p.Entry(now, action, machineObject(m))
		e.Details = map[string]string{"fingerprint": fingerprint, "type": keyType}
		if changed {
			e.Details["trusted"] = trusted.Fingerprint
		}
		if err := tx.AddAudit(ctx, e); err != nil || !changed {
			return err
		}
		return Tell(ctx, s.notifier, tx, Notice{
			Kind: NoticeHostKeyChanged, At: now, Subject: Visible(m.Name, MaxMachineName) + " shows another host key",
			Lines: []string{"Trusted: " + trusted.Fingerprint, "Shown now: " + fingerprint, "Nobody logs in to this machine until an admin has decided."},
			Path:  "/machines/" + m.ID,
		})
	})
	return stored, err
}

func trustedKey(keys []HostKey) (HostKey, bool) {
	i := slices.IndexFunc(keys, func(k HostKey) bool { return k.State == HostKeyTrusted })
	if i < 0 {
		return HostKey{}, false
	}
	return keys[i], true
}

// keepHostKey gives a new machine the host key that was approved for its address before. Without
// it an operator could delete a machine that shows another key, add it again, and approve as a
// first key what only an admin may accept. The same key needs no second comparison, and another
// one is a changed key. details are those of the entry in the audit log.
func keepHostKey(ctx context.Context, tx Tx, m Machine, details map[string]string) error {
	if m.Kind != AccessSSH {
		return nil
	}
	_, address, _ := strings.Cut(m.Target, "@")
	k, err := tx.ApprovedBefore(ctx, address)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	stored, _, err := tx.SeeHostKey(ctx, HostKey{ID: NewID(), Machine: m.Ref(), Type: k.Type, Key: k.Key, Fingerprint: k.Fingerprint, LastSeenAt: k.LastSeenAt})
	if err != nil {
		return err
	}
	details["host_key"] = k.Fingerprint
	details["approved_before_for"] = Visible(k.Machine.Name, MaxMachineName)
	return tx.DecideHostKey(ctx, stored.ID, HostKeyTrusted, "Approved before for the machine that had this address.", k.DecidedBy, k.DecidedAt)
}

func machineObject(m Machine) Object { return Object{Kind: "machine", ID: m.ID, Name: m.Name} }

// Verify decides about a connection before it logs in. It fails closed: any
// error means that the connection ends.
func (s *HostKeyService) Verify(ctx context.Context, p Principal, machineID, keyType string, key []byte) error {
	if p.Kind != KindSystem {
		return &Error{Code: CodeForbidden, Message: "Only the console itself checks host keys."}
	}
	var keys []HostKey
	if err := s.store.View(ctx, func(r Reader) (err error) {
		if _, err := live(ctx, r, machineID); err != nil {
			return err
		}
		keys, err = r.HostKeysOf(ctx, machineID)
		return err
	}); err != nil {
		return err
	}
	for _, k := range keys {
		if k.State != HostKeyTrusted || k.Type != keyType || !bytes.Equal(k.Key, key) {
			continue
		}
		if now := s.now(); now.Sub(k.LastSeenAt) >= touchHostKeyEvery {
			k.LastSeenAt = now
			return s.store.Update(ctx, func(tx Tx) error { _, _, err := tx.SeeHostKey(ctx, k); return err })
		}
		return nil
	}
	stored, err := s.see(ctx, p, machineID, keyType, key, "")
	switch {
	case err == nil && stored.State == HostKeyTrusted:
		return nil // somebody has approved it in between
	case err != nil && !errors.Is(err, ErrConflict):
		return err
	}
	if _, ok := trustedKey(keys); ok {
		return ErrHostKeyChanged
	}
	return ErrHostKeyNotApproved
}

func checkReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > maxReason {
		return reason, Invalidf("reason", "A reason has at most %d characters.", maxReason)
	}
	return reason, nil
}

func (s *HostKeyService) ApproveFirst(ctx context.Context, p Principal, in FirstApproval) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	reason, err := checkReason(in.Reason)
	if err != nil {
		return 0, err
	}
	switch n := len(in.Keys); {
	case n == 0:
		return 0, Invalidf("ids", "No host key is selected.")
	case n > MaxSelection:
		return 0, Invalidf("ids", "At most %d host keys can be approved in one call.", MaxSelection)
	}
	now := s.now()
	err = s.store.Update(ctx, func(tx Tx) error {
		for _, seen := range in.Keys {
			k, err := s.seen(ctx, tx, seen.ID, seen.Fingerprint)
			if err != nil {
				return err
			}
			keys, err := tx.HostKeysOf(ctx, k.Machine.ID)
			if err != nil {
				return err
			}
			if old, ok := trustedKey(keys); ok {
				if old.ID == k.ID {
					return Conflictf("The host key of %s is approved already.", k.Machine.Name)
				}
				return Conflictf("%s has an approved host key already, and this is another one. An admin decides about it, on the page of the machine.", k.Machine.Name)
			}
			how := "compared by the console"
			switch {
			case k.State == HostKeyRejected:
				return Conflictf("Somebody has refused this host key of %s. An admin can still approve it, on the page of the machine.", k.Machine.Name)
			case k.Compared != nil && !k.Compared.Match:
				return Conflictf("The comparison says that %s shows another key than the machine itself. Find out why, and compare again.", k.Machine.Name)
			case k.Compared != nil:
			case in.ByHand:
				how = "compared by hand"
			case reason != "":
				how = "not compared"
			default:
				return Invalidf("reason", "Nobody has compared the host key of %s. Compare it, or say why that is not needed.", k.Machine.Name)
			}
			if err := s.trust(ctx, tx, p, k, keys, reason, now); err != nil {
				return err
			}
			e := p.Entry(now, ActionHostKeyApprove, Object{Kind: "machine", ID: k.Machine.ID, Name: k.Machine.Name})
			e.Details = map[string]string{"fingerprint": k.Fingerprint, "type": k.Type, "how": how}
			if reason != "" {
				e.Details["reason"] = reason
			}
			if err := tx.AddAudit(ctx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(in.Keys), nil
}

// seen reads a key and compares it with what the page showed. Otherwise a key
// that came in between could be approved in its place.
func (s *HostKeyService) seen(ctx context.Context, r Reader, id, fingerprint string) (HostKey, error) {
	if err := checkID(id, "host key"); err != nil {
		return HostKey{}, err
	}
	k, err := r.HostKey(ctx, id)
	if err != nil {
		return k, err
	}
	if _, err := live(ctx, r, k.Machine.ID); err != nil {
		return k, err
	}
	if fingerprint != k.Fingerprint {
		return k, Conflictf("The host key of %s is not the one that you have seen. Open the page again.", k.Machine.Name)
	}
	return k, nil
}

// trust makes k the one trusted key of its machine.
func (s *HostKeyService) trust(ctx context.Context, tx Tx, p Principal, k HostKey, keys []HostKey, reason string, now time.Time) error {
	for _, old := range keys {
		if old.ID != k.ID && old.State != HostKeyRejected {
			why := "Another key of this machine was approved."
			if old.State == HostKeyTrusted {
				why = "Another key has taken its place."
			}
			if err := tx.DecideHostKey(ctx, old.ID, HostKeyRejected, why, p.Actor(), now); err != nil {
				return err
			}
		}
	}
	return tx.DecideHostKey(ctx, k.ID, HostKeyTrusted, reason, p.Actor(), now)
}

func (s *HostKeyService) ApproveChanged(ctx context.Context, p Principal, keyID string, in ChangedKey) (string, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return "", err
	}
	now := s.now()
	if err := p.RequireProof(now); err != nil {
		return "", err
	}
	var problems Problems
	reason, err := checkReason(in.Reason)
	problems.Add(err)
	if in.History != HistoryKeep && in.History != HistoryNew {
		problems.Addf("history", "Say what happened to the machine: keep its history, or start a new machine.")
	}
	machineID := ""
	err = s.store.Update(ctx, func(tx Tx) error {
		k, err := s.seen(ctx, tx, keyID, in.Fingerprint)
		if err != nil {
			return err
		}
		if (k.Compared == nil || !k.Compared.Match) && reason == "" {
			problems.Addf("reason", "Nobody has found this key on the machine itself. Compare it first, or say why you trust it.")
		}
		if err := problems.Err(); err != nil {
			return err
		}
		m, err := live(ctx, tx, k.Machine.ID)
		if err != nil {
			return err
		}
		keys, err := tx.HostKeysOf(ctx, m.ID)
		if err != nil {
			return err
		}
		old, changed := trustedKey(keys)
		switch {
		case k.State == HostKeyTrusted:
			return Conflictf("The host key of %s is approved already.", m.Name)
		case !changed && k.State == HostKeyPending:
			return Conflictf("%s has no approved host key yet. Approve this one as its first.", m.Name)
		}
		e := p.Entry(now, ActionHostKeyApproveChange, machineObject(m))
		e.Details = map[string]string{"fingerprint": k.Fingerprint, "type": k.Type, "history": string(in.History), "how": "not compared"}
		if changed {
			e.Details["before"] = old.Fingerprint
		}
		if reason != "" {
			e.Details["reason"] = reason
		}
		if k.Compared != nil {
			e.Details["how"] = map[bool]string{true: "the machine itself shows this key, says ", false: "the machine itself shows another key, says "}[k.Compared.Match] + k.Compared.By.Name
		}
		machineID = m.ID
		if in.History == HistoryNew {
			if machineID, err = s.replace(ctx, tx, p, m, k, keys, reason, now); err != nil {
				return err
			}
			e.Details["new_machine"] = machineID
		} else if err := s.trust(ctx, tx, p, k, keys, reason, now); err != nil {
			return err
		}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return "", err
	}
	return machineID, nil
}

// replace retires a machine and starts a new one at the same address, with
// what people had said about the old one and without its past.
func (s *HostKeyService) replace(ctx context.Context, tx Tx, p Principal, old Machine, k HostKey, keys []HostKey, reason string, now time.Time) (string, error) {
	m := Machine{ID: NewID(), Name: old.Name, Kind: old.Kind, Target: old.Target, CredentialID: old.CredentialID, Tags: old.Tags, Enabled: old.Enabled, Notes: old.Notes,
		Importance: old.Importance, Internet: old.Internet, Owner: old.Owner, HostKey: HostKeyNone, CreatedBy: p.Actor(), CreatedAt: now}
	if err := tx.ReplaceMachine(ctx, old.ID, m, p.Actor(), now); err != nil {
		return "", err
	}
	// The keys of the old machine went with it. The one that was trusted is
	// refused from now on, and the new one is trusted.
	for _, x := range keys {
		if x.ID != k.ID && x.State != HostKeyTrusted {
			continue
		}
		stored, _, err := tx.SeeHostKey(ctx, HostKey{ID: NewID(), Machine: m.Ref(), Type: x.Type, Key: x.Key, Fingerprint: x.Fingerprint, LastSeenAt: now})
		if err != nil {
			return "", err
		}
		state, why := HostKeyRejected, "The key of the machine that was here before."
		if x.ID == k.ID {
			state, why = HostKeyTrusted, reason
			if x.Compared != nil {
				if err := tx.CompareHostKey(ctx, stored.ID, *x.Compared); err != nil {
					return "", err
				}
			}
		}
		if err := tx.DecideHostKey(ctx, stored.ID, state, why, p.Actor(), now); err != nil {
			return "", err
		}
	}
	gone := p.Entry(now, ActionMachineDelete, machineObject(old))
	gone.Details = map[string]string{"reason": "Another machine has its address.", "new_machine": m.ID}
	made := p.Entry(now, ActionMachineCreate, machineObject(m))
	made.Details = map[string]string{"in_place_of": old.ID}
	return m.ID, errors.Join(tx.AddAudit(ctx, gone), tx.AddAudit(ctx, made))
}

func (s *HostKeyService) Reject(ctx context.Context, p Principal, keyID string) error {
	if err := p.Require(RoleOperator); err != nil {
		return err
	}
	if err := checkID(keyID, "host key"); err != nil {
		return err
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		k, err := tx.HostKey(ctx, keyID)
		if err != nil {
			return err
		}
		m, err := live(ctx, tx, k.Machine.ID)
		if err != nil {
			return err
		}
		if k.State != HostKeyPending {
			return Conflictf("Somebody has decided about this host key already.")
		}
		if err := tx.DecideHostKey(ctx, keyID, HostKeyRejected, "", p.Actor(), now); err != nil {
			return err
		}
		e := p.Entry(now, ActionHostKeyReject, machineObject(m))
		e.Details = map[string]string{"fingerprint": k.Fingerprint, "type": k.Type}
		return tx.AddAudit(ctx, e)
	})
}

func (s *HostKeyService) Compare(ctx context.Context, p Principal, keyID, text string) ([]HostKey, error) {
	if err := p.Require(RoleOperator); err != nil {
		return nil, err
	}
	if keyID != "" {
		if err := checkID(keyID, "host key"); err != nil {
			return nil, err
		}
	}
	lines, err := readFingerprints(text)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var out []HostKey
	err = s.store.Update(ctx, func(tx Tx) error {
		machines, err := tx.SelectedMachines(ctx, MachineSelection{Filter: &MachineFilter{Kind: AccessSSH}})
		if err != nil {
			return err
		}
		list, err := newKeyList(lines, machines)
		if err != nil {
			return err
		}
		var keys []HostKey
		if keyID != "" {
			k, err := tx.HostKey(ctx, keyID)
			if err != nil {
				return err
			}
			keys = []HostKey{k}
		} else if keys, err = allWaiting(ctx, tx); err != nil {
			return err
		}
		shown := map[string]int{} // how many keys that wait have a fingerprint
		for _, k := range keys {
			shown[k.Fingerprint]++
		}
		for _, k := range keys {
			var found *KeyComparison
			if keyID != "" {
				if found, err = list.single(k); err != nil {
					return err
				}
			} else {
				found = list.among(k, shown[k.Fingerprint] > 1)
			}
			if found == nil {
				continue
			}
			found.By, found.At = p.Actor(), now
			if err := tx.CompareHostKey(ctx, k.ID, *found); err != nil {
				return err
			}
			k.Compared = found
			out = append(out, k)
			if err := s.compared(ctx, tx, p, list.machines[k.Machine.ID], *found, k, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// compared records a comparison, and tells the admins when it is about a
// changed key: they decide about it.
func (s *HostKeyService) compared(ctx context.Context, tx Tx, p Principal, m Machine, c KeyComparison, k HostKey, now time.Time) error {
	result := map[bool]string{true: "The machine itself shows the same key", false: "The machine itself shows another key"}[c.Match]
	e := p.Entry(now, ActionHostKeyCompare, Object{Kind: "machine", ID: k.Machine.ID, Name: k.Machine.Name})
	e.Details = map[string]string{"fingerprint": k.Fingerprint, "pasted": c.Fingerprint, "result": result}
	if err := tx.AddAudit(ctx, e); err != nil || m.HostKey != HostKeyChanged {
		return err
	}
	return Tell(ctx, s.notifier, tx, Notice{
		Kind: NoticeHostKeyChanged, At: now, Subject: "The changed host key of " + Visible(m.Name, MaxMachineName) + " was compared",
		Lines: []string{result + ", says " + p.DisplayName + ".", "Shown to the console: " + k.Fingerprint, "Shown by the machine: " + c.Fingerprint, "An admin decides now."},
		Path:  "/machines/" + m.ID,
	})
}

func allWaiting(ctx context.Context, r Reader) ([]HostKey, error) {
	var out []HostKey
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := r.WaitingHostKeys(ctx, page)
		if err != nil {
			return nil, err
		}
		out = append(out, list.Items...)
		if page.Cursor = list.Next; list.Next == "" {
			return out, nil
		}
	}
}
