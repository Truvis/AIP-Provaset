package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"provaset/internal/console/core"
)

// Two browsers of the sample.
const (
	firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:148.0) Gecko/20100101 Firefox/148.0"
	iphone  = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1"
)

// openSession is a session that somebody has at another place.
func (w *World) openSession(name, agent, address string, made, seen time.Time) {
	u, err := w.user(name)
	if err != nil {
		return
	}
	w.sessions[ID("session", name+address)+ID("session", agent)] = &session{user: u, made: made, proof: made, seen: seen, address: address, agent: agent}
}

// broken is Options.Broken. It waits without the lock of the estate.
func (s services) broken(ctx context.Context) error {
	w, done := s.open(ctx)
	how := w.opts.Broken
	done()
	switch how {
	case "fail":
		return errors.New("the sample was told to fail")
	case "slow":
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Second):
		}
	}
	return nil
}

func sessionID(value string) string { return ID("session id", value) }

func (w *World) sessionsOf(userID string, current [32]byte) []core.SessionInfo {
	out := []core.SessionInfo{}
	for value, x := range w.sessions {
		if x.user.ID == userID && !x.ended && x.pending != core.PendingCode {
			out = append(out, core.SessionInfo{ID: sessionID(value), Current: digest(value) == current, CreatedAt: x.made, LastSeenAt: x.seen, ExpiresAt: x.seen.Add(30 * time.Minute), UserAgent: x.agent, Address: x.address})
		}
	}
	slices.SortFunc(out, func(a, b core.SessionInfo) int {
		return cmp.Or(btoi(b.Current)-btoi(a.Current), b.LastSeenAt.Compare(a.LastSeenAt), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// endSession ends one session of a user, or all when id is "".
func (w *World) endSession(userID, id string) error {
	n := 0
	for value, x := range w.sessions {
		if x.user.ID == userID && (id == "" || sessionID(value) == id) {
			delete(w.sessions, value)
			n++
		}
	}
	if n == 0 && id != "" {
		return core.NotFoundf("This session has ended already.")
	}
	return nil
}

func (s auth) Account(ctx context.Context, p core.Principal) (core.Account, error) {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(p.UserID)
	if err != nil {
		return core.Account{}, err
	}
	return core.Account{User: u.User}, nil
}

func (s auth) Sessions(ctx context.Context, p core.Principal) ([]core.SessionInfo, error) {
	w, done := s.open(ctx)
	defer done()
	return w.sessionsOf(p.UserID, p.SessionHash), nil
}

func (s auth) EndSession(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	w.record(p, core.ActionEndSessions, "user", p.UserID, p.Name, nil)
	return w.endSession(p.UserID, id)
}

func (s users) Sessions(ctx context.Context, p core.Principal, id string) ([]core.SessionInfo, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin, core.RoleAuditor); err != nil {
		return nil, err
	}
	return w.sessionsOf(id, p.SessionHash), nil
}

func (s users) EndSessions(ctx context.Context, p core.Principal, id, sessionID string) error {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(id)
	if err = cmp.Or(p.Require(core.RoleAdmin, core.RoleAuditor), err); err != nil {
		return err
	}
	w.record(p, core.ActionUserEndSessions, "user", id, u.Name, nil)
	return w.endSession(id, sessionID)
}

// ---------- audit log ----------

func objectOf(kind, name string) core.Object {
	if kind == "" {
		return core.Object{}
	}
	return core.Object{Kind: kind, ID: ID(kind, name), Name: name}
}

// auditMatches is the part of the filter that looks at words.
func auditMatches(e core.AuditEntry, f core.AuditFilter) bool {
	if f.Area != "" && !slices.ContainsFunc(f.Area.Prefixes(), func(p string) bool { return len(e.Action) > len(p) && string(e.Action[:len(p)]) == p }) {
		return false
	}
	who := map[core.AuditWho]bool{"": true, core.AuditByToken: e.By.Kind == core.KindToken, core.AuditBySystem: e.By.Kind == core.KindSystem, core.AuditByNobody: e.By.ID == ""}
	return who[f.Who] && (f.Query == "" || contains(e.Object.Name, f.Query)) && (f.Address == "" || f.Address == e.Address)
}

func (s audit) Count(ctx context.Context, p core.Principal, f core.AuditFilter) (int, error) {
	w, done := s.open(ctx)
	defer done()
	return len(w.entries(f)), p.Require(core.RoleAdmin, core.RoleAuditor)
}

func (s audit) ExportJSON(ctx context.Context, p core.Principal, f core.AuditFilter, out io.Writer) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin, core.RoleAuditor); err != nil {
		return err
	}
	list := w.entries(f)
	w.record(p, core.ActionAuditExport, "", "", "", nil)
	return json.NewEncoder(out).Encode(list)
}

// makeOfficeHostile does the same for what people typed in the settings and
// for the answers of other servers.
func (w *World) makeOfficeHostile() {
	for _, u := range w.users {
		u.DisplayName += Hostile
	}
	for i := range w.tokens {
		w.tokens[i].Name += Hostile
	}
	for i := range w.templates {
		w.templates[i].Name += Hostile
	}
	for i := range w.plans {
		w.plans[i].Name += Hostile
	}
	for i := range w.brands {
		b := &w.brands[i]
		b.Name, b.PreparedBy, b.Contact, b.Tag = b.Name+Hostile, b.PreparedBy+Hostile, b.Contact+Hostile, b.Tag+Hostile
	}
	for i := range w.destinations {
		w.destinations[i].Name += Hostile
	}
	for i := range w.deliveries {
		d := &w.deliveries[i]
		d.DestinationName, d.Notice.Subject = d.DestinationName+Hostile, d.Notice.Subject+Hostile
		if d.LastError != "" {
			d.LastError += Hostile
		}
	}
	for i := range w.audit {
		e := &w.audit[i]
		e.Object.Name += Hostile
		details := map[string]string{}
		for k, v := range e.Details {
			details[k] = v + Hostile
		}
		e.Details = details
	}
	for _, s := range w.sessions {
		s.agent = Hostile
	}
}
