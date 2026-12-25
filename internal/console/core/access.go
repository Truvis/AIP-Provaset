package core

import (
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// AccessLevel says how well a machine was read.
type AccessLevel string

const (
	// AccessUnknown: the machine was never read.
	AccessUnknown AccessLevel = ""
	// AccessFull: every fact that was asked for could be read.
	AccessFull AccessLevel = "full"
	// AccessReduced: the machine was read, and some facts could not be.
	AccessReduced AccessLevel = "reduced"
	// AccessNone: the last scan did not get in.
	AccessNone AccessLevel = "none"
)

// AccessLevels returns every level, the best first.
func AccessLevels() []AccessLevel {
	return []AccessLevel{AccessFull, AccessReduced, AccessNone, AccessUnknown}
}

// ErrorKind is the cause of a failed scan of a machine. The page /access groups
// by it.
type ErrorKind string

const (
	ErrorUnreachable ErrorKind = "unreachable" // no connection
	ErrorHostKey     ErrorKind = "host_key"    // not approved or changed
	ErrorLogin       ErrorKind = "login"       // the account or the key was refused
	ErrorTimeout     ErrorKind = "timeout"     // connected and not finished in time
	ErrorPlatform    ErrorKind = "platform"    // a system that cannot be read
	ErrorNoFacts     ErrorKind = "no_facts"    // logged in and learned nothing
	ErrorOther       ErrorKind = "other"
)

// ErrorKinds returns every kind.
func ErrorKinds() []ErrorKind {
	return []ErrorKind{ErrorUnreachable, ErrorHostKey, ErrorLogin, ErrorTimeout, ErrorPlatform, ErrorNoFacts, ErrorOther}
}

// MaxFactNames bounds the names of facts that one record keeps.
const MaxFactNames = 200

// AccessState is how well a machine can be read now. It is kept on the
// machine and changes with every scan.
type AccessState struct {
	Level AccessLevel `json:"level,omitempty"`
	// ErrorKind is set with AccessNone. Facts, Unknown and Lost are then those
	// of the last good scan.
	ErrorKind ErrorKind `json:"error_kind,omitempty"`
	// Facts are the groups of facts that were read: "os", "sshd", "kv".
	Facts []string `json:"facts,omitempty"`
	// Unknown are the names of the facts that could not be read.
	Unknown []string `json:"unknown,omitempty"`
	// Lost are those of Unknown that could be read before. A fact stays lost
	// until it is read again or somebody says that this is how it should be.
	Lost []string `json:"lost,omitempty"`
	// Since is when the level, the error kind or the lost facts became what
	// they are.
	Since time.Time `json:"since,omitzero"`
	// ReadUntil is the last good scan that could read what is lost now. Zero
	// while nothing is lost.
	ReadUntil time.Time `json:"read_until,omitzero"`
}

// After remembers when the machine could be read as before. m is the machine
// as it was before the scan that made the change.
func (s AccessState) After(m Machine, c AccessChange) AccessState {
	switch {
	case len(s.Lost) == 0:
		s.ReadUntil = time.Time{}
	case len(c.Lost) > 0 || s.ReadUntil.IsZero():
		s.ReadUntil = m.LastGoodScanAt
	}
	return s
}

// AccessRead is what one scan learned about the access.
type AccessRead struct {
	// ErrorKind is set when the machine could not be read. The rest is then
	// empty.
	ErrorKind ErrorKind
	Facts     []string
	Unknown   []string
}

// ReadOf makes an AccessRead of a report of a machine. kind is the cause of
// its error, when it has one.
func ReadOf(tr *model.TargetReport, kind ErrorKind) AccessRead {
	if tr == nil || tr.Error != "" {
		if kind == "" {
			kind = ErrorOther
		}
		return AccessRead{ErrorKind: kind}
	}
	var r AccessRead
	if tr.FactsSummary != nil {
		r.Facts = slices.Clone(tr.FactsSummary.Facts)
	}
	for _, u := range tr.Unknown {
		r.Unknown = append(r.Unknown, u.Path)
	}
	slices.Sort(r.Unknown)
	r.Unknown = slices.Compact(r.Unknown)
	return r
}

// Read is what an access check says about the access, in the terms of a scan.
func (r AccessResult) Read() AccessRead {
	if r.Error != "" {
		kind := r.ErrorKind
		if kind == "" {
			kind = ErrorOther
		}
		return AccessRead{ErrorKind: kind}
	}
	var out AccessRead
	if r.FactsSummary != nil {
		out.Facts = slices.Clone(r.FactsSummary.Facts)
	}
	out.Unknown = slices.Clone(r.Needed)
	slices.Sort(out.Unknown)
	out.Unknown = slices.Compact(out.Unknown)
	return out.Asked(r.Sources)
}

// RecordAccess stores the result of an access check and what it changes in the
// access of the machine. A single check and one of many machines both use it.
func RecordAccess(ctx context.Context, tx Tx, m Machine, r AccessResult) (AccessState, AccessChange, error) {
	state, change := NextAccess(m.Access, r.Read(), r.CheckedAt)
	state = state.After(m, change)
	if err := tx.SetAccessResult(ctx, m.ID, r); err != nil {
		return state, change, err
	}
	return state, change, tx.SetAccess(ctx, m.ID, state)
}

// Asked adds the programs whose starts were looked at, each as a group of its
// own: "instances.sshd". The scanner looks for a program only when a detection
// needs it on the machine as it is now, so that another program was read before
// says nothing about this one.
func (r AccessRead) Asked(sources []AccessSource) AccessRead {
	if r.ErrorKind != "" {
		return r
	}
	for _, s := range sources {
		if strings.HasPrefix(s.Fact, model.FactInstances+".") && !slices.Contains(r.Facts, s.Fact) {
			r.Facts = append(r.Facts, s.Fact)
		}
	}
	return r
}

// AccessChange is the difference that a scan made.
type AccessChange struct {
	// Lost are facts that could be read at the last good scan and not now.
	Lost []string
	// Regained were lost and can be read again.
	Regained []string
	// LoginLost is true when the machine could be read before and the last
	// scan did not get in, LoginBack the other way round.
	LoginLost, LoginBack bool
}

// Any reports whether something changed.
func (c AccessChange) Any() bool {
	return len(c.Lost) > 0 || len(c.Regained) > 0 || c.LoginLost || c.LoginBack
}

// NextAccess compares a scan with the last good one. A machine that is reached
// and read less well than before is the dangerous case: its findings go
// quiet, and nothing fails.
//
// A fact counts as lost when it cannot be read now, was not among the
// unreadable ones then, and facts of its group were read then. What a new
// detection asks for the first time is unknown and not lost, unless other
// facts of the same group were read before. That can call a new question
// lost. It never hides a loss. Each program whose starts are looked at is a
// group of its own.
func NextAccess(prev AccessState, r AccessRead, at time.Time) (AccessState, AccessChange) {
	var change AccessChange
	next := prev
	if r.ErrorKind != "" {
		change.LoginLost = prev.Level == AccessFull || prev.Level == AccessReduced
		next.Level, next.ErrorKind = AccessNone, r.ErrorKind
		if prev.Level != next.Level || prev.ErrorKind != next.ErrorKind {
			next.Since = at
		}
		return next, change
	}
	change.LoginBack = prev.Level == AccessNone
	next.Level, next.ErrorKind = AccessFull, ""
	if len(r.Unknown) > 0 {
		next.Level = AccessReduced
	}
	next.Facts, next.Unknown, next.Lost = names(r.Facts), names(r.Unknown), nil
	for _, u := range r.Unknown {
		switch {
		case slices.Contains(prev.Lost, u):
			next.Lost = append(next.Lost, u)
		case readBefore(prev, u):
			next.Lost = append(next.Lost, u)
			change.Lost = append(change.Lost, u)
		}
	}
	next.Lost = names(next.Lost)
	for _, l := range prev.Lost {
		if !slices.Contains(r.Unknown, l) {
			change.Regained = append(change.Regained, l)
		}
	}
	if prev.Level != next.Level || prev.ErrorKind != "" || !slices.Equal(prev.Lost, next.Lost) {
		next.Since = at
	}
	return next, change
}

// readBefore reports whether the group of a fact was read at the last good
// scan. "nginx.version" is covered by "nginx" in the list of unknown facts.
func readBefore(prev AccessState, path string) bool {
	ref, ok := model.ParseUnknownPath(path)
	group := ref.Fact
	if group == model.FactInstances && ref.Param != "" {
		group += "." + ref.Param // see AccessRead.Asked
	}
	if !ok || !slices.Contains(prev.Facts, group) {
		return false
	}
	return !slices.ContainsFunc(prev.Unknown, func(u string) bool { return model.UnknownCovers(u, path) })
}

func names(s []string) []string {
	if len(s) > MaxFactNames {
		s = s[:MaxFactNames]
	}
	if len(s) == 0 {
		return nil
	}
	return slices.Clone(s)
}

// AccessGroup is one cause on the page /access with its machines.
type AccessGroup struct {
	// ErrorKind is set for machines that could not be read. Otherwise Fact is
	// the name of a fact that was lost.
	ErrorKind ErrorKind `json:"error_kind,omitempty"`
	Fact      string    `json:"fact,omitempty"`
	Machines  int       `json:"machines"`
	// Since is the latest time at which a machine joined the group.
	Since time.Time `json:"since,omitzero"`
	// Detections are the ids of those in the active content that ask for the
	// fact, and Systems counts the machines by their system. The service fills
	// both for facts.
	Detections []string      `json:"detections,omitempty"`
	Systems    []SystemCount `json:"systems,omitempty"`
}

// AccessOverview says how well the enabled machines are read. A machine is in
// one of the four numbers. It can be in several groups.
type AccessOverview struct {
	Full    int `json:"full"`
	Reduced int `json:"reduced"`
	None    int `json:"none"`
	Never   int `json:"never"`
	// ReadLess counts machines that got in and lost at least one fact.
	ReadLess int           `json:"read_less"`
	Groups   []AccessGroup `json:"groups"`
	// Unreadable are facts that could not be read by the last scan and were
	// not read before either, those of the most machines first, at most
	// MaxUnreadable. That is no fault, and still a gap.
	Unreadable []AccessGroup `json:"unreadable"`
}

// MaxUnreadable bounds AccessOverview.Unreadable.
const MaxUnreadable = 50

// AccessReader reads the state of the access to all machines. The machines of
// a group come from Machines with the filter fields Access, ErrorKind and
// LostFact.
type AccessReader interface {
	AccessOverview(ctx context.Context) (AccessOverview, error)
}

// AccessWriter changes it.
type AccessWriter interface {
	// SetAccess stores the state that NextAccess returned.
	SetAccess(ctx context.Context, machineID string, s AccessState) error
	// AcknowledgeAccess clears the lost facts of a machine: somebody took the
	// right away on purpose. The facts stay unknown.
	AcknowledgeAccess(ctx context.Context, machineID string, at time.Time) error
}
