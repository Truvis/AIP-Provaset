package core

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Trouble says why a machine has no current answer, as fine as the next step
// for a person needs it. It follows from what is stored about the machine:
// see TroubleOf. The overview, the page of a scan and /access use the same
// words for it.
type Trouble string

const (
	TroubleNone Trouble = ""
	// TroubleKeyChanged: another host key than the approved one.
	TroubleKeyChanged Trouble = "host_key_changed"
	// TroubleKeyWaits: nobody approved the host key yet.
	TroubleKeyWaits Trouble = "host_key_waits"
	// TroubleNotSetUp: added, and the public key is not on the machine yet. Only a
	// machine with a login has one.
	TroubleNotSetUp Trouble = "not_set_up"
	// TroubleNeverScanned: set up, and no scan has looked at it yet.
	TroubleNeverScanned Trouble = "never_scanned"
	// TroubleOutdated: the last scan was good, and it is more than FreshDays
	// ago. Nobody has looked since.
	TroubleOutdated Trouble = "outdated"
	// TroubleRepaired: the last scan failed, and an access check has got in
	// since then. A scan is what comes next.
	TroubleRepaired Trouble = "repaired"
	TroubleLogin    Trouble = "login"
	// TroubleNoAnswer: nothing answers. TroubleRefused: the address answers
	// and the port is closed.
	TroubleNoAnswer Trouble = "no_answer"
	TroubleRefused  Trouble = "refused"
	TroubleTimeout  Trouble = "timeout"
	TroublePlatform Trouble = "platform"
	TroubleNoFacts  Trouble = "no_facts"
	TroubleOther    Trouble = "other"
)

// Troubles returns every kind in the order in which a page lists them.
func Troubles() []Trouble {
	return []Trouble{TroubleKeyChanged, TroubleLogin, TroubleNoAnswer, TroubleRefused, TroubleTimeout, TroublePlatform, TroubleNoFacts, TroubleOther,
		TroubleRepaired, TroubleOutdated, TroubleKeyWaits, TroubleNotSetUp, TroubleNeverScanned}
}

// TroubleOf tells why an enabled machine has no current answer. It is
// TroubleNone for one whose last scan was good and is not too old, unless an
// access check has found since then that Provaset does not get in any more: the
// next scan will find nothing new, and nobody should learn that a day later.
func TroubleOf(m Machine) Trouble {
	if m.HostKey == HostKeyChanged {
		return TroubleKeyChanged
	}
	if m.LastGoodScanAt.IsZero() {
		switch step := m.NextStep(); {
		case step == StepHostKey && (m.HostKey != HostKeyNone || m.Access.Level != AccessNone || m.Access.ErrorKind != ErrorUnreachable && m.Access.ErrorKind != ErrorTimeout):
			return TroubleKeyWaits // without an answer there is no key to approve
		case step == StepCredential, m.Kind == AccessSSH && step == StepCheck && m.LastError == "" && m.Access.Level != AccessNone:
			return TroubleNotSetUp // a disk and a web address have no key
		}
		if m.Access.Level != AccessNone && (m.LastError == "" || m.Access.Level != AccessUnknown) {
			return TroubleNeverScanned // or repaired since the scan that failed
		}
	}
	if m.LastError == "" && m.Access.Level != AccessNone {
		if m.Outdated {
			return TroubleOutdated
		}
		return TroubleNone
	}
	switch m.Access.ErrorKind {
	case "":
		if m.Access.Level == AccessFull || m.Access.Level == AccessReduced {
			return TroubleRepaired
		}
	case ErrorHostKey:
		return TroubleKeyWaits // or decided since then, see NextStep
	case ErrorLogin:
		return TroubleLogin
	case ErrorUnreachable:
		if strings.Contains(m.LastError, "refused") {
			return TroubleRefused
		}
		return TroubleNoAnswer
	case ErrorTimeout:
		return TroubleTimeout
	case ErrorPlatform:
		return TroublePlatform
	case ErrorNoFacts:
		return TroubleNoFacts
	}
	return TroubleOther
}

// Issue makes the entry of a machine without a current answer. ok is false
// when it has one. waiting is since when its host key waits, if it does.
func (m Machine) Issue(waiting time.Time) (issue MachineIssue, ok bool) {
	t := TroubleOf(m)
	if t == TroubleNone {
		return issue, false
	}
	issue = MachineIssue{Machine: m.Ref(), Reason: m.LastError, Trouble: t, Step: m.NextStep(), Owner: m.Owner, OS: m.OS, LastGoodScanAt: m.LastGoodScanAt, Since: m.Access.Since}
	if i := strings.LastIndexByte(m.Target, ':'); m.Kind == AccessSSH && i > 0 {
		issue.Port, _ = strconv.Atoi(m.Target[i+1:])
	}
	switch t {
	case TroubleKeyChanged, TroubleKeyWaits:
		if !waiting.IsZero() {
			issue.Since = waiting
		}
	case TroubleNotSetUp, TroubleNeverScanned:
		issue.Since = m.CreatedAt
	case TroubleOutdated:
		issue.Since = m.LastGoodScanAt
	}
	return issue, true
}

// MaxIssues is the most machines that Overview.Issues names one by one.
const MaxIssues = 8

// IssueGroup is one cause with its machines, for an estate in which too many
// are not checked to name each one.
type IssueGroup struct {
	Trouble Trouble `json:"trouble"`
	N       int     `json:"n"`
	// Machines are the first three by name, Owners the owners of all of them.
	Machines []MachineRef `json:"machines"`
	Owners   []OwnerCount `json:"owners"`
	// LastGoodFrom and LastGoodTo are the earliest and the latest last good
	// scan. Zero when none of them ever had one.
	LastGoodFrom time.Time `json:"last_good_from,omitzero"`
	LastGoodTo   time.Time `json:"last_good_to,omitzero"`
}

// GroupIssues sorts issues by cause and name and groups them. A closed port
// and no answer are one group.
func GroupIssues(issues []MachineIssue) []IssueGroup {
	order := Troubles()
	groupOf := func(t Trouble) Trouble {
		if t == TroubleRefused {
			return TroubleNoAnswer
		}
		return t
	}
	slices.SortStableFunc(issues, func(a, b MachineIssue) int {
		if d := slices.Index(order, a.Trouble) - slices.Index(order, b.Trouble); d != 0 {
			return d
		}
		return strings.Compare(a.Machine.Name, b.Machine.Name)
	})
	var out []IssueGroup
	owners := map[Trouble][]string{}
	for _, x := range issues {
		t := groupOf(x.Trouble)
		i := slices.IndexFunc(out, func(g IssueGroup) bool { return g.Trouble == t })
		if i < 0 {
			i = len(out)
			out = append(out, IssueGroup{Trouble: t})
		}
		g := &out[i]
		g.N++
		if len(g.Machines) < 3 {
			g.Machines = append(g.Machines, x.Machine)
		}
		owners[t] = append(owners[t], x.Owner)
		if at := x.LastGoodScanAt; !at.IsZero() {
			if g.LastGoodFrom.IsZero() || at.Before(g.LastGoodFrom) {
				g.LastGoodFrom = at
			}
			if at.After(g.LastGoodTo) {
				g.LastGoodTo = at
			}
		}
	}
	for i := range out {
		out[i].Owners = CountOwners(owners[out[i].Trouble])
	}
	return out
}

// OwnerCount is an owner with the number of machines. "" is no owner.
type OwnerCount struct {
	Owner    string `json:"owner"`
	Machines int    `json:"machines"`
}

// CountOwners counts one owner per machine, the most frequent first.
func CountOwners(owners []string) []OwnerCount {
	var out []OwnerCount
	for _, o := range owners {
		i := slices.IndexFunc(out, func(c OwnerCount) bool { return c.Owner == o })
		if i < 0 {
			i = len(out)
			out = append(out, OwnerCount{Owner: o})
		}
		out[i].Machines++
	}
	slices.SortStableFunc(out, func(a, b OwnerCount) int { return b.Machines - a.Machines })
	return out
}
