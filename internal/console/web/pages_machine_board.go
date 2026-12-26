package web

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The board of the machines as the pages about machines and scans need it: one
// bar for all of them, one for each group, and the class of each mark. The
// numbers are those of core.Groups, so they are the ones of the start pages.

// boardClass is the letter of a state in the design. A machine on which nothing
// is open and that was checked in part has the ring of what is not known.
func boardClass(m core.BoardMark) string {
	if m.Before {
		return "nx"
	}
	return map[core.BoardState]string{core.BoardExposedUsed: "xa", core.BoardExposed: "x", core.BoardVersionUsed: "va", core.BoardVersion: "v", core.BoardUndecided: "u", core.BoardNotExposed: "s", core.BoardEnded: "v", core.BoardPaused: "n",
		core.BoardUncovered: "u", core.BoardNothing: "o", core.BoardNotChecked: "n"}[m.State]
}

// stateBar is the bar of some machines by their worst state.
func stateBar(class string, n map[core.BoardState]int) Stack {
	return newStack(class, "Machines", 0, Slice{"x", n[core.BoardExposedUsed] + n[core.BoardExposed], ""}, Slice{"v", n[core.BoardVersionUsed] + n[core.BoardVersion], ""}, Slice{"v", n[core.BoardEnded], "Gets no fixes any more"}, Slice{"u", n[core.BoardUndecided], ""},
		Slice{"u", n[core.BoardUncovered], "Checked in part"}, Slice{"s", n[core.BoardNotExposed], ""}, Slice{"o", n[core.BoardNothing], ""}, Slice{"n", n[core.BoardNotChecked], ""}, Slice{"n", n[core.BoardPaused], "Paused"})
}

// stateKey is the key below it. before is how many of the machines that were not
// checked had something exposed at their last good scan.
func stateKey(n map[core.BoardState]int, before int) []TickKey {
	unread := TickKey{Class: "n", Text: "Not checked", N: n[core.BoardNotChecked], Href: "/access"}
	if before > 0 {
		unread.Text += ", " + num(before) + " exposed before"
	}
	var out []TickKey
	for _, k := range []TickKey{
		{Class: "xa", Text: "Exposed, used in attacks", N: n[core.BoardExposedUsed], Href: "/findings?group=machine&kev=true&verdict=exposed"},
		{Class: "x", Text: "Exposed", N: n[core.BoardExposed], Href: "/machines?checked=true&findings=exposed"},
		{Class: "va", Text: "Old version, attackers use the flaw", N: n[core.BoardVersionUsed], Href: "/findings?group=machine&kev=true&verdict=exposed_by_version"},
		{Class: "v", Text: "By version", N: n[core.BoardVersion], Href: "/machines?checked=true&findings=by_version"},
		{Class: "v", Text: "Gets no fixes any more", N: n[core.BoardEnded], Href: "/findings?group=machine&fix_kind=release"},
		{Class: "u", Text: "Not decided", N: n[core.BoardUndecided], Href: "/machines?checked=true&findings=other"},
		{Class: "s", Text: "Not exposed", N: n[core.BoardNotExposed], Href: "/machines?checked=true&findings=other"},
		{Class: "u", Text: "Nothing open, checked in part", N: n[core.BoardUncovered]},
		{Class: "o", Text: "Nothing open", N: n[core.BoardNothing]},
		unread,
	} {
		if k.Counted = true; k.N > 0 {
			out = append(out, k)
		}
	}
	return out
}

// machineStrip is the bar of all machines with its key.
type machineStrip struct {
	Bar Stack
	Key []TickKey
}

func newMachineStrip(b core.Board) *machineStrip {
	before := 0
	for _, g := range b.Groups {
		for _, m := range g.Marks {
			if m.Before {
				before++
			}
		}
	}
	return &machineStrip{Bar: stateBar("t", b.Counts), Key: stateKey(b.Counts, before)}
}

// numbersOn are the numbers of the findings on some machines, by their id. One
// that is not in it has nothing open.
func (s *Server) numbersOn(ctx context.Context, r *Request, list []core.Machine) (map[string]core.GroupNumbers, error) {
	out := map[string]core.GroupNumbers{}
	for part := range slices.Chunk(list, core.MaxPageSize) {
		// What an exception covers is no open finding, and it is no empty list either.
		q := core.GroupQuery{By: core.ByMachine, Open: []string{}, Filter: core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}}}
		for _, m := range part {
			q.Filter.Machines = append(q.Filter.Machines, m.ID)
		}
		groups, err := s.opts.Services.Groups.Findings(ctx, r.Principal, q, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return nil, err
		}
		for _, g := range groups.Items {
			out[g.Key] = g.GroupNumbers
		}
	}
	return out, nil
}

// checkedWords says when the checks were that a sentence about all machines
// means: "today", or "in their last scan".
func checkedWords(now, last time.Time) string {
	if !last.IsZero() && days(now, last) == 0 {
		return "today"
	}
	return "in their last scan"
}

// machinesSub is the sentence below the title of the list. all counts every
// machine, enabled is the board, which has those that are switched on.
func machinesSub(now time.Time, all core.MachineCount, enabled core.Board, last time.Time) string {
	no := enabled.Counts[core.BoardNotChecked]
	when := checkedWords(now, last)
	var words []string
	switch checked := enabled.Machines - no; {
	case enabled.Machines == 0:
		return "The scans of all machines are paused."
	case no == 0 && enabled.Machines == 1:
		words = append(words, "The machine was checked "+strings.Replace(when, "their", "its", 1)+".")
	case no == 0:
		words = append(words, "All "+num(checked)+" were checked "+when+".")
	default:
		words = append(words, num(checked)+" of "+num(enabled.Machines)+" were checked in the last "+count(core.FreshDays, "day", "days")+", "+num(enabled.ReadToday)+" of them today.")
	}
	second := cmp.Or(plural(all.Exposed, "1 has something exposed", "%s have something exposed"), "")
	if all.Exposed == 0 {
		second = "Nothing is exposed where we looked"
	}
	if no > 0 {
		second += ", " + num(no) + " were not checked"
	}
	words = append(words, second+".")
	if paused := all.Machines - enabled.Machines; paused > 0 {
		words = append(words, plural(paused, "The scans of 1 are paused.", "The scans of %s are paused."))
	}
	return strings.Join(words, " ")
}
