package core

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"provaset/internal/model"
)

// The list of the area Machines (design A): one row for each machine, with the numbers that
// the dashboard and the page of the machine have too. What a person can filter by is counted
// here at once, so that a chip, the list below it and the head of the page agree.

// MachineStanding says in one word whether the numbers of a machine are those of today.
type MachineStanding string

const (
	// StandingRead: the last scan was good, and it compared what is installed.
	StandingRead MachineStanding = "read"
	// StandingNotScanned: no good last scan. Whatever is known is older, or nothing is.
	StandingNotScanned MachineStanding = "not_scanned"
	// StandingNotCompared: the scan got in and could compare nothing.
	StandingNotCompared MachineStanding = "not_compared"
	// StandingPaused: nobody scans it.
	StandingPaused MachineStanding = "paused"
)

// MachineStandings returns every one in the order of the list.
func MachineStandings() []MachineStanding {
	return []MachineStanding{StandingNotScanned, StandingNotCompared, StandingRead, StandingPaused}
}

// MachineLine is what the list needs of every machine to sort and to count.
type MachineLine struct {
	MachineState
	Enabled bool `json:"enabled"`
}

// Standing says whether its numbers are those of today.
func (m MachineLine) Standing() MachineStanding {
	switch {
	case !m.Enabled:
		return StandingPaused
	case m.Failed():
		return StandingNotScanned
	case m.Versions.Blind():
		return StandingNotCompared
	}
	return StandingRead
}

// LineOf is the line of a machine that was read as a whole.
func LineOf(m Machine) MachineLine {
	return MachineLine{MachineState{Machine: m.Ref(), OS: m.OS, Owner: m.Owner, Kind: m.Kind, Trouble: TroubleOf(m), ReadAt: m.LastGoodScanAt, Versions: m.VersionState}, m.Enabled}
}

// MachineQuery selects rows of the list. Values of one field are alternatives, fields are
// combined.
type MachineQuery struct {
	// Filter is what a link from another page asks for.
	Filter     MachineFilter
	Severities []model.Level
	Standings  []MachineStanding
	// Systems are whole names as in Machine.OS, "" for one that is not known. Owners are
	// names, "" for nobody.
	Systems, Owners []string
}

// MachineRow is a machine in the list.
type MachineRow struct {
	Machine
	MachineVulns
	Trouble  Trouble         `json:"trouble,omitempty"`
	Standing MachineStanding `json:"standing"`
}

// MachinePage is one page of the list.
type MachinePage struct {
	Items []MachineRow `json:"items"`
	// Page counts from 1. Total is how many machines the query leaves, All how many there are.
	Page  int `json:"page"`
	Total int `json:"total"`
	All   int `json:"all"`
	// Severities is how many machines have something to fix of each severity, and Standings how
	// many stand where, each of the machines that the rest of the query leaves. Whole are the
	// standings of all machines, and Today is how many of all had a good scan today.
	Severities SeverityCounts          `json:"severities"`
	Standings  map[MachineStanding]int `json:"standings"`
	// IDs are all machines that the query leaves, in the order of the list.
	IDs []string `json:"-"`
	// UnreadLast is true when those that were not read stand behind the others.
	UnreadLast bool                    `json:"unread_last,omitempty"`
	Whole      map[MachineStanding]int `json:"all_standings"`
	Today      int                     `json:"scanned_today"`
	// Systems and Owners are those of all machines, for the filter.
	Systems []string `json:"systems"`
	Owners  []string `json:"owners"`
}

// MachinePageSize is the number of rows of a page.
const MachinePageSize = 25

// worseFirst puts the machine with more to fix first, and one with something that waits for its
// maker before one without anything. What nobody has rated yet can be anything, so it stands
// behind High and before Medium: flaws of a kernel wait for weeks for their rating. The dashboard
// has the same order.
func worseFirst(a, b MachineVulns) int {
	x, y := a.Severities, b.Severities
	return cmp.Or(y.Critical-x.Critical, y.High-x.High, b.Attacked-a.Attacked, y.NotRated-x.NotRated, y.Medium-x.Medium, y.Low-x.Low, y.Info-x.Info, b.Waiting-a.Waiting)
}

// maxUnreadFirst is how many machines that were not read stand in front of the list. More of
// them would push the worst machine from the first page: then they stand behind, and the page
// says so above its rows.
const maxUnreadFirst = 5

func unread(st MachineStanding) bool { return st == StandingNotScanned || st == StandingNotCompared }

func (s *VulnService) Machines(ctx context.Context, p Principal, q MachineQuery, page int) (MachinePage, error) {
	if err := p.Require(RoleViewer); err != nil {
		return MachinePage{}, err
	}
	today := DayOf(s.now())
	return query(ctx, s.store, func(ctx context.Context, r Reader) (MachinePage, error) {
		out := MachinePage{Items: []MachineRow{}, Standings: map[MachineStanding]int{}, Whole: map[MachineStanding]int{}, Systems: []string{}, Owners: []string{}}
		all, err := r.MachineLines(ctx, MachineFilter{})
		if err != nil {
			return out, err
		}
		for _, m := range all {
			out.All++
			if out.Whole[m.Standing()]++; m.Standing() == StandingRead && DayOf(m.ReadAt) == today {
				out.Today++
			}
			if !slices.Contains(out.Systems, m.OS) {
				out.Systems = append(out.Systems, m.OS)
			}
			if !slices.Contains(out.Owners, m.Owner) {
				out.Owners = append(out.Owners, m.Owner)
			}
		}
		slices.Sort(out.Systems)
		slices.SortFunc(out.Owners, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		if len(EncodeMachineFilter(q.Filter)) > 0 {
			if all, err = r.MachineLines(ctx, q.Filter); err != nil {
				return out, err
			}
		}
		on, err := vulnsOnMachines(ctx, r, nil)
		if err != nil {
			return out, err
		}
		has := func(m MachineLine, l model.Level) bool { return on[m.Machine.ID].Severities.Get(l) > 0 }
		var rows []MachineLine
		for _, m := range all {
			if len(q.Systems) > 0 && !slices.Contains(q.Systems, m.OS) || len(q.Owners) > 0 && !slices.ContainsFunc(q.Owners, func(o string) bool { return strings.EqualFold(o, m.Owner) }) {
				continue
			}
			severity := len(q.Severities) == 0 || slices.ContainsFunc(q.Severities, func(l model.Level) bool { return has(m, l) })
			standing := len(q.Standings) == 0 || slices.Contains(q.Standings, m.Standing())
			if severity {
				out.Standings[m.Standing()]++
			}
			if standing {
				for _, l := range model.Levels() {
					if has(m, l) {
						out.Severities.Add(l)
					}
				}
			}
			if severity && standing {
				rows = append(rows, m)
			}
		}
		order, n := MachineStandings(), 0
		for _, m := range rows {
			if unread(m.Standing()) {
				n++
			}
		}
		if out.UnreadLast = n > maxUnreadFirst && n < len(rows); out.UnreadLast {
			order = []MachineStanding{StandingRead, StandingNotScanned, StandingNotCompared, StandingPaused}
		}
		slices.SortStableFunc(rows, func(a, b MachineLine) int { // the lines are in the order of their names
			return cmp.Or(slices.Index(order, a.Standing())-slices.Index(order, b.Standing()), worseFirst(on[a.Machine.ID], on[b.Machine.ID]))
		})
		for _, m := range rows {
			out.IDs = append(out.IDs, m.Machine.ID)
		}
		out.Total = len(rows)
		out.Page = min(max(page, 1), max(1, (len(rows)+MachinePageSize-1)/MachinePageSize))
		from := (out.Page - 1) * MachinePageSize
		for _, m := range rows[from:min(len(rows), from+MachinePageSize)] {
			x, err := r.Machine(ctx, m.Machine.ID)
			if err != nil {
				return out, err
			}
			out.Items = append(out.Items, MachineRow{Machine: x, MachineVulns: on[x.ID], Trouble: m.Trouble, Standing: m.Standing()})
		}
		return out, nil
	})
}
