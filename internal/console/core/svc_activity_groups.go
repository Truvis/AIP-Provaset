package core

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// The time line in groups (audiences.md 2.5): what happened to a machine, in a
// scan, by a person or of a kind. By day is the list itself.

// ActivityGrouping is what the entries of the time line are grouped by.
type ActivityGrouping string

const (
	ActivityByMachine ActivityGrouping = "machine"
	ActivityByScan    ActivityGrouping = "scan"
	ActivityByPerson  ActivityGrouping = "person"
	ActivityByKind    ActivityGrouping = "kind"
)

// ActivityGroupings returns every one.
func ActivityGroupings() []ActivityGrouping {
	return []ActivityGrouping{ActivityByMachine, ActivityByScan, ActivityByPerson, ActivityByKind}
}

// ActivityFirst is how many entries a group brings along.
const ActivityFirst = 5

// ActivityGroup is one of them with its last entries.
type ActivityGroup struct {
	// Key is the id of the machine, of the scan or of the person, or the kind.
	Key  string `json:"key"`
	Name string `json:"name"`
	// N is the number of its entries, Problems how many of them somebody should
	// look at.
	N        int             `json:"n"`
	Problems int             `json:"problems"`
	First    []ActivityEntry `json:"first"`
}

// ActivityGroups is one page of groups.
type ActivityGroups struct {
	List[ActivityGroup]
	// Total is the number of groups, Entries that of the entries in them.
	Total   int `json:"total"`
	Entries int `json:"entries"`
	// Loose are the entries that belong to no group: they name no machine or more
	// than three, no scan, or nobody. The page says so, or the groups would seem
	// to have everything.
	Loose int `json:"loose"`
}

// activityGroupsOf are the groups of an entry. An entry can name up to three machines, so
// it can be in three groups.
func activityGroupsOf(by ActivityGrouping, e ActivityEntry) []ActivityGroup {
	switch by {
	case ActivityByMachine:
		if len(e.machines) > maxEntryNames {
			return nil
		}
		var out []ActivityGroup
		for _, m := range e.Machines {
			out = append(out, ActivityGroup{Key: m.ID, Name: m.Name})
		}
		return out
	case ActivityByScan:
		if e.ScanID != "" {
			return []ActivityGroup{{Key: e.ScanID}}
		}
	case ActivityByPerson:
		// As the numbers beside the list count: a scan and a report are not what
		// somebody did by hand.
		if e.By.Kind == KindUser && e.By.ID != "" && e.Kind != ActivityScan && e.Kind != ActivityReport {
			return []ActivityGroup{{Key: e.By.ID, Name: e.By.Public()}}
		}
	case ActivityByKind:
		return []ActivityGroup{{Key: string(e.Kind)}}
	}
	return nil
}

func (s *ActivityService) Groups(ctx context.Context, p Principal, f ActivityFilter, by ActivityGrouping, page Page) (ActivityGroups, error) {
	out := ActivityGroups{List: List[ActivityGroup]{Items: []ActivityGroup{}}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	if !slices.Contains(ActivityGroupings(), by) {
		return out, Invalidf("group", "The time line is grouped by %s.", join(ActivityGroupings()))
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ActivityGroups, error) {
		_, _, all, keep, _, err := s.entries(ctx, r, p, f)
		if err != nil {
			return out, err
		}
		place := map[string]int{}
		var groups []ActivityGroup
		for _, e := range all { // the last one first
			if !keep(e) {
				continue
			}
			of := activityGroupsOf(by, e)
			if out.Entries++; len(of) == 0 {
				out.Loose++
			}
			for _, g := range of {
				i, known := place[g.Key]
				if !known {
					i = len(groups)
					place[g.Key], groups = i, append(groups, g)
				}
				if groups[i].N++; e.Problem {
					groups[i].Problems++
				}
				if by == ActivityByScan && e.Kind == ActivityScan {
					groups[i].Name = e.Title
				}
				if len(groups[i].First) < ActivityFirst {
					groups[i].First = append(groups[i].First, e)
				}
			}
		}
		switch by {
		case ActivityByScan: // the last scan first, as the entries are
		case ActivityByKind:
			slices.SortStableFunc(groups, func(a, b ActivityGroup) int {
				return slices.Index(ActivityKinds(), ActivityKind(a.Key)) - slices.Index(ActivityKinds(), ActivityKind(b.Key))
			})
		default:
			slices.SortStableFunc(groups, func(a, b ActivityGroup) int {
				return cmp.Or(b.Problems-a.Problems, b.N-a.N, cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
			})
		}
		out.Total = len(groups)
		out.List, err = cutPage(groups, page, func(g ActivityGroup) string { return g.Key })
		return out, err
	})
}
