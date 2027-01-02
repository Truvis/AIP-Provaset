package core

import (
	"context"
	"slices"
	"time"

	"provaset/internal/model"
)

// GroupService implements Groups.
type GroupService struct {
	UnimplementedGroups
	store Store
	now   func() time.Time
}

// NewGroupService makes the service. now may be nil.
func NewGroupService(store Store, now func() time.Time) *GroupService {
	return &GroupService{store: store, now: clock(now)}
}

func (s *GroupService) Findings(ctx context.Context, p Principal, q GroupQuery, page Page) (GroupedFindings, error) {
	if err := p.Require(RoleViewer); err != nil {
		return GroupedFindings{}, err
	}
	var problems Problems
	if !slices.Contains(GroupBys(), q.By) {
		problems.Addf("group", "Findings are grouped by %s.", join(GroupBys()))
	}
	if q.Then != ByNothing && (!slices.Contains(GroupBys(), q.Then) || q.Then == q.By) {
		problems.Addf("then", "The second level is another one of %s.", join(GroupBys()))
	}
	if q.First < 0 || q.First > MaxFirst {
		problems.Addf("first", "A group brings along at most %d findings.", MaxFirst)
	}
	if slices.ContainsFunc(q.Filter.States, func(s FindingState) bool { return s == FindingResolved || s == FindingRetired }) {
		problems.Addf("state", "Groups have open findings only.")
	}
	if err := problems.Err(); err != nil {
		return GroupedFindings{}, err
	}
	q.Filter = openOnly(q.Filter)
	return query(ctx, s.store, func(ctx context.Context, r Reader) (GroupedFindings, error) { return groupFindings(ctx, r, q, page) })
}

func groupFindings(ctx context.Context, r Reader, q GroupQuery, page Page) (out GroupedFindings, err error) {
	out.By, out.Then, out.Items, out.All.Verdicts = q.By, q.Then, []Group{}, map[model.Verdict]int{}
	// Without a choice all groups are open or none. Where there are few of them,
	// one question answers for both levels.
	both := q.Open == nil && slices.Contains([]GroupBy{ByOwner, ByUnit, BySystem, ByAttacks, ByDue}, q.By) && !slices.Contains([]GroupBy{ByNothing, ByTag, ByUnit}, q.Then)
	first := ByNothing
	if both {
		first = q.Then
	}
	if q.Numbers { // who counts findings needs neither machines nor names nor dates
		cells, err := r.GroupNumbers(ctx, q.Filter, q.By)
		if err != nil {
			return out, err
		}
		out.Items = groupsOf(q.By, q.Filter, cells, nil, func(c GroupCell) string { return c.Key }, func(s GroupSize) string { return s.Key })
		out.Total = len(out.Items)
		for _, c := range cells {
			out.All.add(c)
		}
		return out, nil
	}
	cells, err := r.GroupCells(ctx, q.Filter, q.By, first)
	if err != nil {
		return out, err
	}
	outer, inner := func(s GroupSize) string { return s.Key }, func(s GroupSize) string { return s.Sub }
	var sizes []GroupSize
	if q.By.ofMachine() { // these are quick, and bring the machines without a finding
		if sizes, err = r.GroupSizes(ctx, q.Filter, q.By, ByNothing); err != nil {
			return out, err
		}
	}
	groups := groupsOf(q.By, q.Filter, cells, sizes, func(c GroupCell) string { return c.Key }, outer)
	out.Total = len(groups)
	if q.By != ByTag && q.By != ByUnit { // nothing is in two of these groups
		for _, c := range cells {
			out.All.add(c)
		}
	} else {
		all, err := r.GroupCells(ctx, q.Filter, ByNothing, ByNothing)
		if err != nil {
			return out, err
		}
		for _, c := range all {
			out.All.add(c)
		}
	}
	whole, err := r.GroupSizes(ctx, q.Filter, ByNothing, ByNothing)
	if err != nil {
		return out, err
	}
	for _, s := range whole {
		out.All.Machines, out.All.NotChecked, out.All.Paused = out.All.Machines+s.Machines, out.All.NotChecked+s.NotChecked, out.All.Paused+s.Paused
	}
	list, err := cutPage(groups, page, func(g Group) string { return "k" + g.Key })
	if err != nil {
		return out, err
	}
	out.List = list
	address(q.By, out.Items, q.Filter, "")
	if !q.By.ofMachine() && len(out.Items) > 0 {
		shown := q.Filter
		if len(out.Items) < out.Total {
			shown = only(q.Filter, q.By, out.Items)
		}
		if sizes, err = r.GroupSizes(ctx, shown, q.By, ByNothing); err != nil {
			return out, err
		}
		addSizes(q.By, out.Items, sizes, outer)
	}
	if err := nameGroups(ctx, r, q.By, out.Items); err != nil {
		return out, err
	}
	var open []string
	for i := range out.Items {
		g := &out.Items[i]
		g.Open = q.Open == nil && (out.Total <= OpenGroups || page.Cursor == "" && i < q.OpenFirst) || slices.ContainsFunc(q.Open, func(k string) bool { return FoldKey(q.By, k) == FoldKey(q.By, g.Key) })
		if g.Open = g.Open && len(open) < maxOpened && g.Findings+g.Accepted+g.FalseAlarms > 0; g.Open {
			open = append(open, g.Key)
		}
	}
	if len(open) == 0 {
		return out, nil
	}
	var leaves []*Group
	if q.Then == ByNothing {
		for i := range out.Items {
			if out.Items[i].Open {
				leaves = append(leaves, &out.Items[i])
			}
		}
	} else {
		inside := q.Filter
		if len(open) < out.Total {
			inside = q.Filter.within(q.By, open...)
		}
		if !both {
			if cells, err = r.GroupCells(ctx, inside, q.By, q.Then); err != nil {
				return out, err
			}
		}
		most := max(minSubGroups, min(MaxSubGroups, maxLeaves/len(open)))
		inGroup := map[string][]GroupCell{} // the cells by the first level
		for _, c := range cells {
			k := FoldKey(q.By, c.Key)
			inGroup[k] = append(inGroup[k], c)
		}
		var named []Group // all of the second level, for one question about names
		var owner []int
		for i := range out.Items {
			g := &out.Items[i]
			if !g.Open {
				continue
			}
			subs := groupsOf(q.Then, g.filter, inGroup[FoldKey(q.By, g.Key)], nil, func(c GroupCell) string { return c.Sub }, inner)
			if len(subs) > most {
				g.MoreSubs, subs = len(subs)-most, subs[:most]
			}
			address(q.Then, subs, g.filter, g.Query)
			for k := range subs {
				named, owner = append(named, subs[k]), append(owner, i)
			}
		}
		if sizes, err = r.GroupSizes(ctx, only(inside, q.Then, named), q.By, q.Then); err != nil {
			return out, err
		}
		for from := 0; from < len(named); {
			to := from + 1
			for to < len(named) && owner[to] == owner[from] {
				to++
			}
			key := FoldKey(q.By, out.Items[owner[from]].Key)
			addSizes(q.Then, named[from:to], slices.DeleteFunc(slices.Clone(sizes), func(s GroupSize) bool { return FoldKey(q.By, s.Key) != key }), inner)
			from = to
		}
		if err := nameGroups(ctx, r, q.Then, named); err != nil {
			return out, err
		}
		for k, i := range owner {
			out.Items[i].Groups = append(out.Items[i].Groups, named[k])
		}
		for i := range out.Items {
			for k := range out.Items[i].Groups {
				leaves = append(leaves, &out.Items[i].Groups[k])
			}
		}
	}
	if q.First == 0 {
		return out, nil
	}
	// One question has room for so many parts.
	for part := range slices.Chunk(leaves, 100) {
		filters := make([]FindingFilter, len(part))
		for i, g := range part {
			filters[i] = g.filter
		}
		first, err := r.FirstOf(ctx, filters, q.First)
		if err != nil {
			return out, err
		}
		for i, g := range part {
			g.First = first[i]
		}
	}
	return out, nil
}

// only limits a filter to some groups of a level, where the store can then look
// at fewer findings.
func only(f FindingFilter, by GroupBy, groups []Group) FindingFilter {
	if !slices.Contains([]GroupBy{ByProduct, ByFix, ByDetection, ByMachine}, by) {
		return f
	}
	keys := make([]string, len(groups))
	for i, g := range groups {
		keys[i] = g.Key
	}
	return f.within(by, keys...)
}

// nameGroups finds what a page shows for the key of a group.
func nameGroups(ctx context.Context, r Reader, by GroupBy, groups []Group) error {
	switch by {
	case ByMachine:
		for i := range groups {
			groups[i].Machine = &MachineRef{ID: groups[i].Key, Name: groups[i].Name}
		}
	case ByDetection:
		for i := range groups {
			groups[i].Title, groups[i].Name = groups[i].Name, groups[i].Key
		}
	case ByScan:
		known := map[string]*Scan{}
		for i := range groups {
			id := groups[i].Key
			if id == "" {
				continue
			}
			if known[id] == nil {
				x, err := r.Scan(ctx, id)
				if err != nil {
					return err
				}
				known[id] = &x
			}
			groups[i].Scan, groups[i].Name = known[id], ""
		}
	case ByFix:
		var keys []string
		for _, g := range groups {
			if !slices.Contains(keys, g.Key) {
				keys = append(keys, g.Key)
			}
		}
		known := map[string]*FixGroup{}
		for part := range slices.Chunk(keys, MaxPageSize) {
			list, err := r.FindingsByFix(ctx, FindingFilter{Fixes: part, States: []FindingState{FindingOpen, FindingAccepted, FindingFalseAlarm}}, Page{Limit: MaxPageSize})
			if err != nil {
				return err
			}
			for i := range list.Items {
				known[list.Items[i].Key] = &list.Items[i]
			}
		}
		for i := range groups {
			if x := known[groups[i].Key]; x != nil {
				groups[i].Fix, groups[i].Name = x, x.Package
			}
		}
	}
	return nil
}

func (s *GroupService) Board(ctx context.Context, p Principal, q BoardQuery) (Board, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Board{}, err
	}
	if q.By == "" {
		q.By = ByOwner
	}
	if !slices.Contains([]GroupBy{ByOwner, ByUnit, BySystem, ByTag}, q.By) {
		return Board{}, Invalidf("group", "Machines are grouped by owner, unit, system or tag.")
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Board, error) {
		machines, err := r.BoardMachines(ctx, q.Tag, q.Owner, false)
		if err != nil {
			return Board{}, err
		}
		paused, err := r.BoardMachines(ctx, q.Tag, q.Owner, true)
		return NewBoard(q.By, append(machines, paused...), s.now()), err
	})
}
