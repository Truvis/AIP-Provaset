package core

import (
	"context"
	"net/url"
	"slices"
	"sync"
	"time"
)

// pinCache keeps the pinned views of each user. The navigation of every page
// has them, and counting eight filters takes longer than most pages.
type pinCache struct {
	mu    sync.Mutex
	users map[string]pinnedOnce
}

type pinnedOnce struct {
	writes uint64
	at     time.Time
	views  []PinnedView
}

// pinsKept is how long a number stays when nothing was written: "past the due
// date" changes on its own.
const pinsKept = time.Minute

// writeCounter is a store that says how often it was written to.
type writeCounter interface{ Writes() uint64 }

func (s *FilterService) Pins(ctx context.Context, p Principal) ([]PinnedView, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	if p.UserID == "" {
		return []PinnedView{}, nil
	}
	now := s.now()
	w, counts := s.store.(writeCounter)
	var writes uint64
	if counts {
		writes = w.Writes()
		s.pins.mu.Lock()
		kept, ok := s.pins.users[p.UserID]
		s.pins.mu.Unlock()
		if ok && kept.writes == writes && now.Sub(kept.at) < pinsKept {
			return slices.Clone(kept.views), nil
		}
	}
	views, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]PinnedView, error) { return pinned(ctx, r, p, now) })
	if err != nil {
		return nil, err
	}
	if counts {
		s.pins.mu.Lock()
		if s.pins.users == nil || len(s.pins.users) > 1000 {
			s.pins.users = map[string]pinnedOnce{}
		}
		s.pins.users[p.UserID] = pinnedOnce{writes, now, slices.Clone(views)}
		s.pins.mu.Unlock()
	}
	return views, nil
}

// pinned reads the pins of a user and counts their matches.
func pinned(ctx context.Context, r Reader, p Principal, now time.Time) ([]PinnedView, error) {
	refs, err := r.PinsOf(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	out := []PinnedView{}
	for _, ref := range refs {
		f := SavedFilter{}
		if ref.Standard != "" {
			i := slices.IndexFunc(StandardViews(), func(v StandardView) bool { return v.Key == ref.Standard })
			if i < 0 {
				continue // a later version took it out
			}
			v := StandardViews()[i]
			f = SavedFilter{Name: v.Name, Page: v.Page, Query: v.Query}
		} else if f, err = r.SavedFilter(ctx, ref.FilterID); err != nil {
			return nil, err
		}
		v := PinnedView{PinRef: ref, Name: f.Name, Page: f.Page, Path: "/" + string(f.Page)}
		if f.Query != "" {
			v.Path += "?" + f.Query
		}
		switch f.Page {
		case FilterActivity, FilterLogs:
		case FilterTasks:
			q, err := url.ParseQuery(f.Query)
			if err != nil {
				return nil, err
			}
			tf, err := ParseTaskFilter(q, append(PageParameters(), "as")...)
			if err != nil {
				return nil, err
			}
			list, _, _, err := tasksFor(ctx, r, p, tf, SortTaskUrgency, now)
			if err != nil {
				return nil, err
			}
			v.Total = &FindingTotal{N: len(list)}
		default:
			n, err := countFilter(ctx, r, f)
			if AsError(err) != nil && AsError(err).Code == CodeInvalid {
				break // an old filter with a name that is gone still leads to its page
			}
			if err != nil {
				return nil, err
			}
			v.Total = &n
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *FilterService) SetPins(ctx context.Context, p Principal, pins []PinRef) ([]PinnedView, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	if p.UserID == "" {
		return nil, &Error{Code: CodeForbidden, Message: "A pin belongs to a user."}
	}
	if len(pins) > MaxPins {
		return nil, Invalidf("pins", "At most %d views can be pinned. Take one away first.", MaxPins)
	}
	now := s.now()
	var out []PinnedView
	return out, s.store.Update(ctx, func(tx Tx) (err error) {
		for i, ref := range pins {
			switch {
			case (ref.FilterID == "") == (ref.Standard == ""):
				return Invalidf("pins", "A pin is a saved filter or a standard view.")
			case slices.Contains(pins[:i], ref):
				return Invalidf("pins", "This view is pinned twice.")
			case ref.Standard != "":
				if !slices.ContainsFunc(StandardViews(), func(v StandardView) bool { return v.Key == ref.Standard }) {
					return NotFoundf("There is no standard view %q.", Visible(ref.Standard, 40))
				}
			default:
				if err := checkID(ref.FilterID, "saved filter"); err != nil {
					return err
				}
				f, err := tx.SavedFilter(ctx, ref.FilterID)
				if err != nil {
					return err
				}
				if f.UserID != p.UserID && !f.Shared {
					return NotFoundf("This saved filter does not exist, or no longer.")
				}
			}
		}
		if err := tx.SetPinsOf(ctx, p.UserID, pins); err != nil {
			return err
		}
		out, err = pinned(ctx, tx, p, now)
		return err
	})
}
