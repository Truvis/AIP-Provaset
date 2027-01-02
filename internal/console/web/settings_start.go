package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"provaset/internal/console/core"
)

// settingsStart is the list of the settings. In a wide window its first page stands beside it.
func (s *Server) settingsStart(w http.ResponseWriter, r *Request) error {
	for _, e := range settings {
		if !s.mayOpen(r.Principal, e.Href) {
			continue
		}
		for _, x := range s.routes {
			if x.Method == get && x.Pattern == e.Href {
				return x.Handler(w, r)
			}
		}
	}
	return core.Forbiddenf("Your account cannot change any setting.")
}

// settingMarks marks the entries of the settings that need somebody: a login that is refused,
// a host key that waits, content that is old, a destination that takes no mail. Nothing here
// holds the page up: what cannot be read has no mark, and a line in the log.
func (s *Server) settingMarks(ctx context.Context, r *Request, state *core.DataState, pages []NavEntry) {
	mark := func(href, text string) {
		for i := range pages {
			if pages[i].Href == href {
				pages[i].Mark = text
			}
		}
	}
	p, services := r.Principal, s.opts.Services
	said := func(what string, err error) bool {
		if err != nil && !errors.Is(err, core.ErrNotImplemented) && r.Context().Err() == nil {
			s.log.Error(what+" could not be read", "request", r.ID, "error", err)
		}
		return err == nil
	}
	if s.mayOpen(p, "/settings/logins") {
		enabled, n := true, map[core.Trouble]int{}
		counts, err := services.Machines.Count(ctx, p, core.MachineFilter{Enabled: &enabled}, core.GroupTrouble)
		if said("how many machines refuse the login", err) {
			for _, c := range counts {
				n[core.Trouble(c.Key)] = c.Machines
			}
			// A key waits also on a machine without a login, whose trouble is another one. So it
			// is counted in the list that somebody finds there.
			_, waiting, err := s.waitingKeys(ctx, r, 0)
			said("the host keys that wait", err)
			switch {
			case n[core.TroubleKeyChanged] > 0:
				mark("/settings/logins", "A host key has changed")
			case waiting > 0:
				mark("/settings/logins", plural(waiting, "1 host key to confirm", "%s host keys to confirm"))
			case n[core.TroubleLogin] > 0:
				mark("/settings/logins", plural(n[core.TroubleLogin], "1 login refused", "%s logins refused"))
			}
		}
	}
	switch {
	case state == nil || state.ContentLoading:
	case state.ContentVersion == 0:
		mark("/settings/content", "Nothing loaded yet")
	case state.ContentRefused:
		mark("/settings/content", "New content was refused")
	case state.ContentStale:
		mark("/settings/content", age(r.Now, state.ContentAt)+" old")
	case state.ContentFailed:
		mark("/settings/content", "Not updated")
	case state.ContentBadFiles > 0:
		mark("/settings/content", badFiles(state.ContentBadFiles))
	}
	if s.mayOpen(p, "/settings/notifications") {
		names, since, err := s.failingTargets(r)
		if said("the destinations", err) && len(names) > 0 {
			mark("/settings/notifications", "Refused since "+sinceShort(r.Now, since))
		}
	}
}

// sinceShort is a beginning in the narrow list: the time of today, or the day.
func sinceShort(now, t time.Time) string {
	if daysFrom(now, t) == 0 {
		return clockOf(now, t, "15:04")
	}
	return dayAndMonth(now, t)
}

// failingTargets names the destinations that do not take messages now, and says since when the
// first of them does not.
func (s *Server) failingTargets(r *Request) (names []string, since time.Time, err error) {
	list, err := s.allDestinations(r)
	if err != nil {
		return nil, since, err
	}
	for _, d := range list {
		if !d.Enabled {
			continue
		}
		h, err := s.opts.Services.Destinations.Health(r.Context(), r.Principal, d.ID)
		if err != nil {
			return nil, since, err
		}
		if !h.FailingSince.IsZero() {
			names = append(names, core.Visible(d.Name, 60))
			if since.IsZero() || h.FailingSince.Before(since) {
				since = h.FailingSince
			}
		}
	}
	return names, since, nil
}
