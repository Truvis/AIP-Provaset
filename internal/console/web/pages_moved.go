package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"

	"provaset/internal/console/core"
)

// Places of before design A that have to be looked up (Moved.Find).

func (s *Server) ofFinding(r *Request) (string, error) {
	return s.ofThing(r, s.opts.Services.Vulnerabilities.OfFinding)
}

func (s *Server) ofTask(r *Request) (string, error) {
	return s.ofThing(r, s.opts.Services.Vulnerabilities.OfTask)
}

func (s *Server) ofException(r *Request) (string, error) {
	return s.ofThing(r, s.opts.Services.Vulnerabilities.OfException)
}

type thingFinder func(ctx context.Context, p core.Principal, id string) (key string, err error)

// ofThing leads to the vulnerability that something belongs to.
func (s *Server) ofThing(r *Request, find thingFinder) (string, error) {
	id, err := r.PathID()
	if err != nil {
		return "", err
	}
	key, err := find(r.Context(), r.Principal, id)
	if err != nil {
		return "", err
	}
	return vulnHref(key), nil
}

// fixMoved leads to the vulnerability of a fix. The old key names one of its parts, such as
// the restart after the update.
func (s *Server) fixMoved(r *Request) (string, error) {
	fix, err := core.ParseFixKey(r.PathValue("key"))
	if err != nil {
		return "", core.NotFoundf("This vulnerability does not exist, or no longer.")
	}
	return vulnHref(core.VulnKey(fix)), nil
}

// findingsMoved takes the parts of an old filter over that the new list has. The others fall
// away, so a link shows more than before and never less.
func (s *Server) findingsMoved(r *Request) (string, error) {
	old, q := r.URL.Query(), url.Values{}
	copied := func(from, to string, known ...string) {
		for _, v := range old[from] {
			if slices.Contains(known, v) && !slices.Contains(q[to], v) {
				q.Add(to, v)
			}
		}
	}
	severities := []string{"critical", "high", "medium", "low", "info"}
	copied("priority", "sev", severities...)
	copied("severity", "sev", severities...)
	for _, v := range old["state"] {
		if st := map[string]string{"accepted": "accepted", "false_alarm": "false_alarm", "resolved": "fixed", "retired": "fixed"}[v]; st != "" {
			q.Set("st", st)
		}
	}
	if old.Get("kev") == "true" || slices.Contains(old["attacks"], "exploited") {
		q.Add("more", "attacked")
	}
	if old.Get("overdue") == "true" {
		q.Add("more", "late")
	}
	for _, name := range []string{"owner", "tag"} {
		if v := old.Get(name); v != "" {
			q.Set(name, core.Visible(v, 100))
		}
	}
	if id := old.Get("machine"); core.ValidID(id) {
		q.Set("machine", id)
	}
	if text := cmp.Or(old.Get("q"), old.Get("detection"), old.Get("product")); text != "" {
		q.Set("q", core.Visible(text, maxSearch))
	}
	return address("/vulnerabilities", q), nil
}

// tasksMoved leads to the own work or to all of it.
func (s *Server) tasksMoved(r *Request) (string, error) {
	if r.URL.Query().Get("who") == "mine" {
		return "/vulnerabilities?who=me", nil
	}
	return "/vulnerabilities", nil
}

// activityMoved leads to the audit log, for who may read it.
func (s *Server) activityMoved(r *Request) (string, error) {
	if s.mayOpen(r.Principal, "/settings/audit") {
		return "/settings/audit", nil
	}
	return "/", nil
}

// whyMoved leads to the page of the number that somebody asked about.
func (s *Server) whyMoved(r *Request) (string, error) {
	if cve := r.URL.Query().Get("cve"); cveNumber.MatchString(cve) {
		return flawHref(cve), nil
	}
	id, err := r.PathID()
	return "/machines/" + id, err
}

// cveMoved answers the old box "Are we affected by it?".
func (s *Server) cveMoved(r *Request) (string, error) {
	return address("/search", url.Values{"q": r.URL.Query()["q"]}), nil
}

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

// toMachine leads to the first tab of a machine while another one is not built yet.
func (s *Server) toMachine(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	http.Redirect(w, r.Request, "/machines/"+id, http.StatusFound)
	return nil
}

// scanPart reads the last part of an address below a scan.
func (s *Server) scanPart(w http.ResponseWriter, r *Request) error {
	if r.PathValue("what") == "report" {
		return s.scanReport(w, r)
	}
	return core.NotFoundf("There is no such page.")
}

func (s *Server) scanDo(w http.ResponseWriter, r *Request) error {
	if r.PathValue("what") == "cancel" {
		return s.scanCancel(w, r)
	}
	return core.NotFoundf("There is no such page.")
}
