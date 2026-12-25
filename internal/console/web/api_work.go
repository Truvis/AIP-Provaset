package web

import (
	"net/http"
	"strings"

	"provaset/internal/console/core"
)

// The JSON API of updates, exceptions, detections and the search box.

func (s *Server) apiSearch(w http.ResponseWriter, r *Request) error {
	text := strings.TrimSpace(r.URL.Query().Get("q"))
	switch {
	case text == "":
		return core.Invalidf("q", "Give the text to look for as q.")
	case len([]rune(text)) > maxSearch:
		return core.Invalidf("q", "Search for at most %d characters.", maxSearch)
	}
	found, err := s.opts.Services.Dashboard.Search(r.Context(), r.Principal, text)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, found)
}

// apiFixes lists the updates and the groups that no update ends, of every kind.
// Without a state it counts what is open.
func (s *Server) apiFixes(w http.ResponseWriter, r *Request) error {
	f, err := core.ParseFindingFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Findings.Fixes(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiFix(w http.ResponseWriter, r *Request) error {
	fix, err := r.PathFix()
	if err != nil {
		return err
	}
	g, err := s.opts.Services.Findings.Fix(r.Context(), r.Principal, fix.Key())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, g)
}

func (s *Server) apiExceptions(w http.ResponseWriter, r *Request) error {
	f, err := core.ParseExceptionFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Exceptions.List(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiException(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Exceptions.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, x)
}

func (s *Server) apiExceptionFindings(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Exceptions.Covered(r.Context(), r.Principal, id, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

// apiExceptionIDs checks which exceptions a call names.
func apiExceptionIDs(ids []string, problems *core.Problems) {
	switch {
	case len(ids) == 0:
		problems.Addf("ids", "Name at least one exception.")
	case len(ids) > core.MaxSelection:
		problems.Addf("ids", "At most %d exceptions can be named in one call.", core.MaxSelection)
	}
	for _, id := range ids {
		if !core.ValidID(id) {
			problems.Addf("ids", "%q is no id of an exception.", core.Visible(id, 40))
		}
	}
}

func (s *Server) apiExceptionExtend(w http.ResponseWriter, r *Request) error {
	var in struct {
		IDs       []string `json:"ids"`
		Reason    string   `json:"reason"`
		ExpiresAt string   `json:"expires_at"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	var problems core.Problems
	apiExceptionIDs(in.IDs, &problems)
	until, err := apiTime("expires_at", in.ExpiresAt)
	problems.Add(err)
	problems.Add(core.CheckExceptionTerms(in.Reason, until, r.Now))
	if err := problems.Err(); err != nil {
		return err
	}
	if err := s.opts.Services.Exceptions.Extend(r.Context(), r.Principal, in.IDs, in.Reason, until); err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]int{"extended": len(in.IDs)})
}

func (s *Server) apiExceptionRevoke(w http.ResponseWriter, r *Request) error {
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	var problems core.Problems
	apiExceptionIDs(in.IDs, &problems)
	if err := problems.Err(); err != nil {
		return err
	}
	if err := s.opts.Services.Exceptions.Revoke(r.Context(), r.Principal, in.IDs); err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]int{"revoked": len(in.IDs)})
}

func (s *Server) apiDetections(w http.ResponseWriter, r *Request) error {
	f, err := core.ParseDetectionFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Content.Detections(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiDetection(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	if len(id) > 200 {
		return core.NotFoundf("There is no such detection.")
	}
	d, err := s.opts.Services.Content.Detection(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, d)
}
