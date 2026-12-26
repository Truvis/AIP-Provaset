package web

import (
	"net/http"

	"provaset/internal/console/core"
)

// discoveryAPI are the routes of the API for searches of networks. The pages
// come from the same services: docs/CONSOLE_API.md section 10.4 describes what
// each field means and which words the pages have to find for it.
func (s *Server) discoveryAPI() []Route {
	return []Route{
		{Method: get, Pattern: "/api/v1/discovery-networks", Access: operator, Handler: s.answer(s.apiDiscoveryNetworks), Doc: Doc{Summary: "The networks of the configuration with their names, their profiles of care and their hours", Answer: core.List[core.SearchNetwork]{}}},
		{Method: get, Pattern: "/api/v1/discoveries", Access: operator, Handler: s.answer(s.apiDiscoveries), Doc: Doc{Summary: "List searches for devices, the last one first", Query: pageParameters, Answer: core.List[core.Discovery]{}}},
		{Method: post, Pattern: "/api/v1/discoveries", Access: operator, Handler: s.answer(s.apiStartDiscovery),
			Doc: Doc{Summary: "Search a network. Without ports the profile of the network decides, which is the better choice", Body: core.NewDiscovery{}, Answer: core.Discovery{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/discoveries/{id}", Access: operator, Live: true, Handler: s.answer(s.apiDiscovery), Doc: Doc{Summary: "The progress of a search for machines", Answer: core.Discovery{}}},
		{Method: post, Pattern: "/api/v1/discoveries/{id}/cancel", Access: operator, Handler: s.answer(s.apiCancelDiscovery), Doc: Doc{Summary: "Stop a search. Every connection of it ends within seconds, and what was found stays", Answer: core.Discovery{}}},
		{Method: get, Pattern: "/api/v1/discoveries/{id}/hosts", Access: operator, Handler: s.answer(s.apiDiscoveredHosts), Doc: Doc{Summary: "The devices that a search has found, by address, with what they say about themselves", Query: pageParameters, Answer: core.List[core.DiscoveredHost]{}}},
		{Method: get, Pattern: "/api/v1/discoveries/{id}/record", Access: operator, Handler: s.discoveryRecord, Doc: Doc{Summary: "Everything that a search has sent, one line of JSON for each ping, connection and question", File: "application/x-ndjson"}},
	}
}

func (s *Server) apiDiscoveryNetworks(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	list, err := s.opts.Services.Discoveries.NamedNetworks(r.Context(), r.Principal)
	return core.List[core.SearchNetwork]{Items: list}, err
}

func (s *Server) apiDiscoveries(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Discoveries.List(r.Context(), r.Principal, r.Page())
}

func (s *Server) apiStartDiscovery(r *Request) (any, error) {
	var in core.NewDiscovery
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Discoveries.Start(r.Context(), r.Principal, in)
}

func (s *Server) apiCancelDiscovery(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	if err := s.opts.Services.Discoveries.Cancel(r.Context(), r.Principal, id); err != nil {
		return nil, err
	}
	return s.opts.Services.Discoveries.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiDiscoveredHosts(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Discoveries.Hosts(r.Context(), r.Principal, id, r.Page())
}

func (s *Server) discoveryRecord(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: "application/x-ndjson", name: "provaset-search-" + id + ".jsonl"}
	if err := s.opts.Services.Discoveries.Record(r.Context(), r.Principal, id, out); err != nil {
		if out.started {
			return ignoreWrite(err)
		}
		return err
	}
	out.start() // also for a search that has sent nothing yet
	return nil
}
