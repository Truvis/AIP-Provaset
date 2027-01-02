package web

import (
	"net/http"
	"time"

	"provaset/internal/console/core"
)

// inUseAPI is what a machine runs and has, and the list of things to fix.
func (s *Server) inUseAPI() []Route {
	return []Route{
		{Method: get, Pattern: "/api/v1/to-fix", Access: viewer, Handler: s.answer(s.apiToFix),
			Doc: Doc{Summary: "The things to fix, one for each update, setting, or package without an update. What somebody should do first is at the top: flaws in what is in use, then attacked ones, then by severity. " +
				"Without a state only open findings count, and without a verdict those are left out that nobody can decide", Query: parameters(findingParameters, pageParameters), Answer: core.List[core.FixGroup]{}}},
		{Method: get, Pattern: "/api/v1/to-fix/counts", Access: viewer, Handler: s.answer(s.apiToFixCounts),
			Doc: Doc{Summary: "The numbers above the things to fix", Query: findingParameters, Answer: core.ToFixCounts{}}},
		{Method: get, Pattern: "/api/v1/machines/{id}/contents", Access: viewer, Handler: s.answer(s.apiContents),
			Doc: Doc{Summary: "What ran on a machine and what was installed there when the last good scan read it: programs with package, version, account, start and ports, the kernel, and every package", Answer: core.MachineContents{}}},
		{Method: get, Pattern: "/api/v1/machines/{id}/contents/changes", Access: viewer, Handler: s.answer(s.apiContentsChanges),
			Doc: Doc{Summary: "What scans saw otherwise than the ones before them, the newest first", Query: pageParameters, Answer: core.List[core.ContentsChanges]{}}},
		{Method: get, Pattern: "/api/v1/machines/{id}/contents/export", Access: viewer, Handler: s.contentsExport,
			Doc: Doc{Summary: "One list of what a machine has", Query: []string{"list: package, program or port"}, File: "text/csv"}},
	}
}

func (s *Server) apiToFix(r *Request) (any, error) {
	f, err := core.ParseFindingFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.InUse.ToFix(r.Context(), r.Principal, f, r.Page())
}

func (s *Server) apiToFixCounts(r *Request) (any, error) {
	f, err := core.ParseFindingFilter(r.URL.Query())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.InUse.CountToFix(r.Context(), r.Principal, f)
}

func (s *Server) apiContents(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.InUse.Contents(r.Context(), r.Principal, id)
}

func (s *Server) apiContentsChanges(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.InUse.Changes(r.Context(), r.Principal, id, r.Page())
}

func (s *Server) contentsExport(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	q, err := apiQuery(r, "list")
	if err != nil {
		return err
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: "text/csv; charset=utf-8", name: "provaset-machine-" + r.Now.UTC().Format(time.DateOnly) + ".csv"}
	if _, err := s.opts.Services.InUse.ExportContents(r.Context(), r.Principal, id, core.ContentsKind(q.Get("list")), out); err != nil {
		return err
	}
	out.start()
	return nil
}
