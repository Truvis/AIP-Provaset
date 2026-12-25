package web

import (
	"net/http"

	"provaset/internal/console/core"
)

// The JSON API of reports, of the detection content and of the due dates. It
// calls the same services as the pages.

func (s *Server) apiReports(w http.ResponseWriter, r *Request) error {
	f, err := readReportFilter(r.URL.Query(), r.Now)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Reports.Find(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

// apiReportCreate takes a core.ReportDefinition and answers with the reports
// that are being made: one, or one for each owner.
func (s *Server) apiReportCreate(w http.ResponseWriter, r *Request) error {
	var d core.ReportDefinition
	if err := ReadJSON(r, &d); err != nil {
		return err
	}
	if err := d.Check(r.Now); err != nil {
		return err
	}
	made, err := s.opts.Services.Reports.Create(r.Context(), r.Principal, d)
	if err != nil {
		return err
	}
	return apiMade(w, made)
}

func apiMade(w http.ResponseWriter, made []core.Report) error {
	if len(made) == 1 {
		w.Header().Set("Location", "/api/v1/reports/"+made[0].ID)
	}
	return WriteJSON(w, http.StatusAccepted, core.List[core.Report]{Items: append([]core.Report{}, made...)})
}

func (s *Server) apiReport(w http.ResponseWriter, r *Request) error {
	x, err := s.reportOf(r)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, x)
}

// apiReportKeep takes {"keep": true} or {"keep": false}.
func (s *Server) apiReportKeep(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var in struct {
		Keep *bool `json:"keep"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	if in.Keep == nil {
		return core.Invalidf("keep", "Say whether the report is kept: true or false.")
	}
	if err := s.opts.Services.Reports.Keep(r.Context(), r.Principal, id, *in.Keep); err != nil {
		return err
	}
	return s.apiReport(w, r)
}

func (s *Server) apiReportDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Reports.Delete(r.Context(), r.Principal, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) apiReportTemplates(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Reports.Templates(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiReportPlans(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Reports.Plans(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiReportPlanRun(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	made, err := s.opts.Services.Reports.RunPlan(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return apiMade(w, made)
}

// ---------- detection content ----------

func (s *Server) apiContent(w http.ResponseWriter, r *Request) error {
	status, err := s.opts.Services.Content.Status(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, status)
}

func (s *Server) apiContentPull(w http.ResponseWriter, r *Request) error {
	status, err := s.opts.Services.Content.Pull(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, status)
}

// ---------- due dates ----------

func (s *Server) apiTargets(w http.ResponseWriter, r *Request) error {
	policy, err := s.opts.Services.Targets.Current(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, policy)
}

// apiTargetsSet takes {"rules": [...], "off": false} and answers with the new
// version and the number of findings that have another date.
func (s *Server) apiTargetsSet(w http.ResponseWriter, r *Request) error {
	var in struct {
		Rules []core.TargetRule `json:"rules"`
		Off   bool              `json:"off"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	policy, n, err := s.opts.Services.Targets.Set(r.Context(), r.Principal, in.Rules, in.Off)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]any{"policy": policy, "changed": n})
}
