package web

import "provaset/internal/policy"

// TestRulesBody are the rules that take the place of all others.
type TestRulesBody struct {
	Policies []policy.Rule `json:"policies"`
}

func (s *Server) apiTestRules(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.TestRules(r.Context(), r.Principal)
}

func (s *Server) apiSetTestRules(r *Request) (any, error) {
	var in TestRulesBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.SetTestRules(r.Context(), r.Principal, in.Policies)
}
