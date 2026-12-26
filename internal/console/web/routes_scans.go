package web

// scanRoutes start and show scans. The progress of a running scan comes from
// the live route of the API. Service: Scans.
func (s *Server) scanRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/scans", Access: viewer, Handler: s.scanList},
		{Method: get, Pattern: "/scans/export", Access: viewer, Handler: s.scanExport},
		{Method: get, Pattern: "/scans/new", Access: operator, Handler: s.scanNew},
		{Method: post, Pattern: "/scans", Access: operator, Handler: s.scanCreate},
		{Method: get, Pattern: "/scans/{id}", Access: viewer, Handler: s.scanShow},
		{Method: get, Pattern: "/scans/{id}/machines/export", Access: viewer, Handler: s.scanMachineExport},
		{Method: get, Pattern: "/scans/{id}/report", Access: viewer, Handler: s.scanReport},
		{Method: post, Pattern: "/scans/{id}/cancel", Access: operator, Handler: s.scanCancel},
		{Method: get, Pattern: "/stop", Access: operator, Urgent: true, Handler: s.stopShow},
		{Method: post, Pattern: "/stop", Access: operator, Urgent: true, Handler: s.stopAll},
		{Method: post, Pattern: "/stop/lift", Access: operator, Handler: s.stopLift},
	}
}
