package web

// scanRoutes start and show scans. The progress of a running scan comes from
// the live route of the API. Service: Scans.
func (s *Server) scanRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/scans", Access: viewer},
		{Method: get, Pattern: "/scans/new", Access: operator},
		{Method: post, Pattern: "/scans", Access: operator},
		{Method: get, Pattern: "/scans/{id}", Access: viewer},
		{Method: get, Pattern: "/scans/{id}/report", Access: viewer},
		{Method: post, Pattern: "/scans/{id}/cancel", Access: operator},
	}
}
