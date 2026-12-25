package web

// findingRoutes are the findings and the accepted risks. Services: Findings,
// Exceptions.
func (s *Server) findingRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/findings", Access: viewer},
		{Method: get, Pattern: "/findings/export", Access: viewer},
		{Method: get, Pattern: "/findings/{id}", Access: viewer},
		{Method: post, Pattern: "/findings/{id}/accept", Access: operator},
		{Method: post, Pattern: "/exceptions/{id}/revoke", Access: operator},
	}
}
