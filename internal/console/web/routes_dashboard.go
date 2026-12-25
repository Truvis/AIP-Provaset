package web

// dashboardRoutes is the start page. Service: Dashboard.
func (s *Server) dashboardRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/{$}", Access: viewer},
	}
}
