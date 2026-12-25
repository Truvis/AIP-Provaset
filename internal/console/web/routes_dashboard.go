package web

// dashboardRoutes are the start page and the search box of the header.
// Service: Dashboard.
func (s *Server) dashboardRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/{$}", Access: viewer, Handler: s.overview, Page: "overview"},
		{Method: get, Pattern: "/search", Access: viewer, Handler: s.search, Page: "search"},
	}
}
