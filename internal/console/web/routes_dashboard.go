package web

// dashboardRoutes are the dashboard and the search of the head. Services: Dashboard,
// Vulnerabilities.
func (s *Server) dashboardRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/{$}", Access: viewer, Handler: s.home},
		{Method: get, Pattern: "/search", Access: viewer, Handler: s.search},
		{Method: get, Pattern: "/search/suggest", Access: viewer, Live: true, Handler: s.searchSuggest},
	}
}

func (s *Server) dashboardMoved() []Moved {
	return []Moved{
		{From: "/for-me", Access: viewer, To: "/vulnerabilities?who=me"},
		{From: "/activity", Access: viewer, Find: s.activityMoved},
		{From: "/activity/export", Access: viewer, Find: s.activityMoved},
		{From: "/activity/save-view", Access: viewer, Find: s.activityMoved},
	}
}
