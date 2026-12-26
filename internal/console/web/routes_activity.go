package web

// activityRoutes are the time line of what happened. Service: Activity.
func (s *Server) activityRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/activity", Access: viewer, Coming: true},
		{Method: get, Pattern: "/activity/export", Access: viewer, Handler: s.activityExport},
	}
}
