package web

// activityRoutes are the time line of what happened. Service: Activity.
func (s *Server) activityRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/activity", Access: viewer, Handler: s.activityShow}, // ?group=machine
		{Method: get, Pattern: "/activity/save-view", Access: viewer, Handler: s.activityViewNew},
		{Method: post, Pattern: "/activity/save-view", Access: viewer, Handler: s.activityViewSave},
		{Method: get, Pattern: "/activity/export", Access: viewer, Handler: s.activityExport},
	}
}
