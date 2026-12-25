package web

// scheduleRoutes manage scan schedules. Service: Schedules.
func (s *Server) scheduleRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/schedules", Access: operator},
		{Method: get, Pattern: "/schedules/new", Access: operator},
		{Method: post, Pattern: "/schedules", Access: operator},
		{Method: get, Pattern: "/schedules/{id}", Access: operator},
		{Method: post, Pattern: "/schedules/{id}", Access: operator},
		{Method: post, Pattern: "/schedules/{id}/run", Access: operator},
		{Method: post, Pattern: "/schedules/{id}/delete", Access: operator},
	}
}
