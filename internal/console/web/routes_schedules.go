package web

// scheduleRoutes manage scan schedules. Service: Schedules.
func (s *Server) scheduleRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/schedules", Access: operator, Handler: s.scheduleList},
		{Method: get, Pattern: "/schedules/new", Access: operator, Handler: s.scheduleNew},
		{Method: post, Pattern: "/schedules", Access: operator, Handler: s.scheduleCreate},
		{Method: get, Pattern: "/schedules/{id}", Access: operator, Handler: s.scheduleShow},
		{Method: post, Pattern: "/schedules/{id}", Access: operator, Handler: s.scheduleUpdate},
		{Method: post, Pattern: "/schedules/{id}/run", Access: operator, Handler: s.scheduleRun},
		{Method: post, Pattern: "/schedules/{id}/delete", Access: operator, Handler: s.scheduleDelete},
	}
}
