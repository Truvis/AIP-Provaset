package web

// scheduleRoutes manage scan schedules. Service: Schedules.
func (s *Server) scheduleRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/schedules", Access: operator, Handler: s.schedules, Page: "schedules"},
		{Method: get, Pattern: "/schedules/new", Access: operator, Handler: s.scheduleNew, Page: "schedule"},
		{Method: post, Pattern: "/schedules", Access: operator, Handler: s.saveSchedule, Page: "schedule", Form: ScheduleForm{}},
		{Method: get, Pattern: "/schedules/{id}", Access: operator, Handler: s.schedule, Page: "schedule"},
		{Method: post, Pattern: "/schedules/{id}", Access: operator, Handler: s.saveSchedule, Page: "schedule", Form: ScheduleForm{}},
		{Method: post, Pattern: "/schedules/{id}/run", Access: operator, Handler: s.runSchedule, Form: struct{}{}},
		{Method: post, Pattern: "/schedules/{id}/delete", Access: operator, Handler: s.deleteSchedule, Form: struct{}{}},
	}
}
