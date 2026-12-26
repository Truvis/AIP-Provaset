package web

// taskRoutes are the pages of the work: tasks, what waits for the reader,
// watches, comments and questions. Services: Tasks, Comments, ForMe, Requests.
func (s *Server) taskRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/tasks", Access: viewer, Handler: s.taskList}, // ?as=board
		{Method: post, Pattern: "/tasks", Access: operator, Handler: s.taskMake},
		{Method: get, Pattern: "/tasks/new", Access: operator, Handler: s.taskNew},
		{Method: get, Pattern: "/tasks/{id}", Access: viewer, Handler: s.taskShow},
		{Method: post, Pattern: "/tasks/{id}", Access: contributor, Handler: s.taskChange}, // state, assignee, date, ticket
		{Method: post, Pattern: "/tasks/{id}/machines", Access: operator, Handler: s.taskGrow},
		{Method: post, Pattern: "/tasks/{id}/check", Access: contributor, Handler: s.taskCheck},
		{Method: get, Pattern: "/tasks/calendar", Access: viewer, Handler: s.taskCalendar},

		{Method: get, Pattern: "/for-me", Access: viewer, Handler: s.forMeShow},
		{Method: post, Pattern: "/for-me/read", Access: viewer, Handler: s.forMeRead},
		{Method: post, Pattern: "/watches", Access: viewer, Handler: s.watchChange},

		{Method: post, Pattern: "/comments", Access: contributor, Handler: s.commentAdd},
		{Method: post, Pattern: "/comments/{id}", Access: contributor, Handler: s.commentEdit},
		{Method: post, Pattern: "/comments/{id}/remove", Access: admin, Handler: s.commentRemove},
		{Method: post, Pattern: "/requests", Access: viewer, Handler: s.askSend},
		{Method: post, Pattern: "/requests/{id}", Access: contributor, Handler: s.askAnswer},
		{Method: post, Pattern: "/owners", Access: operator, Handler: s.ownerName},
	}
}
