package web

// taskRoutes are the pages of the work: tasks, what waits for the reader,
// watches, comments and questions. Services: Tasks, Comments, ForMe, Requests.
//
// A page that is not built yet says Coming. It answers "not built yet" after the
// checks of every other page, and no link of the frame leads to it. Whoever
// builds it writes the handler in the place of Coming.
func (s *Server) taskRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/tasks", Access: viewer, Coming: true}, // ?as=board
		{Method: post, Pattern: "/tasks", Access: operator, Coming: true},
		{Method: get, Pattern: "/tasks/new", Access: operator, Coming: true},
		{Method: get, Pattern: "/tasks/{id}", Access: viewer, Coming: true},
		{Method: post, Pattern: "/tasks/{id}", Access: contributor, Coming: true}, // state, assignee, date, ticket
		{Method: post, Pattern: "/tasks/{id}/machines", Access: operator, Coming: true},
		{Method: post, Pattern: "/tasks/{id}/check", Access: contributor, Coming: true},
		{Method: get, Pattern: "/tasks/calendar", Access: viewer, Handler: s.taskCalendar},

		{Method: get, Pattern: "/for-me", Access: viewer, Coming: true},
		{Method: post, Pattern: "/for-me/read", Access: viewer, Coming: true},
		{Method: post, Pattern: "/watches", Access: viewer, Coming: true},

		{Method: post, Pattern: "/comments", Access: contributor, Coming: true},
		{Method: post, Pattern: "/comments/{id}", Access: contributor, Coming: true},
		{Method: post, Pattern: "/comments/{id}/remove", Access: admin, Coming: true},
		{Method: post, Pattern: "/requests", Access: viewer, Coming: true},
		{Method: post, Pattern: "/requests/{id}", Access: contributor, Coming: true},
		{Method: post, Pattern: "/owners", Access: operator, Coming: true},
	}
}
