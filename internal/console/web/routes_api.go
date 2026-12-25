package web

// apiRoutes are the JSON API of CONSOLE.md section 12. docs/openapi.yaml
// describes them, and a test compares both.
func (s *Server) apiRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/api/v1/machines", Access: viewer},
		{Method: post, Pattern: "/api/v1/machines", Access: operator},
		{Method: get, Pattern: "/api/v1/machines/{id}", Access: viewer},
		{Method: patch, Pattern: "/api/v1/machines/{id}", Access: operator},
		{Method: remove, Pattern: "/api/v1/machines/{id}", Access: operator},

		{Method: get, Pattern: "/api/v1/credentials", Access: operator},

		{Method: get, Pattern: "/api/v1/scans", Access: viewer},
		{Method: post, Pattern: "/api/v1/scans", Access: operator},
		{Method: get, Pattern: "/api/v1/scans/{id}", Access: viewer},
		{Method: get, Pattern: "/api/v1/scans/{id}/targets", Access: viewer},
		{Method: get, Pattern: "/api/v1/scans/{id}/progress", Access: viewer, Live: true},
		{Method: get, Pattern: "/api/v1/scans/{id}/report", Access: viewer},
		{Method: post, Pattern: "/api/v1/scans/{id}/cancel", Access: operator},

		{Method: get, Pattern: "/api/v1/findings", Access: viewer},
		{Method: get, Pattern: "/api/v1/findings/{id}", Access: viewer},
		{Method: get, Pattern: "/api/v1/findings/{id}/history", Access: viewer},

		{Method: get, Pattern: "/api/v1/schedules", Access: operator},
		{Method: post, Pattern: "/api/v1/schedules", Access: operator},
		{Method: get, Pattern: "/api/v1/schedules/{id}", Access: operator},
		{Method: patch, Pattern: "/api/v1/schedules/{id}", Access: operator},
		{Method: remove, Pattern: "/api/v1/schedules/{id}", Access: operator},

		{Method: get, Pattern: "/api/v1/detections", Access: viewer},
		{Method: get, Pattern: "/api/v1/detections/{id}", Access: viewer},

		{Method: get, Pattern: "/api/v1/content", Access: viewer},
		{Method: post, Pattern: "/api/v1/content/pull", Access: operator},
	}
}
