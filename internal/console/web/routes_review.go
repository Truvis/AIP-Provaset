package web

// reviewRoutes are the review workspace. Admin does not include reviewer
// (decision C6). Service: Reviews.
func (s *Server) reviewRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/review", Access: reviewer},
		{Method: get, Pattern: "/review/{id}", Access: reviewer},
		{Method: post, Pattern: "/review/{id}/evaluate", Access: reviewer},
		{Method: post, Pattern: "/review/{id}", Access: reviewer}, // approve or reject
	}
}
