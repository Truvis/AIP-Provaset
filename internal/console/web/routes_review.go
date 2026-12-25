package web

// reviewRoutes are the review workspace. Admin does not include reviewer
// (decision C6). Service: Reviews.
func (s *Server) reviewRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/review", Access: reviewer, Handler: s.reviewList},
		{Method: get, Pattern: "/review/{id}", Access: reviewer, Handler: s.reviewShow},
		{Method: post, Pattern: "/review/{id}/evaluate", Access: reviewer, Handler: s.reviewEvaluate}, // reads a machine now, stores nothing
		{Method: post, Pattern: "/review/{id}", Access: reviewer, Handler: s.reviewDecide},            // approve or reject
	}
}
