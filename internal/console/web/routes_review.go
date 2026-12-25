package web

// reviewRoutes are the review workspace. Admin does not include reviewer
// (decision C6). Service: Reviews.
func (s *Server) reviewRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/review", Access: reviewer, Handler: s.review, Page: "review"},
		{Method: get, Pattern: "/review/{id}", Access: reviewer, Handler: s.reviewItem, Page: "review-item"},
		{Method: post, Pattern: "/review/{id}/evaluate", Access: reviewer, Handler: s.tryDetection, Page: "review-item", Form: TryForm{}},
		{Method: post, Pattern: "/review/{id}", Access: reviewer, Handler: s.decideReview, Page: "review-item", Form: ReviewForm{}}, // approve or reject
	}
}
