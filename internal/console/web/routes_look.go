package web

// frameRoutes are what the frame of every page needs.
func (s *Server) frameRoutes() []Route {
	return []Route{
		// The menu for the look in the head of every page. The page of the
		// appearance has the same fields.
		{Method: post, Pattern: "/account/appearance", Access: viewer, Handler: s.lookSave},
	}
}
