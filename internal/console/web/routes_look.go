package web

// frameRoutes are what the frame of every page needs.
func (s *Server) frameRoutes() []Route {
	return []Route{
		// The menu for the look in the head of every page. The page of the
		// appearance has the same fields.
		{Method: post, Pattern: "/account/appearance", Access: viewer, Handler: s.lookSave},
		{Method: get, Pattern: "/account/appearance", Access: viewer, Handler: s.appearance},
		// The colours of the organisation. The login needs them, and they hold
		// nothing else.
		{Method: get, Pattern: "/appearance/{file}", Access: Public, Handler: s.organisationStyle},
	}
}
