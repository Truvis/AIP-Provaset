package web

// frameRoutes are what the frame of every page needs.
func (s *Server) frameRoutes() []Route {
	return []Route{
		// The own look, from the account and from the switch in the frame.
		{Method: post, Pattern: "/account/appearance", Access: viewer, Handler: s.lookSave},
		// The colours of the organisation. The login needs them, and they hold
		// nothing else.
		{Method: get, Pattern: "/appearance/{file}", Access: Public, Handler: s.organisationStyle},
	}
}
