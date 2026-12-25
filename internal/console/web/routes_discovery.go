package web

// discoveryRoutes find machines on allowed networks. Service: Discoveries.
func (s *Server) discoveryRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/discovery", Access: operator},
		{Method: post, Pattern: "/discovery", Access: operator},
		{Method: get, Pattern: "/discovery/{id}", Access: operator},
		{Method: post, Pattern: "/discovery/{id}/cancel", Access: operator},
		{Method: post, Pattern: "/discovery/{id}/add", Access: operator}, // picked hosts become machines
	}
}
