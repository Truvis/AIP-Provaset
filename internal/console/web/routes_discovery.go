package web

// discoveryRoutes find machines on allowed networks. Service: Discoveries.
func (s *Server) discoveryRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/discovery", Access: operator, Handler: s.discoveryShow},
		{Method: post, Pattern: "/discovery", Access: operator, Handler: s.discoveryStart},
		{Method: get, Pattern: "/discovery/{id}", Access: operator, Handler: s.discoveryRun},
		{Method: post, Pattern: "/discovery/{id}/cancel", Access: operator, Handler: s.discoveryCancel},
		{Method: post, Pattern: "/discovery/take-back", Access: operator, Handler: s.discoveryTakeBack}, // an address that was left out
		{Method: post, Pattern: "/discovery/{id}/leave-out", Access: operator, Handler: s.discoveryLeave},
		{Method: post, Pattern: "/discovery/{id}/add", Access: operator, Handler: s.discoveryAdd}, // picked hosts become machines
	}
}
