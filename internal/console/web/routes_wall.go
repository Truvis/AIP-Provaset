package web

// wallRoutes are the screen on a wall. It shows its key instead of a session. No
// role comes out of it: Walls.Screen is the only thing that reads the key. The
// pages that give a key stand below /settings.
func (s *Server) wallRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/wall", Access: Public, Live: true, Handler: s.wallShow},
		{Method: get, Pattern: "/wall/data", Access: Public, Live: true, Handler: s.wallData},
		{Method: get, Pattern: "/wall/open", Access: Public, Handler: s.wallOpen},
	}
}
