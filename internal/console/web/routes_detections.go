package web

// detectionRoutes show what the active content can check. Service: Content.
func (s *Server) detectionRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/detections", Access: viewer, Handler: s.detections, Page: "detections"},
		{Method: get, Pattern: "/detections/{id}", Access: viewer, Handler: s.detection, Page: "detection"},
	}
}
