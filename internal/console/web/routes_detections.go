package web

// detectionRoutes show what the active content can check. Service: Content.
func (s *Server) detectionRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/detections", Access: viewer, Handler: s.detections},
		{Method: get, Pattern: "/detections/export", Access: viewer, Handler: s.detectionExport},
		{Method: get, Pattern: "/detections/quality", Access: viewer, Handler: s.quality},
		{Method: get, Pattern: "/detections/quality/export", Access: viewer, Handler: s.qualityFile}, // ?list=detections or packages
		{Method: get, Pattern: "/detections/{id}", Access: viewer, Handler: s.detectionShow},
		{Method: get, Pattern: "/detections/{id}/runs", Access: viewer, Handler: s.detectionRuns},
	}
}
