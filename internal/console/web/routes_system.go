package web

import (
	"context"
	"io"
	"net/http"
	"time"
)

// systemRoutes need no session and no user.
func (s *Server) systemRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/healthz", Access: Always, Handler: s.health},
		{Method: get, Pattern: "/static/{path...}", Access: Always, Handler: s.serveStatic},
	}
}

// health says "ok" or "unavailable" and nothing else.
func (s *Server) health(w http.ResponseWriter, r *Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.opts.Health(ctx); err != nil {
		s.log.Error("health check failed", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, err = io.WriteString(w, "unavailable\n")
		return ignoreWrite(err)
	}
	_, err := io.WriteString(w, "ok\n")
	return ignoreWrite(err)
}

// ignoreWrite drops an error of writing the answer: the client has gone, and
// there is nobody left to tell.
func ignoreWrite(error) error { return nil }
