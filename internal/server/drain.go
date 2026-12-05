package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// Shutdown drains the builder: readiness fails and new builds are refused
// with a retryable 503, while running builds, and the callers following them,
// carry on. Once they finish, or drain ends, srv stops. A build still running
// then is lost, and the core runs it again on the next builder. It reports
// whether every build finished.
func (s *Server) Shutdown(srv *http.Server, drain time.Duration) bool {
	start := time.Now()
	s.draining.Store(true)
	running := s.jobs.Drain()
	slog.Info("shutdown started", "phase", "draining", "builds", running, "drain_seconds", drain.Seconds())

	ctx, cancel := context.WithTimeout(context.Background(), drain)
	defer cancel()
	if err := s.jobs.Wait(ctx); err != nil {
		slog.Warn("shutdown forced: builds outlasted the drain", "phase", "forced", "builds", s.jobs.Drain(), "seconds", time.Since(start).Seconds())
		srv.Close()
		return false
	}

	// Followers write each build's last event, then their requests end.
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		slog.Warn("shutdown forced: requests outlasted the drain", "phase", "forced", "builds", 0, "seconds", time.Since(start).Seconds())
		srv.Close()
		return false
	}
	slog.Info("shutdown finished", "phase", "stopped", "seconds", time.Since(start).Seconds())
	return true
}
