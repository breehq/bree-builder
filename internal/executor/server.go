// Package executor serves an executor's API (ADR 0023). Only the builder
// calls it, with the token it gave the executor's pod. An executor is leased
// to one organization and runs only that organization's steps.
package executor

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/breehq/bree-builder/internal/cache"
	"github.com/breehq/bree-builder/internal/registryauth"
	"github.com/breehq/bree-builder/internal/step"
)

// Server is an executor's HTTP API.
type Server struct {
	Org    string
	Token  string
	Runner *step.Runner
	Cache  *cache.Cache
	// Slots is how many steps run at once.
	Slots int
	Log   *slog.Logger
	// Registry holds the credential the builder issues for Bree's registry,
	// RegistryHost; the executor has no other.
	Registry     *registryauth.Holder
	RegistryHost string

	once sync.Once
	sem  chan struct{}
	mu   sync.Mutex
	busy int
	idle time.Time
}

// Event is one line of a step's stream: a log line, or how it ended.
type Event struct {
	Log    string       `json:"log,omitempty"`
	Result *step.Result `json:"result,omitempty"`
	Error  string       `json:"error,omitempty"`
}

// Status is what the builder reads to place work and to scale.
type Status struct {
	Org   string    `json:"org"`
	Busy  int       `json:"busy"`
	Slots int       `json:"slots"`
	Idle  time.Time `json:"idle_since"`
}

func (s *Server) init() {
	s.once.Do(func() {
		if s.Slots < 1 {
			s.Slots = 1
		}
		s.sem = make(chan struct{}, s.Slots)
		s.idle = time.Now()
	})
}

// Handler returns the API's routes.
func (s *Server) Handler() http.Handler {
	s.init()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /v1/status", s.auth(s.status))
	mux.HandleFunc("GET /v1/layers/{diff}", s.auth(s.hasLayer))
	mux.HandleFunc("POST /v1/steps", s.auth(s.runStep))
	mux.HandleFunc("PUT /v1/registry-credential", s.auth(s.setCredential))
	return mux
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || s.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	st := Status{Org: s.Org, Busy: s.busy, Slots: s.Slots, Idle: s.idle}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) hasLayer(w http.ResponseWriter, r *http.Request) {
	if s.Cache.Has(s.Org, "sha256:"+r.PathValue("diff")) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (s *Server) setCredential(w http.ResponseWriter, r *http.Request) {
	var c registryauth.Credential
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&c); err != nil {
		http.Error(w, "bad credential: "+err.Error(), http.StatusBadRequest)
		return
	}
	if s.Registry == nil || c.Registry != s.RegistryHost {
		http.Error(w, "this executor reaches only "+s.RegistryHost, http.StatusBadRequest)
		return
	}
	s.Registry.Set(c)
	log := s.Log
	if !c.Expires.IsZero() {
		log = log.With("expires", c.Expires)
	}
	log.Info("registry credential received")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) runStep(w http.ResponseWriter, r *http.Request) {
	var req step.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "bad step: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Org != s.Org {
		http.Error(w, "this executor runs only "+s.Org+"'s steps", http.StatusForbidden)
		return
	}
	select {
	case s.sem <- struct{}{}:
	default:
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	defer func() { <-s.sem }()
	s.track(1)
	defer s.track(-1)

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	var mu sync.Mutex
	emit := func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(e)
		_, _ = w.Write(append(b, '\n'))
		if flusher != nil {
			flusher.Flush()
		}
	}

	log := s.Log.With("org_id", req.Org, "step", req.ID)
	log.Info("step started", "layers", len(req.Layers), "services", len(req.Services))
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	res, err := s.Runner.Run(ctx, req, lineWriter(func(line string) { emit(Event{Log: line}) }))
	if err != nil {
		log.Error("step failed", "error", err)
		emit(Event{Error: err.Error()})
		return
	}
	log.Info("step ended", "exit", res.Exit, "seconds", res.Duration.Seconds())
	emit(Event{Result: &res})
}

func (s *Server) track(delta int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busy += delta
	if s.busy == 0 {
		s.idle = time.Now()
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type lineWriter func(string)

func (f lineWriter) Write(p []byte) (int, error) {
	for _, line := range strings.SplitAfter(string(p), "\n") {
		if line = strings.TrimRight(line, "\n"); line != "" {
			f(line)
		}
	}
	return len(p), nil
}
