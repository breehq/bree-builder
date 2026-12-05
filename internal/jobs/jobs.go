// Package jobs runs builds independently of the requests that start them
// (ADR 0023). A build is a job keyed by its id: a request for a running job
// attaches to it and replays its events from where the caller left off, a
// dropped connection doesn't stop it, and a cancel does.
package jobs

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrDraining refuses a new job while the builder shuts down.
var ErrDraining = errors.New("the builder is shutting down")

// Keep is how long a finished job's events stay, for callers reattaching.
const Keep = time.Hour

// Job is one running or finished build.
type Job struct {
	ID, Org string

	mu      sync.Mutex
	events  []map[string]any
	done    bool
	wake    chan struct{}
	cancel  context.CancelFunc
	endedAt time.Time
}

// Emit appends an event, numbered by its position.
func (j *Job) Emit(e map[string]any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	e["seq"] = len(j.events) + 1
	j.events = append(j.events, e)
	close(j.wake)
	j.wake = make(chan struct{})
}

func (j *Job) finish() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.done = true
	j.endedAt = time.Now()
	close(j.wake)
	j.wake = make(chan struct{})
}

// Follow calls fn with each event after seq after, then waits for more until
// the job ends or ctx does. It returns whether the job has ended.
func (j *Job) Follow(ctx context.Context, after int, fn func(map[string]any) error) (bool, error) {
	next := after
	for {
		j.mu.Lock()
		if next > len(j.events) {
			// The caller saw a run of this build from before a restart: replay this one whole.
			next = 0
		}
		pending := append([]map[string]any(nil), j.events[next:]...)
		done, wake := j.done, j.wake
		j.mu.Unlock()
		for _, e := range pending {
			if err := fn(e); err != nil {
				return false, err
			}
			next++
		}
		if done && len(pending) == 0 {
			return true, nil
		}
		if len(pending) > 0 {
			continue
		}
		select {
		case <-wake:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

// Jobs holds the builder's jobs.
type Jobs struct {
	mu       sync.Mutex
	jobs     map[string]*Job
	draining bool
	running  sync.WaitGroup
}

func key(org, id string) string { return org + "/" + id }

// Start runs fn as the job org/id unless it exists, and returns the job and
// whether this call started it. While draining, it only returns existing jobs.
func (s *Jobs) Start(org, id string, fn func(ctx context.Context, j *Job)) (*Job, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs == nil {
		s.jobs = map[string]*Job{}
	}
	s.collect()
	if j, ok := s.jobs[key(org, id)]; ok {
		return j, false, nil
	}
	if s.draining {
		return nil, false, ErrDraining
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &Job{ID: id, Org: org, wake: make(chan struct{}), cancel: cancel}
	s.jobs[key(org, id)] = j
	s.running.Add(1)
	go func() {
		defer s.running.Done()
		defer cancel()
		defer j.finish()
		fn(ctx, j)
	}()
	return j, true, nil
}

// Drain refuses new jobs from now on, and returns how many are running.
func (s *Jobs) Drain() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.draining = true
	n := 0
	for _, j := range s.jobs {
		j.mu.Lock()
		if !j.done {
			n++
		}
		j.mu.Unlock()
	}
	return n
}

// Wait returns once every running job has finished, or ctx ends. Call it after Drain.
func (s *Jobs) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Get returns a job, if the builder has it.
func (s *Jobs) Get(org, id string) *Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jobs[key(org, id)]
}

// Cancel stops a running job, reporting whether there was one.
func (s *Jobs) Cancel(org, id string) bool {
	s.mu.Lock()
	j, ok := s.jobs[key(org, id)]
	s.mu.Unlock()
	if !ok {
		return false
	}
	j.mu.Lock()
	done := j.done
	j.mu.Unlock()
	if done {
		return false
	}
	j.cancel()
	return true
}

// collect drops finished jobs kept longer than Keep. Callers hold s.mu.
func (s *Jobs) collect() {
	for k, j := range s.jobs {
		j.mu.Lock()
		old := j.done && time.Since(j.endedAt) > Keep
		j.mu.Unlock()
		if old {
			delete(s.jobs, k)
		}
	}
}
