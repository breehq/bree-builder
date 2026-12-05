package jobs

import (
	"context"
	"testing"
	"time"
)

func collect(t *testing.T, j *Job, after int) []int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var seqs []int
	done, err := j.Follow(ctx, after, func(e map[string]any) error {
		seqs = append(seqs, e["seq"].(int))
		return nil
	})
	if err != nil || !done {
		t.Fatalf("follow: done %v err %v", done, err)
	}
	return seqs
}

func TestAJobOutlivesItsFollowers(t *testing.T) {
	var s Jobs
	release := make(chan struct{})
	j, started, _ := s.Start("acme", "b1", func(ctx context.Context, j *Job) {
		j.Emit(map[string]any{"event": "one"})
		<-release
		j.Emit(map[string]any{"event": "two"})
		j.Emit(map[string]any{"event": "three"})
	})
	if !started {
		t.Fatal("not started")
	}
	// A follower that leaves early doesn't stop the job.
	ctx, cancel := context.WithCancel(context.Background())
	got := 0
	go func() {
		_, _ = j.Follow(ctx, 0, func(map[string]any) error { got++; cancel(); return nil })
	}()
	time.Sleep(50 * time.Millisecond)
	again, started, _ := s.Start("acme", "b1", func(context.Context, *Job) { t.Error("a second run started") })
	if started || again != j {
		t.Fatal("a second request didn't attach to the running job")
	}
	close(release)
	if seqs := collect(t, j, 1); len(seqs) != 2 || seqs[0] != 2 {
		t.Fatalf("reattaching after seq 1 got %v", seqs)
	}
	if seqs := collect(t, j, 0); len(seqs) != 3 {
		t.Fatalf("a finished job replays: %v", seqs)
	}
	if seqs := collect(t, j, 10); len(seqs) != 3 {
		t.Fatalf("after past the end, a new run's events replay whole: %v", seqs)
	}
	if s.Get("acme", "b1") == nil || s.Get("other", "b1") != nil {
		t.Fatal("jobs aren't scoped by organization")
	}
}

func TestCancel(t *testing.T) {
	var s Jobs
	stopped := make(chan struct{})
	j, _, _ := s.Start("acme", "b2", func(ctx context.Context, j *Job) {
		<-ctx.Done()
		j.Emit(map[string]any{"event": "failed"})
		close(stopped)
	})
	if !s.Cancel("acme", "b2") {
		t.Fatal("cancel found no running job")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the job didn't stop")
	}
	collect(t, j, 0)
	if s.Cancel("acme", "b2") {
		t.Error("a finished job was cancelled")
	}
}

func TestDrainRefusesNewJobsAndWaitsForRunningOnes(t *testing.T) {
	var s Jobs
	release := make(chan struct{})
	running, _, _ := s.Start("acme", "b1", func(ctx context.Context, j *Job) {
		<-release
		j.Emit(map[string]any{"event": "built"})
	})
	finished, _, _ := s.Start("acme", "b0", func(context.Context, *Job) {})
	collect(t, finished, 0)

	if n := s.Drain(); n != 1 {
		t.Fatalf("%d running", n)
	}
	if _, _, err := s.Start("acme", "b2", func(context.Context, *Job) { t.Error("a new job started while draining") }); err != ErrDraining {
		t.Fatalf("got %v", err)
	}
	if again, started, err := s.Start("acme", "b1", nil); err != nil || started || again != running {
		t.Fatalf("reattaching to a running job: %v, %v, %v", again, started, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := s.Wait(ctx); err == nil {
		t.Fatal("Wait returned with a job running")
	}
	close(release)
	if err := s.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := collect(t, running, 0); len(got) != 1 {
		t.Fatalf("events %v", got)
	}
}
