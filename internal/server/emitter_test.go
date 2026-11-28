package server

import (
	"bufio"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestEmitterIsSafeFromConcurrentSteps(t *testing.T) {
	rec := httptest.NewRecorder()
	e := newEmitter(rec)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				e.emit(map[string]any{"event": "log", "step": "s", "line": strings.Repeat("x", i*j)})
			}
		}(i)
	}
	wg.Wait()
	sc := bufio.NewScanner(rec.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		var v map[string]any
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("line %d isn't JSON: %v", n, err)
		}
		n++
	}
	if n != 1000 {
		t.Fatalf("%d events, want 1000", n)
	}
}
