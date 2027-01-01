package agent

import (
	"sync"
	"testing"
)

// TestWritesRace exercises the per-kind write counters with concurrent
// increments, matching the pattern used by insert_assets / record_fact /
// report_finding. On the old non-atomic code go test -race would report a
// data race; the atomic counters must sum exactly to the expected total.
func TestWritesRace(t *testing.T) {
	ts := NewToolSet(nil, "")

	const goroutines = 16
	const iterations = 1000

	var wg sync.WaitGroup
	wg.Add(goroutines * 3)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				ts.writes.addAssets(1)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				ts.writes.addFacts(1)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				ts.writes.addFindings(1)
			}
		}()
	}
	wg.Wait()

	want := goroutines * iterations
	wc := ts.Writes()
	if wc.Assets != want {
		t.Fatalf("Assets counter = %d, want %d", wc.Assets, want)
	}
	if wc.Facts != want {
		t.Fatalf("Facts counter = %d, want %d", wc.Facts, want)
	}
	if wc.Findings != want {
		t.Fatalf("Findings counter = %d, want %d", wc.Findings, want)
	}
}
