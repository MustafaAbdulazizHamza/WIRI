package scheduler

import "testing"

func TestLookbackSeedThenIncremental(t *testing.T) {
	s := New(nil, nil, nil, 60, 24, 7) // interval 60m, seed lookback 24h, recheck 7d

	// Before any successful scan: full seed window.
	if got := s.lookbackMinutes(); got != 24*60 {
		t.Fatalf("seed lookback = %dm, want %dm", got, 24*60)
	}

	// After seeding: one interval + overlap.
	s.seeded = true
	if got := s.lookbackMinutes(); got != 60+scanOverlapMin {
		t.Fatalf("incremental lookback = %dm, want %dm", got, 60+scanOverlapMin)
	}
}
