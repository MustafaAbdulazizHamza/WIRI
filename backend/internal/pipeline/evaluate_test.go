package pipeline

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/wiri/backend/internal/abuseipdb"
	"github.com/wiri/backend/internal/db"
	"github.com/wiri/backend/internal/model"
)

// mockChecker counts calls and returns a fixed score.
type mockChecker struct {
	calls int
	score int
}

func (m *mockChecker) Check(_ context.Context, _ string) (*abuseipdb.Result, error) {
	m.calls++
	return &abuseipdb.Result{AbuseConfidenceScore: m.score}, nil
}

func newTestRepo(t *testing.T) *db.Repo {
	t.Helper()
	// Isolated on-disk DB per test (auto-removed with the temp dir).
	sqlDB, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	return db.NewRepo(sqlDB)
}

func TestNewIP_CallsAPIAndStores(t *testing.T) {
	repo := newTestRepo(t)
	mock := &mockChecker{score: 80}
	e := New(repo, mock, 25)

	st := e.Evaluate(context.Background(), []string{"8.8.8.8"})

	if mock.calls != 1 {
		t.Fatalf("expected 1 API call, got %d", mock.calls)
	}
	if st.APICalls != 1 || st.CacheHits != 0 {
		t.Fatalf("stats = %+v", st)
	}
	row, _ := repo.GetIP("8.8.8.8")
	if row == nil || !row.IsMalicious || row.AbuseScore != 80 {
		t.Fatalf("stored row wrong: %+v", row)
	}
	if row.UserStatus != model.StatusPending {
		t.Fatalf("expected Pending, got %s", row.UserStatus)
	}
}

func TestSafeIP_NeverCallsAPI(t *testing.T) {
	repo := newTestRepo(t)
	now := time.Now()
	// Seed a Safe (whitelisted) IP.
	repo.Upsert(&model.TrackedIP{IP: "1.1.1.1", UserStatus: model.StatusSafe,
		FirstSeen: now, LastSeen: now, OccurrenceCount: 1})

	mock := &mockChecker{score: 90}
	e := New(repo, mock, 25)
	st := e.Evaluate(context.Background(), []string{"1.1.1.1"})

	if mock.calls != 0 {
		t.Fatalf("Safe IP must not hit API, got %d calls", mock.calls)
	}
	if st.CacheHits != 1 {
		t.Fatalf("expected 1 cache hit, got %+v", st)
	}
	row, _ := repo.GetIP("1.1.1.1")
	if row.OccurrenceCount != 2 {
		t.Fatalf("expected occurrence 2, got %d", row.OccurrenceCount)
	}
}

func TestRepetitiveMalicious_BypassesAPIAndIncrements(t *testing.T) {
	repo := newTestRepo(t)
	now := time.Now()
	repo.Upsert(&model.TrackedIP{IP: "45.83.122.9", IsMalicious: true,
		AbuseScore: 95, UserStatus: model.StatusPending,
		FirstSeen: now, LastSeen: now, OccurrenceCount: 1})

	mock := &mockChecker{score: 95}
	e := New(repo, mock, 25)
	st := e.Evaluate(context.Background(), []string{"45.83.122.9"})

	if mock.calls != 0 {
		t.Fatalf("known-malicious IP must bypass API, got %d calls", mock.calls)
	}
	if st.CacheHits != 1 {
		t.Fatalf("expected cache hit, got %+v", st)
	}
	row, _ := repo.GetIP("45.83.122.9")
	if row.OccurrenceCount != 2 {
		t.Fatalf("expected occurrence 2, got %d", row.OccurrenceCount)
	}
	if !row.Repetitive {
		t.Fatalf("expected Repetitive flag true")
	}
}
