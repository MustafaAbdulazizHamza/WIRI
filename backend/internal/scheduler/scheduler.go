// Package scheduler runs the periodic Wazuh -> filter -> evaluate scan loop.
package scheduler

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/wiri/backend/internal/db"
	"github.com/wiri/backend/internal/ipfilter"
	"github.com/wiri/backend/internal/pipeline"
	"github.com/wiri/backend/internal/wazuh"
)

// Scheduler owns the background scan loop and can also run a scan on demand.
type Scheduler struct {
	repo        *db.Repo
	wazuh       *wazuh.Client
	eval        *pipeline.Evaluator
	interval    time.Duration
	intervalMin int
	lookback    int  // initial/seed lookback in hours
	recheckDays int  // aging: re-query benign IPs older than this (0 = off)
	seeded      bool // true once the first full-window scan succeeded
	mu          sync.Mutex // serialises scans (scheduled vs manual)
}

// scanOverlapMin is added to the incremental lookback so alerts landing right at
// a scan boundary are not missed (and a single skipped tick still overlaps).
const scanOverlapMin = 5

func New(repo *db.Repo, wz *wazuh.Client, eval *pipeline.Evaluator, intervalMin, lookbackHours, recheckDays int) *Scheduler {
	return &Scheduler{
		repo:        repo,
		wazuh:       wz,
		eval:        eval,
		interval:    time.Duration(intervalMin) * time.Minute,
		intervalMin: intervalMin,
		lookback:    lookbackHours,
		recheckDays: recheckDays,
	}
}

// lookbackMinutes returns the window for the next scan: the full seed window on
// the first successful run, then just one interval (+overlap) thereafter to
// avoid re-querying the whole history every tick.
func (s *Scheduler) lookbackMinutes() int {
	if !s.seeded {
		return s.lookback * 60
	}
	return s.intervalMin + scanOverlapMin
}

// Start launches the ticker loop in a goroutine and runs one scan immediately.
// It returns when ctx is cancelled.
func (s *Scheduler) Start(ctx context.Context) {
	go func() {
		// Kick off an initial scan so the dashboard is populated at boot.
		s.RunScan(ctx)

		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				log.Println("scheduler: stopping")
				return
			case <-ticker.C:
				s.RunScan(ctx)
			}
		}
	}()
}

// RunScan performs a single scan: query Wazuh, filter private IPs, evaluate, and
// record an audit row. Concurrent calls are serialised.
func (s *Scheduler) RunScan(ctx context.Context) pipeline.Stats {
	s.mu.Lock()
	defer s.mu.Unlock()

	started := time.Now()
	auditID, err := s.repo.StartAudit(started)
	if err != nil {
		log.Printf("scheduler: start audit: %v", err)
	}

	lookbackMin := s.lookbackMinutes()
	raw, err := s.wazuh.FetchIPs(ctx, lookbackMin)
	if err != nil {
		log.Printf("scheduler: fetch wazuh: %v", err)
		if auditID != 0 {
			_ = s.repo.FinishAudit(auditID, time.Now(), 0, 0, 0, "error: "+err.Error())
		}
		return pipeline.Stats{}
	}
	// First successful fetch has seeded history; later scans go incremental.
	s.seeded = true

	external := ipfilter.FilterExternal(raw)
	log.Printf("scheduler: fetched %d IPs (lookback %dm), %d external after filtering",
		len(raw), lookbackMin, len(external))

	stats := s.eval.Evaluate(ctx, external)

	if auditID != 0 {
		if err := s.repo.FinishAudit(auditID, time.Now(),
			stats.IPsSeen, stats.APICalls, stats.CacheHits, "ok"); err != nil {
			log.Printf("scheduler: finish audit: %v", err)
		}
	}
	log.Printf("scheduler: scan done ips=%d api=%d cache=%d",
		stats.IPsSeen, stats.APICalls, stats.CacheHits)

	// Aging pass: re-check benign IPs that haven't been verified in a while.
	if age := s.eval.RecheckStale(ctx, s.recheckDays); age.Rechecked > 0 {
		log.Printf("scheduler: aging rechecked=%d turned_malicious=%d",
			age.Rechecked, age.TurnedBad)
	}
	return stats
}
