// Package pipeline evaluates external IPs against local state and AbuseIPDB,
// applying the WIRI caching / whitelist / repetitive-malicious rules.
package pipeline

import (
	"context"
	"log"
	"time"

	"github.com/wiri/backend/internal/abuseipdb"
	"github.com/wiri/backend/internal/db"
	"github.com/wiri/backend/internal/model"
)

// Evaluator applies reputation logic to a set of IPs.
type Evaluator struct {
	repo      *db.Repo
	checker   abuseipdb.Checker
	threshold int
	now       func() time.Time // injectable clock for tests
}

// New builds an Evaluator. scoreThreshold: score > threshold => malicious.
func New(repo *db.Repo, checker abuseipdb.Checker, scoreThreshold int) *Evaluator {
	return &Evaluator{repo: repo, checker: checker, threshold: scoreThreshold, now: time.Now}
}

// Stats summarises one evaluation batch.
type Stats struct {
	IPsSeen   int
	APICalls  int
	CacheHits int
}

// Evaluate processes each external IP exactly once, returning batch stats.
// Rules, in priority order:
//  1. user_status == Safe      -> permanent whitelist, never call API.
//  2. known & is_malicious      -> Repetitive Malicious, bump count, no API.
//  3. known & has valid score   -> cache hit, bump count, no API.
//  4. new/unknown               -> call AbuseIPDB, upsert.
func (e *Evaluator) Evaluate(ctx context.Context, ips []string) Stats {
	now := e.now()
	st := Stats{IPsSeen: len(ips)}

	for _, ip := range ips {
		existing, err := e.repo.GetIP(ip)
		if err != nil {
			log.Printf("pipeline: get %s: %v", ip, err)
			continue
		}

		if existing != nil {
			// Rule 1: whitelisted Safe IPs are never re-queried.
			if existing.UserStatus == model.StatusSafe {
				st.CacheHits++
				e.touch(ip, now)
				continue
			}
			// Rules 2 & 3: any known IP with a computed reputation bypasses the API.
			// (is_malicious==true is the repetitive-malicious case; either way
			// we already have a verdict and must not spend an API call.)
			st.CacheHits++
			e.touch(ip, now)
			continue
		}

		// Rule 4: unknown IP -> single API lookup.
		st.APICalls++
		res, err := e.checker.Check(ctx, ip)
		if err != nil {
			log.Printf("pipeline: abuseipdb %s: %v", ip, err)
			continue
		}
		malicious := res.AbuseConfidenceScore > e.threshold
		rec := &model.TrackedIP{
			IP:              ip,
			AbuseScore:      res.AbuseConfidenceScore,
			IsMalicious:     malicious,
			UserStatus:      model.StatusPending,
			FirstSeen:       now,
			LastSeen:        now,
			OccurrenceCount: 1,
		}
		if err := e.repo.Upsert(rec); err != nil {
			log.Printf("pipeline: upsert %s: %v", ip, err)
		}
	}
	return st
}

func (e *Evaluator) touch(ip string, now time.Time) {
	if err := e.repo.TouchSeen(ip, now); err != nil {
		log.Printf("pipeline: touch %s: %v", ip, err)
	}
}
