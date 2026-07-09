package db

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/wiri/backend/internal/model"
)

// Repo is a data-access layer over the WIRI tables.
type Repo struct {
	db *sql.DB
}

func NewRepo(db *sql.DB) *Repo { return &Repo{db: db} }

// GetIP returns the tracked IP row, or (nil, nil) if it does not exist.
func (r *Repo) GetIP(ip string) (*model.TrackedIP, error) {
	row := r.db.QueryRow(`
        SELECT ip, abuse_score, is_malicious, user_status,
               first_seen, last_seen, last_checked, occurrence_count
          FROM tracked_ips WHERE ip = ?`, ip)

	t := &model.TrackedIP{}
	var mal int
	var checked sql.NullTime
	err := row.Scan(&t.IP, &t.AbuseScore, &mal, &t.UserStatus,
		&t.FirstSeen, &t.LastSeen, &checked, &t.OccurrenceCount)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get ip %q: %w", ip, err)
	}
	t.IsMalicious = mal != 0
	t.Repetitive = t.IsMalicious && t.OccurrenceCount > 1
	if checked.Valid {
		t.LastChecked = checked.Time
	}
	return t, nil
}

// Upsert inserts a new IP or, on conflict, updates reputation/seen fields.
// user_status is only set on insert so an analyst's disposition is never
// overwritten by a later scan.
func (r *Repo) Upsert(t *model.TrackedIP) error {
	_, err := r.db.Exec(`
        INSERT INTO tracked_ips
            (ip, abuse_score, is_malicious, user_status, first_seen, last_seen, last_checked, occurrence_count)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            abuse_score      = excluded.abuse_score,
            is_malicious     = excluded.is_malicious,
            last_seen        = excluded.last_seen,
            last_checked     = excluded.last_checked,
            occurrence_count = excluded.occurrence_count`,
		t.IP, t.AbuseScore, boolToInt(t.IsMalicious), t.UserStatus,
		t.FirstSeen, t.LastSeen, t.LastChecked, t.OccurrenceCount)
	if err != nil {
		return fmt.Errorf("upsert ip %q: %w", t.IP, err)
	}
	return nil
}

// TouchSeen increments occurrence_count and updates last_seen without touching
// reputation or disposition. Used for cache hits / whitelist / repetitive paths.
func (r *Repo) TouchSeen(ip string, lastSeen time.Time) error {
	_, err := r.db.Exec(`
        UPDATE tracked_ips
           SET occurrence_count = occurrence_count + 1,
               last_seen = ?
         WHERE ip = ?`, lastSeen, ip)
	if err != nil {
		return fmt.Errorf("touch ip %q: %w", ip, err)
	}
	return nil
}

// SetStatus updates the analyst disposition for an IP. Returns sql.ErrNoRows if
// the IP is not tracked.
func (r *Repo) SetStatus(ip string, status model.UserStatus) error {
	res, err := r.db.Exec(`UPDATE tracked_ips SET user_status = ? WHERE ip = ?`, status, ip)
	if err != nil {
		return fmt.Errorf("set status %q: %w", ip, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListIPs returns tracked IPs seen since the given time (zero => all), sorted by
// the given column and order. sort ∈ {score, occurrence, last_seen}.
func (r *Repo) ListIPs(since time.Time, sort, order string) ([]model.TrackedIP, error) {
	col := map[string]string{
		"score":      "abuse_score",
		"occurrence": "occurrence_count",
		"last_seen":  "last_seen",
	}[sort]
	if col == "" {
		col = "last_seen"
	}
	dir := "DESC"
	if order == "asc" {
		dir = "ASC"
	}

	query := fmt.Sprintf(`
        SELECT ip, abuse_score, is_malicious, user_status,
               first_seen, last_seen, last_checked, occurrence_count
          FROM tracked_ips
         WHERE last_seen >= ?
         ORDER BY %s %s`, col, dir)

	rows, err := r.db.Query(query, since)
	if err != nil {
		return nil, fmt.Errorf("list ips: %w", err)
	}
	defer rows.Close()

	return scanIPs(rows)
}

// ListStaleBenign returns non-malicious, non-Safe IPs whose last AbuseIPDB
// check is older than `before` (NULL last_checked counts as stale). These are
// the aging candidates to re-query.
func (r *Repo) ListStaleBenign(before time.Time) ([]model.TrackedIP, error) {
	rows, err := r.db.Query(`
        SELECT ip, abuse_score, is_malicious, user_status,
               first_seen, last_seen, last_checked, occurrence_count
          FROM tracked_ips
         WHERE is_malicious = 0
           AND user_status != 'Safe'
           AND (last_checked IS NULL OR last_checked < ?)`, before)
	if err != nil {
		return nil, fmt.Errorf("list stale benign: %w", err)
	}
	defer rows.Close()
	return scanIPs(rows)
}

// UpdateReputation refreshes an IP's score/malicious verdict and marks it
// checked. It leaves user_status, occurrence_count, and last_seen untouched.
func (r *Repo) UpdateReputation(ip string, score int, malicious bool, checkedAt time.Time) error {
	_, err := r.db.Exec(`
        UPDATE tracked_ips
           SET abuse_score = ?, is_malicious = ?, last_checked = ?
         WHERE ip = ?`, score, boolToInt(malicious), checkedAt, ip)
	if err != nil {
		return fmt.Errorf("update reputation %q: %w", ip, err)
	}
	return nil
}

// scanIPs materializes rows of the standard tracked_ips column list.
func scanIPs(rows *sql.Rows) ([]model.TrackedIP, error) {
	var out []model.TrackedIP
	for rows.Next() {
		var t model.TrackedIP
		var mal int
		var checked sql.NullTime
		if err := rows.Scan(&t.IP, &t.AbuseScore, &mal, &t.UserStatus,
			&t.FirstSeen, &t.LastSeen, &checked, &t.OccurrenceCount); err != nil {
			return nil, fmt.Errorf("scan ip: %w", err)
		}
		t.IsMalicious = mal != 0
		t.Repetitive = t.IsMalicious && t.OccurrenceCount > 1
		if checked.Valid {
			t.LastChecked = checked.Time
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// StartAudit inserts a running audit row and returns its id.
func (r *Repo) StartAudit(started time.Time) (int64, error) {
	res, err := r.db.Exec(`
        INSERT INTO config_audit (run_started, status) VALUES (?, 'running')`, started)
	if err != nil {
		return 0, fmt.Errorf("start audit: %w", err)
	}
	return res.LastInsertId()
}

// FinishAudit closes an audit row with final counters.
func (r *Repo) FinishAudit(id int64, finished time.Time, ipsSeen, apiCalls, cacheHits int, status string) error {
	_, err := r.db.Exec(`
        UPDATE config_audit
           SET run_finished = ?, ips_seen = ?, api_calls = ?, cache_hits = ?, status = ?
         WHERE id = ?`, finished, ipsSeen, apiCalls, cacheHits, status, id)
	if err != nil {
		return fmt.Errorf("finish audit: %w", err)
	}
	return nil
}

// LastAudit returns the most recent audit row, or (nil, nil) if none exist.
func (r *Repo) LastAudit() (*model.ConfigAudit, error) {
	row := r.db.QueryRow(`
        SELECT id, run_started, run_finished, ips_seen, api_calls, cache_hits, status
          FROM config_audit ORDER BY id DESC LIMIT 1`)

	a := &model.ConfigAudit{}
	var finished sql.NullTime
	err := row.Scan(&a.ID, &a.RunStarted, &finished, &a.IPsSeen, &a.APICalls, &a.CacheHits, &a.Status)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("last audit: %w", err)
	}
	if finished.Valid {
		a.RunFinished = &finished.Time
	}
	return a, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
