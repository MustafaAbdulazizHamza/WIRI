// Package db handles SQLite initialisation and provides a repository over the
// tracked_ips and config_audit tables.
package db

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite" // pure-Go, CGO-free SQLite driver
)

const schema = `
CREATE TABLE IF NOT EXISTS tracked_ips (
    ip               TEXT PRIMARY KEY,
    abuse_score      INTEGER NOT NULL DEFAULT 0,
    is_malicious     INTEGER NOT NULL DEFAULT 0,
    user_status      TEXT NOT NULL DEFAULT 'Pending'
                     CHECK (user_status IN ('Pending','Blocked','Not Blocked','Safe')),
    first_seen       TIMESTAMP NOT NULL,
    last_seen        TIMESTAMP NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS config_audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_started  TIMESTAMP NOT NULL,
    run_finished TIMESTAMP,
    ips_seen     INTEGER NOT NULL DEFAULT 0,
    api_calls    INTEGER NOT NULL DEFAULT 0,
    cache_hits   INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'running'
);

CREATE INDEX IF NOT EXISTS idx_tracked_last_seen ON tracked_ips(last_seen);
`

// Open opens (creating if needed) the SQLite database at path and applies the
// schema migrations.
func Open(path string) (*sql.DB, error) {
	// _pragma busy_timeout avoids "database is locked" when the scheduler and an
	// API request write concurrently.
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)", path)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// SQLite is a single writer; keep the pool small to avoid lock churn.
	sqlDB.SetMaxOpenConns(1)

	if _, err := sqlDB.Exec(schema); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return sqlDB, nil
}
