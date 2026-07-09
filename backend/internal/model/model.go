// Package model holds the core domain types shared across the backend.
package model

import "time"

// UserStatus is the analyst-controlled disposition of a tracked IP.
type UserStatus string

const (
	StatusPending    UserStatus = "Pending"
	StatusBlocked    UserStatus = "Blocked"
	StatusNotBlocked UserStatus = "Not Blocked"
	StatusSafe       UserStatus = "Safe"
)

// ValidUserStatus reports whether s is one of the allowed dispositions that a
// user is permitted to set from the UI (Pending is system-only).
func ValidUserStatus(s UserStatus) bool {
	switch s {
	case StatusBlocked, StatusNotBlocked, StatusSafe:
		return true
	default:
		return false
	}
}

// TrackedIP is one row of the tracked_ips table: an external IP observed in
// Wazuh alerts together with its reputation and disposition state.
type TrackedIP struct {
	IP              string     `json:"ip"`
	AbuseScore      int        `json:"abuse_score"`
	IsMalicious     bool       `json:"is_malicious"`
	UserStatus      UserStatus `json:"user_status"`
	FirstSeen       time.Time  `json:"first_seen"`
	LastSeen        time.Time  `json:"last_seen"`
	LastChecked     time.Time  `json:"last_checked"` // last AbuseIPDB lookup
	OccurrenceCount int        `json:"occurrence_count"`
	// Repetitive is derived (not stored): a known-malicious IP seen more than once.
	Repetitive bool `json:"repetitive"`
}

// ConfigAudit records the outcome of a single scan run.
type ConfigAudit struct {
	ID          int64      `json:"id"`
	RunStarted  time.Time  `json:"run_started"`
	RunFinished *time.Time `json:"run_finished,omitempty"`
	IPsSeen     int        `json:"ips_seen"`
	APICalls    int        `json:"api_calls"`
	CacheHits   int        `json:"cache_hits"`
	Status      string     `json:"status"`
}
