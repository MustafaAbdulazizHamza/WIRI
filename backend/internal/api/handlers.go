// Package api exposes the WIRI HTTP API (Gin).
package api

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/wiri/backend/internal/db"
	"github.com/wiri/backend/internal/model"
)

// Handler bundles dependencies for the HTTP handlers.
type Handler struct {
	repo *db.Repo
	scan func(ctx context.Context) // trigger a scan; nil-safe
}

func NewHandler(repo *db.Repo, scan func(ctx context.Context)) *Handler {
	return &Handler{repo: repo, scan: scan}
}

// health reports service status plus the last scan summary.
func (h *Handler) health(c *gin.Context) {
	audit, _ := h.repo.LastAudit()
	c.JSON(http.StatusOK, gin.H{"status": "ok", "last_scan": audit})
}

// listIPs returns tracked IPs, filtered by time window and sorted.
// Query params: since=24h|7d|all (default 24h), sort=score|occurrence|last_seen,
// order=asc|desc (default desc).
func (h *Handler) listIPs(c *gin.Context) {
	since := parseSince(c.DefaultQuery("since", "24h"))
	sortBy := c.DefaultQuery("sort", "last_seen")
	order := c.DefaultQuery("order", "desc")

	ips, err := h.repo.ListIPs(since, sortBy, order)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if ips == nil {
		ips = []model.TrackedIP{}
	}
	c.JSON(http.StatusOK, gin.H{"ips": ips, "count": len(ips)})
}

type statusReq struct {
	Status model.UserStatus `json:"status"`
}

// setStatus updates the analyst disposition for an IP.
func (h *Handler) setStatus(c *gin.Context) {
	ip := c.Param("ip")
	var req statusReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if !model.ValidUserStatus(req.Status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be Blocked, Not Blocked, or Safe"})
		return
	}
	if err := h.repo.SetStatus(ip, req.Status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "ip not tracked"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ip": ip, "user_status": req.Status})
}

// export streams the tracked IPs (filtered/sorted like listIPs) as a CSV
// download.
func (h *Handler) export(c *gin.Context) {
	since := parseSince(c.DefaultQuery("since", "all"))
	sortBy := c.DefaultQuery("sort", "score")
	order := c.DefaultQuery("order", "desc")

	ips, err := h.repo.ListIPs(since, sortBy, order)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="wiri-export.csv"`)

	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{
		"ip", "abuse_score", "is_malicious", "repetitive",
		"user_status", "occurrence_count", "first_seen", "last_seen",
	})
	for _, t := range ips {
		_ = w.Write([]string{
			t.IP,
			strconv.Itoa(t.AbuseScore),
			strconv.FormatBool(t.IsMalicious),
			strconv.FormatBool(t.Repetitive),
			string(t.UserStatus),
			strconv.Itoa(t.OccurrenceCount),
			t.FirstSeen.Format(time.RFC3339),
			t.LastSeen.Format(time.RFC3339),
		})
	}
	w.Flush()
}

// runScan triggers a scan on demand.
func (h *Handler) runScan(c *gin.Context) {
	if h.scan == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "scanner unavailable"})
		return
	}
	// Run synchronously with a bounded context so the caller gets fresh data.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()
	h.scan(ctx)
	audit, _ := h.repo.LastAudit()
	c.JSON(http.StatusOK, gin.H{"status": "scan complete", "last_scan": audit})
}

// parseSince converts a window string (24h, 7d, all) to a lower-bound time.
func parseSince(s string) time.Time {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "all", "":
		return time.Time{} // zero => no lower bound
	case "7d":
		return time.Now().Add(-7 * 24 * time.Hour)
	case "24h":
		return time.Now().Add(-24 * time.Hour)
	default:
		if d, err := time.ParseDuration(s); err == nil {
			return time.Now().Add(-d)
		}
		return time.Now().Add(-24 * time.Hour)
	}
}
