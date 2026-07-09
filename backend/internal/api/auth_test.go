package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func setup(secret string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api")
	g.Use(AuthMiddleware(secret))
	g.GET("/x", func(c *gin.Context) { c.String(200, "ok") })
	return r
}

func do(r *gin.Engine, auth string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

func TestAuth(t *testing.T) {
	r := setup("s3cret")
	if c := do(r, ""); c != 401 {
		t.Fatalf("no header => %d, want 401", c)
	}
	if c := do(r, "Bearer wrong"); c != 401 {
		t.Fatalf("wrong secret => %d, want 401", c)
	}
	if c := do(r, "Bearer s3cret"); c != 200 {
		t.Fatalf("right secret => %d, want 200", c)
	}
}

func TestAuthDisabledWhenEmpty(t *testing.T) {
	r := setup("")
	if c := do(r, ""); c != 200 {
		t.Fatalf("empty secret should disable auth, got %d", c)
	}
}

// The secret must NOT be accepted via query param (keeps it out of logs).
func TestAuthQueryTokenRejected(t *testing.T) {
	r := setup("s3cret")
	req := httptest.NewRequest(http.MethodGet, "/api/x?token=s3cret", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("query token => %d, want 401 (header-only auth)", w.Code)
	}
}
