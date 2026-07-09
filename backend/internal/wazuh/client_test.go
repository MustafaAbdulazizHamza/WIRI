package wazuh

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wiri/backend/internal/config"
)

// findRuleLevel walks the decoded query body for a "rule.level" range filter.
func hasRuleLevelFilter(body []byte) bool {
	return strings.Contains(string(body), `"rule.level"`)
}

func TestFetchIPs_ExtractsAndFiltersByRuleLevel(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"hits": map[string]any{
				"hits": []any{
					map[string]any{"_source": map[string]any{
						"data": map[string]any{"srcip": "8.8.8.8", "dstip": "1.1.1.1"},
					}},
				},
			},
		})
	}))
	defer srv.Close()

	c := New(config.WazuhConfig{URL: srv.URL, Index: "wazuh-alerts-*", MinRuleLevel: 5})
	ips, err := c.FetchIPs(context.Background(), 24)
	if err != nil {
		t.Fatalf("FetchIPs: %v", err)
	}
	if len(ips) != 2 || ips[0] != "8.8.8.8" || ips[1] != "1.1.1.1" {
		t.Fatalf("extracted IPs = %v", ips)
	}
	if !hasRuleLevelFilter(gotBody) {
		t.Fatalf("expected rule.level filter in query, body: %s", gotBody)
	}
}

func TestFetchIPs_NoRuleLevelFilterWhenZero(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.Write([]byte(`{"hits":{"hits":[]}}`))
	}))
	defer srv.Close()

	c := New(config.WazuhConfig{URL: srv.URL, Index: "x", MinRuleLevel: 0})
	if _, err := c.FetchIPs(context.Background(), 1); err != nil {
		t.Fatalf("FetchIPs: %v", err)
	}
	if hasRuleLevelFilter(gotBody) {
		t.Fatalf("did not expect rule.level filter, body: %s", gotBody)
	}
}
