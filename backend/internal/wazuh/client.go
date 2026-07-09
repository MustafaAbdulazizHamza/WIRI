// Package wazuh queries a Wazuh Indexer (Elasticsearch-compatible) for recent
// alerts and extracts source/destination IP addresses.
package wazuh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/wiri/backend/internal/config"
)

// Client talks to the Wazuh Indexer _search API.
type Client struct {
	url          string
	user         string
	pass         string
	index        string
	minRuleLevel int
	http         *http.Client
}

// New builds a Wazuh client from config. When VerifyTLS is false the client
// skips certificate verification (self-signed indexer certs are common).
func New(cfg config.WazuhConfig) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS},
	}
	return &Client{
		url:          strings.TrimRight(cfg.URL, "/"),
		user:         cfg.Username,
		pass:         cfg.Password,
		index:        cfg.Index,
		minRuleLevel: cfg.MinRuleLevel,
		http:         &http.Client{Timeout: 30 * time.Second, Transport: tr},
	}
}

// searchResponse is the minimal shape of an ES _search reply we care about.
type searchResponse struct {
	Hits struct {
		Hits []struct {
			Source struct {
				Data struct {
					SrcIP string `json:"srcip"`
					DstIP string `json:"dstip"`
				} `json:"data"`
			} `json:"_source"`
		} `json:"hits"`
	} `json:"hits"`
}

// FetchIPs queries alerts from the last lookbackHours and returns every
// data.srcip / data.dstip value found (unfiltered, may contain duplicates and
// private addresses — callers apply ipfilter).
func (c *Client) FetchIPs(ctx context.Context, lookbackMinutes int) ([]string, error) {
	filters := []any{
		map[string]any{
			"range": map[string]any{
				"@timestamp": map[string]any{
					"gte": fmt.Sprintf("now-%dm", lookbackMinutes),
					"lte": "now",
				},
			},
		},
		map[string]any{
			"bool": map[string]any{
				"should": []any{
					map[string]any{"exists": map[string]any{"field": "data.srcip"}},
					map[string]any{"exists": map[string]any{"field": "data.dstip"}},
				},
				"minimum_should_match": 1,
			},
		},
	}

	// Optionally keep only alerts at/above a severity floor (rule.level >= N).
	if c.minRuleLevel > 0 {
		filters = append(filters, map[string]any{
			"range": map[string]any{
				"rule.level": map[string]any{"gte": c.minRuleLevel},
			},
		})
	}

	query := map[string]any{
		"size":    5000,
		"_source": []string{"data.srcip", "data.dstip"},
		"query": map[string]any{
			"bool": map[string]any{"filter": filters},
		},
	}

	body, err := json.Marshal(query)
	if err != nil {
		return nil, fmt.Errorf("marshal query: %w", err)
	}

	endpoint := fmt.Sprintf("%s/%s/_search", c.url, c.index)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.user, c.pass)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("wazuh request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("wazuh status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	var sr searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return nil, fmt.Errorf("decode wazuh response: %w", err)
	}

	var ips []string
	for _, h := range sr.Hits.Hits {
		if h.Source.Data.SrcIP != "" {
			ips = append(ips, h.Source.Data.SrcIP)
		}
		if h.Source.Data.DstIP != "" {
			ips = append(ips, h.Source.Data.DstIP)
		}
	}
	return ips, nil
}
