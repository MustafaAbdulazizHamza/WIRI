// Package abuseipdb is a thin client for the AbuseIPDB v2 /check endpoint.
package abuseipdb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const checkURL = "https://api.abuseipdb.com/api/v2/check"

// Result is the reputation outcome for a single IP.
type Result struct {
	AbuseConfidenceScore int `json:"abuseConfidenceScore"`
	TotalReports         int `json:"totalReports"`
}

// Checker is the interface the pipeline depends on, so it can be mocked in tests.
type Checker interface {
	Check(ctx context.Context, ip string) (*Result, error)
}

// Client is the real AbuseIPDB HTTP client.
type Client struct {
	apiKey string
	http   *http.Client
}

func New(apiKey string) *Client {
	return &Client{apiKey: apiKey, http: &http.Client{Timeout: 20 * time.Second}}
}

type checkResponse struct {
	Data Result `json:"data"`
}

// Check queries AbuseIPDB for the given IP. maxAgeInDays defaults to 90.
func (c *Client) Check(ctx context.Context, ip string) (*Result, error) {
	q := url.Values{}
	q.Set("ipAddress", ip)
	q.Set("maxAgeInDays", "90")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checkURL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Key", c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("abuseipdb request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("abuseipdb status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	var cr checkResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("decode abuseipdb response: %w", err)
	}
	return &cr.Data, nil
}
