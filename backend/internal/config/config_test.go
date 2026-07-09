package config

import (
	"os"
	"path/filepath"
	"testing"
)

const sample = `
wazuh:
  url: "https://indexer:9200"
abuseipdb:
  api_key: "real-key-from-file"
scheduler:
  interval_minutes: 15
  lookback_hours: 24
`

func writeSample(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Regression: an empty env var (as docker-compose injects via `${VAR:-}` with
// no .env) must NOT overwrite a value already set in config.yaml.
func TestEmptyEnvDoesNotClobberFile(t *testing.T) {
	t.Setenv("WIRI_ABUSEIPDB_API_KEY", "")

	cfg, err := Load(writeSample(t))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AbuseIPDB.APIKey != "real-key-from-file" {
		t.Fatalf("empty env clobbered file value: got %q", cfg.AbuseIPDB.APIKey)
	}
}

// A non-empty env var still overrides the file.
func TestNonEmptyEnvOverridesFile(t *testing.T) {
	t.Setenv("WIRI_ABUSEIPDB_API_KEY", "env-key")

	cfg, err := Load(writeSample(t))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AbuseIPDB.APIKey != "env-key" {
		t.Fatalf("env did not override: got %q", cfg.AbuseIPDB.APIKey)
	}
}
