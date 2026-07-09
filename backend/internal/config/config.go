// Package config loads WIRI configuration from a YAML file and applies
// environment-variable overrides (env always wins over file).
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type WazuhConfig struct {
	URL          string `yaml:"url"`
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	Index        string `yaml:"index"`
	VerifyTLS    bool   `yaml:"verify_tls"`
	MinRuleLevel int    `yaml:"min_rule_level"` // only process alerts with rule.level >= this (0 = no filter)
}

type AbuseIPDBConfig struct {
	APIKey         string `yaml:"api_key"`
	ScoreThreshold int    `yaml:"score_threshold"`
	// RecheckDays re-queries benign (non-malicious, non-Safe) IPs whose last
	// check is older than this, catching IPs that turned malicious. 0 disables.
	RecheckDays int `yaml:"recheck_days"`
}

type SchedulerConfig struct {
	IntervalMinutes int `yaml:"interval_minutes"`
	LookbackHours   int `yaml:"lookback_hours"`
}

type ServerConfig struct {
	Host       string `yaml:"host"`
	Port       int    `yaml:"port"`
	SSLEnabled bool   `yaml:"ssl_enabled"`
	DBPath     string `yaml:"db_path"`
	// AuthSecret gates all state-changing/data endpoints. Empty => auth disabled.
	// A single shared secret; no username. Best set via WIRI_SERVER_AUTH_SECRET.
	AuthSecret string `yaml:"auth_secret"`
}

type Config struct {
	Wazuh     WazuhConfig     `yaml:"wazuh"`
	AbuseIPDB AbuseIPDBConfig `yaml:"abuseipdb"`
	Scheduler SchedulerConfig `yaml:"scheduler"`
	Server    ServerConfig    `yaml:"server"`
}

// Load reads the YAML config at path, applies env overrides and defaults, and
// validates required fields.
func Load(path string) (*Config, error) {
	c := defaults()

	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, c); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	c.applyEnv()

	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func defaults() *Config {
	return &Config{
		Wazuh:     WazuhConfig{Index: "wazuh-alerts-*", VerifyTLS: false},
		AbuseIPDB: AbuseIPDBConfig{ScoreThreshold: 25, RecheckDays: 7},
		Scheduler: SchedulerConfig{IntervalMinutes: 15, LookbackHours: 24},
		Server:    ServerConfig{Host: "0.0.0.0", Port: 8080, DBPath: "wiri.db"},
	}
}

// applyEnv overrides fields from WIRI_<SECTION>_<KEY> environment variables.
func (c *Config) applyEnv() {
	setStr(&c.Wazuh.URL, "WIRI_WAZUH_URL")
	setStr(&c.Wazuh.Username, "WIRI_WAZUH_USERNAME")
	setStr(&c.Wazuh.Password, "WIRI_WAZUH_PASSWORD")
	setStr(&c.Wazuh.Index, "WIRI_WAZUH_INDEX")
	setBool(&c.Wazuh.VerifyTLS, "WIRI_WAZUH_VERIFY_TLS")
	setInt(&c.Wazuh.MinRuleLevel, "WIRI_WAZUH_MIN_RULE_LEVEL")

	setStr(&c.AbuseIPDB.APIKey, "WIRI_ABUSEIPDB_API_KEY")
	setInt(&c.AbuseIPDB.ScoreThreshold, "WIRI_ABUSEIPDB_SCORE_THRESHOLD")
	setInt(&c.AbuseIPDB.RecheckDays, "WIRI_ABUSEIPDB_RECHECK_DAYS")

	setInt(&c.Scheduler.IntervalMinutes, "WIRI_SCHEDULER_INTERVAL_MINUTES")
	setInt(&c.Scheduler.LookbackHours, "WIRI_SCHEDULER_LOOKBACK_HOURS")

	setStr(&c.Server.Host, "WIRI_SERVER_HOST")
	setInt(&c.Server.Port, "WIRI_SERVER_PORT")
	setBool(&c.Server.SSLEnabled, "WIRI_SERVER_SSL_ENABLED")
	setStr(&c.Server.DBPath, "WIRI_SERVER_DB_PATH")
	setStr(&c.Server.AuthSecret, "WIRI_SERVER_AUTH_SECRET")
}

func (c *Config) validate() error {
	var missing []string
	if c.Wazuh.URL == "" {
		missing = append(missing, "wazuh.url")
	}
	if c.AbuseIPDB.APIKey == "" || c.AbuseIPDB.APIKey == "YOUR_ABUSEIPDB_API_KEY" {
		missing = append(missing, "abuseipdb.api_key")
	}
	if c.Scheduler.IntervalMinutes <= 0 {
		missing = append(missing, "scheduler.interval_minutes (>0)")
	}
	if c.Scheduler.LookbackHours <= 0 {
		missing = append(missing, "scheduler.lookback_hours (>0)")
	}
	if len(missing) > 0 {
		return fmt.Errorf("invalid config: missing/invalid %s", strings.Join(missing, ", "))
	}
	return nil
}

func setStr(dst *string, env string) {
	// Only override when the env var is set AND non-empty, so an empty var
	// injected by docker-compose (e.g. `${VAR:-}` with no .env) does not wipe a
	// value already present in config.yaml.
	if v, ok := os.LookupEnv(env); ok && v != "" {
		*dst = v
	}
}

func setInt(dst *int, env string) {
	if v, ok := os.LookupEnv(env); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			*dst = n
		}
	}
}

func setBool(dst *bool, env string) {
	if v, ok := os.LookupEnv(env); ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			*dst = b
		}
	}
}
