// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

// Package config loads gateway configuration from JSON.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Schildkrote/open-ai-gateway/internal/policy"
	"github.com/Schildkrote/open-ai-gateway/internal/ratelimit"
	"github.com/Schildkrote/open-ai-gateway/internal/registry"
)

type Config struct {
	Listen          string           `json:"listen"`
	UpstreamURL     string           `json:"upstream_url"`
	UseMockUpstream bool             `json:"use_mock_upstream"`
	RedactRequest   bool             `json:"redact_request"`
	RedactResponse  bool             `json:"redact_response"`
	AuditFile       string           `json:"audit_file"`
	DefaultAction   policy.Action    `json:"default_action"`
	Rules           []policy.Rule    `json:"rules"`
	Limits          ratelimit.Limits `json:"limits"`
	Tools           []registry.Tool  `json:"tools"`
	RequireAuth     bool             `json:"require_auth"`
	AuthSecret      string           `json:"auth_secret"`
	AuthIssuer      string           `json:"auth_issuer"`
	AuthAudience    string           `json:"auth_audience"`
}

func Default() Config {
	return Config{
		Listen:          ":8080",
		UseMockUpstream: true,
		RedactRequest:   true,
		RedactResponse:  true,
		AuditFile:       "audit.jsonl",
		DefaultAction:   policy.Allow,
		Limits:          ratelimit.Limits{RequestsPerMinute: 60, BudgetTokens: 1_000_000, PricePer1KTokens: 0.01},
	}
}

// Load reads a JSON config file, falling back to defaults for missing fields,
// then applies environment overrides (env > file > default). Protected mode
// (require_auth=true) fails closed when no non-empty auth_secret is configured.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return cfg, err
		}
	}

	if v, ok := os.LookupEnv("OSP_REQUIRE_AUTH"); ok {
		requireAuth, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return cfg, fmt.Errorf("invalid OSP_REQUIRE_AUTH %q: %w", v, err)
		}
		cfg.RequireAuth = requireAuth
	}
	if v, ok := os.LookupEnv("OSP_AUTH_SECRET"); ok {
		cfg.AuthSecret = v
	}
	if v, ok := os.LookupEnv("OSP_AUTH_ISSUER"); ok {
		cfg.AuthIssuer = v
	}
	if v, ok := os.LookupEnv("OSP_AUTH_AUDIENCE"); ok {
		cfg.AuthAudience = v
	}

	if cfg.AuthSecret != "" && strings.TrimSpace(cfg.AuthSecret) != cfg.AuthSecret {
		return cfg, fmt.Errorf("auth_secret must not have leading or trailing whitespace")
	}
	cfg.AuthIssuer = strings.TrimSpace(cfg.AuthIssuer)
	cfg.AuthAudience = strings.TrimSpace(cfg.AuthAudience)
	if cfg.RequireAuth && cfg.AuthSecret == "" {
		return cfg, fmt.Errorf("require_auth is enabled but auth_secret is empty")
	}
	return cfg, nil
}
