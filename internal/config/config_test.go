package config

import (
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := LoadFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "127.0.0.1:8443" {
		t.Fatalf("listen addr = %q", cfg.ListenAddr)
	}
	if cfg.DefaultTTL != 5*time.Minute || cfg.MaxTTL != 15*time.Minute {
		t.Fatalf("ttl defaults = %s/%s", cfg.DefaultTTL, cfg.MaxTTL)
	}
	if cfg.ApprovalWindow != 2*time.Minute {
		t.Fatalf("approval window = %s", cfg.ApprovalWindow)
	}
	if cfg.ClockSkew != 30*time.Second {
		t.Fatalf("clock skew = %s", cfg.ClockSkew)
	}
	if cfg.PolicyAttributeTimeout != 2*time.Second || cfg.PolicyOPATimeout != 2*time.Second {
		t.Fatalf("policy endpoint timeouts = %s/%s", cfg.PolicyAttributeTimeout, cfg.PolicyOPATimeout)
	}
}

func TestLoadOverrides(t *testing.T) {
	values := map[string]string{
		"SSHCA_LISTEN_ADDR":                      "127.0.0.1:9000",
		"SSHCA_DATABASE_URL":                     "postgres://example",
		"SSHCA_DEFAULT_TTL_SECONDS":              "120",
		"SSHCA_MAX_TTL_SECONDS":                  "600",
		"SSHCA_BREAK_GLASS_MAX_TTL_SECONDS":      "86400",
		"SSHCA_APPROVAL_WINDOW_SECONDS":          "90",
		"SSHCA_CLOCK_SKEW_SECONDS":               "10",
		"SSHCA_EXPIRY_INTERVAL_SECONDS":          "5",
		"SSHCA_IDEMPOTENCY_TTL_SECONDS":          "3600",
		"SSHCA_POLICY_ATTRIBUTE_URL":             "https://cmdb.example/attrs",
		"SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS": "3",
		"SSHCA_POLICY_OPA_URL":                   "https://opa.example/v1/data/sshca",
		"SSHCA_POLICY_OPA_TIMEOUT_SECONDS":       "4",
	}
	cfg, err := LoadFromEnv(func(k string) string { return values[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxTTL != 10*time.Minute || cfg.ApprovalWindow != 90*time.Second {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.PolicyAttributeURL != "https://cmdb.example/attrs" || cfg.PolicyAttributeTimeout != 3*time.Second {
		t.Fatalf("attribute config: %+v", cfg)
	}
	if cfg.PolicyOPAURL != "https://opa.example/v1/data/sshca" || cfg.PolicyOPATimeout != 4*time.Second {
		t.Fatalf("opa config: %+v", cfg)
	}
}

func TestLoadRejectsInvalidInteger(t *testing.T) {
	_, err := LoadFromEnv(func(k string) string {
		if k == "SSHCA_MAX_TTL_SECONDS" {
			return "not-a-number"
		}
		return ""
	})
	if err == nil {
		t.Fatal("expected error for invalid integer")
	}
}

func TestValidateRejectsDefaultAboveMax(t *testing.T) {
	cfg := Config{
		ListenAddr:       "127.0.0.1:8443",
		DefaultTTL:       20 * time.Minute,
		MaxTTL:           15 * time.Minute,
		BreakGlassMaxTTL: 7 * 24 * time.Hour,
		ApprovalWindow:   2 * time.Minute,
		ExpiryInterval:   15 * time.Second,
		IdempotencyTTL:   time.Hour,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error")
	}
}
