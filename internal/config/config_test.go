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

func TestIntegerKeyTableIsConsistent(t *testing.T) {
	seen := make(map[string]struct{}, len(intKeys))
	for _, spec := range intKeys {
		if _, ok := seen[spec.name]; ok {
			t.Fatalf("duplicate integer key %s", spec.name)
		}
		seen[spec.name] = struct{}{}
		if spec.apply == nil {
			t.Fatalf("%s: apply func is nil", spec.name)
		}
		if spec.min > spec.max {
			t.Fatalf("%s: min %d > max %d", spec.name, spec.min, spec.max)
		}
		if spec.def < spec.min || (spec.max != noUpperBound && spec.def > spec.max) {
			t.Fatalf("%s: default %d outside [%d,%d]", spec.name, spec.def, spec.min, spec.max)
		}
	}
}

func TestLoadRejectsTTLAboveHardMax(t *testing.T) {
	cases := map[string]string{
		"default TTL above 15m": "SSHCA_DEFAULT_TTL_SECONDS",
		"max TTL above 15m":     "SSHCA_MAX_TTL_SECONDS",
		"break-glass above 7d":  "SSHCA_BREAK_GLASS_MAX_TTL_SECONDS",
	}
	values := map[string]string{
		"SSHCA_DEFAULT_TTL_SECONDS":         "901",
		"SSHCA_MAX_TTL_SECONDS":             "901",
		"SSHCA_BREAK_GLASS_MAX_TTL_SECONDS": "604801",
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadFromEnv(func(k string) string {
				if k == key {
					return values[key]
				}
				return ""
			})
			if err == nil {
				t.Fatalf("expected %s to be rejected", key)
			}
		})
	}
}

func TestLoadAcceptsTTLHardMax(t *testing.T) {
	cfg, err := LoadFromEnv(func(k string) string {
		switch k {
		case "SSHCA_DEFAULT_TTL_SECONDS":
			return "300"
		case "SSHCA_MAX_TTL_SECONDS":
			return "900"
		case "SSHCA_BREAK_GLASS_MAX_TTL_SECONDS":
			return "604800"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxTTL != 15*time.Minute || cfg.DefaultTTL != 5*time.Minute {
		t.Fatalf("ttl = %s/%s, want 5m/15m", cfg.DefaultTTL, cfg.MaxTTL)
	}
	if cfg.BreakGlassMaxTTL != 7*24*time.Hour {
		t.Fatalf("break-glass ttl = %s, want 7d", cfg.BreakGlassMaxTTL)
	}
}

func TestLoadPreservesPollAfterAbove300(t *testing.T) {
	cfg, err := LoadFromEnv(func(k string) string {
		if k == "SSHCA_POLL_AFTER_SECONDS" {
			return "301"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PollAfterSeconds != 301 {
		t.Fatalf("poll after = %d, want 301", cfg.PollAfterSeconds)
	}
}

func TestLoadRejectsNegativePollAfter(t *testing.T) {
	_, err := LoadFromEnv(func(k string) string {
		if k == "SSHCA_POLL_AFTER_SECONDS" {
			return "-1"
		}
		return ""
	})
	if err == nil {
		t.Fatal("expected negative poll-after seconds to be rejected")
	}
}

func TestLoadNormalizesNegativeClockSkew(t *testing.T) {
	cfg, err := LoadFromEnv(func(k string) string {
		if k == "SSHCA_CLOCK_SKEW_SECONDS" {
			return "-5"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClockSkew != 30*time.Second {
		t.Fatalf("clock skew = %s, want default 30s", cfg.ClockSkew)
	}
}

func TestValidateRejectsUnpairedTLSFiles(t *testing.T) {
	cfg := Config{ListenAddr: "127.0.0.1:8443", DefaultTTL: 5 * time.Minute, MaxTTL: 15 * time.Minute, TLSCertFile: "server.pem"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected unpaired TLS certificate/key to be rejected")
	}
}

func TestValidateRejectsUnpairedDeviceCAFiles(t *testing.T) {
	cfg := Config{ListenAddr: "127.0.0.1:8443", DefaultTTL: 5 * time.Minute, MaxTTL: 15 * time.Minute, DeviceCACertFile: "ca.pem"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected unpaired device CA certificate/key to be rejected")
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
