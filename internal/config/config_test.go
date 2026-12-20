package config

import (
	"reflect"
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
	if cfg.DefaultTTL != 5*time.Minute || cfg.MaxTTL != 60*time.Minute {
		t.Fatalf("ttl defaults = %s/%s", cfg.DefaultTTL, cfg.MaxTTL)
	}
	if cfg.ApprovalWindow != 2*time.Minute {
		t.Fatalf("approval window = %s", cfg.ApprovalWindow)
	}
	if cfg.ClockSkew != 30*time.Second {
		t.Fatalf("clock skew = %s", cfg.ClockSkew)
	}
	if cfg.ApproverTokenTTL != 5*time.Minute {
		t.Fatalf("approver token ttl = %s, want 5m", cfg.ApproverTokenTTL)
	}
	if cfg.PolicyAttributeTimeout != 2*time.Second || cfg.PolicyOPATimeout != 2*time.Second {
		t.Fatalf("policy endpoint timeouts = %s/%s", cfg.PolicyAttributeTimeout, cfg.PolicyOPATimeout)
	}
	if cfg.RequestRetention != 24*time.Hour || cfg.CleanupInterval != time.Hour {
		t.Fatalf("retention/cleanup defaults = %s/%s, want 24h/1h", cfg.RequestRetention, cfg.CleanupInterval)
	}
	if len(cfg.TrustedProxyCIDRs) != 0 || len(cfg.VPNCIDRs) != 0 {
		t.Fatalf("proxy/VPN CIDR defaults = %v/%v, want empty", cfg.TrustedProxyCIDRs, cfg.VPNCIDRs)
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
		"SSHCA_REQUEST_RETENTION_SECONDS":        "7200",
		"SSHCA_CLEANUP_INTERVAL_SECONDS":         "120",
		"SSHCA_TRUSTED_PROXY_CIDRS":              "10.0.0.0/8, 192.168.1.0/24",
		"SSHCA_VPN_EGRESS_CIDRS":                 "198.51.100.0/24",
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
	if cfg.RequestRetention != 2*time.Hour || cfg.CleanupInterval != 2*time.Minute {
		t.Fatalf("retention config: %s/%s", cfg.RequestRetention, cfg.CleanupInterval)
	}
	if len(cfg.TrustedProxyCIDRs) != 2 || cfg.TrustedProxyCIDRs[0] != "10.0.0.0/8" || cfg.TrustedProxyCIDRs[1] != "192.168.1.0/24" {
		t.Fatalf("trusted proxies: %v", cfg.TrustedProxyCIDRs)
	}
	if len(cfg.VPNCIDRs) != 1 || cfg.VPNCIDRs[0] != "198.51.100.0/24" {
		t.Fatalf("VPN egress CIDRs: %v", cfg.VPNCIDRs)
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

func TestIntegerKeyApplyTargets(t *testing.T) {
	const probe = 123
	expected := map[string]Config{
		"SSHCA_DATABASE_MAX_CONNS":          {DatabaseMaxConns: probe},
		"SSHCA_DEFAULT_TTL_SECONDS":         {DefaultTTL: probe * time.Second},
		"SSHCA_MAX_TTL_SECONDS":             {MaxTTL: probe * time.Second},
		"SSHCA_BREAK_GLASS_MAX_TTL_SECONDS": {BreakGlassMaxTTL: probe * time.Second},
		"SSHCA_APPROVAL_WINDOW_SECONDS":     {ApprovalWindow: probe * time.Second},
		"SSHCA_CLOCK_SKEW_SECONDS":          {ClockSkew: probe * time.Second},
		"SSHCA_EXPIRY_INTERVAL_SECONDS":     {ExpiryInterval: probe * time.Second},
		"SSHCA_IDEMPOTENCY_TTL_SECONDS":     {IdempotencyTTL: probe * time.Second},
		"SSHCA_REQUEST_RETENTION_SECONDS":   {RequestRetention: probe * time.Second},
		"SSHCA_CLEANUP_INTERVAL_SECONDS":    {CleanupInterval: probe * time.Second},

		"SSHCA_DEVICE_CERT_TTL_SECONDS":       {DeviceCertTTL: probe * time.Second},
		"SSHCA_DEVICE_TOKEN_TTL_SECONDS":      {DeviceTokenTTL: probe * time.Second},
		"SSHCA_APPROVER_TOKEN_TTL_SECONDS":    {ApproverTokenTTL: probe * time.Second},
		"SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS":  {EnrollmentTokenTTL: probe * time.Second},
		"SSHCA_APPROVAL_IDLE_REVOKE_SECONDS":  {ApprovalIdleRevoke: probe * time.Second},
		"SSHCA_HEARTBEAT_IDLE_REVOKE_SECONDS": {HeartbeatIdleRevoke: probe * time.Second},
		"SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS": {DeviceSweepInterval: probe * time.Second},

		"SSHCA_APPROVER_FALLBACK_SECONDS":        {ApproverFallback: probe * time.Second},
		"SSHCA_POLL_AFTER_SECONDS":               {PollAfterSeconds: probe},
		"SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS": {PolicyAttributeTimeout: probe * time.Second},
		"SSHCA_POLICY_OPA_TIMEOUT_SECONDS":       {PolicyOPATimeout: probe * time.Second},

		"SSHCA_AUDIT_HOT_RETENTION_SECONDS":   {AuditHotRetention: probe * time.Second},
		"SSHCA_AUDIT_WORM_RETENTION_SECONDS":  {AuditWORMRetention: probe * time.Second},
		"SSHCA_AUDIT_EXPORT_INTERVAL_SECONDS": {AuditExportInterval: probe * time.Second},
		"SSHCA_AUDIT_EXPORT_BACKOFF_SECONDS":  {AuditExportBackoff: probe * time.Second},
		"SSHCA_AUDIT_EXPORT_LIMIT":            {AuditExportLimit: probe},
	}
	if len(expected) != len(intKeys) {
		t.Fatalf("expectation count = %d, intKeys = %d", len(expected), len(intKeys))
	}
	for _, spec := range intKeys {
		want, ok := expected[spec.name]
		if !ok {
			t.Fatalf("no apply-target expectation for %s", spec.name)
		}
		var got Config
		spec.apply(&got, probe)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s applied to wrong field: got %+v want %+v", spec.name, got, want)
		}
	}
}

func TestLoadRejectsTTLAboveHardMax(t *testing.T) {
	cases := map[string]string{
		"default TTL above 60m": "SSHCA_DEFAULT_TTL_SECONDS",
		"max TTL above 60m":     "SSHCA_MAX_TTL_SECONDS",
		"break-glass above 7d":  "SSHCA_BREAK_GLASS_MAX_TTL_SECONDS",
	}
	values := map[string]string{
		"SSHCA_DEFAULT_TTL_SECONDS":         "3601",
		"SSHCA_MAX_TTL_SECONDS":             "3601",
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
			return "3600"
		case "SSHCA_BREAK_GLASS_MAX_TTL_SECONDS":
			return "604800"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxTTL != 60*time.Minute || cfg.DefaultTTL != 5*time.Minute {
		t.Fatalf("ttl = %s/%s, want 5m/60m", cfg.DefaultTTL, cfg.MaxTTL)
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

func TestLoadRejectsInvalidTrustedProxyCIDR(t *testing.T) {
	_, err := LoadFromEnv(func(k string) string {
		if k == "SSHCA_TRUSTED_PROXY_CIDRS" {
			return "10.0.0.0/8,not-a-cidr"
		}
		return ""
	})
	if err == nil {
		t.Fatal("expected invalid trusted proxy CIDR to be rejected")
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

func TestLoadRejectsNegativeClockSkew(t *testing.T) {
	_, err := LoadFromEnv(func(k string) string {
		if k == "SSHCA_CLOCK_SKEW_SECONDS" {
			return "-5"
		}
		return ""
	})
	if err == nil {
		t.Fatal("expected negative clock skew to fail startup")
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
