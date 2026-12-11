// Package config loads process configuration from environment variables. S1
// intentionally keeps this small: Postgres, listen address, TTL defaults,
// approval window and clock skew.
package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Config is the runtime configuration for cmd/ca-service and cmd/ca-migrate.
type Config struct {
	ListenAddr       string
	DatabaseURL      string
	DefaultTTL       time.Duration
	MaxTTL           time.Duration
	BreakGlassMaxTTL time.Duration
	ApprovalWindow   time.Duration
	ClockSkew        time.Duration
	ExpiryInterval   time.Duration
	IdempotencyTTL   time.Duration

	// S2 device identity / mTLS.
	DeviceCACertFile    string
	DeviceCAKeyFile     string
	TLSCertFile         string
	TLSKeyFile          string
	TokenHMACSecret     string
	DeviceCertTTL       time.Duration
	DeviceTokenTTL      time.Duration
	EnrollmentTokenTTL  time.Duration
	ApprovalIdleRevoke  time.Duration
	HeartbeatIdleRevoke time.Duration
	DeviceSweepInterval time.Duration

	// S5 policy/signing/approval API.
	PolicyFile             string
	PolicyAttributeURL     string
	PolicyAttributeTimeout time.Duration
	PolicyAttributeToken   string
	PolicyOPAURL           string
	PolicyOPATimeout       time.Duration
	PolicyOPAToken         string
	ApproverFallback       time.Duration
	PollAfterSeconds       int

	SignerBackend     string
	SignerKeyID       string
	SignerDevMode     bool
	SignerFile        string
	SignerAgentSocket string
	SignerAgentKey    string
	OpenBaoAddress    string
	OpenBaoToken      string
	OpenBaoMount      string
	OpenBaoKeyName    string
	OpenBaoNamespace  string
	GCPKeyName        string
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv is the testable loader; getenv is usually os.Getenv.
func LoadFromEnv(getenv func(string) string) (Config, error) {
	for _, key := range []string{
		"SSHCA_DEFAULT_TTL_SECONDS", "SSHCA_MAX_TTL_SECONDS",
		"SSHCA_BREAK_GLASS_MAX_TTL_SECONDS", "SSHCA_APPROVAL_WINDOW_SECONDS",
		"SSHCA_CLOCK_SKEW_SECONDS", "SSHCA_EXPIRY_INTERVAL_SECONDS",
		"SSHCA_IDEMPOTENCY_TTL_SECONDS", "SSHCA_DEVICE_CERT_TTL_SECONDS",
		"SSHCA_DEVICE_TOKEN_TTL_SECONDS", "SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS",
		"SSHCA_APPROVAL_IDLE_REVOKE_SECONDS", "SSHCA_HEARTBEAT_IDLE_REVOKE_SECONDS",
		"SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS", "SSHCA_APPROVER_FALLBACK_SECONDS",
		"SSHCA_POLL_AFTER_SECONDS", "SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS",
		"SSHCA_POLICY_OPA_TIMEOUT_SECONDS",
	} {
		if v := getenv(key); v != "" {
			if _, err := strconv.Atoi(v); err != nil {
				return Config{}, fmt.Errorf("%s must be an integer: %w", key, err)
			}
		}
	}
	cfg := Config{
		ListenAddr:       envString(getenv, "SSHCA_LISTEN_ADDR", "127.0.0.1:8443"),
		DatabaseURL:      envString(getenv, "SSHCA_DATABASE_URL", ""),
		DefaultTTL:       time.Duration(envInt(getenv, "SSHCA_DEFAULT_TTL_SECONDS", 300)) * time.Second,
		MaxTTL:           time.Duration(envInt(getenv, "SSHCA_MAX_TTL_SECONDS", 900)) * time.Second,
		BreakGlassMaxTTL: time.Duration(envInt(getenv, "SSHCA_BREAK_GLASS_MAX_TTL_SECONDS", 604800)) * time.Second,
		ApprovalWindow:   time.Duration(envInt(getenv, "SSHCA_APPROVAL_WINDOW_SECONDS", 120)) * time.Second,
		ClockSkew:        time.Duration(envInt(getenv, "SSHCA_CLOCK_SKEW_SECONDS", 30)) * time.Second,
		ExpiryInterval:   time.Duration(envInt(getenv, "SSHCA_EXPIRY_INTERVAL_SECONDS", 15)) * time.Second,
		IdempotencyTTL:   time.Duration(envInt(getenv, "SSHCA_IDEMPOTENCY_TTL_SECONDS", 86400)) * time.Second,

		DeviceCACertFile:    envString(getenv, "SSHCA_DEVICE_CA_CERT_FILE", ""),
		DeviceCAKeyFile:     envString(getenv, "SSHCA_DEVICE_CA_KEY_FILE", ""),
		TLSCertFile:         envString(getenv, "SSHCA_TLS_CERT_FILE", ""),
		TLSKeyFile:          envString(getenv, "SSHCA_TLS_KEY_FILE", ""),
		TokenHMACSecret:     envString(getenv, "SSHCA_TOKEN_HMAC_SECRET", ""),
		DeviceCertTTL:       time.Duration(envInt(getenv, "SSHCA_DEVICE_CERT_TTL_SECONDS", 7776000)) * time.Second,
		DeviceTokenTTL:      time.Duration(envInt(getenv, "SSHCA_DEVICE_TOKEN_TTL_SECONDS", 900)) * time.Second,
		EnrollmentTokenTTL:  time.Duration(envInt(getenv, "SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS", 86400)) * time.Second,
		ApprovalIdleRevoke:  time.Duration(envInt(getenv, "SSHCA_APPROVAL_IDLE_REVOKE_SECONDS", 5184000)) * time.Second,
		HeartbeatIdleRevoke: time.Duration(envInt(getenv, "SSHCA_HEARTBEAT_IDLE_REVOKE_SECONDS", 2592000)) * time.Second,
		DeviceSweepInterval: time.Duration(envInt(getenv, "SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS", 3600)) * time.Second,

		PolicyFile:             envString(getenv, "SSHCA_POLICY_FILE", ""),
		PolicyAttributeURL:     envString(getenv, "SSHCA_POLICY_ATTRIBUTE_URL", ""),
		PolicyAttributeTimeout: time.Duration(envInt(getenv, "SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS", 2)) * time.Second,
		PolicyAttributeToken:   envString(getenv, "SSHCA_POLICY_ATTRIBUTE_TOKEN", ""),
		PolicyOPAURL:           envString(getenv, "SSHCA_POLICY_OPA_URL", ""),
		PolicyOPATimeout:       time.Duration(envInt(getenv, "SSHCA_POLICY_OPA_TIMEOUT_SECONDS", 2)) * time.Second,
		PolicyOPAToken:         envString(getenv, "SSHCA_POLICY_OPA_TOKEN", ""),
		ApproverFallback:       time.Duration(envInt(getenv, "SSHCA_APPROVER_FALLBACK_SECONDS", 15)) * time.Second,
		PollAfterSeconds:       envInt(getenv, "SSHCA_POLL_AFTER_SECONDS", 2),

		SignerBackend:     envString(getenv, "SSHCA_SIGNER_BACKEND", ""),
		SignerKeyID:       envString(getenv, "SSHCA_SIGNER_KEY_ID", "ca-v1"),
		SignerDevMode:     envBool(getenv, "SSHCA_SIGNER_DEV_MODE", false),
		SignerFile:        envString(getenv, "SSHCA_SIGNER_FILE", ""),
		SignerAgentSocket: envString(getenv, "SSHCA_SIGNER_AGENT_SOCKET", ""),
		SignerAgentKey:    envString(getenv, "SSHCA_SIGNER_AGENT_KEY", ""),
		OpenBaoAddress:    envString(getenv, "SSHCA_OPENBAO_ADDRESS", ""),
		OpenBaoToken:      envString(getenv, "SSHCA_OPENBAO_TOKEN", ""),
		OpenBaoMount:      envString(getenv, "SSHCA_OPENBAO_MOUNT", "transit"),
		OpenBaoKeyName:    envString(getenv, "SSHCA_OPENBAO_KEY_NAME", ""),
		OpenBaoNamespace:  envString(getenv, "SSHCA_OPENBAO_NAMESPACE", ""),
		GCPKeyName:        envString(getenv, "SSHCA_GCP_KMS_KEY_NAME", ""),
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate rejects nonsensical settings instead of silently defaulting, so a
// bad deployment fails at startup.
func (c Config) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("listen address is required")
	}
	if c.DefaultTTL <= 0 || c.MaxTTL <= 0 {
		return fmt.Errorf("TTL values must be positive")
	}
	if c.DefaultTTL > c.MaxTTL {
		return fmt.Errorf("default TTL must not exceed max TTL")
	}
	if c.BreakGlassMaxTTL < 300*time.Second {
		return fmt.Errorf("break-glass max TTL must be at least 300 seconds")
	}
	if c.ApprovalWindow <= 0 {
		return fmt.Errorf("approval window must be positive")
	}
	if c.ClockSkew < 0 {
		return fmt.Errorf("clock skew must not be negative")
	}
	if c.ExpiryInterval <= 0 {
		return fmt.Errorf("expiry interval must be positive")
	}
	if c.IdempotencyTTL <= 0 {
		return fmt.Errorf("idempotency TTL must be positive")
	}
	if c.DeviceCertTTL <= 0 || c.DeviceTokenTTL <= 0 || c.EnrollmentTokenTTL <= 0 {
		return fmt.Errorf("device certificate/token TTL values must be positive")
	}
	if c.ApprovalIdleRevoke <= 0 || c.HeartbeatIdleRevoke <= 0 {
		return fmt.Errorf("device lifecycle intervals must be positive")
	}
	if c.DeviceSweepInterval <= 0 {
		return fmt.Errorf("device sweep interval must be positive")
	}
	if c.ApproverFallback < 0 {
		return fmt.Errorf("approver fallback must not be negative")
	}
	if c.PolicyAttributeTimeout <= 0 || c.PolicyOPATimeout <= 0 {
		return fmt.Errorf("policy attribute/OPA timeouts must be positive")
	}
	if c.PollAfterSeconds < 0 {
		return fmt.Errorf("poll-after seconds must not be negative")
	}
	if (c.DeviceCACertFile == "") != (c.DeviceCAKeyFile == "") {
		return fmt.Errorf("SSHCA_DEVICE_CA_CERT_FILE and SSHCA_DEVICE_CA_KEY_FILE must be set together")
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("SSHCA_TLS_CERT_FILE and SSHCA_TLS_KEY_FILE must be set together")
	}
	return nil
}

func envString(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(getenv func(string) string, key string, fallback bool) bool {
	v := getenv(key)
	if v == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt(getenv func(string) string, key string, fallback int) int {
	v := getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
