// Package config loads process configuration from environment variables. S1
// intentionally keeps this small: Postgres, listen address, TTL defaults,
// approval window and clock skew.
package config

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/ttl"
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

// intKey is one integer environment variable. The same entry drives both
// parsing and bounds validation, so adding a key does not require editing a
// second validation list.
type intKey struct {
	name string
	def  int
	min  int
	max  int
}

// noUpperBound marks keys whose acceptable range is only lower-bounded.
const noUpperBound = int(^uint(0) >> 1)

// intKeys is the single registry of integer environment variables. Values are
// in the unit named by the variable (all of these use seconds except
// SSHCA_POLL_AFTER_SECONDS).
var intKeys = []intKey{
	{"SSHCA_DEFAULT_TTL_SECONDS", seconds(ttl.StandardDefault), seconds(ttl.StandardMin), seconds(ttl.StandardMax)},
	{"SSHCA_MAX_TTL_SECONDS", seconds(ttl.StandardMax), seconds(ttl.StandardMin), seconds(ttl.StandardMax)},
	{"SSHCA_BREAK_GLASS_MAX_TTL_SECONDS", seconds(ttl.BreakGlassMax), seconds(ttl.BreakGlassMin), seconds(ttl.BreakGlassMax)},
	{"SSHCA_APPROVAL_WINDOW_SECONDS", 120, 1, noUpperBound},
	{"SSHCA_CLOCK_SKEW_SECONDS", 30, 0, noUpperBound},
	{"SSHCA_EXPIRY_INTERVAL_SECONDS", 15, 1, noUpperBound},
	{"SSHCA_IDEMPOTENCY_TTL_SECONDS", 86400, 1, noUpperBound},

	{"SSHCA_DEVICE_CERT_TTL_SECONDS", 7776000, 1, noUpperBound},
	{"SSHCA_DEVICE_TOKEN_TTL_SECONDS", 900, 1, noUpperBound},
	{"SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS", 86400, 1, noUpperBound},
	{"SSHCA_APPROVAL_IDLE_REVOKE_SECONDS", 5184000, 1, noUpperBound},
	{"SSHCA_HEARTBEAT_IDLE_REVOKE_SECONDS", 2592000, 1, noUpperBound},
	{"SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS", 3600, 1, noUpperBound},

	{"SSHCA_APPROVER_FALLBACK_SECONDS", 15, 0, noUpperBound},
	{"SSHCA_POLL_AFTER_SECONDS", 2, 0, 300},
	{"SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS", 2, 1, noUpperBound},
	{"SSHCA_POLICY_OPA_TIMEOUT_SECONDS", 2, 1, noUpperBound},
}

func seconds(d time.Duration) int { return int(d / time.Second) }

// Load reads configuration from the process environment.
func Load() (Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv is the testable loader; getenv is usually os.Getenv.
func LoadFromEnv(getenv func(string) string) (Config, error) {
	ints, err := parseIntKeys(getenv)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		ListenAddr:       envString(getenv, "SSHCA_LISTEN_ADDR", "127.0.0.1:8443"),
		DatabaseURL:      envString(getenv, "SSHCA_DATABASE_URL", ""),
		DefaultTTL:       durationFromInts(ints, "SSHCA_DEFAULT_TTL_SECONDS"),
		MaxTTL:           durationFromInts(ints, "SSHCA_MAX_TTL_SECONDS"),
		BreakGlassMaxTTL: durationFromInts(ints, "SSHCA_BREAK_GLASS_MAX_TTL_SECONDS"),
		ApprovalWindow:   durationFromInts(ints, "SSHCA_APPROVAL_WINDOW_SECONDS"),
		ClockSkew:        durationFromInts(ints, "SSHCA_CLOCK_SKEW_SECONDS"),
		ExpiryInterval:   durationFromInts(ints, "SSHCA_EXPIRY_INTERVAL_SECONDS"),
		IdempotencyTTL:   durationFromInts(ints, "SSHCA_IDEMPOTENCY_TTL_SECONDS"),

		DeviceCACertFile:    envString(getenv, "SSHCA_DEVICE_CA_CERT_FILE", ""),
		DeviceCAKeyFile:     envString(getenv, "SSHCA_DEVICE_CA_KEY_FILE", ""),
		TLSCertFile:         envString(getenv, "SSHCA_TLS_CERT_FILE", ""),
		TLSKeyFile:          envString(getenv, "SSHCA_TLS_KEY_FILE", ""),
		TokenHMACSecret:     envString(getenv, "SSHCA_TOKEN_HMAC_SECRET", ""),
		DeviceCertTTL:       durationFromInts(ints, "SSHCA_DEVICE_CERT_TTL_SECONDS"),
		DeviceTokenTTL:      durationFromInts(ints, "SSHCA_DEVICE_TOKEN_TTL_SECONDS"),
		EnrollmentTokenTTL:  durationFromInts(ints, "SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS"),
		ApprovalIdleRevoke:  durationFromInts(ints, "SSHCA_APPROVAL_IDLE_REVOKE_SECONDS"),
		HeartbeatIdleRevoke: durationFromInts(ints, "SSHCA_HEARTBEAT_IDLE_REVOKE_SECONDS"),
		DeviceSweepInterval: durationFromInts(ints, "SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS"),

		PolicyFile:             envString(getenv, "SSHCA_POLICY_FILE", ""),
		PolicyAttributeURL:     envString(getenv, "SSHCA_POLICY_ATTRIBUTE_URL", ""),
		PolicyAttributeTimeout: durationFromInts(ints, "SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS"),
		PolicyAttributeToken:   envString(getenv, "SSHCA_POLICY_ATTRIBUTE_TOKEN", ""),
		PolicyOPAURL:           envString(getenv, "SSHCA_POLICY_OPA_URL", ""),
		PolicyOPATimeout:       durationFromInts(ints, "SSHCA_POLICY_OPA_TIMEOUT_SECONDS"),
		PolicyOPAToken:         envString(getenv, "SSHCA_POLICY_OPA_TOKEN", ""),
		ApproverFallback:       durationFromInts(ints, "SSHCA_APPROVER_FALLBACK_SECONDS"),
		PollAfterSeconds:       ints["SSHCA_POLL_AFTER_SECONDS"],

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
	if c.DefaultTTL < ttl.StandardMin {
		return fmt.Errorf("default TTL must be at least %s", ttl.StandardMin)
	}
	if c.MaxTTL > ttl.StandardMax {
		return fmt.Errorf("max TTL must not exceed %s", ttl.StandardMax)
	}
	if c.DefaultTTL > c.MaxTTL {
		return fmt.Errorf("default TTL must not exceed max TTL")
	}
	if c.BreakGlassMaxTTL < ttl.BreakGlassMin || c.BreakGlassMaxTTL > ttl.BreakGlassMax {
		return fmt.Errorf("break-glass max TTL must be between %s and %s", ttl.BreakGlassMin, ttl.BreakGlassMax)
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
	if c.PollAfterSeconds < 0 || c.PollAfterSeconds > 300 {
		return fmt.Errorf("poll-after seconds must be between 0 and 300")
	}
	if (c.DeviceCACertFile == "") != (c.DeviceCAKeyFile == "") {
		return fmt.Errorf("SSHCA_DEVICE_CA_CERT_FILE and SSHCA_DEVICE_CA_KEY_FILE must be set together")
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("SSHCA_TLS_CERT_FILE and SSHCA_TLS_KEY_FILE must be set together")
	}
	return nil
}

func parseIntKeys(getenv func(string) string) (map[string]int, error) {
	values := make(map[string]int, len(intKeys))
	for _, spec := range intKeys {
		value := spec.def
		if raw := getenv(spec.name); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil {
				return nil, fmt.Errorf("%s must be an integer: %w", spec.name, err)
			}
			value = parsed
		}
		if value < spec.min {
			return nil, fmt.Errorf("%s must be at least %d", spec.name, spec.min)
		}
		if spec.max != noUpperBound && value > spec.max {
			return nil, fmt.Errorf("%s must be at most %d", spec.name, spec.max)
		}
		values[spec.name] = value
	}
	return values, nil
}

func durationFromInts(values map[string]int, key string) time.Duration {
	return time.Duration(values[key]) * time.Second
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
