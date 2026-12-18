// Package config loads process configuration from environment variables. S1
// intentionally keeps this small: Postgres, listen address, TTL defaults,
// approval window and clock skew.
package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/ttl"
)

// Config is the runtime configuration for cmd/ca-service and cmd/ca-migrate.
type Config struct {
	ListenAddr       string
	DatabaseURL      string
	DatabaseMaxConns int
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
	ApproverTokenTTL    time.Duration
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
	// RequestRetention is how long an EXPIRED request remains queryable before
	// it becomes a 410 tombstone. CleanupInterval drives the purge worker.
	RequestRetention time.Duration
	CleanupInterval  time.Duration
	// TrustedProxyCIDRs lists reverse proxies whose forwarding headers may be
	// trusted for the observed source IP. Empty means never trust headers.
	// VPNCIDRs classifies known VPN egress ranges during IP reconciliation.
	TrustedProxyCIDRs []string
	VPNCIDRs          []string

	// S7 audit WORM export and retention.
	AuditExportDir      string
	AuditHotRetention   time.Duration
	AuditWORMRetention  time.Duration
	AuditExportInterval time.Duration
	AuditExportBackoff  time.Duration
	// AuditExportLimit bounds one anchored CA export file. A device batch is
	// exported whole, so a batch larger than this is never split.
	AuditExportLimit int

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

// intKey is one integer environment variable. The same entry drives parsing,
// bounds validation and application to Config. Adding a key therefore means
// adding one row here (plus the Config field consumed by the rest of the
// program); there is no second literal mapping in LoadFromEnv.
type intKey struct {
	name  string
	def   int
	min   int
	max   int
	apply func(*Config, int)
}

// noUpperBound marks keys whose acceptable range is only upper-bounded.
const (
	noUpperBound            = int(^uint(0) >> 1)
	defaultClockSkewSeconds = 30
)

// intKeys is the single registry of integer environment variables. Values are
// in the unit named by the variable (all of these use seconds except
// SSHCA_POLL_AFTER_SECONDS).
var intKeys = []intKey{
	// pgxpool defaults MaxConns to max(4, NumCPU). Under GOMAXPROCS=4 that
	// starves handlers behind audit batches and transaction commits; an
	// explicit bounded pool keeps the CA within its 4-CPU/1.5GiB budget while
	// leaving ample room under Postgres max_connections=200.
	{"SSHCA_DATABASE_MAX_CONNS", 64, 1, 200, intField(func(c *Config) *int { return &c.DatabaseMaxConns })},
	{"SSHCA_DEFAULT_TTL_SECONDS", seconds(ttl.StandardDefault), seconds(ttl.StandardMin), seconds(ttl.StandardMax), durationField(func(c *Config) *time.Duration { return &c.DefaultTTL })},
	{"SSHCA_MAX_TTL_SECONDS", seconds(ttl.StandardMax), seconds(ttl.StandardMin), seconds(ttl.StandardMax), durationField(func(c *Config) *time.Duration { return &c.MaxTTL })},
	{"SSHCA_BREAK_GLASS_MAX_TTL_SECONDS", seconds(ttl.BreakGlassMax), seconds(ttl.BreakGlassMin), seconds(ttl.BreakGlassMax), durationField(func(c *Config) *time.Duration { return &c.BreakGlassMaxTTL })},
	{"SSHCA_APPROVAL_WINDOW_SECONDS", 120, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.ApprovalWindow })},
	{"SSHCA_CLOCK_SKEW_SECONDS", defaultClockSkewSeconds, 0, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.ClockSkew })},
	{"SSHCA_EXPIRY_INTERVAL_SECONDS", 15, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.ExpiryInterval })},
	{"SSHCA_IDEMPOTENCY_TTL_SECONDS", 86400, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.IdempotencyTTL })},
	{"SSHCA_REQUEST_RETENTION_SECONDS", 86400, 0, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.RequestRetention })},
	{"SSHCA_CLEANUP_INTERVAL_SECONDS", 3600, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.CleanupInterval })},

	{"SSHCA_DEVICE_CERT_TTL_SECONDS", 7776000, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.DeviceCertTTL })},
	{"SSHCA_DEVICE_TOKEN_TTL_SECONDS", 900, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.DeviceTokenTTL })},
	{"SSHCA_APPROVER_TOKEN_TTL_SECONDS", 300, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.ApproverTokenTTL })},
	{"SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS", 86400, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.EnrollmentTokenTTL })},
	{"SSHCA_APPROVAL_IDLE_REVOKE_SECONDS", 5184000, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.ApprovalIdleRevoke })},
	{"SSHCA_HEARTBEAT_IDLE_REVOKE_SECONDS", 2592000, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.HeartbeatIdleRevoke })},
	{"SSHCA_DEVICE_SWEEP_INTERVAL_SECONDS", 3600, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.DeviceSweepInterval })},

	{"SSHCA_APPROVER_FALLBACK_SECONDS", 15, 0, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.ApproverFallback })},
	{"SSHCA_POLL_AFTER_SECONDS", 2, 0, noUpperBound, intField(func(c *Config) *int { return &c.PollAfterSeconds })},
	{"SSHCA_POLICY_ATTRIBUTE_TIMEOUT_SECONDS", 2, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.PolicyAttributeTimeout })},
	{"SSHCA_POLICY_OPA_TIMEOUT_SECONDS", 2, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.PolicyOPATimeout })},

	// S7 audit retention/export defaults: hot rows one year, immutable WORM
	// files seven years.
	{"SSHCA_AUDIT_HOT_RETENTION_SECONDS", 365 * 24 * 3600, 0, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.AuditHotRetention })},
	{"SSHCA_AUDIT_WORM_RETENTION_SECONDS", 7 * 365 * 24 * 3600, 0, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.AuditWORMRetention })},
	{"SSHCA_AUDIT_EXPORT_INTERVAL_SECONDS", 60, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.AuditExportInterval })},
	{"SSHCA_AUDIT_EXPORT_BACKOFF_SECONDS", 30, 1, noUpperBound, durationField(func(c *Config) *time.Duration { return &c.AuditExportBackoff })},
	{"SSHCA_AUDIT_EXPORT_LIMIT", 1000, 1, 100000, intField(func(c *Config) *int { return &c.AuditExportLimit })},
}

func seconds(d time.Duration) int { return int(d / time.Second) }

func durationField(field func(*Config) *time.Duration) func(*Config, int) {
	return func(c *Config, value int) {
		*field(c) = time.Duration(value) * time.Second
	}
}

func intField(field func(*Config) *int) func(*Config, int) {
	return func(c *Config, value int) {
		*field(c) = value
	}
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv is the testable loader; getenv is usually os.Getenv.
func LoadFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{
		ListenAddr:       envString(getenv, "SSHCA_LISTEN_ADDR", "127.0.0.1:8443"),
		DatabaseURL:      envString(getenv, "SSHCA_DATABASE_URL", ""),
		DatabaseMaxConns: 64,

		DeviceCACertFile: envString(getenv, "SSHCA_DEVICE_CA_CERT_FILE", ""),
		DeviceCAKeyFile:  envString(getenv, "SSHCA_DEVICE_CA_KEY_FILE", ""),
		TLSCertFile:      envString(getenv, "SSHCA_TLS_CERT_FILE", ""),
		TLSKeyFile:       envString(getenv, "SSHCA_TLS_KEY_FILE", ""),
		TokenHMACSecret:  envString(getenv, "SSHCA_TOKEN_HMAC_SECRET", ""),

		PolicyFile:           envString(getenv, "SSHCA_POLICY_FILE", ""),
		PolicyAttributeURL:   envString(getenv, "SSHCA_POLICY_ATTRIBUTE_URL", ""),
		PolicyAttributeToken: envString(getenv, "SSHCA_POLICY_ATTRIBUTE_TOKEN", ""),
		PolicyOPAURL:         envString(getenv, "SSHCA_POLICY_OPA_URL", ""),
		PolicyOPAToken:       envString(getenv, "SSHCA_POLICY_OPA_TOKEN", ""),

		TrustedProxyCIDRs: envList(getenv, "SSHCA_TRUSTED_PROXY_CIDRS"),
		VPNCIDRs:          envList(getenv, "SSHCA_VPN_EGRESS_CIDRS"),

		AuditExportDir: envString(getenv, "SSHCA_AUDIT_EXPORT_DIR", ""),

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
	if err := applyIntKeys(&cfg, getenv); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks only cross-field rules. Per-key defaults and bounds live in
// intKeys, the single source of truth used by applyIntKeys. The historic name
// is kept for callers, but this method intentionally does not re-check per-key
// min/max.
func (c Config) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("listen address is required")
	}
	if c.DefaultTTL > c.MaxTTL {
		return fmt.Errorf("default TTL must not exceed max TTL")
	}
	if (c.DeviceCACertFile == "") != (c.DeviceCAKeyFile == "") {
		return fmt.Errorf("SSHCA_DEVICE_CA_CERT_FILE and SSHCA_DEVICE_CA_KEY_FILE must be set together")
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("SSHCA_TLS_CERT_FILE and SSHCA_TLS_KEY_FILE must be set together")
	}
	for _, raw := range c.TrustedProxyCIDRs {
		if _, _, err := net.ParseCIDR(raw); err != nil {
			return fmt.Errorf("SSHCA_TRUSTED_PROXY_CIDRS: %q is not a CIDR: %w", raw, err)
		}
	}
	for _, raw := range c.VPNCIDRs {
		if _, _, err := net.ParseCIDR(raw); err != nil {
			return fmt.Errorf("SSHCA_VPN_EGRESS_CIDRS: %q is not a CIDR: %w", raw, err)
		}
	}
	return nil
}

// applyIntKeys parses every integer environment variable, enforces the bounds
// declared in intKeys and applies the value to Config. There is deliberately no
// second per-field mapping in LoadFromEnv.
func applyIntKeys(cfg *Config, getenv func(string) string) error {
	for _, spec := range intKeys {
		value := spec.def
		if raw := getenv(spec.name); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("%s must be an integer: %w", spec.name, err)
			}
			value = parsed
		}
		if value < spec.min {
			return fmt.Errorf("%s must be at least %d", spec.name, spec.min)
		}
		if spec.max != noUpperBound && value > spec.max {
			return fmt.Errorf("%s must be at most %d", spec.name, spec.max)
		}
		spec.apply(cfg, value)
	}
	return nil
}

func envString(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

// envList parses a comma-separated environment value, trimming spaces and
// dropping empty entries. It preserves input order for deterministic config.
func envList(getenv func(string) string, key string) []string {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			out = append(out, value)
		}
	}
	return out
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
