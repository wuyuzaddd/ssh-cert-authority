package signer

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// Backend identifies a CA signing implementation.
type Backend string

const (
	// BackendFile loads an OpenSSH/PEM private key from disk. Development only.
	BackendFile Backend = "file"
	// BackendSSHAgent signs through an already-unlocked ssh-agent. Development
	// only; production CA keys must live in KMS/HSM.
	BackendSSHAgent Backend = "ssh-agent"
	// BackendOpenBaoTransit signs through OpenBao/Vault Transit. Preferred
	// production backend.
	BackendOpenBaoTransit Backend = "openbao-transit"
	// BackendGCPKMS retains the upstream GCP KMS signer for deployments that
	// already use it.
	BackendGCPKMS Backend = "gcp-kms"
)

const defaultSignerTimeout = 10 * time.Second

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Config is the signing backend configuration. It deliberately lives in the
// signer package rather than internal/config so S2/S3 can evolve independently;
// S5 wires it from process configuration when it implements issuance.
type Config struct {
	Backend Backend
	// KeyID is the stable CA key identifier published in CA_Key_ID and the
	// IssuedCertificate.ca_key_id field. It is not a device UUID.
	KeyID string
	// DevMode must be explicitly true for file/ssh-agent backends. Production
	// startup otherwise fails closed.
	DevMode bool

	FilePath    string
	AgentSocket string
	// AgentKey selects one agent key by SHA256 fingerprint or comment. It is
	// required when the agent exposes more than one key.
	AgentKey string

	OpenBaoAddress   string
	OpenBaoToken     string
	OpenBaoMount     string
	OpenBaoKeyName   string
	OpenBaoNamespace string

	GCPKeyName string

	Timeout    time.Duration
	HTTPClient *http.Client
}

func (c Config) withDefaults() Config {
	if c.OpenBaoMount == "" {
		c.OpenBaoMount = "transit"
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultSignerTimeout
	}
	if c.AgentSocket == "" {
		c.AgentSocket = os.Getenv("SSH_AUTH_SOCK")
	}
	return c
}

// Validate applies the production guard and backend-specific requirements.
func (c Config) Validate() error {
	if c.Backend == "" {
		return fmt.Errorf("signer backend is required")
	}
	if !keyIDPattern.MatchString(c.KeyID) {
		return fmt.Errorf("signer key_id must match %s", keyIDPattern)
	}
	switch c.Backend {
	case BackendFile:
		if !c.DevMode {
			return fmt.Errorf("signer backend %q is development-only; set DevMode explicitly to allow it", c.Backend)
		}
		if strings.TrimSpace(c.FilePath) == "" {
			return fmt.Errorf("signer file path is required for backend %q", c.Backend)
		}
	case BackendSSHAgent:
		if !c.DevMode {
			return fmt.Errorf("signer backend %q is development-only; set DevMode explicitly to allow it", c.Backend)
		}
		if strings.TrimSpace(c.AgentSocket) == "" {
			return fmt.Errorf("signer agent socket is required for backend %q", c.Backend)
		}
	case BackendOpenBaoTransit:
		if strings.TrimSpace(c.OpenBaoAddress) == "" {
			return fmt.Errorf("openbao address is required")
		}
		if strings.TrimSpace(c.OpenBaoToken) == "" {
			return fmt.Errorf("openbao token is required")
		}
		if strings.TrimSpace(c.OpenBaoKeyName) == "" {
			return fmt.Errorf("openbao key name is required")
		}
	case BackendGCPKMS:
		if strings.TrimSpace(c.GCPKeyName) == "" {
			return fmt.Errorf("gcp kms key name is required")
		}
	default:
		return fmt.Errorf("unknown signer backend %q", c.Backend)
	}
	return nil
}

// Open constructs a Signer. For file/ssh-agent backends the production guard is
// enforced here, so a deployment cannot accidentally use a local key unless it
// explicitly opts into DevMode.
func Open(ctx context.Context, cfg Config) (Signer, error) {
	cfg = cfg.withDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	switch cfg.Backend {
	case BackendFile:
		return newFileSigner(cfg)
	case BackendSSHAgent:
		return newAgentSigner(cfg)
	case BackendOpenBaoTransit:
		return newOpenBaoTransitSigner(ctx, cfg)
	case BackendGCPKMS:
		return newGCPKMSSigner(ctx, cfg)
	default:
		return nil, fmt.Errorf("unknown signer backend %q", cfg.Backend)
	}
}
