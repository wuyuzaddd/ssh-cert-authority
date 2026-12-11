package signer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/boolutil"
	"github.com/cloudtools/ssh-cert-authority/internal/ttl"
)

const (
	// HardMaxStandardTTL is the absolute contract limit for standard SSH
	// certificates (15 minutes).
	HardMaxStandardTTL = ttl.StandardMax
	// HardMaxBreakGlassTTL is the absolute contract limit for pre-issued
	// BreakGlass cache certificates (7 days).
	HardMaxBreakGlassTTL = ttl.BreakGlassMax
	// DefaultClockSkew is subtracted from ValidAfter to absorb clock drift.
	DefaultClockSkew = 30 * time.Second

	minStandardTTL   = ttl.StandardMin
	minBreakGlassTTL = ttl.BreakGlassMin
)

// CertificatePurpose mirrors the contract enum.
type CertificatePurpose string

const (
	PurposeStandard        CertificatePurpose = "STANDARD"
	PurposeBreakGlassCache CertificatePurpose = "BREAK_GLASS_CACHE"
)

// CertificateOptions are the requested OpenSSH extensions and critical options.
// Nil booleans mean "use the contract default": permit_pty=true, all other
// forwarding flags=false.
type CertificateOptions struct {
	ForceCommand          string
	SourceAddress         []string
	PermitPTY             *bool
	PermitPortForwarding  *bool
	PermitAgentForwarding *bool
	PermitX11Forwarding   *bool
}

// IssueRequest is the internal input to certificate assembly. It is not an HTTP
// DTO; S5 maps the frozen contract request to this struct.
type IssueRequest struct {
	RequestID  string
	Serial     uint64
	PublicKey  string
	TTLSeconds int
	Principals []string
	Purpose    CertificatePurpose
	Options    CertificateOptions
}

// EffectiveExtensions is the extension set actually placed in the certificate
// after policy enforcement.
type EffectiveExtensions struct {
	PermitPTY             bool
	PermitPortForwarding  bool
	PermitAgentForwarding bool
	PermitX11Forwarding   bool
	ForceCommand          string
	SourceAddress         []string
}

// IssuedCertificate is the assembled OpenSSH user certificate plus the metadata
// needed to build CertificateStatusResponse in S5. The certificate KeyID is
// always sshca:<RequestID>; it never contains a device UUID.
type IssuedCertificate struct {
	Certificate                string
	CAKeyID                    string
	Serial                     string
	KeyID                      string
	Principals                 []string
	ValidAfter                 time.Time
	ValidBefore                time.Time
	FingerprintSHA256          string
	CertificateType            string
	CertificatePurpose         CertificatePurpose
	IssuedAt                   time.Time
	TTLSeconds                 int
	PublicKeyFingerprintSHA256 string
	Extensions                 EffectiveExtensions
}

// IssuerConfig bounds certificate assembly. Zero values use the contract hard
// limits. Now and Random are injectable for deterministic tests.
type IssuerConfig struct {
	MaxStandardTTL   time.Duration
	MaxBreakGlassTTL time.Duration
	ClockSkew        time.Duration
	Now              func() time.Time
	Random           io.Reader
}

// Issuer assembles and signs OpenSSH user certificates using a Signer backend.
type Issuer struct {
	signer           Signer
	maxStandardTTL   time.Duration
	maxBreakGlassTTL time.Duration
	clockSkew        time.Duration
	now              func() time.Time
	random           io.Reader
}

// NewIssuer validates the signer/config and returns an issuer. Configured TTL
// caps above the contract hard limits are clamped down rather than trusted.
func NewIssuer(s Signer, cfg IssuerConfig) (*Issuer, error) {
	if s == nil {
		return nil, fmt.Errorf("signer is required")
	}
	switch s.Algorithm() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256:
	default:
		return nil, fmt.Errorf("unsupported CA algorithm %q", s.Algorithm())
	}
	maxStandard := cfg.MaxStandardTTL
	if maxStandard <= 0 || maxStandard > HardMaxStandardTTL {
		maxStandard = HardMaxStandardTTL
	}
	maxBreakGlass := cfg.MaxBreakGlassTTL
	if maxBreakGlass <= 0 || maxBreakGlass > HardMaxBreakGlassTTL {
		maxBreakGlass = HardMaxBreakGlassTTL
	}
	skew := cfg.ClockSkew
	if skew < 0 {
		return nil, fmt.Errorf("clock skew must not be negative")
	}
	if skew == 0 {
		skew = DefaultClockSkew
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	random := cfg.Random
	if random == nil {
		random = rand.Reader
	}
	return &Issuer{
		signer:           s,
		maxStandardTTL:   maxStandard,
		maxBreakGlassTTL: maxBreakGlass,
		clockSkew:        skew,
		now:              now,
		random:           random,
	}, nil
}

// Issue validates the request, clamps TTL/options, assembles the OpenSSH user
// certificate and signs it with the configured authority. The CA private key is
// never touched here.
func (i *Issuer) Issue(ctx context.Context, req IssueRequest) (*IssuedCertificate, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if !uuidPattern.MatchString(req.RequestID) {
		return nil, &Error{Code: CodeValidationFailed, Err: fmt.Errorf("request_id must be a canonical UUID")}
	}
	userKey, err := ValidatePublicKey(req.PublicKey, "")
	if err != nil {
		return nil, err
	}
	if err := validatePrincipals(req.Principals); err != nil {
		return nil, err
	}
	ttlSeconds, err := i.effectiveTTL(req.Purpose, req.TTLSeconds)
	if err != nil {
		return nil, err
	}
	options, err := effectiveOptions(req.Purpose, req.Principals, req.Options)
	if err != nil {
		return nil, err
	}
	serial := req.Serial
	if serial == 0 {
		serial, err = randomSerial(i.random)
		if err != nil {
			return nil, wrap(CodeInternal, false, err)
		}
	}

	now := i.now().UTC().Truncate(time.Second)
	validAfter := now.Add(-i.clockSkew)
	validBefore := now.Add(time.Duration(ttlSeconds) * time.Second)
	keyID := "sshca:" + req.RequestID

	cert := &ssh.Certificate{
		Key:             userKey,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           keyID,
		ValidPrincipals: append([]string(nil), req.Principals...),
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: criticalOptions(options),
			Extensions:      extensions(options),
		},
	}

	caKey, err := i.signer.PublicKey(ctx)
	if err != nil {
		return nil, err
	}
	caPublicKey, err := toSSHPublicKey(caKey)
	if err != nil {
		return nil, wrap(CodeInternal, false, fmt.Errorf("convert CA public key: %w", err))
	}
	if caPublicKey.Type() != i.signer.Algorithm() {
		return nil, wrap(CodeInternal, false, fmt.Errorf("CA public key algorithm %q does not match signer algorithm %q",
			caPublicKey.Type(), i.signer.Algorithm()))
	}
	authority := &contextAuthority{ctx: ctx, signer: i.signer, publicKey: caPublicKey}
	if err := cert.SignCert(i.random, authority); err != nil {
		var coded *Error
		if errors.As(err, &coded) {
			return nil, err
		}
		return nil, wrap(CodeInternal, false, fmt.Errorf("sign certificate: %w", err))
	}
	if err := verifyAssembledCertificate(cert, req.Principals, keyID, serial); err != nil {
		return nil, wrap(CodeInternal, false, err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))

	return &IssuedCertificate{
		Certificate:                line,
		CAKeyID:                    i.signer.KeyID(),
		Serial:                     strconv.FormatUint(serial, 10),
		KeyID:                      keyID,
		Principals:                 append([]string(nil), req.Principals...),
		ValidAfter:                 validAfter,
		ValidBefore:                validBefore,
		FingerprintSHA256:          ssh.FingerprintSHA256(cert),
		CertificateType:            "user",
		CertificatePurpose:         normalizePurpose(req.Purpose),
		IssuedAt:                   now,
		TTLSeconds:                 ttlSeconds,
		PublicKeyFingerprintSHA256: ssh.FingerprintSHA256(userKey),
		Extensions:                 options,
	}, nil
}

func (i *Issuer) effectiveTTL(purpose CertificatePurpose, requested int) (int, error) {
	switch normalizePurpose(purpose) {
	case PurposeStandard:
		if requested < int(minStandardTTL/time.Second) {
			return 0, &Error{Code: CodeTTLOutOfPolicy, Err: fmt.Errorf("standard ttl must be at least %d seconds", int(minStandardTTL/time.Second))}
		}
		max := int(i.maxStandardTTL / time.Second)
		if requested > max {
			requested = max
		}
		return requested, nil
	case PurposeBreakGlassCache:
		if requested < int(minBreakGlassTTL/time.Second) {
			return 0, &Error{Code: CodeTTLOutOfPolicy, Err: fmt.Errorf("break-glass ttl must be at least %d seconds", int(minBreakGlassTTL/time.Second))}
		}
		max := int(i.maxBreakGlassTTL / time.Second)
		if requested > max {
			requested = max
		}
		return requested, nil
	default:
		return 0, &Error{Code: CodeValidationFailed, Err: fmt.Errorf("unknown certificate purpose %q", purpose)}
	}
}

func normalizePurpose(purpose CertificatePurpose) CertificatePurpose {
	if purpose == "" {
		return PurposeStandard
	}
	return purpose
}

// ValidateCertificateOptions is the single source of truth for requested
// OpenSSH option rules. S5 calls it during HTTP pre-validation and Issue calls
// it again as defense in depth, so force-command, CIDR and BreakGlass rules can
// never drift between the API and the signer.
func ValidateCertificateOptions(purpose CertificatePurpose, principals []string, in CertificateOptions) error {
	purpose = normalizePurpose(purpose)
	switch purpose {
	case PurposeStandard, PurposeBreakGlassCache:
	default:
		return &Error{Code: CodeValidationFailed, Err: fmt.Errorf("unknown certificate purpose %q", purpose)}
	}
	if in.ForceCommand != "" {
		if len(in.ForceCommand) > 1024 || strings.ContainsAny(in.ForceCommand, "\x00\r\n") {
			return &Error{Code: CodeValidationFailed, Err: fmt.Errorf("force_command must not contain NUL, CR or LF")}
		}
	}
	if len(in.SourceAddress) > 16 {
		return &Error{Code: CodeValidationFailed, Err: fmt.Errorf("source_address must contain at most 16 CIDRs")}
	}
	seen := make(map[string]struct{}, len(in.SourceAddress))
	for _, cidr := range in.SourceAddress {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return &Error{Code: CodeValidationFailed, Err: fmt.Errorf("source_address %q is not a valid CIDR", cidr)}
		}
		if _, ok := seen[cidr]; ok {
			return &Error{Code: CodeValidationFailed, Err: fmt.Errorf("source_address %q is duplicated", cidr)}
		}
		seen[cidr] = struct{}{}
	}
	if purpose == PurposeBreakGlassCache {
		if len(principals) > 1 {
			return &Error{Code: CodePrincipalInvalid, Err: fmt.Errorf("break-glass certificates allow exactly one principal")}
		}
		if boolutil.Value(in.PermitPortForwarding, false) ||
			boolutil.Value(in.PermitAgentForwarding, false) ||
			boolutil.Value(in.PermitX11Forwarding, false) {
			return &Error{Code: CodeValidationFailed, Err: fmt.Errorf("break-glass certificates must not permit forwarding")}
		}
	}
	return nil
}

func effectiveOptions(purpose CertificatePurpose, principals []string, in CertificateOptions) (EffectiveExtensions, error) {
	if err := ValidateCertificateOptions(purpose, principals, in); err != nil {
		return EffectiveExtensions{}, err
	}
	return EffectiveExtensions{
		PermitPTY:             boolutil.Value(in.PermitPTY, true),
		PermitPortForwarding:  boolutil.Value(in.PermitPortForwarding, false),
		PermitAgentForwarding: boolutil.Value(in.PermitAgentForwarding, false),
		PermitX11Forwarding:   boolutil.Value(in.PermitX11Forwarding, false),
		ForceCommand:          in.ForceCommand,
		SourceAddress:         append([]string(nil), in.SourceAddress...),
	}, nil
}

func criticalOptions(options EffectiveExtensions) map[string]string {
	out := map[string]string{}
	if options.ForceCommand != "" {
		out["force-command"] = options.ForceCommand
	}
	if len(options.SourceAddress) > 0 {
		out["source-address"] = strings.Join(options.SourceAddress, ",")
	}
	return out
}

func extensions(options EffectiveExtensions) map[string]string {
	out := map[string]string{}
	if options.PermitPTY {
		out["permit-pty"] = ""
	}
	if options.PermitPortForwarding {
		out["permit-port-forwarding"] = ""
	}
	if options.PermitAgentForwarding {
		out["permit-agent-forwarding"] = ""
	}
	if options.PermitX11Forwarding {
		out["permit-x11-forwarding"] = ""
	}
	return out
}

// ValidatePublicKey is the single source of truth for request public key
// syntax. S5 uses it for HTTP pre-validation and Issue uses it again before
// assembly. When fingerprint is non-empty it is compared to the key.
func ValidatePublicKey(raw, fingerprint string) (ssh.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 4096 {
		return nil, &Error{Code: CodePublicKeyInvalid, Err: fmt.Errorf("public key is empty or too long")}
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		return nil, &Error{Code: CodePublicKeyInvalid, Err: fmt.Errorf("parse public key: %w", err)}
	}
	if len(options) != 0 {
		return nil, &Error{Code: CodePublicKeyInvalid, Err: fmt.Errorf("public key must not contain authorized_keys options")}
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, &Error{Code: CodePublicKeyInvalid, Err: fmt.Errorf("public key contains trailing data")}
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
	default:
		return nil, &Error{Code: CodePublicKeyInvalid, Err: fmt.Errorf("unsupported public key algorithm %q", key.Type())}
	}
	if _, isCert := key.(*ssh.Certificate); isCert {
		return nil, &Error{Code: CodePublicKeyInvalid, Err: fmt.Errorf("certificate is not a valid request public key")}
	}
	if fingerprint != "" && ssh.FingerprintSHA256(key) != fingerprint {
		return nil, &Error{Code: CodePublicKeyInvalid, Err: fmt.Errorf("public_key_fingerprint_sha256 does not match the public key")}
	}
	return key, nil
}

var (
	uuidPattern      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
	principalPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
)

func validatePrincipals(principals []string) error {
	if len(principals) == 0 || len(principals) > 16 {
		return &Error{Code: CodePrincipalInvalid, Err: fmt.Errorf("principals must contain 1-16 entries")}
	}
	seen := make(map[string]struct{}, len(principals))
	for _, principal := range principals {
		if !principalPattern.MatchString(principal) || uuidPattern.MatchString(principal) {
			return &Error{Code: CodePrincipalInvalid, Err: fmt.Errorf("invalid principal %q", principal)}
		}
		if _, ok := seen[principal]; ok {
			return &Error{Code: CodePrincipalInvalid, Err: fmt.Errorf("duplicate principal %q", principal)}
		}
		seen[principal] = struct{}{}
	}
	return nil
}

func randomSerial(random io.Reader) (uint64, error) {
	var buf [8]byte
	for {
		if _, err := io.ReadFull(random, buf[:]); err != nil {
			return 0, err
		}
		serial := binary.BigEndian.Uint64(buf[:])
		if serial != 0 {
			return serial, nil
		}
	}
}

type contextAuthority struct {
	ctx       context.Context
	signer    Signer
	publicKey ssh.PublicKey
}

func (a *contextAuthority) PublicKey() ssh.PublicKey { return a.publicKey }

func (a *contextAuthority) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	blob, err := a.signer.Sign(a.ctx, data)
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: a.publicKey.Type(), Blob: blob}, nil
}

func toSSHPublicKey(key crypto.PublicKey) (ssh.PublicKey, error) {
	if publicKey, ok := key.(ssh.PublicKey); ok {
		return publicKey, nil
	}
	return ssh.NewPublicKey(key)
}

func verifyAssembledCertificate(cert *ssh.Certificate, principals []string, keyID string, serial uint64) error {
	if cert.KeyId != keyID {
		return fmt.Errorf("assembled key_id %q does not match %q", cert.KeyId, keyID)
	}
	if cert.Serial != serial {
		return fmt.Errorf("assembled serial does not match")
	}
	if cert.CertType != ssh.UserCert {
		return fmt.Errorf("assembled certificate is not a user certificate")
	}
	if len(cert.ValidPrincipals) != len(principals) {
		return fmt.Errorf("assembled principals do not match")
	}
	for idx := range principals {
		if cert.ValidPrincipals[idx] != principals[idx] {
			return fmt.Errorf("assembled principal %d does not match", idx)
		}
	}
	return nil
}
