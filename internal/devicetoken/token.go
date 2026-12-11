// Package devicetoken issues and verifies short-lived HMAC-SHA256 JWTs for
// devices and administrators. Device tokens are bound to the device UUID and
// the SHA-256 fingerprint of the device's mTLS certificate.
package devicetoken

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/securecompare"
)

const (
	roleDevice   = "device"
	roleAdmin    = "admin"
	roleApprover = "approver"

	audienceDevice   = "sshca-device"
	audienceAdmin    = "sshca-admin"
	audienceApprover = "sshca-approver"
)

var (
	// ErrInvalidToken is returned for any malformed, tampered, expired or
	// wrongly-scoped token.
	ErrInvalidToken = errors.New("invalid token")
)

// Claims is the JWT payload.
type Claims struct {
	Subject               string `json:"sub"`
	Audience              string `json:"aud"`
	Role                  string `json:"role"`
	DeviceUUID            string `json:"device_uuid,omitempty"`
	AMR                   string `json:"amr,omitempty"`
	MTLSFingerprintSHA256 string `json:"mtls_fingerprint_sha256,omitempty"`
	Issuer                string `json:"iss"`
	IssuedAt              int64  `json:"iat"`
	ExpiresAt             int64  `json:"exp"`
	JTI                   string `json:"jti"`
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// Manager signs and verifies tokens.
type Manager struct {
	secret    []byte
	issuer    string
	deviceTTL time.Duration
	adminTTL  time.Duration
	now       func() time.Time
	skew      time.Duration
}

// NewManager returns a token manager. secret must be non-empty; production
// deployments should supply at least 32 random bytes.
func NewManager(secret []byte, deviceTTL, adminTTL time.Duration) (*Manager, error) {
	if len(secret) == 0 {
		return nil, errors.New("token HMAC secret is required")
	}
	if deviceTTL <= 0 {
		deviceTTL = 15 * time.Minute
	}
	if adminTTL <= 0 {
		adminTTL = 15 * time.Minute
	}
	return &Manager{
		secret:    append([]byte(nil), secret...),
		issuer:    "sshca",
		deviceTTL: deviceTTL,
		adminTTL:  adminTTL,
		now:       time.Now,
		skew:      30 * time.Second,
	}, nil
}

// WithClock overrides the clock (tests).
func (m *Manager) WithClock(now func() time.Time) *Manager {
	m.now = now
	return m
}

// WithIssuer overrides the issuer claim (tests/multi-deployment).
func (m *Manager) WithIssuer(issuer string) *Manager {
	if issuer != "" {
		m.issuer = issuer
	}
	return m
}

// IssueDeviceToken returns a device token bound to deviceUUID and the mTLS
// certificate fingerprint.
func (m *Manager) IssueDeviceToken(deviceUUID, mtlsFingerprint string) (string, time.Time, error) {
	if deviceUUID == "" || mtlsFingerprint == "" {
		return "", time.Time{}, errors.New("device uuid and mTLS fingerprint are required")
	}
	now := m.now().UTC()
	expiresAt := now.Add(m.deviceTTL)
	token, err := m.sign(Claims{
		Subject:               deviceUUID,
		Audience:              audienceDevice,
		Role:                  roleDevice,
		MTLSFingerprintSHA256: strings.ToLower(mtlsFingerprint),
		Issuer:                m.issuer,
		IssuedAt:              now.Unix(),
		ExpiresAt:             expiresAt.Unix(),
		JTI:                   randomID(),
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}

// VerifyDeviceToken verifies signature, expiry, audience, role and the mTLS
// fingerprint binding. It returns the device UUID.
func (m *Manager) VerifyDeviceToken(token, mtlsFingerprint string) (string, error) {
	claims, err := m.verify(token, roleDevice, audienceDevice)
	if err != nil {
		return "", err
	}
	if claims.Subject == "" || claims.MTLSFingerprintSHA256 == "" {
		return "", ErrInvalidToken
	}
	if !securecompare.FingerprintEqual(claims.MTLSFingerprintSHA256, mtlsFingerprint) {
		return "", ErrInvalidToken
	}
	return claims.Subject, nil
}

// IssueAdminToken returns a short-lived administrator token for device
// revocation. The contract defines adminToken as a bearer JWT.
func (m *Manager) IssueAdminToken(account string) (string, time.Time, error) {
	if account == "" {
		return "", time.Time{}, errors.New("admin account is required")
	}
	now := m.now().UTC()
	expiresAt := now.Add(m.adminTTL)
	token, err := m.sign(Claims{
		Subject:   account,
		Audience:  audienceAdmin,
		Role:      roleAdmin,
		Issuer:    m.issuer,
		IssuedAt:  now.Unix(),
		ExpiresAt: expiresAt.Unix(),
		JTI:       randomID(),
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}

// VerifyAdminToken verifies an administrator token.
func (m *Manager) VerifyAdminToken(token string) (Claims, error) {
	claims, err := m.verify(token, roleAdmin, audienceAdmin)
	if err != nil {
		return Claims{}, err
	}
	return *claims, nil
}

// IssueApproverToken returns a short-lived approval token bound to the GUI
// device UUID, the local authentication method (AMR) and the mTLS certificate
// fingerprint. Enterprise deployments may federate this from the IdP; the
// internal manager is the development/local implementation used by S5 tests.
func (m *Manager) IssueApproverToken(account, deviceUUID, authMethod, mtlsFingerprint string) (string, time.Time, error) {
	if account == "" || deviceUUID == "" || authMethod == "" || mtlsFingerprint == "" {
		return "", time.Time{}, errors.New("approver account, device uuid, auth method and mTLS fingerprint are required")
	}
	now := m.now().UTC()
	expiresAt := now.Add(m.adminTTL)
	token, err := m.sign(Claims{
		Subject:               account,
		Audience:              audienceApprover,
		Role:                  roleApprover,
		DeviceUUID:            deviceUUID,
		AMR:                   authMethod,
		MTLSFingerprintSHA256: strings.ToLower(mtlsFingerprint),
		Issuer:                m.issuer,
		IssuedAt:              now.Unix(),
		ExpiresAt:             expiresAt.Unix(),
		JTI:                   randomID(),
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}

// VerifyApproverToken verifies signature, expiry, audience, role and the mTLS
// fingerprint binding, and returns the approver claims.
func (m *Manager) VerifyApproverToken(token, mtlsFingerprint string) (Claims, error) {
	claims, err := m.verify(token, roleApprover, audienceApprover)
	if err != nil {
		return Claims{}, err
	}
	if claims.Subject == "" || claims.DeviceUUID == "" || claims.AMR == "" || claims.MTLSFingerprintSHA256 == "" {
		return Claims{}, ErrInvalidToken
	}
	if !securecompare.FingerprintEqual(claims.MTLSFingerprintSHA256, mtlsFingerprint) {
		return Claims{}, ErrInvalidToken
	}
	return *claims, nil
}

func (m *Manager) verify(token, role, audience string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var h header
	if err := json.Unmarshal(headerBytes, &h); err != nil || h.Alg != "HS256" || h.Typ != "JWT" {
		return nil, ErrInvalidToken
	}

	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expected := mac.Sum(nil)
	actual, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(expected, actual) {
		return nil, ErrInvalidToken
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, ErrInvalidToken
	}
	now := m.now().UTC()
	if claims.Issuer != m.issuer || claims.Role != role || claims.Audience != audience {
		return nil, ErrInvalidToken
	}
	if claims.ExpiresAt <= now.Unix() {
		return nil, ErrInvalidToken
	}
	if claims.IssuedAt > now.Add(m.skew).Unix() {
		return nil, ErrInvalidToken
	}
	return &claims, nil
}

func (m *Manager) sign(claims Claims) (string, error) {
	headerBytes, err := json.Marshal(header{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	headerPart := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadPart := base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(headerPart + "." + payloadPart))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return headerPart + "." + payloadPart + "." + signature, nil
}

func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
