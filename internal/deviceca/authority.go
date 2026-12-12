// Package deviceca implements the internal X.509 device CA used for mTLS.
//
// The device CA is deliberately separate from the SSH user-certificate CA: it
// signs short-lived client certificates whose Common Name is the device UUID.
// It never touches SSH certificate Principals, KeyID or Comment.
package deviceca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// Authority issues device mTLS certificates.
type Authority struct {
	cert     *x509.Certificate
	key      crypto.Signer
	certPEM  []byte
	chainPEM []string
	now      func() time.Time
}

// Load reads a PEM-encoded CA certificate and private key from disk.
func Load(certFile, keyFile string) (*Authority, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read device CA certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read device CA key: %w", err)
	}
	cert, err := parseCertificatePEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("device CA certificate is not a CA")
	}
	if !publicKeysEqual(cert.PublicKey, key.Public()) {
		return nil, errors.New("device CA certificate does not match private key")
	}
	return &Authority{
		cert:     cert,
		key:      key,
		certPEM:  certPEM,
		chainPEM: []string{string(certPEM)},
		now:      time.Now,
	}, nil
}

// NewEphemeral generates an in-memory development CA. Production deployments
// must load a CA key from an HSM/KMS-backed file or signer instead.
func NewEphemeral() (*Authority, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SSH CA Device CA (ephemeral dev)", Organization: []string{"SSH CA"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          keyID(pub),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &Authority{
		cert:     cert,
		key:      priv,
		certPEM:  certPEM,
		chainPEM: []string{string(certPEM)},
		now:      time.Now,
	}, nil
}

// WithClock overrides the clock (tests).
func (a *Authority) WithClock(now func() time.Time) *Authority {
	a.now = now
	return a
}

// CertificatePEM returns the CA certificate in PEM form.
func (a *Authority) CertificatePEM() []byte { return a.certPEM }

// ChainPEM returns the issued-certificate chain (currently the CA itself).
func (a *Authority) ChainPEM() []string {
	out := make([]string, len(a.chainPEM))
	copy(out, a.chainPEM)
	return out
}

// ClientCAPool returns a pool containing the device CA, for use as ClientCAs.
func (a *Authority) ClientCAPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	return pool
}

// IssueClientCertificate validates a PKCS#10 CSR and signs a client-auth
// certificate. The CSR's requested subject is ignored: the Common Name is fixed
// to the device UUID so the identity cannot be self-asserted.
func (a *Authority) IssueClientCertificate(csrPEM []byte, deviceUUID, hostname string, ttl time.Duration) (domain.IssuedDeviceCertificate, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return domain.IssuedDeviceCertificate{}, err
	}
	if ttl <= 0 {
		return domain.IssuedDeviceCertificate{}, errors.New("device certificate ttl must be positive")
	}
	serial, err := randomSerial()
	if err != nil {
		return domain.IssuedDeviceCertificate{}, err
	}
	now := a.now().UTC()
	notAfter := now.Add(ttl)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: deviceUUID, Organization: []string{"SSH CA Device"}},
		NotBefore:             now.Add(-30 * time.Second),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        a.cert.SubjectKeyId,
		SubjectKeyId:          keyID(csr.PublicKey),
	}
	if hostname != "" {
		tmpl.DNSNames = []string{hostname}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, csr.PublicKey, a.key)
	if err != nil {
		return domain.IssuedDeviceCertificate{}, fmt.Errorf("sign device certificate: %w", err)
	}
	digest := sha256.Sum256(der)
	return domain.IssuedDeviceCertificate{
		CertPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		ChainPEM:    a.ChainPEM(),
		Fingerprint: hex.EncodeToString(digest[:]),
		NotAfter:    notAfter,
	}, nil
}

// SigningPublicKeyPEM returns the PKIX PEM public key carried by a valid CSR.
// It is registered as the device signing key so approval assertions are bound
// to the same key that the device enrolled for mTLS.
func (a *Authority) SigningPublicKeyPEM(csrPEM []byte) (string, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return "", fmt.Errorf("marshal device public key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// FingerprintPEM returns the lowercase hex SHA-256 of the DER certificate in a
// PEM block. It is the same value bound into the device token.
func FingerprintPEM(certPEM []byte) (string, error) {
	cert, err := parseCertificatePEM(certPEM)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(digest[:]), nil
}

func parseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("%w: invalid CSR PEM", domain.ErrCSRInvalid)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%w: unexpected data after CSR", domain.ErrCSRInvalid)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse CSR: %v", domain.ErrCSRInvalid, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: CSR signature: %v", domain.ErrCSRInvalid, err)
	}
	if err := validatePublicKey(csr.PublicKey); err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrCSRInvalid, err)
	}
	return csr, nil
}

func validatePublicKey(pub any) error {
	switch key := pub.(type) {
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return errors.New("invalid ed25519 public key")
		}
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return errors.New("unsupported ECDSA curve")
		}
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			return errors.New("RSA key must be at least 2048 bits")
		}
	default:
		return errors.New("unsupported public key type")
	}
	return nil
}

func parseCertificatePEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, errors.New("unsupported PKCS#8 key type")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key format")
}

func publicKeysEqual(a, b any) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if e, ok := a.(equaler); ok {
		return e.Equal(b)
	}
	return false
}

func keyID(pub any) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha1.Sum(der)
	return sum[:]
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return serial, nil
}
