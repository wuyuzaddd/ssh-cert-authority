package deviceca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"testing"
	"time"
)

func makeCSR(t *testing.T, key any, commonName string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestIssueClientCertificateBindsDeviceUUID(t *testing.T) {
	ca, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The CSR asks to be "evil-admin"; the CA must ignore it and use the
	// server-supplied device UUID.
	csr := makeCSR(t, key, "evil-admin")

	const deviceUUID = "d0000000-0000-4000-8000-000000000001"
	certPEM, chain, fingerprint, notAfter, err := ca.IssueClientCertificate(csr, deviceUUID, "win-gui-01", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 1 {
		t.Fatalf("chain length = %d", len(chain))
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("certificate PEM did not decode")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != deviceUUID {
		t.Fatalf("CN = %q, want device UUID", cert.Subject.CommonName)
	}
	if cert.IsCA {
		t.Fatal("device certificate must not be a CA")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("unexpected EKU: %+v", cert.ExtKeyUsage)
	}
	sum := sha256.Sum256(cert.Raw)
	if fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint mismatch: %s", fingerprint)
	}
	if !notAfter.After(time.Now()) {
		t.Fatalf("notAfter = %s", notAfter)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "win-gui-01" {
		t.Fatalf("unexpected DNS names: %+v", cert.DNSNames)
	}
}

func TestSigningPublicKeyPEMDerivesCSRKey(t *testing.T) {
	ca, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	keyPEM, err := ca.SigningPublicKeyPEM(makeCSR(t, priv, "device"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("signing key is not a PUBLIC KEY PEM: %q", keyPEM)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := parsed.(ed25519.PublicKey)
	if !ok || !got.Equal(pub) {
		t.Fatalf("signing key does not match the CSR key")
	}

	if _, err := ca.SigningPublicKeyPEM([]byte("not a csr")); err == nil {
		t.Fatal("expected invalid CSR error")
	}
}

func TestIssueClientCertificateRejectsBadCSR(t *testing.T) {
	ca, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := ca.IssueClientCertificate([]byte("not a csr"), "d0000000-0000-4000-8000-000000000001", "h", time.Hour); err == nil {
		t.Fatal("expected invalid CSR error")
	}

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	csr := makeCSR(t, weak, "device")
	if _, _, _, _, err := ca.IssueClientCertificate(csr, "d0000000-0000-4000-8000-000000000001", "h", time.Hour); err == nil {
		t.Fatal("expected weak RSA rejection")
	}
}

func TestFingerprintPEM(t *testing.T) {
	ca, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, fingerprint, _, err := ca.IssueClientCertificate(makeCSR(t, key, "device"), "d0000000-0000-4000-8000-000000000002", "h", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, err := FingerprintPEM([]byte(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	if got != fingerprint {
		t.Fatalf("FingerprintPEM = %s, want %s", got, fingerprint)
	}
}
