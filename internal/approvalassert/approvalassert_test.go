package approvalassert_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
)

func publicKeyPEM(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func signEd25519(t *testing.T, key ed25519.PrivateKey, payload []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))
}

func TestCanonicalPayloadIsDelimitedAndStable(t *testing.T) {
	// Independent literal from the documented wire format:
	// request_id + "\n" + decimal revision + "\n" + decision.
	want := "11111111-1111-4111-8111-111111111111\n7\nAPPROVE"
	if got := string(approvalassert.CanonicalPayload("11111111-1111-4111-8111-111111111111", 7, "APPROVE")); got != want {
		t.Fatalf("canonical payload = %q, want %q", got, want)
	}
}

func TestVerifyAcceptsEd25519DeviceSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := approvalassert.CanonicalPayload("req-1", 3, "DENY")
	assertion := signEd25519(t, priv, payload)

	if err := approvalassert.Verify(publicKeyPEM(t, pub), payload, assertion); err != nil {
		t.Fatalf("verify valid assertion: %v", err)
	}
}

func TestVerifyAcceptsECDSADeviceSignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := approvalassert.CanonicalPayload("req-1", 3, "APPROVE")
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	assertion := base64.StdEncoding.EncodeToString(sig)

	if err := approvalassert.Verify(publicKeyPEM(t, &key.PublicKey), payload, assertion); err != nil {
		t.Fatalf("verify valid ECDSA assertion: %v", err)
	}
}

func TestVerifyAcceptsRSADeviceSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	payload := approvalassert.CanonicalPayload("req-1", 3, "APPROVE")
	digest := sha256.Sum256(payload)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	assertion := base64.StdEncoding.EncodeToString(sig)

	if err := approvalassert.Verify(publicKeyPEM(t, &key.PublicKey), payload, assertion); err != nil {
		t.Fatalf("verify valid RSA assertion: %v", err)
	}
}

func TestVerifyRejectsEveryChangedBindingField(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signedPayload := approvalassert.CanonicalPayload("req-1", 3, "APPROVE")
	assertion := signEd25519(t, priv, signedPayload)
	keyPEM := publicKeyPEM(t, pub)

	cases := map[string][]byte{
		"request id": approvalassert.CanonicalPayload("req-2", 3, "APPROVE"),
		"revision":   approvalassert.CanonicalPayload("req-1", 4, "APPROVE"),
		"decision":   approvalassert.CanonicalPayload("req-1", 3, "DENY"),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			err := approvalassert.Verify(keyPEM, payload, assertion)
			if !errors.Is(err, approvalassert.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestVerifyRejectsMissingAndMalformedAssertion(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := publicKeyPEM(t, pub)
	payload := approvalassert.CanonicalPayload("req-1", 3, "APPROVE")

	if err := approvalassert.Verify(keyPEM, payload, ""); !errors.Is(err, approvalassert.ErrMissing) {
		t.Fatalf("missing assertion err = %v, want ErrMissing", err)
	}
	for name, assertion := range map[string]string{
		"not base64":  "%%%not-base64%%%",
		"short bytes": base64.StdEncoding.EncodeToString([]byte("short")),
	} {
		t.Run(name, func(t *testing.T) {
			if err := approvalassert.Verify(keyPEM, payload, assertion); !errors.Is(err, approvalassert.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestVerifyRejectsUnregisteredOrUnsupportedKey(t *testing.T) {
	payload := approvalassert.CanonicalPayload("req-1", 3, "APPROVE")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	assertion := signEd25519(t, priv, payload)

	if err := approvalassert.Verify("", payload, assertion); !errors.Is(err, approvalassert.ErrInvalid) {
		t.Fatalf("empty key err = %v, want ErrInvalid", err)
	}
	if err := approvalassert.Verify("-----BEGIN PUBLIC KEY-----\nZm9v\n-----END PUBLIC KEY-----", payload, assertion); !errors.Is(err, approvalassert.ErrInvalid) {
		t.Fatalf("malformed key err = %v, want ErrInvalid", err)
	}
}

func TestVerifyRejectsSignatureFromAnotherKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := approvalassert.CanonicalPayload("req-1", 3, "APPROVE")
	assertion := signEd25519(t, otherPriv, payload)

	err = approvalassert.Verify(publicKeyPEM(t, pub), payload, assertion)
	if !errors.Is(err, approvalassert.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func TestVerifyErrorMessagesDoNotLeakKeyMaterial(t *testing.T) {
	payload := approvalassert.CanonicalPayload("req-1", 3, "APPROVE")
	err := approvalassert.Verify("-----BEGIN PUBLIC KEY-----\nZm9v\n-----END PUBLIC KEY-----", payload, "Zm9v")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "BEGIN PUBLIC KEY") {
		t.Fatalf("error leaked key material: %v", err)
	}
}
