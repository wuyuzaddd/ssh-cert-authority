package localgrant_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
)

const (
	testGrantID   = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
	testDevice    = "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d"
	testTarget    = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	testPrincipal = "deploy"
	testFinger    = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
)

func testGrant() localgrant.Grant {
	return localgrant.Grant{
		GrantID:                    testGrantID,
		DeviceUUID:                 testDevice,
		ProcessIdentity:            `C:\Program Files\Microsoft VS Code\Code.exe|4242|2026-12-09T07:55:00Z`,
		TargetUUID:                 testTarget,
		Principal:                  testPrincipal,
		PublicKeyFingerprintSHA256: testFinger,
		IssuedAt:                   time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
		ExpiresAt:                  time.Date(2026, 12, 9, 8, 15, 0, 0, time.UTC),
		Signature:                  "YWJjZGVmZ2hpamtsbW5vcA==",
	}
}

func testScope() localgrant.Scope {
	return localgrant.Scope{
		DeviceUUID:                 testDevice,
		TargetUUID:                 testTarget,
		Principals:                 []string{testPrincipal},
		PublicKeyFingerprintSHA256: testFinger,
	}
}

func publicKeyPEM(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func signedGrant(t *testing.T) (localgrant.Grant, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	grant := testGrant()
	grant.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, localgrant.CanonicalPayload(grant)))
	return grant, publicKeyPEM(t, pub)
}

// TestCanonicalPayloadPinsContractOrder pins the documented wire format from
// schemas/local-grant.schema.json. Expected value is an independent literal.
func TestCanonicalPayloadPinsContractOrder(t *testing.T) {
	grant := testGrant()
	want := "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b|" +
		"1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d|" +
		`C:\Program Files\Microsoft VS Code\Code.exe|4242|2026-12-09T07:55:00Z|` +
		"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d|deploy|" +
		"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU|" +
		"2026-12-09T08:00:00Z|2026-12-09T08:15:00Z"
	if got := string(localgrant.CanonicalPayload(grant)); got != want {
		t.Fatalf("canonical payload =\n%q\nwant\n%q", got, want)
	}
}

func TestCanonicalPayloadNormalizesTimestampsToUTC(t *testing.T) {
	grant := testGrant()
	zone := time.FixedZone("CET", 60*60)
	grant.IssuedAt = grant.IssuedAt.In(zone)
	grant.ExpiresAt = grant.ExpiresAt.In(zone)
	want := "2026-12-09T08:00:00Z|2026-12-09T08:15:00Z"
	if got := string(localgrant.CanonicalPayload(grant)); !strings.HasSuffix(got, want) {
		t.Fatalf("canonical payload = %q, want UTC suffix %q", got, want)
	}
}

func TestVerifyAcceptsValidGrant(t *testing.T) {
	grant, keyPEM := signedGrant(t)
	now := time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)
	if err := localgrant.Verify(grant, keyPEM, testScope(), now, 30*time.Second); err != nil {
		t.Fatalf("verify valid grant: %v", err)
	}
}

func TestVerifyRejectsEveryScopeMismatch(t *testing.T) {
	grant, keyPEM := signedGrant(t)
	now := time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)

	cases := map[string]struct {
		mutate func(*localgrant.Scope)
		reason string
	}{
		"device":    {func(s *localgrant.Scope) { s.DeviceUUID = "22222222-2222-4222-8222-222222222222" }, localgrant.ReasonDeviceMismatch},
		"target":    {func(s *localgrant.Scope) { s.TargetUUID = "33333333-3333-4333-8333-333333333333" }, localgrant.ReasonTargetMismatch},
		"principal": {func(s *localgrant.Scope) { s.Principals = []string{"root"} }, localgrant.ReasonPrincipalMismatch},
		"fingerprint": {func(s *localgrant.Scope) {
			s.PublicKeyFingerprintSHA256 = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		}, localgrant.ReasonFingerprintMismatch},
		"multi principal": {
			func(s *localgrant.Scope) { s.Principals = []string{"deploy", "root"} },
			localgrant.ReasonPrincipalMismatch,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			scope := testScope()
			tc.mutate(&scope)
			err := localgrant.Verify(grant, keyPEM, scope, now, 30*time.Second)
			if got := localgrant.Code(err); got != tc.reason {
				t.Fatalf("code = %q, want %q (err=%v)", got, tc.reason, err)
			}
		})
	}
}

func TestVerifyRejectsBadLifetime(t *testing.T) {
	grant, keyPEM := signedGrant(t)
	now := time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)

	expired := grant
	expired.ExpiresAt = time.Date(2026, 12, 9, 8, 4, 59, 0, time.UTC)
	if got := localgrant.Code(localgrant.Verify(expired, keyPEM, testScope(), now, 30*time.Second)); got != localgrant.ReasonExpired {
		t.Fatalf("expired code = %q, want %q", got, localgrant.ReasonExpired)
	}

	future := grant
	future.IssuedAt = now.Add(2 * time.Minute)
	future.ExpiresAt = now.Add(10 * time.Minute)
	if got := localgrant.Code(localgrant.Verify(future, keyPEM, testScope(), now, 30*time.Second)); got != localgrant.ReasonNotYetValid {
		t.Fatalf("future code = %q, want %q", got, localgrant.ReasonNotYetValid)
	}

	inverted := grant
	inverted.ExpiresAt = inverted.IssuedAt
	if got := localgrant.Code(localgrant.Verify(inverted, keyPEM, testScope(), now, 30*time.Second)); got != localgrant.ReasonLifetimeInvalid {
		t.Fatalf("inverted code = %q, want %q", got, localgrant.ReasonLifetimeInvalid)
	}
}

// TestVerifyEnforcesLifetimeBounds pins the v1.4.0 CA verifier window
// 0 < expires_at - issued_at <= 24h. The grant is re-signed for each case so
// only the lifetime can fail.
func TestVerifyEnforcesLifetimeBounds(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := publicKeyPEM(t, pub)
	issued := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)

	cases := []struct {
		name     string
		lifetime time.Duration
		want     string
	}{
		{name: "positive sub-minute lifetime is accepted", lifetime: time.Second},
		{name: "59 seconds is accepted", lifetime: 59 * time.Second},
		{name: "maximum 24 hours", lifetime: 24 * time.Hour},
		{name: "zero lifetime", lifetime: 0, want: localgrant.ReasonLifetimeInvalid},
		{name: "negative lifetime", lifetime: -time.Second, want: localgrant.ReasonLifetimeInvalid},
		{name: "above maximum 24 hours plus one second", lifetime: 24*time.Hour + time.Second, want: localgrant.ReasonLifetimeInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			grant := testGrant()
			grant.IssuedAt = issued
			grant.ExpiresAt = issued.Add(tc.lifetime)
			grant.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, localgrant.CanonicalPayload(grant)))

			// now == issued_at so neither expiry nor not-yet-valid can mask the
			// lifetime-bound result.
			err := localgrant.Verify(grant, keyPEM, testScope(), issued, 30*time.Second)
			if got := localgrant.Code(err); got != tc.want {
				t.Fatalf("code = %q, want %q (err=%v)", got, tc.want, err)
			}
		})
	}
}

func TestVerifyRejectsMissingAndForgedSignature(t *testing.T) {
	grant, keyPEM := signedGrant(t)
	now := time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)

	missing := grant
	missing.Signature = ""
	if got := localgrant.Code(localgrant.Verify(missing, keyPEM, testScope(), now, 30*time.Second)); got != localgrant.ReasonSignatureMissing {
		t.Fatalf("missing signature code = %q, want %q", got, localgrant.ReasonSignatureMissing)
	}

	forged := grant
	forged.TargetUUID = "44444444-4444-4444-8444-444444444444"
	// Re-point the scope at the forged target so only the signature can catch
	// the tampered payload.
	scope := testScope()
	scope.TargetUUID = forged.TargetUUID
	err := localgrant.Verify(forged, keyPEM, scope, now, 30*time.Second)
	if !errors.Is(err, localgrant.ErrSignatureInvalid) {
		t.Fatalf("forged signature err = %v, want ErrSignatureInvalid", err)
	}
	if got := localgrant.Code(err); got != localgrant.ReasonSignatureInvalid {
		t.Fatalf("forged signature code = %q, want %q", got, localgrant.ReasonSignatureInvalid)
	}
}

func TestVerifyRejectsMalformedGrant(t *testing.T) {
	_, keyPEM := signedGrant(t)
	now := time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)

	bad := testGrant()
	bad.GrantID = "not-a-uuid"
	if got := localgrant.Code(localgrant.Verify(bad, keyPEM, testScope(), now, 30*time.Second)); got != localgrant.ReasonMalformed {
		t.Fatalf("grant id code = %q, want %q", got, localgrant.ReasonMalformed)
	}

	bad = testGrant()
	bad.ProcessIdentity = " "
	if got := localgrant.Code(localgrant.Verify(bad, keyPEM, testScope(), now, 30*time.Second)); got != localgrant.ReasonMalformed {
		t.Fatalf("process identity code = %q, want %q", got, localgrant.ReasonMalformed)
	}
}
