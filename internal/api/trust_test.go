package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const trustTestDevice = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

type trustAPIHarness struct {
	store   *memory.Store
	svc     *domain.TrustService
	handler http.Handler
	now     time.Time
}

func newTrustAPIHarness(t *testing.T, requirePeerCert bool) *trustAPIHarness {
	t.Helper()
	store := memory.New()
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	svc := domain.NewTrustService(store, domain.TrustConfig{
		MaxTTL:    60 * time.Minute,
		ClockSkew: 30 * time.Second,
	}).WithClock(func() time.Time { return now })
	devices := &fakeDevices{byUUID: map[string]*domain.Device{
		trustTestDevice: {
			UUID:         trustTestDevice,
			Hostname:     "linux-01",
			Platform:     domain.PlatformLinux,
			ClientType:   domain.ClientTypeLinuxHeadless,
			SubjectUUID:  "11111111-1111-4111-8111-111111111111",
			MTLSNotAfter: ptrTime(now.Add(time.Hour)),
		},
	}}
	handler := NewHandlerWithAll(nil, slog.New(slog.NewTextHandler(io.Discard, nil)),
		DeviceOptions{}, CertificateOptions{}, TrustOptions{
			Service:         svc,
			Devices:         devices,
			RequirePeerCert: requirePeerCert,
		}, AuditOptions{}, BreakGlassOptions{})
	return &trustAPIHarness{store: store, svc: svc, handler: handler, now: now}
}

func ptrTime(t time.Time) *time.Time { return &t }

func (h *trustAPIHarness) addKey(t *testing.T, keyID string) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if _, err := h.svc.AddCAKey(t.Context(), domain.AddCAKeyInput{KeyID: keyID, PublicKey: line, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	return signer
}

func (h *trustAPIHarness) get(t *testing.T, path, token string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func TestCAPublicKeysRequiresDeviceTokenAndMTLS(t *testing.T) {
	h := newTrustAPIHarness(t, true)
	h.addKey(t, "ca-2026-01")

	rec := h.get(t, "/v1/ca/public-keys", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401: %s", rec.Code, rec.Body.Bytes())
	}

	rec = h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing mTLS status = %d, want 401: %s", rec.Code, rec.Body.Bytes())
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/ca/public-keys", nil)
	req.Header.Set("Authorization", "Bearer dev:"+trustTestDevice)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("device-cert")}}}
	rec = httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mTLS status = %d, want 200: %s", rec.Code, rec.Body.Bytes())
	}
}

func TestCAPublicKeysBundleETagAnd304(t *testing.T) {
	h := newTrustAPIHarness(t, false)
	h.addKey(t, "ca-2026-01")
	docs := loadContractDocs(t)

	rec := h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, nil)
	assertContractResponse(t, docs, http.MethodGet, "/v1/ca/public-keys", rec.Result(), rec.Body.Bytes(), http.StatusOK)
	if got := rec.Header().Get("ETag"); got != `"bundle-1"` {
		t.Fatalf("ETag = %q, want bundle-1", got)
	}
	var bundle struct {
		BundleVersion int `json:"bundle_version"`
		Keys          []struct {
			Status string `json:"status"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.BundleVersion != 1 || len(bundle.Keys) != 1 || bundle.Keys[0].Status != "ACTIVE" {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}

	rec = h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, map[string]string{"If-None-Match": `"bundle-1"`})
	assertContractResponse(t, docs, http.MethodGet, "/v1/ca/public-keys", rec.Result(), rec.Body.Bytes(), http.StatusNotModified)
	if rec.Body.Len() != 0 {
		t.Fatalf("304 body = %s", rec.Body.Bytes())
	}

	// A plain GET must not bump the bundle version.
	rec = h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, nil)
	if got := rec.Header().Get("ETag"); got != `"bundle-1"` {
		t.Fatalf("second GET ETag = %q, want bundle-1", got)
	}
}

func TestRevocationsKRLHeadersETagAnd304(t *testing.T) {
	h := newTrustAPIHarness(t, false)
	h.addKey(t, "ca-2026-01")

	rec := h.get(t, "/v1/revocations/krl", "dev:"+trustTestDevice, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("KRL status = %d: %s", rec.Code, rec.Body.Bytes())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("content type = %q", got)
	}
	if got := rec.Header().Get("ETag"); !strings.HasPrefix(got, `"krl-`) {
		t.Fatalf("ETag = %q", got)
	}
	version := rec.Header().Get("X-KRL-Version")
	if _, err := strconv.ParseInt(version, 10, 64); err != nil {
		t.Fatalf("X-KRL-Version = %q", version)
	}
	generated := rec.Header().Get("X-KRL-Generated-At")
	if _, err := time.Parse(time.RFC3339, generated); err != nil {
		t.Fatalf("X-KRL-Generated-At = %q: %v", generated, err)
	}
	if !strings.HasPrefix(string(rec.Body.Bytes()), "SSHKRL\n\x00") {
		t.Fatalf("KRL does not start with the OpenSSH magic: %q", rec.Body.Bytes())
	}
	etag := rec.Header().Get("ETag")
	krlBody := append([]byte(nil), rec.Body.Bytes()...)

	rec = h.get(t, "/v1/revocations/krl", "dev:"+trustTestDevice, map[string]string{"If-None-Match": etag})
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Fatalf("conditional KRL status/body = %d/%s", rec.Code, rec.Body.Bytes())
	}

	// A second unconditional GET must return the same version and bytes.
	rec = h.get(t, "/v1/revocations/krl", "dev:"+trustTestDevice, nil)
	if got := rec.Header().Get("ETag"); got != etag {
		t.Fatalf("second KRL ETag = %q, want %q", got, etag)
	}
	if string(rec.Body.Bytes()) != string(krlBody) {
		t.Fatal("second KRL GET changed the binary")
	}
}

func TestRevocationsKRLRequiresDeviceToken(t *testing.T) {
	h := newTrustAPIHarness(t, false)
	rec := h.get(t, "/v1/revocations/krl", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestCAPublicKeysBundleWithDeprecatedAndRevokedKeysMatchesSchema(t *testing.T) {
	h := newTrustAPIHarness(t, false)
	h.addKey(t, "ca-2026-01")
	h.addKey(t, "ca-2026-02")
	docs := loadContractDocs(t)

	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID:           "ca-2026-01",
		ReplacedByKeyID: "ca-2026-02",
		DeprecatedAt:    h.now,
		Actor:           "test",
	}); err != nil {
		t.Fatal(err)
	}
	rec := h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, nil)
	assertContractResponse(t, docs, http.MethodGet, "/v1/ca/public-keys", rec.Result(), rec.Body.Bytes(), http.StatusOK)

	h.addKey(t, "ca-2026-03")
	if _, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-2026-02", Reason: "compromise", Actor: "test",
	}); err != nil {
		t.Fatal(err)
	}
	rec = h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, nil)
	assertContractResponse(t, docs, http.MethodGet, "/v1/ca/public-keys", rec.Result(), rec.Body.Bytes(), http.StatusOK)

	var bundle struct {
		Keys []struct {
			KeyID  string `json:"key_id"`
			Status string `json:"status"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, key := range bundle.Keys {
		statuses[key.KeyID] = key.Status
	}
	if statuses["ca-2026-01"] != "DEPRECATED" || statuses["ca-2026-02"] != "REVOKED" || statuses["ca-2026-03"] != "ACTIVE" {
		t.Fatalf("unexpected statuses: %+v", statuses)
	}
}

func TestKRLUpdateBumpsBundleVersion(t *testing.T) {
	h := newTrustAPIHarness(t, false)
	h.addKey(t, "ca-2026-01")

	rec := h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, nil)
	if got := rec.Header().Get("ETag"); got != `"bundle-1"` {
		t.Fatalf("initial bundle ETag = %q", got)
	}

	if _, err := h.store.CreatePendingRevocation(t.Context(), &domain.PendingRevocation{
		ID:        "rev-1",
		Serial:    "42",
		CAKeyID:   "ca-2026-01",
		CreatedAt: h.now,
	}); err != nil {
		t.Fatal(err)
	}
	rec = h.get(t, "/v1/revocations/krl", "dev:"+trustTestDevice, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("KRL status = %d: %s", rec.Code, rec.Body.Bytes())
	}
	krlVersion := rec.Header().Get("X-KRL-Version")

	rec = h.get(t, "/v1/ca/public-keys", "dev:"+trustTestDevice, nil)
	if got := rec.Header().Get("ETag"); got == `"bundle-1"` {
		t.Fatalf("bundle was not bumped after KRL change: %q", got)
	}
	var bundle struct {
		Revocation struct {
			KRLVersion int `json:"krl_version"`
		} `json:"revocation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	parsed, err := strconv.Atoi(krlVersion)
	if err != nil {
		t.Fatalf("X-KRL-Version = %q: %v", krlVersion, err)
	}
	if bundle.Revocation.KRLVersion != parsed {
		t.Fatalf("bundle revocation krl_version = %d, want %d", bundle.Revocation.KRLVersion, parsed)
	}
}
