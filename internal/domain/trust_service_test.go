package domain_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const (
	trustMaxTTL    = 60 * time.Minute
	trustClockSkew = 30 * time.Second
)

type trustHarness struct {
	store *memory.Store
	svc   *domain.TrustService
	now   time.Time
}

func newTrustHarness(t *testing.T) *trustHarness {
	t.Helper()
	store := memory.New()
	h := &trustHarness{
		store: store,
		now:   time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
	}
	h.svc = domain.NewTrustService(store, domain.TrustConfig{
		MaxTTL:    trustMaxTTL,
		ClockSkew: trustClockSkew,
	}).WithClock(func() time.Time { return h.now })
	return h
}

func (h *trustHarness) advance(d time.Duration) { h.now = h.now.Add(d) }

func newTestCAKey(t *testing.T, comment string) (ssh.Signer, ssh.PublicKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.PublicKey()
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment
	return signer, pub, line
}

func (h *trustHarness) addKey(t *testing.T, keyID, comment string) (ssh.Signer, ssh.PublicKey, *domain.CAKey) {
	t.Helper()
	signer, pub, line := newTestCAKey(t, comment)
	key, err := h.svc.AddCAKey(t.Context(), domain.AddCAKeyInput{
		KeyID:     keyID,
		PublicKey: line,
		Actor:     "test-admin",
		Reason:    "bootstrap",
	})
	if err != nil {
		t.Fatalf("add CA key %s: %v", keyID, err)
	}
	return signer, pub, key
}

func decodeBundle(t *testing.T, bundle *domain.Bundle) contract.CAPublicKeyBundle {
	t.Helper()
	var out contract.CAPublicKeyBundle
	if err := json.Unmarshal(bundle.Payload, &out); err != nil {
		t.Fatalf("decode bundle payload: %v\n%s", err, bundle.Payload)
	}
	return out
}

func TestTrustServiceAddCAKeyGeneratesBundle(t *testing.T) {
	h := newTrustHarness(t)
	_, pub, key := h.addKey(t, "ca-2026-01", "ca-2026-01")

	if key.Status != domain.CAKeyActive {
		t.Fatalf("status = %q, want ACTIVE", key.Status)
	}
	if key.FingerprintSHA256 != ssh.FingerprintSHA256(pub) {
		t.Fatalf("fingerprint = %q, want %q", key.FingerprintSHA256, ssh.FingerprintSHA256(pub))
	}
	if key.Algorithm != ssh.KeyAlgoED25519 {
		t.Fatalf("algorithm = %q", key.Algorithm)
	}

	bundle, err := h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatalf("get bundle: %v", err)
	}
	if bundle.Version != 1 || bundle.ETag != `"bundle-1"` {
		t.Fatalf("bundle version/etag = %d/%q", bundle.Version, bundle.ETag)
	}
	decoded := decodeBundle(t, bundle)
	if decoded.BundleVersion != 1 || decoded.SchemaVersion != "1.0" {
		t.Fatalf("bundle payload version/schema = %d/%q", decoded.BundleVersion, decoded.SchemaVersion)
	}
	if len(decoded.Keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(decoded.Keys))
	}
	if decoded.Keys[0].KeyID != "ca-2026-01" || decoded.Keys[0].Status != contract.CAKeyStatusActive {
		t.Fatalf("unexpected key: %+v", decoded.Keys[0])
	}
	if decoded.Revocation == nil || !decoded.Revocation.KRLAvailable || decoded.Revocation.KRLVersion < 1 {
		t.Fatalf("bundle must carry revocation info: %+v", decoded.Revocation)
	}
	if decoded.Revocation.KRLURL != "/v1/revocations/krl" {
		t.Fatalf("krl url = %q", decoded.Revocation.KRLURL)
	}
}

func TestTrustServiceGetBundleDoesNotBumpVersion(t *testing.T) {
	h := newTrustHarness(t)
	h.addKey(t, "ca-2026-01", "ca-2026-01")

	first, err := h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if first.Version != second.Version || first.ETag != second.ETag || string(first.Payload) != string(second.Payload) {
		t.Fatalf("GET changed bundle: %d/%q -> %d/%q", first.Version, first.ETag, second.Version, second.ETag)
	}
}

func TestTrustServiceDeprecateAndRevokeInvariants(t *testing.T) {
	h := newTrustHarness(t)
	h.addKey(t, "ca-2026-01", "ca-2026-01")
	h.addKey(t, "ca-2026-02", "ca-2026-02")

	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID:             "ca-2026-01",
		ReplacedByKeyID:   "ca-2026-02",
		DeprecatedAt:      h.now,
		GracePeriodEndsAt: h.now.Add(trustMaxTTL + trustClockSkew),
		Actor:             "test-admin",
		Reason:            "rotation",
	}); err != nil {
		t.Fatalf("deprecate: %v", err)
	}

	bundle, err := h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	decoded := decodeBundle(t, bundle)
	deprecated := decoded.Keys[0]
	if deprecated.KeyID != "ca-2026-01" || deprecated.Status != contract.CAKeyStatusDeprecated {
		t.Fatalf("unexpected deprecated key: %+v", deprecated)
	}
	if deprecated.DeprecatedAt == nil || deprecated.GracePeriodEndsAt == nil || deprecated.ReplacedByKeyID != "ca-2026-02" {
		t.Fatalf("DEPRECATED contract fields missing: %+v", deprecated)
	}

	// The only remaining ACTIVE key cannot be deprecated or revoked.
	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID: "ca-2026-02", ReplacedByKeyID: "ca-2026-01", Actor: "test-admin",
	}); !errors.Is(err, domain.ErrCAKeyLastActive) {
		t.Fatalf("deprecate last ACTIVE error = %v, want ErrCAKeyLastActive", err)
	}
	if _, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-2026-02", Reason: "compromise", Actor: "test-admin",
	}); !errors.Is(err, domain.ErrCAKeyLastActive) {
		t.Fatalf("revoke last ACTIVE error = %v, want ErrCAKeyLastActive", err)
	}

	// Add a third ACTIVE key, then revoke the second.
	h.addKey(t, "ca-2026-03", "ca-2026-03")
	revoked, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-2026-02", Reason: "compromise", Actor: "test-admin",
	})
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if revoked.Status != domain.CAKeyRevoked || revoked.RevokedAt == nil || revoked.RevocationReason != "compromise" {
		t.Fatalf("unexpected revoked key: %+v", revoked)
	}

	// State transitions are one-way and REVOKED is terminal.
	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID: "ca-2026-02", ReplacedByKeyID: "ca-2026-03", Actor: "test-admin",
	}); !errors.Is(err, domain.ErrCAKeyStateTransition) {
		t.Fatalf("deprecate REVOKED error = %v, want ErrCAKeyStateTransition", err)
	}
	if _, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-2026-02", Reason: "again", Actor: "test-admin",
	}); !errors.Is(err, domain.ErrCAKeyStateTransition) {
		t.Fatalf("revoke REVOKED error = %v, want ErrCAKeyStateTransition", err)
	}

	// The revoked key remains in the bundle with its contract fields.
	bundle, err = h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	decoded = decodeBundle(t, bundle)
	var found *contract.CAPublicKey
	for i := range decoded.Keys {
		if decoded.Keys[i].KeyID == "ca-2026-02" {
			found = &decoded.Keys[i]
		}
	}
	if found == nil || found.Status != contract.CAKeyStatusRevoked || found.RevokedAt == nil || found.RevocationReason != "compromise" {
		t.Fatalf("revoked key missing from bundle: %+v", decoded.Keys)
	}
}

func TestTrustServiceDeprecatedRevocationGraceGate(t *testing.T) {
	h := newTrustHarness(t)
	h.addKey(t, "ca-2026-01", "ca-2026-01")
	h.addKey(t, "ca-2026-02", "ca-2026-02")
	grace := h.now.Add(trustMaxTTL + trustClockSkew)
	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID:             "ca-2026-01",
		ReplacedByKeyID:   "ca-2026-02",
		DeprecatedAt:      h.now,
		GracePeriodEndsAt: grace,
		Actor:             "test-admin",
		Reason:            "rotation",
	}); err != nil {
		t.Fatalf("deprecate: %v", err)
	}
	bundleBefore, err := h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// One nanosecond before the grace end still fails closed with no state or
	// bundle mutation.
	h.now = grace.Add(-time.Nanosecond)
	_, err = h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-2026-01", Reason: "too early", Actor: "test-admin",
	})
	if !errors.Is(err, domain.ErrCAKeyGraceActive) {
		t.Fatalf("premature revoke error = %v, want ErrCAKeyGraceActive", err)
	}
	key, err := h.store.GetCAKey(t.Context(), "ca-2026-01")
	if err != nil || key.Status != domain.CAKeyDeprecated || key.RevokedAt != nil {
		t.Fatalf("premature revoke mutated key: %+v %v", key, err)
	}
	bundleAfter, err := h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if bundleAfter.Version != bundleBefore.Version || bundleAfter.ETag != bundleBefore.ETag {
		t.Fatalf("premature revoke changed bundle: %d/%s -> %d/%s",
			bundleBefore.Version, bundleBefore.ETag, bundleAfter.Version, bundleAfter.ETag)
	}
	events, err := h.svc.ListTrustEvents(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Kind == domain.TrustEventCAKeyRevoked {
			t.Fatalf("premature revoke wrote CA_KEY_REVOKED event: %+v", event)
		}
	}

	// At the exact grace boundary the contraction succeeds.
	h.now = grace
	revoked, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-2026-01", Reason: "grace elapsed", Actor: "test-admin",
	})
	if err != nil {
		t.Fatalf("revoke at grace boundary: %v", err)
	}
	if revoked.Status != domain.CAKeyRevoked || revoked.RevokedAt == nil {
		t.Fatalf("revoked key = %+v", revoked)
	}
}

func TestTrustServiceEmergencyRevocationOverridesGraceGate(t *testing.T) {
	h := newTrustHarness(t)
	h.addKey(t, "ca-2026-01", "ca-2026-01")
	h.addKey(t, "ca-2026-02", "ca-2026-02")
	grace := h.now.Add(trustMaxTTL + trustClockSkew)
	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID:             "ca-2026-01",
		ReplacedByKeyID:   "ca-2026-02",
		DeprecatedAt:      h.now,
		GracePeriodEndsAt: grace,
		Actor:             "test-admin",
		Reason:            "rotation",
	}); err != nil {
		t.Fatalf("deprecate: %v", err)
	}
	revoked, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-2026-01", Reason: "key compromise", Actor: "test-admin", Emergency: true,
	})
	if err != nil {
		t.Fatalf("emergency revoke before grace: %v", err)
	}
	if revoked.Status != domain.CAKeyRevoked {
		t.Fatalf("status = %s, want REVOKED", revoked.Status)
	}
	events, err := h.svc.ListTrustEvents(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var revokedEvent *domain.TrustEvent
	for i := range events {
		if events[i].Kind == domain.TrustEventCAKeyRevoked {
			revokedEvent = &events[i]
		}
	}
	if revokedEvent == nil || revokedEvent.Details["emergency"] != true {
		t.Fatalf("emergency revocation trust event = %+v", revokedEvent)
	}
}

func TestTrustServiceEmergencyFlagRecordedOnlyForActualOverride(t *testing.T) {
	h := newTrustHarness(t)
	h.addKey(t, "ca-active-01", "ca-active-01")
	h.addKey(t, "ca-active-02", "ca-active-02")

	// Emergency is not applicable to an ACTIVE-key revoke, so the trust event
	// must not record emergency=true even if the caller passed the flag.
	if _, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-active-01", Reason: "compromise", Actor: "test-admin", Emergency: true,
	}); err != nil {
		t.Fatalf("revoke ACTIVE key: %v", err)
	}
	events, err := h.svc.ListTrustEvents(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var activeRevoke *domain.TrustEvent
	for i := range events {
		if events[i].Kind == domain.TrustEventCAKeyRevoked && events[i].KeyID == "ca-active-01" {
			activeRevoke = &events[i]
		}
	}
	if activeRevoke == nil || activeRevoke.Details["emergency"] != false {
		t.Fatalf("ACTIVE key revoke event recorded emergency incorrectly: %+v", activeRevoke)
	}

	// A DEPRECATED key revoked before grace with Emergency=true is an actual
	// emergency override and must record true.
	h.addKey(t, "ca-active-03", "ca-active-03")
	grace := h.now.Add(trustMaxTTL + trustClockSkew)
	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID: "ca-active-02", ReplacedByKeyID: "ca-active-03",
		DeprecatedAt: h.now, GracePeriodEndsAt: grace,
		Actor: "test-admin", Reason: "rotation",
	}); err != nil {
		t.Fatalf("deprecate: %v", err)
	}
	if _, err := h.svc.RevokeCAKey(t.Context(), domain.RevokeCAKeyInput{
		KeyID: "ca-active-02", Reason: "emergency compromise", Actor: "test-admin", Emergency: true,
	}); err != nil {
		t.Fatalf("emergency revoke: %v", err)
	}
	events, err = h.svc.ListTrustEvents(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var emergencyRevoke *domain.TrustEvent
	for i := range events {
		if events[i].Kind == domain.TrustEventCAKeyRevoked && events[i].KeyID == "ca-active-02" {
			emergencyRevoke = &events[i]
		}
	}
	if emergencyRevoke == nil || emergencyRevoke.Details["emergency"] != true {
		t.Fatalf("emergency override revoke event = %+v", emergencyRevoke)
	}
}

func TestTrustServiceGraceAndReplacementValidation(t *testing.T) {
	h := newTrustHarness(t)
	h.addKey(t, "ca-2026-01", "ca-2026-01")
	h.addKey(t, "ca-2026-02", "ca-2026-02")

	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID:             "ca-2026-01",
		ReplacedByKeyID:   "ca-2026-02",
		DeprecatedAt:      h.now,
		GracePeriodEndsAt: h.now.Add(time.Minute),
		Actor:             "test-admin",
	}); !errors.Is(err, domain.ErrCAKeyGraceTooShort) {
		t.Fatalf("short grace error = %v, want ErrCAKeyGraceTooShort", err)
	}

	if _, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID:           "ca-2026-01",
		ReplacedByKeyID: "missing",
		Actor:           "test-admin",
	}); !errors.Is(err, domain.ErrCAKeyReplacementInvalid) {
		t.Fatalf("missing replacement error = %v, want ErrCAKeyReplacementInvalid", err)
	}

	// A zero grace is filled with the contract floor.
	key, err := h.svc.DeprecateCAKey(t.Context(), domain.DeprecateCAKeyInput{
		KeyID:           "ca-2026-01",
		ReplacedByKeyID: "ca-2026-02",
		DeprecatedAt:    h.now,
		Actor:           "test-admin",
	})
	if err != nil {
		t.Fatalf("deprecate with default grace: %v", err)
	}
	want := h.now.Add(trustMaxTTL + trustClockSkew)
	if key.GracePeriodEndsAt == nil || !key.GracePeriodEndsAt.Equal(want) {
		t.Fatalf("grace = %v, want %v", key.GracePeriodEndsAt, want)
	}
}

func TestTrustServiceRejectsDuplicateKeyAndRecordsTrustEvents(t *testing.T) {
	h := newTrustHarness(t)
	signer, _, _ := newTestCAKey(t, "ca-2026-01")
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if _, err := h.svc.AddCAKey(t.Context(), domain.AddCAKeyInput{KeyID: "ca-2026-01", PublicKey: line, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.AddCAKey(t.Context(), domain.AddCAKeyInput{KeyID: "ca-2026-01", PublicKey: line, Actor: "test"}); !errors.Is(err, domain.ErrCAKeyExists) {
		t.Fatalf("duplicate key id error = %v", err)
	}
	if _, err := h.svc.AddCAKey(t.Context(), domain.AddCAKeyInput{KeyID: "ca-2026-02", PublicKey: line, Actor: "test"}); !errors.Is(err, domain.ErrCAKeyFingerprintExists) {
		t.Fatalf("duplicate fingerprint error = %v", err)
	}
	if _, err := h.svc.AddCAKey(t.Context(), domain.AddCAKeyInput{KeyID: "bad key id", PublicKey: line}); !errors.Is(err, domain.ErrCAKeyInvalid) {
		t.Fatalf("bad key id error = %v", err)
	}

	events, err := h.svc.ListTrustEvents(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[domain.TrustEventKind]int{}
	for _, event := range events {
		kinds[event.Kind]++
	}
	if kinds[domain.TrustEventCAKeyAdded] != 1 || kinds[domain.TrustEventBundleGenerated] != 1 || kinds[domain.TrustEventKRLGenerated] != 1 {
		t.Fatalf("unexpected trust events: %+v", kinds)
	}
}

func (h *trustHarness) queueRevocation(t *testing.T, keyID, serial string) {
	t.Helper()
	ok, err := h.store.CreatePendingRevocation(t.Context(), &domain.PendingRevocation{
		ID:        "rev-" + keyID + "-" + serial,
		Serial:    serial,
		CAKeyID:   keyID,
		Reason:    "test revocation",
		CreatedAt: h.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("revocation %s/%s was already queued", keyID, serial)
	}
}

func TestTrustServiceKRLIsCumulativeSortedAndStable(t *testing.T) {
	h := newTrustHarness(t)
	caSigner, _, _ := h.addKey(t, "ca-2026-01", "ca-2026-01")

	h.queueRevocation(t, "ca-2026-01", "100")
	h.queueRevocation(t, "ca-2026-01", "2")

	first, err := h.svc.GetKRL(t.Context())
	if err != nil {
		t.Fatalf("get KRL: %v", err)
	}
	if first.Version < 2 {
		t.Fatalf("KRL version = %d, want at least 2 (initial empty KRL then revocations)", first.Version)
	}
	if first.ETag != `"krl-`+strconv.FormatInt(first.Version, 10)+`"` {
		t.Fatalf("KRL etag = %q", first.ETag)
	}
	assertKRLSerials(t, first.KRL, caSigner, []uint64{2, 100}, []uint64{3})

	for _, revocation := range h.store.PendingRevocations() {
		if revocation.KRLVersion == nil || *revocation.KRLVersion != first.Version {
			t.Fatalf("pending revocation %s/%s was not assigned to KRL %d: %+v", revocation.CAKeyID, revocation.Serial, first.Version, revocation)
		}
	}

	h.advance(time.Minute)
	h.queueRevocation(t, "ca-2026-01", "300")
	second, err := h.svc.GetKRL(t.Context())
	if err != nil {
		t.Fatalf("get second KRL: %v", err)
	}
	if second.Version != first.Version+1 {
		t.Fatalf("second KRL version = %d, want %d", second.Version, first.Version+1)
	}
	// KRL N is cumulative: the old serials remain revoked alongside the new one.
	assertKRLSerials(t, second.KRL, caSigner, []uint64{2, 100, 300}, []uint64{4})

	third, err := h.svc.GetKRL(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if third.Version != second.Version || third.ETag != second.ETag || string(third.KRL) != string(second.KRL) {
		t.Fatalf("GET changed KRL: %d/%q -> %d/%q", second.Version, second.ETag, third.Version, third.ETag)
	}

	bundle, err := h.svc.GetBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	decoded := decodeBundle(t, bundle)
	if decoded.Revocation == nil || decoded.Revocation.KRLVersion != int(third.Version) {
		t.Fatalf("bundle revocation = %+v, want KRL %d", decoded.Revocation, third.Version)
	}
}

func TestTrustServiceKRLGroupsByCAKey(t *testing.T) {
	h := newTrustHarness(t)
	ca1, _, _ := h.addKey(t, "ca-2026-01", "ca-2026-01")
	ca2, _, _ := h.addKey(t, "ca-2026-02", "ca-2026-02")

	h.queueRevocation(t, "ca-2026-01", "7")
	h.queueRevocation(t, "ca-2026-01", "3")
	h.queueRevocation(t, "ca-2026-02", "9")

	krl, err := h.svc.GetKRL(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	assertKRLSerials(t, krl.KRL, ca1, []uint64{3, 7}, []uint64{5})
	assertKRLSerials(t, krl.KRL, ca2, []uint64{9}, []uint64{8})

	dir := t.TempDir()
	krlPath := filepath.Join(dir, "revoked_keys")
	if err := os.WriteFile(krlPath, krl.KRL, 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := exec.Command("ssh-keygen", "-Q", "-l", "-f", krlPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Q -l rejected the KRL: %v\n%s", err, list)
	}
	if got := bytes.Count(list, []byte("# CA key ")); got != 2 {
		t.Fatalf("KRL CA key sections = %d, want 2:\n%s", got, list)
	}
}

func assertKRLSerials(t *testing.T, krl []byte, ca ssh.Signer, revoked, clean []uint64) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is unavailable; cannot verify the OpenSSH KRL binary")
	}
	dir := t.TempDir()
	krlPath := filepath.Join(dir, "revoked_keys")
	if err := os.WriteFile(krlPath, krl, 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := exec.Command("ssh-keygen", "-Q", "-l", "-f", krlPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Q -l rejected the KRL: %v\n%s", err, list)
	}
	// The serial list is emitted in ascending order by the encoder.
	last := -1
	for _, serial := range revoked {
		idx := bytes.Index(list, []byte("serial: "+strconv.FormatUint(serial, 10)))
		if idx < 0 {
			t.Fatalf("ssh-keygen listing does not contain serial %d:\n%s", serial, list)
		}
		if idx <= last {
			t.Fatalf("KRL serials are not sorted ascending:\n%s", list)
		}
		last = idx
	}

	_, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSigner, err := ssh.NewSignerFromKey(userPriv)
	if err != nil {
		t.Fatal(err)
	}
	check := func(serial uint64, wantRevoked bool) {
		t.Helper()
		cert := &ssh.Certificate{
			Key:             userSigner.PublicKey(),
			Serial:          serial,
			CertType:        ssh.UserCert,
			KeyId:           "test-serial-" + strconv.FormatUint(serial, 10),
			ValidPrincipals: []string{"alice"},
			ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
			ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		certPath := filepath.Join(dir, fmt.Sprintf("cert-%d.pub", serial))
		if err := os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("ssh-keygen", "-Q", "-f", krlPath, certPath).CombinedOutput()
		if wantRevoked {
			if err == nil || !bytes.Contains(out, []byte("REVOKED")) {
				t.Fatalf("serial %d was not revocated: err=%v out=%s", serial, err, out)
			}
		} else if err != nil {
			t.Fatalf("serial %d unexpectedly revoked: %v\n%s", serial, err, out)
		}
	}
	for _, serial := range revoked {
		check(serial, true)
	}
	for _, serial := range clean {
		check(serial, false)
	}
}
