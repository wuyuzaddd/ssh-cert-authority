package admin_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/admin"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

type adminHarness struct {
	store *memory.Store
	trust *domain.TrustService
	svc   *admin.Service
	now   time.Time
}

func newAdminHarness(t *testing.T) *adminHarness {
	t.Helper()
	store := memory.New()
	h := &adminHarness{
		store: store,
		now:   time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}
	h.trust = domain.NewTrustService(store, domain.TrustConfig{
		MaxTTL:    60 * time.Minute,
		ClockSkew: 30 * time.Second,
	}).WithClock(func() time.Time { return h.now })
	h.svc = admin.NewService(store, h.trust).WithClock(func() time.Time { return h.now })
	return h
}

func (h *adminHarness) addKey(t *testing.T, keyID string) (ssh.Signer, string) {
	t.Helper()
	signer, line := testCAKey(t)
	change, err := h.svc.AddKey(t.Context(), admin.AddKeyRequest{
		KeyID:     keyID,
		PublicKey: line,
		Actor:     "test-admin",
		Reason:    "bootstrap",
	})
	if err != nil {
		t.Fatalf("add %s: %v", keyID, err)
	}
	if change.Key.Status != domain.CAKeyActive {
		t.Fatalf("status = %s, want ACTIVE", change.Key.Status)
	}
	return signer, line
}

func testCAKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func testPrivateKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "do-not-import")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func (h *adminHarness) key(t *testing.T, keyID string) *domain.CAKey {
	t.Helper()
	key, err := h.store.GetCAKey(t.Context(), keyID)
	if err != nil {
		t.Fatalf("get %s: %v", keyID, err)
	}
	return key
}

func TestAddKeyDryRunWritesNothing(t *testing.T) {
	h := newAdminHarness(t)
	_, line := testCAKey(t)

	change, err := h.svc.AddKey(t.Context(), admin.AddKeyRequest{
		KeyID:     "ca-2026-01",
		PublicKey: line,
		Actor:     "test-admin",
		Reason:    "plan",
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("dry-run add: %v", err)
	}
	if !change.DryRun || change.BundleVersion != 1 {
		t.Fatalf("change = %+v", change)
	}
	if keys, err := h.store.ListCAKeys(t.Context()); err != nil || len(keys) != 0 {
		t.Fatalf("dry-run wrote CA keys: %v %v", keys, err)
	}
	if bundles, krls := h.store.Bundles(), h.store.KRLVersions(); len(bundles) != 0 || len(krls) != 0 {
		t.Fatalf("dry-run wrote bundle/KRL versions: %d/%d", len(bundles), len(krls))
	}
	if events := h.store.TrustEvents(); len(events) != 0 {
		t.Fatalf("dry-run wrote trust events: %+v", events)
	}
}

func TestAddKeyRejectsPrivateKey(t *testing.T) {
	h := newAdminHarness(t)
	privateKey := testPrivateKey(t)

	for _, dryRun := range []bool{true, false} {
		_, err := h.svc.AddKey(t.Context(), admin.AddKeyRequest{
			KeyID:     "ca-2026-01",
			PublicKey: privateKey,
			Actor:     "test-admin",
			DryRun:    dryRun,
		})
		if !errors.Is(err, admin.ErrPrivateKeyRejected) {
			t.Fatalf("dry-run=%v error = %v, want ErrPrivateKeyRejected", dryRun, err)
		}
		if !errors.Is(err, domain.ErrCAKeyInvalid) {
			t.Fatalf("dry-run=%v error = %v, want ErrCAKeyInvalid", dryRun, err)
		}
	}
	if keys, _ := h.store.ListCAKeys(t.Context()); len(keys) != 0 {
		t.Fatalf("private key import wrote keys: %+v", keys)
	}
	if events := h.store.TrustEvents(); len(events) != 0 {
		t.Fatalf("private key import wrote trust events: %+v", events)
	}
}

func TestDryRunInvalidRotationsLeaveNoHalfState(t *testing.T) {
	h := newAdminHarness(t)
	h.addKey(t, "ca-2026-01")
	h.addKey(t, "ca-2026-02")
	bundlesBefore := len(h.store.Bundles())
	eventsBefore := len(h.store.TrustEvents())

	cases := []struct {
		name string
		run  func() error
		want error
	}{
		{
			name: "deprecate with missing replacement",
			run: func() error {
				_, err := h.svc.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
					KeyID: "ca-2026-01", ReplacedByKeyID: "missing", DryRun: true, Actor: "test",
				})
				return err
			},
			want: domain.ErrCAKeyReplacementInvalid,
		},
		{
			name: "deprecate with short grace",
			run: func() error {
				_, err := h.svc.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
					KeyID: "ca-2026-01", ReplacedByKeyID: "ca-2026-02", DeprecatedAt: h.now,
					GracePeriodEndsAt: h.now.Add(time.Minute), DryRun: true, Actor: "test",
				})
				return err
			},
			want: domain.ErrCAKeyGraceTooShort,
		},
		{
			name: "revoke without reason",
			run: func() error {
				_, err := h.svc.RevokeKey(t.Context(), admin.RevokeKeyRequest{
					KeyID: "ca-2026-02", DryRun: true, Actor: "test",
				})
				return err
			},
			want: domain.ErrCAKeyInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
	if len(h.store.Bundles()) != bundlesBefore || len(h.store.TrustEvents()) != eventsBefore {
		t.Fatalf("failed dry-runs changed state: bundles %d->%d events %d->%d",
			bundlesBefore, len(h.store.Bundles()), eventsBefore, len(h.store.TrustEvents()))
	}
	if got := h.key(t, "ca-2026-01").Status; got != domain.CAKeyActive {
		t.Fatalf("key 01 status changed to %s", got)
	}
	if got := h.key(t, "ca-2026-02").Status; got != domain.CAKeyActive {
		t.Fatalf("key 02 status changed to %s", got)
	}
}

func TestDeprecateAndRevokeLastActiveAreRejected(t *testing.T) {
	h := newAdminHarness(t)
	h.addKey(t, "ca-2026-01")
	h.addKey(t, "ca-2026-02")

	deprecated, err := h.svc.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
		KeyID: "ca-2026-01", ReplacedByKeyID: "ca-2026-02", Actor: "test", Reason: "rotation", DryRun: true,
	})
	if err != nil {
		t.Fatalf("deprecate plan: %v", err)
	}
	if deprecated.FromStatus != domain.CAKeyActive || deprecated.ToStatus != domain.CAKeyDeprecated {
		t.Fatalf("transition = %s -> %s", deprecated.FromStatus, deprecated.ToStatus)
	}
	if deprecated.Key.GracePeriodEndsAt == nil || !deprecated.Key.GracePeriodEndsAt.Equal(h.now.Add(60*time.Minute+30*time.Second)) {
		t.Fatalf("planned grace = %v", deprecated.Key.GracePeriodEndsAt)
	}
	if got := h.key(t, "ca-2026-01").Status; got != domain.CAKeyActive {
		t.Fatalf("dry-run deprecate mutated key to %s", got)
	}

	if _, err := h.svc.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
		KeyID: "ca-2026-01", ReplacedByKeyID: "ca-2026-02", Actor: "test", DryRun: false,
	}); err != nil {
		t.Fatalf("deprecate: %v", err)
	}
	if _, err := h.svc.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
		KeyID: "ca-2026-02", ReplacedByKeyID: "ca-2026-01", Actor: "test", DryRun: true,
	}); !errors.Is(err, domain.ErrCAKeyLastActive) {
		t.Fatalf("deprecate last ACTIVE dry-run error = %v", err)
	}
	if _, err := h.svc.RevokeKey(t.Context(), admin.RevokeKeyRequest{
		KeyID: "ca-2026-02", Reason: "compromise", Actor: "test", DryRun: false,
	}); !errors.Is(err, domain.ErrCAKeyLastActive) {
		t.Fatalf("revoke last ACTIVE error = %v", err)
	}
	if got := h.key(t, "ca-2026-02").Status; got != domain.CAKeyActive {
		t.Fatalf("failed revoke mutated last ACTIVE key to %s", got)
	}
}

func TestRevokeDeprecatedKeyGraceGate(t *testing.T) {
	h := newAdminHarness(t)
	h.addKey(t, "ca-2026-01")
	h.addKey(t, "ca-2026-02")
	if _, err := h.svc.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
		KeyID:             "ca-2026-01",
		ReplacedByKeyID:   "ca-2026-02",
		DeprecatedAt:      h.now,
		GracePeriodEndsAt: h.now.Add(60*time.Minute + 30*time.Second),
		Actor:             "test",
		Reason:            "rotation",
	}); err != nil {
		t.Fatalf("deprecate: %v", err)
	}
	bundlesBefore := len(h.store.Bundles())
	eventsBefore := len(h.store.TrustEvents())

	for _, dryRun := range []bool{true, false} {
		_, err := h.svc.RevokeKey(t.Context(), admin.RevokeKeyRequest{
			KeyID: "ca-2026-01", Reason: "too early", Actor: "test", DryRun: dryRun,
		})
		if !errors.Is(err, domain.ErrCAKeyGraceActive) {
			t.Fatalf("dryRun=%v error = %v, want ErrCAKeyGraceActive", dryRun, err)
		}
	}
	if got := h.key(t, "ca-2026-01").Status; got != domain.CAKeyDeprecated {
		t.Fatalf("premature revoke mutated key to %s", got)
	}
	if len(h.store.Bundles()) != bundlesBefore || len(h.store.TrustEvents()) != eventsBefore {
		t.Fatalf("premature revoke changed state: bundles %d->%d events %d->%d",
			bundlesBefore, len(h.store.Bundles()), eventsBefore, len(h.store.TrustEvents()))
	}

	// Emergency override is explicit and recorded in the check list.
	change, err := h.svc.RevokeKey(t.Context(), admin.RevokeKeyRequest{
		KeyID: "ca-2026-01", Reason: "key compromise", Actor: "test",
		DryRun: true, Emergency: true,
	})
	if err != nil {
		t.Fatalf("emergency dry-run: %v", err)
	}
	found := false
	for _, check := range change.Checks {
		if check.Name == "grace period elapsed" && check.Detail == "explicit emergency override" {
			found = true
		}
	}
	if !found {
		t.Fatalf("emergency dry-run checks = %+v", change.Checks)
	}
	if _, err := h.svc.RevokeKey(t.Context(), admin.RevokeKeyRequest{
		KeyID: "ca-2026-01", Reason: "key compromise", Actor: "test", Emergency: true,
	}); err != nil {
		t.Fatalf("emergency revoke: %v", err)
	}
	if got := h.key(t, "ca-2026-01").Status; got != domain.CAKeyRevoked {
		t.Fatalf("emergency revoke status = %s", got)
	}

	// Normal revocation succeeds once the injected clock reaches the boundary.
	h.addKey(t, "ca-2026-03")
	if _, err := h.svc.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
		KeyID:             "ca-2026-02",
		ReplacedByKeyID:   "ca-2026-03",
		DeprecatedAt:      h.now,
		GracePeriodEndsAt: h.now.Add(60*time.Minute + 30*time.Second),
		Actor:             "test",
		Reason:            "rotation",
	}); err != nil {
		t.Fatalf("deprecate 02: %v", err)
	}
	h.now = h.now.Add(60*time.Minute + 30*time.Second)
	if _, err := h.svc.RevokeKey(t.Context(), admin.RevokeKeyRequest{
		KeyID: "ca-2026-02", Reason: "grace elapsed", Actor: "test",
	}); err != nil {
		t.Fatalf("revoke at grace boundary: %v", err)
	}
}

func TestGenerateBundleAndKRLExport(t *testing.T) {
	h := newAdminHarness(t)
	signer, _ := h.addKey(t, "ca-2026-01")

	first, err := h.svc.GenerateBundle(t.Context(), admin.GenerateBundleRequest{Actor: "test", Reason: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.svc.GenerateBundle(t.Context(), admin.GenerateBundleRequest{Actor: "test", Reason: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	if second.BundleVersion != first.BundleVersion+1 {
		t.Fatalf("bundle versions = %d then %d", first.BundleVersion, second.BundleVersion)
	}

	if _, err := h.store.CreatePendingRevocation(t.Context(), &domain.PendingRevocation{
		ID: "rev-42", Serial: "42", CAKeyID: "ca-2026-01", Reason: "test", CreatedAt: h.now,
	}); err != nil {
		t.Fatal(err)
	}
	krlChange, err := h.svc.GenerateKRL(t.Context(), admin.GenerateKRLRequest{Actor: "test", Reason: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	if krlChange.KRLVersion < 2 {
		t.Fatalf("KRL version = %d, want >= 2", krlChange.KRLVersion)
	}

	dir := t.TempDir()
	krlPath := filepath.Join(dir, "revoked_keys")
	exported, err := h.svc.ExportKRL(t.Context(), krlPath)
	if err != nil {
		t.Fatalf("export KRL: %v", err)
	}
	if !bytes.Equal(exported.KRL, krlChange.KRL.KRL) {
		t.Fatal("exported KRL differs from generated KRL")
	}
	assertKRLParses(t, krlPath, signer, 42)

	bundlePath := filepath.Join(dir, "ca-bundle.json")
	bundle, err := h.svc.ExportBundle(t.Context(), bundlePath)
	if err != nil {
		t.Fatalf("export bundle: %v", err)
	}
	onDisk, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, bundle.Payload) {
		t.Fatal("exported bundle differs from service payload")
	}
	if !strings.Contains(string(onDisk), `"bundle_version"`) {
		t.Fatalf("bundle payload missing version: %s", onDisk)
	}
}

func TestKRLDryRunDoesNotAssignPendingRevocations(t *testing.T) {
	h := newAdminHarness(t)
	h.addKey(t, "ca-2026-01")
	if _, err := h.store.CreatePendingRevocation(t.Context(), &domain.PendingRevocation{
		ID: "rev-7", Serial: "7", CAKeyID: "ca-2026-01", Reason: "test", CreatedAt: h.now,
	}); err != nil {
		t.Fatal(err)
	}
	krlsBefore := len(h.store.KRLVersions())
	eventsBefore := len(h.store.TrustEvents())

	change, err := h.svc.GenerateKRL(t.Context(), admin.GenerateKRLRequest{
		Actor: "test", Reason: "plan", DryRun: true,
	})
	if err != nil {
		t.Fatalf("dry-run KRL: %v", err)
	}
	if change.KRL != nil || change.PendingRevocations != 1 {
		t.Fatalf("dry-run change = %+v", change)
	}
	if len(h.store.KRLVersions()) != krlsBefore || len(h.store.TrustEvents()) != eventsBefore {
		t.Fatal("KRL dry-run persisted a version or trust event")
	}
	for _, revocation := range h.store.PendingRevocations() {
		if revocation.KRLVersion != nil {
			t.Fatalf("dry-run assigned revocation to KRL %d", *revocation.KRLVersion)
		}
	}
}

func TestFailedMutationRollsBackKeyBundleAndTrustEvents(t *testing.T) {
	h := newAdminHarness(t)
	h.addKey(t, "ca-2026-01")
	h.addKey(t, "ca-2026-02")
	events := h.store.TrustEvents()
	if len(events) == 0 {
		t.Fatal("seed keys did not write trust events")
	}
	duplicateID := events[0].EventID
	failingTrust := domain.NewTrustService(h.store, h.trust.Config()).
		WithClock(func() time.Time { return h.now }).
		WithIDGenerator(func() (string, error) { return duplicateID, nil })
	failing := admin.NewService(h.store, failingTrust).WithClock(func() time.Time { return h.now })

	bundlesBefore := len(h.store.Bundles())
	eventsBefore := len(h.store.TrustEvents())
	_, err := failing.DeprecateKey(t.Context(), admin.DeprecateKeyRequest{
		KeyID:             "ca-2026-01",
		ReplacedByKeyID:   "ca-2026-02",
		DeprecatedAt:      h.now,
		GracePeriodEndsAt: h.now.Add(61 * time.Minute),
		Actor:             "test-admin",
		Reason:            "forced rollback",
	})
	if err == nil {
		t.Fatal("deprecate unexpectedly succeeded")
	}
	if got := h.key(t, "ca-2026-01").Status; got != domain.CAKeyActive {
		t.Fatalf("failed mutation left key in %s", got)
	}
	if len(h.store.Bundles()) != bundlesBefore {
		t.Fatalf("failed mutation wrote bundle versions: %d -> %d", bundlesBefore, len(h.store.Bundles()))
	}
	if len(h.store.TrustEvents()) != eventsBefore {
		t.Fatalf("failed mutation wrote trust events: %d -> %d", eventsBefore, len(h.store.TrustEvents()))
	}
}

func TestKRLDryRunRejectsUnknownCAKey(t *testing.T) {
	h := newAdminHarness(t)
	h.addKey(t, "ca-2026-01")
	if _, err := h.store.CreatePendingRevocation(t.Context(), &domain.PendingRevocation{
		ID: "rev-bad", Serial: "7", CAKeyID: "missing", Reason: "test", CreatedAt: h.now,
	}); err != nil {
		t.Fatal(err)
	}
	_, err := h.svc.GenerateKRL(t.Context(), admin.GenerateKRLRequest{DryRun: true})
	if !errors.Is(err, domain.ErrKRLInvalidRevocation) {
		t.Fatalf("error = %v, want ErrKRLInvalidRevocation", err)
	}
}

func assertKRLParses(t *testing.T, path string, ca ssh.Signer, serial uint64) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is unavailable")
	}
	list, err := exec.Command("ssh-keygen", "-Q", "-l", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Q -l rejected KRL: %v\n%s", err, list)
	}
	if !bytes.Contains(list, []byte("serial: "+strconv.FormatUint(serial, 10))) {
		t.Fatalf("KRL listing missing serial %d:\n%s", serial, list)
	}

	_, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	user, err := ssh.NewSignerFromKey(userPriv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             user.PublicKey(),
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           "t56-serial",
		ValidPrincipals: []string{"alice"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(filepath.Dir(path), "cert.pub")
	if err := os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("ssh-keygen", "-Q", "-f", path, certPath).CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte("REVOKED")) {
		t.Fatalf("serial %d not revoked: err=%v out=%s", serial, err, out)
	}
}
