package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// t66DeviceUUID stays lowercase: the device UUID is a separate identity check
// (batch.device_uuid and signature.key_id must equal the authenticated device),
// not one of the signed AuditEvent UUIDs this ticket round-trips.
const t66DeviceUUID = "d0000000-0000-4000-8000-0000000000a6"

// t66Devices is the minimal S2 device surface the audit HTTP handler needs. The
// real Postgres repository stores the device; only authentication is faked so
// the test does not need an mTLS peer certificate to mint a device token.
type t66Devices struct{ device *domain.Device }

func (t66Devices) Enroll(context.Context, domain.EnrollInput, string, string, string) (*domain.EnrollResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (t66Devices) Revoke(context.Context, string, domain.RevokeInput, string, string) (*domain.RevokeResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (d t66Devices) AuthenticateDevice(context.Context, string, string) (*domain.Device, error) {
	return d.device, nil
}

func (t66Devices) GetSubject(context.Context, string) (*domain.Subject, error) {
	return nil, domain.ErrNotFound
}

func (d t66Devices) GetDevice(context.Context, string) (*domain.Device, error) {
	return d.device, nil
}

func (t66Devices) AuthorizeApprover(context.Context, string) (*domain.Device, error) {
	return nil, domain.ErrForbidden
}

func (t66Devices) RecordApprovalActivity(context.Context, string) error { return nil }

// T66 regression: a schema-valid uppercase-UUID batch is ingested (HTTP 202),
// exported to WORM, verified offline, then backfilled and re-migrated/restarted
// without changing any record hash. The lowercase path is the control.
func TestIntegrationAuditSignedUUIDCasingSurvivesChainAndRestart(t *testing.T) {
	cases := []struct {
		name      string
		transform func(string) string
	}{
		{name: "uppercase", transform: strings.ToUpper},
		{name: "lowercase", transform: strings.ToLower},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t66RunCasingRoundTrip(t, tc.transform)
		})
	}
}

func t66RunCasingRoundTrip(t *testing.T, transform func(string) string) {
	t.Helper()
	store, _ := integrationStore(t)
	ctx := context.Background()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:                t66DeviceUUID,
		Hostname:            "cli-casing",
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SubjectUUID:         transform("ab000000-0000-4b00-8b00-000000000003"),
		SigningPublicKeyPEM: t66PEM(t, public),
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}

	auditSvc := domain.NewAuditService(store)
	handler := api.NewHandlerWithAll(nil, slog.New(slog.NewTextHandler(io.Discard, nil)),
		api.DeviceOptions{}, api.CertificateOptions{}, api.TrustOptions{},
		api.AuditOptions{Service: auditSvc, Devices: t66Devices{device: device}}, api.BreakGlassOptions{})

	event := t66Event(transform)
	body := t66SignedBatch(t, private, event)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer dev:"+t66DeviceUUID)
	req.Header.Set("Idempotency-Key", "t66-uuid-case-"+strings.ToLower(transform("A"))+"-0001")
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ingest status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}

	// The payload is the signed artifact: jsonb must keep the original casing
	// even though the uuid columns read back canonical lowercase.
	payloads := t163ReadPayloads(t, store, `
		SELECT payload, payload_compact, payload_encoding FROM audit_events`)
	if len(payloads) != 1 {
		t.Fatalf("audit payload rows = %d, want 1", len(payloads))
	}
	var payloadBody map[string]any
	if err := json.Unmarshal(payloads[0], &payloadBody); err != nil {
		t.Fatal(err)
	}
	storedSubject, _ := payloadBody["Subject_UUID"].(string)
	storedEventID, _ := payloadBody["EventID"].(string)
	wantSubject := transform("ab000000-0000-4b00-8b00-000000000003")
	wantEventID := transform("ea000000-0000-4a00-8a00-000000000001")
	if storedSubject != wantSubject || storedEventID != wantEventID {
		t.Fatalf("stored payload casing = Subject %q EventID %q, want %q/%q",
			storedSubject, storedEventID, wantSubject, wantEventID)
	}

	events := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after ingest: %v", issue)
	}
	head := t57ReadHead(t, store.Pool())
	appendHashes := t66Hashes(events)

	// Export through the real WORM worker and verify the file offline. This
	// covers both the record hash and batch-membership identity: the projected
	// event must match the event the device signed, including UUID casing.
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.Exported != len(events) || result.Failed != 0 || result.Files != 1 {
		t.Fatalf("export result = %+v, want %d exported in one file", result, len(events))
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("verify WORM directory: %v", err)
	}
	if len(files) != 1 || len(files[0].Records) != len(events) {
		t.Fatalf("verified WORM files = %d records=%d, want 1 file with %d records",
			len(files), t66RecordCount(files), len(events))
	}

	// A startup backfill must reproduce every stored hash from the signed
	// payload, not from the lowercase uuid columns.
	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err != nil {
		t.Fatalf("backfill after uppercase ingest: %v", err)
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate (restart path): %v", err)
	}

	// Re-open the database with a fresh pool and run the startup path again to
	// model a real process restart.
	restarted, err := pgxpool.New(ctx, os.Getenv("SSHCA_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("open restarted pool: %v", err)
	}
	defer restarted.Close()
	if err := postgres.Migrate(ctx, restarted); err != nil {
		t.Fatalf("migrate on restarted pool: %v", err)
	}
	restartedEvents := t57ReadEvents(t, restarted)
	if issue := audit.VerifyChain(restartedEvents, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after restart: %v", issue)
	}
	if got := t66Hashes(restartedEvents); !t66SameHashes(got, appendHashes) {
		t.Fatalf("record hashes changed across the restart:\n before=%v\n  after=%v", appendHashes, got)
	}
	if got := t57ReadHead(t, restarted); got != head {
		t.Fatalf("chain head after restart = %+v, want %+v", got, head)
	}
}

func t66Event(transform func(string) string) map[string]any {
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	id := func(value string) string { return transform(value) }
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            id("ea000000-0000-4a00-8a00-000000000001"),
		"RequestID":          id("7e000000-0000-4e00-8e00-000000000002"),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          at,
		"RecordedAt":         at,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       id("ab000000-0000-4b00-8b00-000000000003"),
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     id("cd000000-0000-4d00-8d00-000000000004"),
		"Initiator_Hostname": "cli-casing",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        id("ef000000-0000-4f00-8f00-000000000005"),
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
}

func t66SignedBatch(t *testing.T, private ed25519.PrivateKey, event map[string]any) []byte {
	t.Helper()
	at := "2026-12-13T12:00:00Z"
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    "b6000000-0000-4000-8000-000000000001",
		"device_uuid": t66DeviceUUID,
		"sent_at":     at,
		"events":      []any{event},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    "b6000000-0000-4000-8000-000000000001",
		"device_uuid": t66DeviceUUID,
		"sent_at":     at,
		"events":      []any{event},
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     t66DeviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			"signed_at":  at,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func t66PEM(t *testing.T, public ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func t66Hashes(events []audit.Event) []string {
	out := make([]string, len(events))
	for i, event := range events {
		out[i] = event.RecordHash
	}
	return out
}

func t66SameHashes(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func t66RecordCount(files []*worm.VerifiedFile) int {
	total := 0
	for _, file := range files {
		total += len(file.Records)
	}
	return total
}
