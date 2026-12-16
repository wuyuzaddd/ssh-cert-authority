package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// t67DeviceUUID is the authenticated device identity and stays canonical
// lowercase: the token names it exactly. The envelope's device_uuid and
// signature.key_id may use any schema-valid casing, so both uppercase and
// lowercase are accepted by UUID value.
const t67DeviceUUID = "d7000000-0000-4000-8000-0000000000a7"

// T67 regression: a schema-valid uppercase batch_id/device_uuid/key_id batch
// (including uppercase AuditEvent UUIDs) is ingested with HTTP 202, exported to
// WORM, and verified offline. The lowercase path is the control. Before the fix,
// the envelope comparisons were raw strings: ingest rejected the uppercase
// device UUID/key ID and an uppercase batch that did get stored could never be
// exported or verified because the database reads uuid columns back lowercase.
func TestIntegrationAuditUppercaseEnvelopeSurvivesExportAndVerify(t *testing.T) {
	cases := []struct {
		name      string
		transform func(string) string
	}{
		{name: "uppercase", transform: strings.ToUpper},
		{name: "lowercase", transform: strings.ToLower},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t67RunEnvelopeRoundTrip(t, tc.transform)
		})
	}
}

func t67RunEnvelopeRoundTrip(t *testing.T, transform func(string) string) {
	t.Helper()
	store, _ := integrationStore(t)
	ctx := context.Background()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:                t67DeviceUUID,
		Hostname:            "cli-envelope",
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SubjectUUID:         transform("ab700000-0000-4b00-8b00-000000000003"),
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

	event := t67Event(transform)
	batchID := transform("b7000000-0000-4000-8000-000000000001")
	wireDeviceUUID := transform(t67DeviceUUID)
	wireKeyID := transform(t67DeviceUUID)
	body := t67SignedBatch(t, private, batchID, wireDeviceUUID, wireKeyID, event)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer dev:"+t67DeviceUUID)
	req.Header.Set("Idempotency-Key", "t67-uuid-envelope-"+strings.ToLower(transform("A"))+"-0001")
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ingest status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}

	events := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after ingest: %v", issue)
	}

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
	header := files[0].Header
	if header.BatchID != batchID {
		t.Fatalf("header batch_id = %q, want the signed payload text %q", header.BatchID, batchID)
	}
	if header.DeviceUUID != wireDeviceUUID {
		t.Fatalf("header device_uuid = %q, want the signed payload text %q", header.DeviceUUID, wireDeviceUUID)
	}
	if header.Signature == nil || header.Signature.KeyID != wireKeyID {
		t.Fatalf("header signature.key_id = %q, want the signed text %q",
			header.Signature.KeyID, wireKeyID)
	}
}

func t67Event(transform func(string) string) map[string]any {
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	id := func(value string) string { return transform(value) }
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            id("ea700000-0000-4a00-8a00-000000000001"),
		"RequestID":          id("7e700000-0000-4e00-8e00-000000000002"),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          at,
		"RecordedAt":         at,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       id("ab700000-0000-4b00-8b00-000000000003"),
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     id("cd700000-0000-4d00-8d00-000000000004"),
		"Initiator_Hostname": "cli-envelope",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        id("ef700000-0000-4f00-8f00-000000000005"),
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
}

func t67SignedBatch(t *testing.T, private ed25519.PrivateKey, batchID, deviceUUID, keyID string, event map[string]any) []byte {
	t.Helper()
	at := "2026-12-13T12:00:00Z"
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     at,
		"events":      []any{event},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     at,
		"events":      []any{event},
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     keyID,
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
