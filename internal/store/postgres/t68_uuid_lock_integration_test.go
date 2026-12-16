package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T68: two concurrent uploads of one batch UUID with different casing must end
// as one 202 and one documented 422, never a 500 from a raw 23505. The service
// must pass the UUID-value lock key so both requests serialize on one lock.
func TestIntegrationT68ConcurrentBatchUUIDCaseNo500(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:                t58DeviceUUID,
		Hostname:            "cli-t68",
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SubjectUUID:         "a0000000-0000-4000-8000-000000000068",
		SigningPublicKeyPEM: t58PEM(t, public),
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	handler := api.NewHandlerWithAll(nil, slog.New(slog.NewTextHandler(io.Discard, nil)),
		api.DeviceOptions{}, api.CertificateOptions{}, api.TrustOptions{},
		api.AuditOptions{Service: domain.NewAuditService(store), Devices: t66Devices{device: device}}, api.BreakGlassOptions{})

	type response struct {
		code int
		body string
	}
	for i := 0; i < 8; i++ {
		lowerBatch := fmt.Sprintf("b6800000-0000-4000-8000-%012d", i+1)
		upperBatch := strings.ToUpper(lowerBatch)
		event := t58Event(i, 300)
		bodies := [][]byte{
			t68BatchBody(t, private, lowerBatch, []map[string]any{event}),
			t68BatchBody(t, private, upperBatch, []map[string]any{event}),
		}

		start := make(chan struct{})
		results := make(chan response, len(bodies))
		var wg sync.WaitGroup
		for index, body := range bodies {
			wg.Add(1)
			go func(index int, body []byte) {
				defer wg.Done()
				<-start
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer dev:"+t58DeviceUUID)
				req.Header.Set("Idempotency-Key", fmt.Sprintf("t68-batch-uuid-case-%02d-%d", i, index))
				req.Header.Set("Content-Type", "application/json")
				handler.ServeHTTP(rec, req)
				results <- response{code: rec.Code, body: rec.Body.String()}
			}(index, body)
		}
		close(start)
		wg.Wait()
		close(results)

		accepted, conflicted := 0, 0
		for got := range results {
			switch got.code {
			case http.StatusAccepted:
				accepted++
			case http.StatusUnprocessableEntity:
				conflicted++
			default:
				t.Fatalf("batch %s status = %d, want 202 or 422; body=%s",
					lowerBatch, got.code, got.body)
			}
		}
		if accepted != 1 || conflicted != 1 {
			t.Fatalf("batch %s statuses 202=%d 422=%d, want one each", lowerBatch, accepted, conflicted)
		}

		var batches, events int
		if err := store.Pool().QueryRow(ctx,
			`SELECT count(*) FROM audit_batches WHERE batch_id = $1`, lowerBatch).Scan(&batches); err != nil {
			t.Fatal(err)
		}
		if err := store.Pool().QueryRow(ctx,
			`SELECT count(*) FROM audit_events WHERE batch_id = $1`, lowerBatch).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if batches != 1 || events != 1 {
			t.Fatalf("batch %s stored batches=%d events=%d, want 1/1", lowerBatch, batches, events)
		}
	}
}

func t68BatchBody(t *testing.T, private ed25519.PrivateKey, batchID string, events []map[string]any) []byte {
	t.Helper()
	at := "2026-12-12T12:00:00Z"
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": t58DeviceUUID,
		"sent_at":     at,
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": t58DeviceUUID,
		"sent_at":     at,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     t58DeviceUUID,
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
