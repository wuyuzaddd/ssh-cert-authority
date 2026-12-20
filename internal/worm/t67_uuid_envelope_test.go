package worm

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T67: a batch row read back from Postgres has lowercase batch_id/device_uuid
// because both are uuid columns, while the signed canonical payload keeps the
// casing the device chose. The export header must carry the signed text, and the
// provenance checks must compare UUID values rather than raw strings.
func TestExportHeaderKeepsSignedUUIDEnvelopeText(t *testing.T) {
	const (
		upperBatch  = "B7000000-0000-4000-8000-000000000003"
		lowerBatch  = "b7000000-0000-4000-8000-000000000003"
		upperDevice = "D7000000-0000-4000-8000-0000000000A7"
		lowerDevice = "d7000000-0000-4000-8000-0000000000a7"
		upperEvent  = "EA700000-0000-4A00-8A00-000000000001"
	)
	sentAt := "2026-12-13T12:00:00Z"
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	event := audit.Event{
		EventID:       upperEvent,
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "70000000-0000-4000-8000-000000000001",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     at,
		RecordedAt:    at,
		Payload: []byte(`{"Subject_UUID":"a0000000-0000-4000-8000-000000000001",` +
			`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
			`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
			`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
			`"Target_UUID":"80000000-0000-4000-8000-000000000001",` +
			`"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
			`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
			`"Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"}`),
		BatchID: lowerBatch,
		Source:  "DEVICE",
	}
	projected, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	var eventValue map[string]any
	if err := json.Unmarshal(projected, &eventValue); err != nil {
		t.Fatal(err)
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    upperBatch,
		"device_uuid": upperDevice,
		"sent_at":     sentAt,
		"events":      []any{eventValue},
	})
	if err != nil {
		t.Fatal(err)
	}
	batchHash := audit.SHA256Hex(canonical)
	signature, err := json.Marshal(audit.BatchSignature{
		Algorithm: "ED25519",
		KeyID:     upperDevice,
		Signature: base64.StdEncoding.EncodeToString([]byte("detached-signature")),
		SignedAt:  sentAt,
		BatchHash: batchHash,
	})
	if err != nil {
		t.Fatal(err)
	}

	claim := &domain.AuditExportClaim{
		Batch: &domain.AuditBatch{
			BatchID:        lowerBatch,
			DeviceUUID:     lowerDevice,
			BatchHash:      batchHash,
			CanonicalBytes: canonical,
			Signature:      signature,
		},
		Events: []audit.Event{{
			EventID:       upperEvent,
			SchemaVersion: audit.SchemaVersion,
			RequestID:     "70000000-0000-4000-8000-000000000001",
			EventType:     audit.EventTypeRequestReceived,
			EventTime:     at,
			RecordedAt:    at,
			Payload: []byte(`{"Subject_UUID":"a0000000-0000-4000-8000-000000000001",` +
				`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
				`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
				`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
				`"Target_UUID":"80000000-0000-4000-8000-000000000001",` +
				`"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
				`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
				`"Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"}`),
			ChainSeq:       1,
			PrevRecordHash: audit.GenesisHash,
			RecordHash:     strings.Repeat("a", 64),
			BatchID:        lowerBatch,
			Source:         "DEVICE",
		}},
	}

	header, err := exportHeader(claim)
	if err != nil {
		t.Fatalf("exportHeader with an uppercase signed envelope: %v", err)
	}
	if header.BatchID != upperBatch {
		t.Fatalf("header batch_id = %q, want the signed text %q", header.BatchID, upperBatch)
	}
	if header.DeviceUUID != upperDevice {
		t.Fatalf("header device_uuid = %q, want the signed text %q", header.DeviceUUID, upperDevice)
	}
	if header.Signature == nil || header.Signature.KeyID != upperDevice {
		t.Fatalf("header signature.key_id = %v, want the signed text %q", header.Signature, upperDevice)
	}
}
