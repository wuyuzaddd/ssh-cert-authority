package worm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

const (
	t62Device1 = "d0000000-0000-4000-8000-000000000062"
	t62Device2 = "d0000000-0000-4000-8000-000000000063"
)

func t62Key(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return private, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func t62Event(index, ttl int) map[string]any {
	return t62EventAt(index, ttl, time.Date(2026, 12, 12, 12, 0, index, 0, time.UTC).Format(time.RFC3339Nano))
}

func t62EventAt(index, ttl int, at string) map[string]any {
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            fmt.Sprintf("e0000000-0000-4000-8000-%012d", index+1),
		"RequestID":          fmt.Sprintf("70000000-0000-4000-8000-%012d", index+1),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          at,
		"RecordedAt":         at,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       "a0000000-0000-4000-8000-000000000001",
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     "c0000000-0000-4000-8000-000000000001",
		"Initiator_Hostname": "cli-alice",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        "80000000-0000-4000-8000-000000000001",
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        ttl,
		"Request_Origin":     "CLI",
	}
}

func t62Batch(t *testing.T, private ed25519.PrivateKey, deviceUUID, batchID string, events []map[string]any) *audit.ParsedBatch {
	t.Helper()
	sentAt := "2026-12-12T12:00:00Z"
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      eventValues,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     deviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			"signed_at":  sentAt,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := audit.ParseBatch(body)
	if err != nil {
		t.Fatalf("parse signed batch: %v", err)
	}
	return batch
}

// t62WriteBatchFile writes one export file whose header carries signedBatch's
// signature but whose event lines are fileEvents. startSeq/prev let a test build
// a multi-file directory chain.
func t62WriteBatchFile(t *testing.T, dir, fileName string, signedBatch *audit.ParsedBatch, fileEvents []map[string]any, startSeq int64, prev string) (*audit.ExportHeader, string) {
	t.Helper()
	records := make([]audit.ExportRecord, 0, len(fileEvents))
	currentPrev := prev
	for index, raw := range fileEvents {
		payload, err := audit.CanonicalizeValue(raw)
		if err != nil {
			t.Fatal(err)
		}
		eventTime, err := time.Parse(time.RFC3339Nano, raw["EventTime"].(string))
		if err != nil {
			t.Fatal(err)
		}
		recordedAt, err := time.Parse(time.RFC3339Nano, raw["RecordedAt"].(string))
		if err != nil {
			t.Fatal(err)
		}
		event := audit.Event{
			EventID:       raw["EventID"].(string),
			SchemaVersion: raw["SchemaVersion"].(string),
			RequestID:     raw["RequestID"].(string),
			EventType:     audit.EventType(raw["EventType"].(string)),
			EventTime:     eventTime,
			RecordedAt:    recordedAt,
			Payload:       payload,
			ChainSeq:      startSeq + int64(index),
			BatchID:       signedBatch.BatchID,
			Source:        audit.ExportSourceDevice,
		}
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := audit.RecordHash(projected, currentPrev)
		if err != nil {
			t.Fatal(err)
		}
		event.PrevRecordHash = currentPrev
		event.RecordHash = hash
		projected, err = audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, audit.ExportRecord{
			RecordType:     audit.ExportRecordTypeEvent,
			Event:          projected,
			ChainSeq:       event.ChainSeq,
			PrevRecordHash: currentPrev,
			RecordHash:     hash,
			BatchID:        signedBatch.BatchID,
		})
		currentPrev = hash
	}

	header := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		RecordType:     audit.ExportRecordTypeBatchHeader,
		Source:         audit.ExportSourceDevice,
		BatchID:        signedBatch.BatchID,
		DeviceUUID:     signedBatch.DeviceUUID,
		BatchHash:      signedBatch.BatchHash,
		CanonicalBytes: base64.StdEncoding.EncodeToString(signedBatch.CanonicalBytes),
		Signature:      &signedBatch.Signature,
		ReceivedAt:     "2026-12-12T12:00:00Z",
		StartSeq:       startSeq,
		EndSeq:         startSeq + int64(len(fileEvents)) - 1,
		PrevRecordHash: prev,
		HeadHash:       currentPrev,
		EventCount:     len(fileEvents),
	}
	var builder strings.Builder
	line, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	builder.Write(line)
	for _, record := range records {
		line, err := audit.EncodeExportRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		builder.Write(line)
	}
	path := filepath.Join(dir, fileName)
	body := []byte(builder.String())
	if err := os.WriteFile(path, body, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sha256", []byte(audit.SHA256Hex(body)+"  "+fileName+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	return &header, path
}

func t62Verify(t *testing.T, path string, lookup audit.DeviceKeyLookup) error {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyStreamWithKeys(strings.NewReader(string(body)), lookup)
	return err
}

func TestT62RejectsUnrelatedEventWithValidBatchSignature(t *testing.T) {
	private, publicPEM := t62Key(t)
	signed := t62Batch(t, private, t62Device1, "b0000000-0000-4000-8000-000000000062", []map[string]any{
		t62Event(0, 300),
	})
	lookup := NewDeviceKeyring(map[string][]string{t62Device1: {publicPEM}}).LookupFunc()

	// A different event, with a validly signed batch header and a valid chain.
	_, path := t62WriteBatchFile(t, t.TempDir(), "audit-v1-batch-"+signed.BatchID+".jsonl",
		signed, []map[string]any{t62Event(1, 300)}, 1, audit.GenesisHash)
	err := t62Verify(t, path, lookup)
	if err == nil || !strings.Contains(err.Error(), "not part of signed batch") {
		t.Fatalf("unrelated event verify = %v, want a batch membership rejection", err)
	}

	// The same EventID is not enough: a different payload must also be rejected.
	altered := t62Event(0, 301)
	_, path = t62WriteBatchFile(t, t.TempDir(), "audit-v1-batch-"+signed.BatchID+".jsonl",
		signed, []map[string]any{altered}, 1, audit.GenesisHash)
	err = t62Verify(t, path, lookup)
	if err == nil || !strings.Contains(err.Error(), "same EventID") {
		t.Fatalf("same-EventID altered event verify = %v, want a content mismatch", err)
	}
}

func TestT62RejectsMissingExtraAndDuplicateEvents(t *testing.T) {
	private, publicPEM := t62Key(t)
	lookup := NewDeviceKeyring(map[string][]string{t62Device1: {publicPEM}}).LookupFunc()

	signed := t62Batch(t, private, t62Device1, "b0000000-0000-4000-8000-000000000062", []map[string]any{
		t62Event(0, 300), t62Event(1, 301),
	})

	cases := []struct {
		name   string
		events []map[string]any
		want   string
	}{
		{name: "missing", events: []map[string]any{t62Event(0, 300)}, want: "missing from the export file"},
		{name: "extra", events: []map[string]any{t62Event(0, 300), t62Event(1, 301), t62Event(2, 302)}, want: "not part of signed batch"},
		{name: "duplicate", events: []map[string]any{t62Event(0, 300), t62Event(0, 300)}, want: "appears more than once"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, path := t62WriteBatchFile(t, t.TempDir(), "audit-v1-batch-"+signed.BatchID+".jsonl",
				signed, tc.events, 1, audit.GenesisHash)
			err := t62Verify(t, path, lookup)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verify = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestT62AcceptsMembershipAtDatabaseMicrosecondPrecision(t *testing.T) {
	private, publicPEM := t62Key(t)
	at := "2026-12-12T12:00:00.123456789Z"
	signed := t62Batch(t, private, t62Device1, "b0000000-0000-4000-8000-000000000062", []map[string]any{
		t62EventAt(0, 300, at),
	})
	lookup := NewDeviceKeyring(map[string][]string{t62Device1: {publicPEM}}).LookupFunc()

	// The exported row comes from timestamptz, so it only has microseconds.
	_, path := t62WriteBatchFile(t, t.TempDir(), "audit-v1-batch-"+signed.BatchID+".jsonl",
		signed, []map[string]any{t62EventAt(0, 300, at)}, 1, audit.GenesisHash)
	if err := t62Verify(t, path, lookup); err != nil {
		t.Fatalf("microsecond-normalized membership: %v", err)
	}
}

func TestT62MultiDeviceAndRotatedKeys(t *testing.T) {
	oldPrivate, oldPEM := t62Key(t)
	newPrivate, newPEM := t62Key(t)
	secondPrivate, secondPEM := t62Key(t)

	oldBatch := t62Batch(t, oldPrivate, t62Device1, "b0000000-0000-4000-8000-000000000062", []map[string]any{t62Event(0, 300)})
	newBatch := t62Batch(t, newPrivate, t62Device1, "b0000000-0000-4000-8000-000000000063", []map[string]any{t62Event(1, 301)})
	secondBatch := t62Batch(t, secondPrivate, t62Device2, "b0000000-0000-4000-8000-000000000064", []map[string]any{t62Event(2, 302)})

	ring := NewDeviceKeyring(map[string][]string{
		t62Device1: {newPEM, oldPEM},
		t62Device2: {secondPEM},
	})
	lookup := ring.LookupFunc()

	for _, batch := range []*audit.ParsedBatch{oldBatch, newBatch, secondBatch} {
		name := "audit-v1-batch-" + batch.BatchID + ".jsonl"
		// Use the signed events themselves for the file body.
		events := make([]map[string]any, 0, len(batch.Events))
		for _, event := range batch.Events {
			var object map[string]any
			if err := json.Unmarshal(event.Payload, &object); err != nil {
				t.Fatal(err)
			}
			events = append(events, object)
		}
		_, path := t62WriteBatchFile(t, t.TempDir(), name, batch, events, 1, audit.GenesisHash)
		if err := t62Verify(t, path, lookup); err != nil {
			t.Fatalf("verify batch %s: %v", batch.BatchID, err)
		}
	}

	// A rotated key that is still configured verifies; the same batch with only
	// the new key must fail with the device UUID in the error.
	onlyNew := NewDeviceKeyring(map[string][]string{t62Device1: {newPEM}}).LookupFunc()
	name := "audit-v1-batch-" + oldBatch.BatchID + ".jsonl"
	events := make([]map[string]any, 0, len(oldBatch.Events))
	for _, event := range oldBatch.Events {
		var object map[string]any
		if err := json.Unmarshal(event.Payload, &object); err != nil {
			t.Fatal(err)
		}
		events = append(events, object)
	}
	_, path := t62WriteBatchFile(t, t.TempDir(), name, oldBatch, events, 1, audit.GenesisHash)
	err := t62Verify(t, path, onlyNew)
	if err == nil || !strings.Contains(err.Error(), t62Device1) {
		t.Fatalf("verify with only the rotated key = %v, want an explicit device key failure", err)
	}

	// A device with no configured key is a missing-key error, not a pass.
	err = t62Verify(t, path, NewDeviceKeyring(nil).LookupFunc())
	if err == nil || !strings.Contains(err.Error(), "missing public key") {
		t.Fatalf("verify with no key = %v, want a missing-key error", err)
	}
}

func TestT62KeyDirectoryResolvesMultipleDevicesAndRotations(t *testing.T) {
	_, oldPEM := t62Key(t)
	_, newPEM := t62Key(t)
	_, secondPEM := t62Key(t)
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, t62Device1+".pem"), []byte(newPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, t62Device1+"-old.pem"), []byte(oldPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, t62Device2), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, t62Device2, "current.pem"), []byte(secondPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	ring, err := LoadDeviceKeyDirectory(dir)
	if err != nil {
		t.Fatalf("LoadDeviceKeyDirectory: %v", err)
	}
	for device, want := range map[string]int{t62Device1: 2, t62Device2: 1} {
		keys, err := ring.Lookup(device)
		if err != nil {
			t.Fatalf("lookup %s: %v", device, err)
		}
		if len(keys) != want {
			t.Fatalf("lookup %s = %d keys, want %d", device, len(keys), want)
		}
	}
	if _, err := ring.Lookup("d0000000-0000-4000-8000-0000000000ff"); err == nil ||
		!strings.Contains(err.Error(), "missing public key") {
		t.Fatalf("missing device lookup = %v, want a missing-key error", err)
	}

	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "not-a-device.pem"), []byte(newPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDeviceKeyDirectory(other); err == nil ||
		!strings.Contains(err.Error(), "not named for a device UUID") {
		t.Fatalf("ambiguous key file name = %v, want an explicit naming error", err)
	}
}

func TestT62VerifyDirectoryAcrossDevices(t *testing.T) {
	private1, pem1 := t62Key(t)
	private2, pem2 := t62Key(t)
	signed1 := t62Batch(t, private1, t62Device1, "b0000000-0000-4000-8000-000000000062", []map[string]any{t62Event(0, 300)})
	signed2 := t62Batch(t, private2, t62Device2, "b0000000-0000-4000-8000-000000000063", []map[string]any{t62Event(1, 301)})

	dir := t.TempDir()
	header1, _ := t62WriteBatchFile(t, dir, "audit-v1-batch-"+signed1.BatchID+".jsonl",
		signed1, []map[string]any{t62Event(0, 300)}, 1, audit.GenesisHash)
	t62WriteBatchFile(t, dir, "audit-v1-batch-"+signed2.BatchID+".jsonl",
		signed2, []map[string]any{t62Event(1, 301)}, 2, header1.HeadHash)

	ring := NewDeviceKeyring(map[string][]string{t62Device1: {pem1}, t62Device2: {pem2}})
	files, err := VerifyDirectoryWithKeys(dir, ring.LookupFunc())
	if err != nil {
		t.Fatalf("VerifyDirectoryWithKeys: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("verified files = %d, want 2", len(files))
	}
}
