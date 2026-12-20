package main

import (
	"bytes"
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
	t62CLIDevice1 = "d0000000-0000-4000-8000-000000000062"
	t62CLIDevice2 = "d0000000-0000-4000-8000-000000000063"
)

func TestRunVerifiesMultiDeviceExportWithKeyDirectory(t *testing.T) {
	keyDir := t.TempDir()
	exportDir := t.TempDir()

	type device struct {
		uuid string
		pem  string
		file string
	}
	devices := []device{
		{uuid: t62CLIDevice1},
		{uuid: t62CLIDevice2},
	}
	for index := range devices {
		private, publicPEM := t62CLIKey(t)
		devices[index].pem = publicPEM
		devices[index].file = t62CLIWriteExportFile(t, exportDir, private, devices[index].uuid,
			fmt.Sprintf("b0000000-0000-4000-8000-%012d", index+1),
			fmt.Sprintf("e0000000-0000-4000-8000-%012d", index+1), 1)
		if err := os.WriteFile(filepath.Join(keyDir, devices[index].uuid+".pem"), []byte(publicPEM), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, device := range devices {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-input", device.file, "-device-key-dir", keyDir}, &stdout, &stderr); code != 0 {
			t.Fatalf("verify %s exit=%d stderr=%s", device.file, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "verified 1 audit records") {
			t.Fatalf("stdout = %q", stdout.String())
		}
	}

	// The old single-key flag cannot verify the other device's batch.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", devices[1].file, "-device-public-key",
		filepath.Join(keyDir, devices[0].uuid+".pem")}, &stdout, &stderr); code != 1 {
		t.Fatalf("wrong single key exit=%d, want 1 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "verifies the batch signature") &&
		!strings.Contains(stderr.String(), "does not match device_uuid") {
		t.Fatalf("stderr = %q, want an explicit key failure", stderr.String())
	}

	// A missing device in the key directory is an explicit error.
	missingDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(missingDir, devices[0].uuid+".pem"), []byte(devices[0].pem), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-input", devices[1].file, "-device-key-dir", missingDir}, &stdout, &stderr); code != 1 {
		t.Fatalf("missing device key exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "missing public key") &&
		!strings.Contains(stderr.String(), "no public key") {
		t.Fatalf("stderr = %q, want a missing-key error", stderr.String())
	}
}

func t62CLIKey(t *testing.T) (ed25519.PrivateKey, string) {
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

func t62CLIEvent(index int) map[string]any {
	at := time.Date(2026, 12, 12, 12, 0, index, 0, time.UTC).Format(time.RFC3339Nano)
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            fmt.Sprintf("e0000000-0000-4000-8000-%012d", index),
		"RequestID":          fmt.Sprintf("70000000-0000-4000-8000-%012d", index),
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
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
}

func t62CLIWriteExportFile(t *testing.T, dir string, private ed25519.PrivateKey, deviceUUID, batchID, eventID string, seq int) string {
	t.Helper()
	event := t62CLIEvent(seq)
	event["EventID"] = eventID
	sentAt := "2026-12-12T12:00:00Z"
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      []any{event},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      []any{event},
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
		t.Fatalf("parse batch: %v", err)
	}
	var signedEvent map[string]any
	if err := json.Unmarshal(batch.Events[0].Payload, &signedEvent); err != nil {
		t.Fatal(err)
	}

	eventTime, err := time.Parse(time.RFC3339Nano, signedEvent["EventTime"].(string))
	if err != nil {
		t.Fatal(err)
	}
	recordedAt, err := time.Parse(time.RFC3339Nano, signedEvent["RecordedAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	row := audit.Event{
		EventID:       eventID,
		SchemaVersion: audit.SchemaVersion,
		RequestID:     signedEvent["RequestID"].(string),
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     eventTime,
		RecordedAt:    recordedAt,
		Payload:       batch.Events[0].Payload,
		ChainSeq:      int64(seq),
		BatchID:       batchID,
		Source:        audit.ExportSourceDevice,
	}
	projected, err := audit.ProjectEvent(row)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := audit.RecordHash(projected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	row.PrevRecordHash = audit.GenesisHash
	row.RecordHash = hash
	projected, err = audit.ProjectEvent(row)
	if err != nil {
		t.Fatal(err)
	}

	header := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		RecordType:     audit.ExportRecordTypeBatchHeader,
		Source:         audit.ExportSourceDevice,
		BatchID:        batchID,
		DeviceUUID:     deviceUUID,
		BatchHash:      batch.BatchHash,
		CanonicalBytes: base64.StdEncoding.EncodeToString(batch.CanonicalBytes),
		Signature:      &batch.Signature,
		ReceivedAt:     sentAt,
		StartSeq:       int64(seq),
		EndSeq:         int64(seq),
		PrevRecordHash: audit.GenesisHash,
		HeadHash:       hash,
		EventCount:     1,
	}
	headerLine, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	recordLine, err := audit.EncodeExportRecord(audit.ExportRecord{
		RecordType:     audit.ExportRecordTypeEvent,
		Event:          projected,
		ChainSeq:       int64(seq),
		PrevRecordHash: audit.GenesisHash,
		RecordHash:     hash,
		BatchID:        batchID,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit-v1-batch-"+batchID+".jsonl")
	if err := os.WriteFile(path, append(headerLine, recordLine...), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}
