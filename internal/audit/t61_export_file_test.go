package audit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func t61SigningKey(t *testing.T) (ed25519.PrivateKey, string) {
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

// t61FileWithCanonicalBytes builds a batch export file whose header carries
// padding canonical bytes, plus one matching event record.
func t61FileWithCanonicalBytes(t *testing.T, padding int) ([]byte, string) {
	t.Helper()
	private, publicPEM := t61SigningKey(t)
	batchID := "b0000000-0000-4000-8000-000000000001"
	deviceUUID := "d0000000-0000-4000-8000-000000000001"
	event := audit.Event{
		EventID:       "e0000000-0000-4000-8000-000000000001",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "70000000-0000-4000-8000-000000000001",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		RecordedAt:    time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		Payload:       []byte(`{"Subject_UUID":"a0000000-0000-4000-8000-000000000001"}`),
		ChainSeq:      1,
		BatchID:       batchID,
		Source:        "DEVICE",
	}
	projected, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	var signedEvent map[string]any
	if err := json.Unmarshal(projected, &signedEvent); err != nil {
		t.Fatal(err)
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"events":      []any{signedEvent},
		"padding":     strings.Repeat("a", padding),
		"sent_at":     "2026-12-12T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	recordHash, err := audit.RecordHash(projected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	event.PrevRecordHash = audit.GenesisHash
	event.RecordHash = recordHash
	projected, err = audit.ProjectEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	header := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		RecordType:     audit.ExportRecordTypeBatchHeader,
		Source:         audit.ExportSourceDevice,
		BatchID:        batchID,
		DeviceUUID:     deviceUUID,
		BatchHash:      audit.SHA256Hex(canonical),
		CanonicalBytes: base64.StdEncoding.EncodeToString(canonical),
		Signature: &audit.BatchSignature{
			Algorithm: "ED25519",
			KeyID:     deviceUUID,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			SignedAt:  "2026-12-12T12:00:00Z",
			BatchHash: audit.SHA256Hex(canonical),
		},
		ReceivedAt:     "2026-12-12T12:00:00Z",
		StartSeq:       1,
		EndSeq:         1,
		PrevRecordHash: audit.GenesisHash,
		HeadHash:       recordHash,
		EventCount:     1,
	}
	headerLine, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatalf("EncodeExportHeader with %d canonical bytes: %v", len(canonical), err)
	}
	recordLine, err := audit.EncodeExportRecord(audit.ExportRecord{
		RecordType:     audit.ExportRecordTypeEvent,
		Event:          projected,
		ChainSeq:       1,
		PrevRecordHash: audit.GenesisHash,
		RecordHash:     recordHash,
		BatchID:        batchID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(headerLine, recordLine...), publicPEM
}

// TestExportHeaderLimitIsAboveBase64BatchSize proves the scanner/header limit is
// above 4/3 x MaxAuditBatchBytes, so a legal maximum-size batch reads back, and
// that a larger line is rejected instead of silently truncated.
func TestExportHeaderLimitIsAboveBase64BatchSize(t *testing.T) {
	if audit.MaxExportLineBytes <= audit.MaxAuditBatchBytes*4/3 {
		t.Fatalf("MaxExportLineBytes = %d, want more than 4/3 x %d",
			audit.MaxExportLineBytes, audit.MaxAuditBatchBytes)
	}

	body, publicPEM := t61FileWithCanonicalBytes(t, audit.MaxAuditBatchBytes-64)
	file, err := audit.ReadExportFile(strings.NewReader(string(body)), publicPEM)
	if err != nil {
		t.Fatalf("ReadExportFile with a maximum-size batch header: %v", err)
	}
	if len(file.Records) != 1 || file.Header.BatchID == "" {
		t.Fatalf("file = %+v", file)
	}
	if got := len(strings.SplitN(string(body), "\n", 2)[0]); got <= audit.MaxAuditBatchBytes*4/3 {
		t.Fatalf("header line = %d bytes, want more than 4/3 x %d", got, audit.MaxAuditBatchBytes)
	}

	// A canonical payload that pushes the header over the limit is refused when
	// encoding, and an oversized line is refused when reading.
	oversizedCanonical, err := audit.CanonicalizeValue(map[string]any{
		"padding": strings.Repeat("a", audit.MaxExportLineBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = audit.EncodeExportHeader(audit.ExportHeader{
		RecordType:     audit.ExportRecordTypeAnchorHeader,
		Source:         audit.ExportSourceCA,
		CanonicalBytes: base64.StdEncoding.EncodeToString(oversizedCanonical),
		StartSeq:       1,
		EndSeq:         1,
		PrevRecordHash: audit.GenesisHash,
		HeadHash:       audit.GenesisHash,
		EventCount:     1,
	})
	if err == nil {
		t.Fatal("EncodeExportHeader accepted a line above the export line limit")
	}

	huge := []byte(`{"record_type":"anchor_header","padding":"` + strings.Repeat("a", audit.MaxExportLineBytes) + `"}` + "\n")
	if _, err := audit.ReadExportFile(strings.NewReader(string(huge)), ""); err == nil {
		t.Fatal("ReadExportFile accepted a line above the export line limit")
	}
}

// TestReadExportFileRejectsSecondHeaderAndBadFormat locks the file-level format
// rules the offline verifier relies on.
func TestReadExportFileRejectsSecondHeaderAndBadFormat(t *testing.T) {
	body, publicPEM := t61FileWithCanonicalBytes(t, 0)
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("fixture lines = %d, want 2", len(lines))
	}

	// A second header line is rejected.
	withTwoHeaders := strings.Join([]string{lines[0], lines[0], lines[1]}, "\n")
	if _, err := audit.ReadExportFile(strings.NewReader(withTwoHeaders), publicPEM); err == nil {
		t.Fatal("ReadExportFile accepted two headers")
	}

	// A wrong format version is rejected.
	var header audit.ExportHeader
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		t.Fatal(err)
	}
	header.FormatVersion = 2
	line, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.ReadExportFile(strings.NewReader(string(line)+"\n"+lines[1]+"\n"), publicPEM); err == nil {
		t.Fatal("ReadExportFile accepted format_version 2")
	}
}
