package audit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func t61ValidEvent(index int) map[string]any {
	at := time.Date(2026, 12, 12, 12, 0, index%60, 0, time.UTC).Format(time.RFC3339Nano)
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
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
}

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

// t61FileWithCanonicalBytes builds a batch export file whose signed canonical
// events are schema-valid. padding inflates the 500-event batch with valid
// AuditEvent fields (never an out-of-contract canonical root key) so the size
// test can still exercise the maximum header path.
func t61FileWithCanonicalBytes(t *testing.T, padding int) ([]byte, string) {
	t.Helper()
	private, publicPEM := t61SigningKey(t)
	batchID := "b0000000-0000-4000-8000-000000000001"
	deviceUUID := "d0000000-0000-4000-8000-000000000001"
	sentAt := "2026-12-12T12:00:00Z"
	eventCount := 1
	if padding > 0 {
		eventCount = audit.MaxAuditBatchEvents
	}

	buildEvents := func(sigLen int) []any {
		events := make([]any, 0, eventCount)
		for i := 0; i < eventCount; i++ {
			event := t61ValidEvent(i)
			if padding > 0 {
				reasons := make([]any, 0, 32)
				for n := 0; n < 32; n++ {
					reasons = append(reasons, strings.Repeat("p", 256))
				}
				event["Policy_Reasons"] = reasons
				event["Decision_Reason"] = strings.Repeat("d", 1024)
				event["Attestation"] = map[string]any{
					"signer":         "CLI",
					"signature":      strings.Repeat("A", sigLen),
					"signed_at":      event["EventTime"],
					"nonce":          "AAAAAAAAAAA=",
					"payload_sha256": strings.Repeat("a", 64),
				}
			}
			events = append(events, event)
		}
		return events
	}
	canonicalFor := func(sigLen int) []byte {
		raw, err := audit.CanonicalizeValue(map[string]any{
			"batch_id":    batchID,
			"device_uuid": deviceUUID,
			"sent_at":     sentAt,
			"events":      buildEvents(sigLen),
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	sigLen := 16
	canonical := canonicalFor(sigLen)
	if padding > 0 {
		target := padding + 4096
		neededPerEvent := (target - len(canonical) + eventCount - 1) / eventCount
		sigLen = ((16 + neededPerEvent + 3) / 4) * 4
		if sigLen < 16 {
			sigLen = 16
		}
		if sigLen > 16384 {
			t.Fatalf("test configuration needs signature length %d, above schema max 16384", sigLen)
		}
		canonical = canonicalFor(sigLen)
		if len(canonical) < padding {
			t.Fatalf("valid canonical batch is %d bytes, want at least %d", len(canonical), padding)
		}
	}

	var signedEvents struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(canonical, &signedEvents); err != nil {
		t.Fatal(err)
	}
	var records []audit.ExportRecord
	prev := audit.GenesisHash
	for index, eventMap := range signedEvents.Events {
		eventTimeText, _ := eventMap["EventTime"].(string)
		recordedAtText, _ := eventMap["RecordedAt"].(string)
		eventTime, err := time.Parse(time.RFC3339Nano, eventTimeText)
		if err != nil {
			t.Fatal(err)
		}
		recordedAt, err := time.Parse(time.RFC3339Nano, recordedAtText)
		if err != nil {
			t.Fatal(err)
		}
		eventID, _ := eventMap["EventID"].(string)
		requestID, _ := eventMap["RequestID"].(string)
		eventType, _ := eventMap["EventType"].(string)
		rawEvent, err := audit.CanonicalizeValue(eventMap)
		if err != nil {
			t.Fatal(err)
		}
		event := audit.Event{
			EventID:        eventID,
			SchemaVersion:  audit.SchemaVersion,
			RequestID:      requestID,
			EventType:      audit.EventType(eventType),
			EventTime:      eventTime,
			RecordedAt:     recordedAt,
			Payload:        rawEvent,
			ChainSeq:       int64(index + 1),
			PrevRecordHash: prev,
			BatchID:        batchID,
			Source:         "DEVICE",
		}
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		recordHash, err := audit.RecordHash(projected, prev)
		if err != nil {
			t.Fatal(err)
		}
		event.RecordHash = recordHash
		projected, err = audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, audit.ExportRecord{
			RecordType:     audit.ExportRecordTypeEvent,
			Event:          projected,
			ChainSeq:       event.ChainSeq,
			PrevRecordHash: prev,
			RecordHash:     recordHash,
			BatchID:        batchID,
		})
		prev = recordHash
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
			SignedAt:  sentAt,
			BatchHash: audit.SHA256Hex(canonical),
		},
		ReceivedAt:     sentAt,
		StartSeq:       1,
		EndSeq:         int64(len(records)),
		PrevRecordHash: audit.GenesisHash,
		HeadHash:       prev,
		EventCount:     len(records),
	}
	headerLine, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatalf("EncodeExportHeader with %d canonical bytes: %v", len(canonical), err)
	}
	var builder strings.Builder
	builder.Write(headerLine)
	for _, record := range records {
		recordLine, err := audit.EncodeExportRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		builder.Write(recordLine)
	}
	return []byte(builder.String()), publicPEM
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
	if len(file.Records) != audit.MaxAuditBatchEvents || file.Header.BatchID == "" {
		t.Fatalf("large batch records = %d, want %d (batch %q)",
			len(file.Records), audit.MaxAuditBatchEvents, file.Header.BatchID)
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
