package worm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// t139RewriteRejectedHeader rewrites the first header line of a batch file with
// the supplied rejected_event_ids, keeping the record lines untouched.
func t139RewriteRejectedHeader(t *testing.T, dir, name, sourcePath string, rejected []string) string {
	t.Helper()
	body, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) < 2 {
		t.Fatal("expected header and at least one record")
	}
	var header audit.ExportHeader
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		t.Fatal(err)
	}
	header.RejectedEventIDs = rejected
	encoded, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	lines[0] = strings.TrimSuffix(string(encoded), "\n")
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func t139CertificateIssuedEvent(index int) map[string]any {
	event := t62Event(index, 300)
	event["EventType"] = "CERTIFICATE_ISSUED"
	event["Request_Origin"] = "SYSTEM"
	event["Certificate_Serial"] = "1844674407370955161"
	event["Certificate_Key_ID"] = "sshca:70000000-0000-4000-8000-000000000001"
	event["CA_Key_ID"] = "ca-2026-01"
	event["Certificate_Valid_After"] = "2026-12-12T11:59:30Z"
	event["Certificate_Valid_Before"] = "2026-12-12T12:05:00Z"
	event["PublicKey_Algorithm"] = "ssh-ed25519"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	return event
}

func t139ActivationEvent(index int, eventTime, recordedAt string) map[string]any {
	event := t62Event(index, 86400)
	event["EventType"] = "BREAK_GLASS_ACTIVATION"
	event["Request_Origin"] = "BREAK_GLASS"
	event["EventTime"] = eventTime
	event["RecordedAt"] = recordedAt
	event["Certificate_Purpose"] = "BREAK_GLASS_CACHE"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
	event["Cached_Certificate_Serial"] = "1844674407370955162"
	event["Activation_Result"] = "SUCCEEDED"
	event["Activation_Mode"] = "OFFLINE"
	event["Activation_Reason"] = "Primary CA outage; emergency maintenance access"
	event["Reauthenticated"] = true
	event["Explicit_Confirmed"] = true
	event["Reauth_Method"] = "WINDOWS_HELLO"
	return event
}

func t139TimingInvalidActivation(index int) map[string]any {
	// RecordedAt 12:00:30Z is after the signed sent_at 12:00:00Z.
	return t139ActivationEvent(index, "2026-12-12T11:59:30Z", "2026-12-12T12:00:30Z")
}

func t139ValidActivation(index int) map[string]any {
	return t139ActivationEvent(index, "2026-12-12T11:59:00Z", "2026-12-12T11:59:05Z")
}

func TestT139RejectedEventIDsRequireTimingInvalidSignedActivations(t *testing.T) {
	private, publicPEM := t62Key(t)
	lookup := NewDeviceKeyring(map[string][]string{t62Device1: {publicPEM}}).LookupFunc()
	certIssued := t139CertificateIssuedEvent(0)
	invalidActivation := t139TimingInvalidActivation(1)
	validActivation := t139ValidActivation(2)
	signed := t62Batch(t, private, t62Device1, "b0000000-0000-4000-8000-000000000139", []map[string]any{
		certIssued, invalidActivation, validActivation,
	})

	dir := t.TempDir()
	_, base := t62WriteBatchFile(t, dir, "base.jsonl", signed, []map[string]any{certIssued, validActivation}, 1, audit.GenesisHash)
	path := t139RewriteRejectedHeader(t, dir, "mixed.jsonl", base, []string{invalidActivation["EventID"].(string)})
	if err := t62Verify(t, path, lookup); err != nil {
		t.Fatalf("valid accepted+rejected signed membership rejected: %v", err)
	}

	notInBatch := t139RewriteRejectedHeader(t, dir, "not-in-batch.jsonl", base, []string{"e0000000-0000-4000-8000-000000009999"})
	if err := t62Verify(t, notInBatch, lookup); err == nil || !strings.Contains(err.Error(), "not part of signed batch") {
		t.Fatalf("rejected id outside signed batch verify = %v, want membership rejection", err)
	}

	duplicate := t139RewriteRejectedHeader(t, dir, "duplicate.jsonl", base, []string{
		invalidActivation["EventID"].(string), invalidActivation["EventID"].(string),
	})
	if err := t62Verify(t, duplicate, lookup); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("duplicate rejected ids verify = %v, want duplicate rejection", err)
	}

	t.Run("legal certificate issued cannot be rejected", func(t *testing.T) {
		baseMixed := t139RewriteRejectedHeader(t, dir, "base-mixed.jsonl", base, []string{invalidActivation["EventID"].(string)})
		path := t139RewriteRejectedHeader(t, dir, "reject-cert.jsonl", baseMixed, []string{
			invalidActivation["EventID"].(string), certIssued["EventID"].(string),
		})
		if err := t62Verify(t, path, lookup); err == nil || !strings.Contains(err.Error(), "BREAK_GLASS_ACTIVATION") {
			t.Fatalf("rejecting a legal CERTIFICATE_ISSUED verify = %v, want activation rejection", err)
		}
	})

	t.Run("legal activation cannot be rejected", func(t *testing.T) {
		path := t139RewriteRejectedHeader(t, dir, "reject-valid-activation.jsonl", base, []string{
			invalidActivation["EventID"].(string), validActivation["EventID"].(string),
		})
		if err := t62Verify(t, path, lookup); err == nil || !strings.Contains(err.Error(), "does not violate") {
			t.Fatalf("rejecting a legal activation verify = %v, want timing rejection", err)
		}
	})

	t.Run("rejected id overlapping exported record", func(t *testing.T) {
		_, full := t62WriteBatchFile(t, dir, "full.jsonl", signed, []map[string]any{certIssued, validActivation, invalidActivation}, 1, audit.GenesisHash)
		path := t139RewriteRejectedHeader(t, dir, "overlap.jsonl", full, []string{invalidActivation["EventID"].(string)})
		if err := t62Verify(t, path, lookup); err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Fatalf("rejected/exported overlap verify = %v, want overlap rejection", err)
		}
	})
}

func t139ClaimEvent(t *testing.T, raw map[string]any, seq int, batchID string, prev string) audit.Event {
	t.Helper()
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
	return audit.Event{
		EventID:        raw["EventID"].(string),
		SchemaVersion:  raw["SchemaVersion"].(string),
		RequestID:      raw["RequestID"].(string),
		EventType:      audit.EventType(raw["EventType"].(string)),
		EventTime:      eventTime,
		RecordedAt:     recordedAt,
		Payload:        payload,
		ChainSeq:       int64(seq),
		PrevRecordHash: prev,
		RecordHash:     fmt.Sprintf("%064x", seq),
		BatchID:        batchID,
		Source:         audit.ExportSourceDevice,
	}
}

func t139Claim(t *testing.T, signed *audit.ParsedBatch, accepted []map[string]any, receipt domain.AuditBatchReceipt) *domain.AuditExportClaim {
	t.Helper()
	signature, err := json.Marshal(signed.Signature)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Rejected = append([]domain.AuditRejection(nil), receipt.Rejected...)
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	prev := audit.GenesisHash
	events := make([]audit.Event, 0, len(accepted))
	for index, raw := range accepted {
		event := t139ClaimEvent(t, raw, index+1, signed.BatchID, prev)
		prev = event.RecordHash
		events = append(events, event)
	}
	return &domain.AuditExportClaim{
		Batch: &domain.AuditBatch{
			BatchID:        signed.BatchID,
			DeviceUUID:     signed.DeviceUUID,
			BatchHash:      signed.BatchHash,
			CanonicalBytes: signed.CanonicalBytes,
			Signature:      signature,
			Receipt:        receiptJSON,
			ReceivedAt:     time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		},
		Events: events,
	}
}

func TestT139ExportHeaderRejectsReceiptTampering(t *testing.T) {
	private, _ := t62Key(t)
	batchID := "b0000000-0000-4000-8000-000000000140"
	certIssued := t139CertificateIssuedEvent(0)
	invalidActivation := t139TimingInvalidActivation(1)
	validActivation := t139ValidActivation(2)
	signed := t62Batch(t, private, t62Device1, batchID, []map[string]any{
		certIssued, invalidActivation, validActivation,
	})
	rejection := domain.AuditRejection{
		EventID: invalidActivation["EventID"].(string),
		Code:    "VALIDATION_FAILED",
		Message: "RecordedAt must be <= sent_at",
	}

	validReceipt := domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{rejection}}
	if _, err := exportHeader(t139Claim(t, signed, []map[string]any{certIssued, validActivation}, validReceipt)); err != nil {
		t.Fatalf("valid mixed batch exportHeader: %v", err)
	}

	cases := []struct {
		name     string
		accepted []map[string]any
		receipt  domain.AuditBatchReceipt
		want     string
	}{
		{
			name:     "rejected event code must be VALIDATION_FAILED",
			accepted: []map[string]any{certIssued, validActivation},
			receipt: domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{{
				EventID: invalidActivation["EventID"].(string), Code: "INTERNAL_ERROR", Message: "x",
			}}},
			want: "VALIDATION_FAILED",
		},
		{
			name:     "receipt accepted count mismatch",
			accepted: []map[string]any{certIssued},
			receipt:  domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{rejection}},
			want:     "partial batch",
		},
		{
			name:     "tamper legal certificate issued into rejected",
			accepted: []map[string]any{invalidActivation, validActivation},
			receipt: domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{{
				EventID: certIssued["EventID"].(string), Code: "VALIDATION_FAILED", Message: "x",
			}}},
			want: "BREAK_GLASS_ACTIVATION",
		},
		{
			name:     "tamper legal activation into rejected",
			accepted: []map[string]any{certIssued, invalidActivation},
			receipt: domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{{
				EventID: validActivation["EventID"].(string), Code: "VALIDATION_FAILED", Message: "x",
			}}},
			want: "does not violate",
		},
		{
			name:     "duplicate rejected id",
			accepted: []map[string]any{certIssued, validActivation},
			receipt: domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{
				rejection, rejection,
			}},
			want: "duplicated",
		},
		{
			name:     "unknown rejected id",
			accepted: []map[string]any{certIssued, validActivation},
			receipt: domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{{
				EventID: "e0000000-0000-4000-8000-000000009999", Code: "VALIDATION_FAILED", Message: "x",
			}}},
			want: "not part of signed batch",
		},
		{
			name:     "rejected overlaps exported",
			accepted: []map[string]any{certIssued, invalidActivation, validActivation},
			receipt:  domain.AuditBatchReceipt{BatchID: batchID, Accepted: 3, Rejected: []domain.AuditRejection{rejection}},
			want:     "overlaps",
		},
		{
			name:     "partition does not cover signed batch",
			accepted: []map[string]any{certIssued, validActivation},
			receipt:  domain.AuditBatchReceipt{BatchID: batchID, Accepted: 2, Rejected: []domain.AuditRejection{}},
			want:     "missing from the export file",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := exportHeader(t139Claim(t, signed, tc.accepted, tc.receipt))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("exportHeader error = %v, want %q", err, tc.want)
			}
		})
	}
}
