package domain

import (
	"encoding/json"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// AuditBatch is the provenance and idempotency record for one device-uploaded
// batch. CanonicalBytes is the exact RFC 8785 payload the device signed.
// Signature and Receipt are stored as JSON wire objects so a replay can return
// the original acceptance result without re-deriving it.
type AuditBatch struct {
	BatchID        string
	DeviceUUID     string
	BatchHash      string
	CanonicalBytes []byte
	Signature      json.RawMessage
	Receipt        json.RawMessage
	ReceivedAt     time.Time
}

// AuditExportRecord couples one outbox event with its batch provenance. Batch
// is nil for CA-originated events.
type AuditExportRecord struct {
	Event audit.Event
	Batch *AuditBatch
}

// AuditEventKey identifies a stored event for duplicate detection.
type AuditEventKey struct {
	EventID  string
	BatchID  string
	DeviceID string
}

// AuditRejection is one per-event rejection in an AuditBatchReceipt.
type AuditRejection struct {
	EventID string `json:"event_id"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// AuditBatchReceipt is the server-side receipt returned for a batch. Counts
// only describe this request; a replayed batch returns the stored receipt.
type AuditBatchReceipt struct {
	BatchID    string           `json:"batch_id"`
	Accepted   int              `json:"accepted"`
	Duplicates int              `json:"duplicates"`
	Rejected   []AuditRejection `json:"rejected"`
}

// AuditIngestResult reports a successful ingest or a replayed batch.
type AuditIngestResult struct {
	Receipt  AuditBatchReceipt
	Replayed bool
}
