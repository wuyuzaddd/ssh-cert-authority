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

// AuditExportClaim is exactly one export unit claimed in one transaction: a
// complete device batch, or a contiguous run of CA-originated events. Events are
// in chain order and contiguous, so the file it produces is a verifiable chain
// segment. Batch is nil for the CA case, which is written to a separate anchored
// file.
//
// Problem is set when the unit cannot be exported as one file (a batch whose due
// rows are not contiguous, for example because an older exporter split it). The
// exporter then marks the rows FAILED with this reason and moves on instead of
// writing a file that claims a false contiguous range.
type AuditExportClaim struct {
	Batch   *AuditBatch
	Events  []audit.Event
	Problem string
}

// EventIDs returns the claimed event ids in chain order.
func (c *AuditExportClaim) EventIDs() []string {
	if c == nil {
		return nil
	}
	ids := make([]string, 0, len(c.Events))
	for _, event := range c.Events {
		ids = append(ids, event.EventID)
	}
	return ids
}

// IsZero reports whether the claim holds no events.
func (c *AuditExportClaim) IsZero() bool {
	return c == nil || len(c.Events) == 0
}

// AuditEventTombstone is the dedup record written before a PUBLISHED hot audit
// row is purged. ContentHash is audit.PayloadContentHash of the stored payload;
// DeviceUUID is set for device-uploaded events and empty for CA events.
type AuditEventTombstone struct {
	EventID     string
	BatchID     string
	ContentHash string
	DeviceUUID  string
	PurgedAt    time.Time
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
