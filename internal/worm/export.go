// Package worm implements the S7 append-only WORM export for the audit outbox.
//
// Export is deliberately separate from ingestion: the CA commits a PENDING
// audit row in the same transaction as the state change (and hash-chain append),
// and a worker later writes immutable JSONL files. One claim is exactly one
// export unit: a complete device batch, or a contiguous run of CA-originated
// events. The unit becomes one file whose first line is a header carrying the
// batch metadata once (canonical bytes and detached signature included) and the
// file's chain anchor; every following line is one projected event that only
// references its batch_id. That keeps a legal 500-event batch out of a
// per-record base64 join, which could otherwise grow to hundreds of megabytes.
//
// A failed write leaves the claimed rows PENDING-eligible with an attempt count
// and a next retry time; a successful write marks exactly that unit PUBLISHED.
// Files are never modified after the final link, every file has a detached
// SHA-256 sidecar, and manifest.jsonl records the cross-file order for offline
// verification.
package worm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// Config controls the export worker.
type Config struct {
	// Directory is the append-only WORM target. Empty disables the worker.
	Directory string
	// Limit bounds one anchored CA file. A device batch is never split, so a
	// batch with more events than Limit is still exported as one file.
	Limit int
	// Backoff is added to now for the next_attempt_at of a failed row.
	Backoff time.Duration
	// MaxClaims bounds how many export units one ExportPending call writes.
	// Zero means 1000.
	MaxClaims int
}

// Result reports one ExportPending call.
type Result struct {
	// Exported counts events marked PUBLISHED, Failed counts events left for
	// retry. Files counts the units written or adopted.
	Exported int
	Failed   int
	Files    int
	Path     string
	Checksum string
	Err      string
}

// Exporter claims PENDING units and writes them to immutable JSONL files.
type Exporter struct {
	repo  domain.Repository
	cfg   Config
	now   func() time.Time
	write func(dir, name string, encode func(io.Writer) error) (string, string, bool, error)
}

// NewExporter builds an exporter. A zero Limit means 1000 events per CA file.
func NewExporter(repo domain.Repository, cfg Config) *Exporter {
	if cfg.Limit <= 0 {
		cfg.Limit = 1000
	}
	if cfg.Backoff <= 0 {
		cfg.Backoff = 30 * time.Second
	}
	if cfg.MaxClaims <= 0 {
		cfg.MaxClaims = 1000
	}
	return &Exporter{
		repo:  repo,
		cfg:   cfg,
		now:   func() time.Time { return time.Now().UTC() },
		write: writeExportFile,
	}
}

// WithClock replaces the time source for deterministic tests.
func (e *Exporter) WithClock(now func() time.Time) *Exporter {
	e.now = now
	return e
}

// ExportPending repeatedly claims one export unit per transaction until nothing
// is due (or MaxClaims is reached). Each unit is written to its deterministic
// file name and only that unit's rows are marked PUBLISHED, so a failure never
// publishes a partial batch.
func (e *Exporter) ExportPending(ctx context.Context) (Result, error) {
	var result Result
	if strings.TrimSpace(e.cfg.Directory) == "" {
		return result, errors.New("WORM export directory is not configured")
	}
	if err := os.MkdirAll(e.cfg.Directory, 0o750); err != nil {
		return result, fmt.Errorf("create WORM export directory: %w", err)
	}

	for claim := 0; claim < e.cfg.MaxClaims; claim++ {
		now := e.now().UTC()
		var (
			claimed bool
			unit    Result
		)
		err := e.repo.WithTx(ctx, func(repo domain.Repository) error {
			pending, err := repo.ClaimPendingAuditExport(ctx, now, e.cfg.Limit)
			if err != nil {
				return err
			}
			if pending.IsZero() {
				return nil
			}
			claimed = true
			unit, err = e.exportUnit(ctx, repo, pending, now)
			return err
		})
		if err != nil {
			return result, err
		}
		result.Exported += unit.Exported
		result.Failed += unit.Failed
		result.Files += unit.Files
		if unit.Path != "" {
			result.Path = unit.Path
		}
		if unit.Checksum != "" {
			result.Checksum = unit.Checksum
		}
		if unit.Err != "" {
			result.Err = unit.Err
		}
		if !claimed {
			break
		}
	}
	return result, nil
}

// exportUnit writes one claimed unit to its file and marks exactly those rows
// PUBLISHED. Any failure before the publish leaves the rows retryable.
func (e *Exporter) exportUnit(ctx context.Context, repo domain.Repository, claim *domain.AuditExportClaim, now time.Time) (Result, error) {
	if claim.Problem != "" {
		// The unit cannot become one complete file. Leave it retryable with the
		// reason visible instead of writing a partial batch.
		return e.failUnit(ctx, repo, claim, now, errors.New(claim.Problem))
	}
	fileName := exportFileName(claim)
	finalPath := filepath.Join(e.cfg.Directory, fileName)

	// A retry after a crash between the file link and the commit finds the file
	// already there. Shrink the claim to the range that file covers so the retry
	// never writes a second file overlapping the first.
	if existing, err := readExportHeader(finalPath); err == nil {
		shrunk, shrinkErr := shrinkClaim(claim, existing)
		if shrinkErr != nil {
			return e.failUnit(ctx, repo, claim, now, shrinkErr)
		}
		claim = shrunk
	} else if !errors.Is(err, os.ErrNotExist) {
		return e.failUnit(ctx, repo, claim, now, err)
	}

	header, err := exportHeader(claim)
	if err != nil {
		return e.failUnit(ctx, repo, claim, now, err)
	}
	encode := func(writer io.Writer) error {
		line, err := audit.EncodeExportHeader(header)
		if err != nil {
			return err
		}
		if _, err := writer.Write(line); err != nil {
			return fmt.Errorf("write WORM header: %w", err)
		}
		for _, event := range claim.Events {
			projected, err := audit.ProjectEvent(event)
			if err != nil {
				return fmt.Errorf("project audit event %s: %w", event.EventID, err)
			}
			record, err := audit.EncodeExportRecord(audit.ExportRecord{
				RecordType:     audit.ExportRecordTypeEvent,
				Event:          projected,
				ChainSeq:       event.ChainSeq,
				PrevRecordHash: event.PrevRecordHash,
				RecordHash:     event.RecordHash,
				BatchID:        event.BatchID,
			})
			if err != nil {
				return err
			}
			if _, err := writer.Write(record); err != nil {
				return fmt.Errorf("write WORM record %s: %w", event.EventID, err)
			}
		}
		return nil
	}

	path, checksum, _, err := e.write(e.cfg.Directory, fileName, encode)
	if err != nil {
		return e.failUnit(ctx, repo, claim, now, err)
	}

	// The manifest is a whole-file rewrite. Serialize the load-modify-save with
	// every other exporter and PurgeFiles through the shared directory lock, or
	// a concurrent purge could drop this entry.
	if err := recordExportEntry(e.cfg.Directory, EntryFromHeader(fileName, checksum, header)); err != nil {
		return e.failUnit(ctx, repo, claim, now, err)
	}

	// Only this unit's rows are published: a batch is never partially visible.
	if err := repo.MarkAuditExportPublished(ctx, claim.EventIDs(), now); err != nil {
		return Result{}, err
	}
	return Result{
		Exported: len(claim.Events),
		Files:    1,
		Path:     path,
		Checksum: checksum,
	}, nil
}

func (e *Exporter) failUnit(ctx context.Context, repo domain.Repository, claim *domain.AuditExportClaim, now time.Time, cause error) (Result, error) {
	reason := cause.Error()
	if err := repo.MarkAuditExportFailed(ctx, claim.EventIDs(), now, now.Add(e.cfg.Backoff), reason); err != nil {
		return Result{}, err
	}
	return Result{Failed: len(claim.Events), Err: reason}, nil
}

// exportFileName is deterministic so a retry addresses the same immutable file.
// A batch is keyed by its id; a CA run by its first chain_seq.
func exportFileName(claim *domain.AuditExportClaim) string {
	if claim.Batch != nil {
		return fmt.Sprintf("audit-v1-batch-%s.jsonl", claim.Batch.BatchID)
	}
	return fmt.Sprintf("audit-v1-ca-%012d.jsonl", claim.Events[0].ChainSeq)
}

// exportHeader builds the single header of a unit. The header carries no export
// wall clock: a retried export of the same rows must be byte-identical, which is
// what lets the exporter adopt an already written file by checksum.
func exportHeader(claim *domain.AuditExportClaim) (audit.ExportHeader, error) {
	if claim.IsZero() {
		return audit.ExportHeader{}, errors.New("audit export claim is empty")
	}
	events := claim.Events
	header := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		StartSeq:       events[0].ChainSeq,
		EndSeq:         events[len(events)-1].ChainSeq,
		PrevRecordHash: events[0].PrevRecordHash,
		HeadHash:       events[len(events)-1].RecordHash,
		EventCount:     len(events),
	}
	for i := 1; i < len(events); i++ {
		if events[i].ChainSeq != events[i-1].ChainSeq+1 {
			return audit.ExportHeader{}, fmt.Errorf("audit export unit is not contiguous: chain_seq %d follows %d",
				events[i].ChainSeq, events[i-1].ChainSeq)
		}
		if events[i].PrevRecordHash != events[i-1].RecordHash {
			return audit.ExportHeader{}, fmt.Errorf("audit chain break at chain_seq %d: prev_record_hash %s, want %s",
				events[i].ChainSeq, events[i].PrevRecordHash, events[i-1].RecordHash)
		}
	}
	if claim.Batch == nil {
		for _, event := range events {
			if event.BatchID != "" {
				return audit.ExportHeader{}, fmt.Errorf(
					"CA export unit contains batch event %s; a batch must keep its own file", event.EventID)
			}
		}
		header.RecordType = audit.ExportRecordTypeAnchorHeader
		header.Source = audit.ExportSourceCA
		return header, nil
	}

	if claim.Batch.BatchID == "" {
		return audit.ExportHeader{}, errors.New("audit export claim has a batch without a batch_id")
	}
	for _, event := range events {
		if !audit.SameUUIDValue(event.BatchID, claim.Batch.BatchID) {
			return audit.ExportHeader{}, fmt.Errorf("audit batch %s contains event %s of batch %q",
				claim.Batch.BatchID, event.EventID, event.BatchID)
		}
	}
	var signature audit.BatchSignature
	if len(claim.Batch.Signature) == 0 {
		return audit.ExportHeader{}, fmt.Errorf("audit batch %s has no stored signature", claim.Batch.BatchID)
	}
	if err := json.Unmarshal(claim.Batch.Signature, &signature); err != nil {
		return audit.ExportHeader{}, fmt.Errorf("decode batch signature %s: %w", claim.Batch.BatchID, err)
	}
	// Never write an immutable file whose header could not verify: a mismatch
	// here means the stored batch provenance is corrupt, so the unit stays
	// retryable instead of becoming poison in the WORM store.
	canonicalHash := audit.SHA256Hex(claim.Batch.CanonicalBytes)
	if claim.Batch.BatchHash != canonicalHash {
		return audit.ExportHeader{}, fmt.Errorf(
			"audit batch %s batch_hash %s does not match its canonical bytes (%s)",
			claim.Batch.BatchID, claim.Batch.BatchHash, canonicalHash)
	}
	if signature.BatchHash != canonicalHash {
		return audit.ExportHeader{}, fmt.Errorf(
			"audit batch %s signature.batch_hash %s does not match its canonical bytes (%s)",
			claim.Batch.BatchID, signature.BatchHash, canonicalHash)
	}
	if !audit.SameUUIDValue(signature.KeyID, claim.Batch.DeviceUUID) {
		return audit.ExportHeader{}, fmt.Errorf(
			"audit batch %s signature.key_id %s does not match device_uuid %s",
			claim.Batch.BatchID, signature.KeyID, claim.Batch.DeviceUUID)
	}
	// The signed canonical payload is the only authority on how many events the
	// batch contains. A claim holding a subset (for example because one row was
	// already PUBLISHED) must never become an immutable file: the T61 verifier
	// would reject it forever, and the missing rows would look exported.
	membership, err := audit.ParseBatchMembership(claim.Batch.CanonicalBytes)
	if err != nil {
		return audit.ExportHeader{}, fmt.Errorf(
			"audit batch %s signed canonical payload is not a valid batch: %w",
			claim.Batch.BatchID, err)
	}
	if !audit.SameUUIDValue(membership.BatchID, claim.Batch.BatchID) ||
		!audit.SameUUIDValue(membership.DeviceUUID, claim.Batch.DeviceUUID) {
		return audit.ExportHeader{}, fmt.Errorf(
			"audit batch %s signed canonical payload names batch %q device %q",
			claim.Batch.BatchID, membership.BatchID, membership.DeviceUUID)
	}
	var rejectedIDs []string
	if len(claim.Batch.Receipt) > 0 {
		var receipt domain.AuditBatchReceipt
		if err := json.Unmarshal(claim.Batch.Receipt, &receipt); err != nil {
			return audit.ExportHeader{}, fmt.Errorf(
				"audit batch %s stored receipt is invalid: %w", claim.Batch.BatchID, err)
		}
		if receipt.Accepted != len(events) {
			return audit.ExportHeader{}, fmt.Errorf(
				"audit batch %s stored receipt accepted %d events, claim has %d; refusing to write a partial batch",
				claim.Batch.BatchID, receipt.Accepted, len(events))
		}
		for _, rejection := range receipt.Rejected {
			if rejection.Code != "VALIDATION_FAILED" {
				return audit.ExportHeader{}, fmt.Errorf(
					"audit batch %s receipt rejects event %s with code %q, want VALIDATION_FAILED",
					claim.Batch.BatchID, rejection.EventID, rejection.Code)
			}
			rejectedIDs = append(rejectedIDs, rejection.EventID)
		}
	}
	if header.EventCount != len(events) {
		return audit.ExportHeader{}, fmt.Errorf(
			"audit batch %s event_count is %d, claim has %d events; refusing to write a partial batch",
			claim.Batch.BatchID, header.EventCount, len(events))
	}
	exportedIDs := make([]string, 0, len(events))
	exportedIdentities := make([][]byte, 0, len(events))
	for _, event := range events {
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			return audit.ExportHeader{}, fmt.Errorf("project audit event %s: %w", event.EventID, err)
		}
		identity, eventID, err := audit.ExportEventIdentity(projected)
		if err != nil {
			return audit.ExportHeader{}, fmt.Errorf("normalize audit event %s: %w", event.EventID, err)
		}
		if eventID == "" {
			eventID = event.EventID
		}
		exportedIDs = append(exportedIDs, eventID)
		exportedIdentities = append(exportedIdentities, identity)
	}
	if err := membership.ValidateExportMembership(rejectedIDs, exportedIDs, exportedIdentities); err != nil {
		return audit.ExportHeader{}, fmt.Errorf(
			"audit batch %s rejected/accepted membership is invalid: %w", claim.Batch.BatchID, err)
	}
	header.RecordType = audit.ExportRecordTypeBatchHeader
	header.Source = audit.ExportSourceDevice
	header.RejectedEventIDs = rejectedIDs
	// The header names the batch identity exactly as the device signed it. The
	// database reads uuid columns back lowercase, so taking the stored text here
	// would make an uppercase signed batch look like a different UUID to a
	// verifier that compares the header with the canonical payload.
	header.BatchID = membership.BatchID
	header.DeviceUUID = membership.DeviceUUID
	header.BatchHash = claim.Batch.BatchHash
	header.CanonicalBytes = base64.StdEncoding.EncodeToString(claim.Batch.CanonicalBytes)
	header.Signature = &signature
	header.ReceivedAt = claim.Batch.ReceivedAt.UTC().Format(time.RFC3339Nano)
	return header, nil
}

// shrinkClaim narrows a claim to the chain range an already existing immutable
// file covers. The existing header must describe a contiguous subset of the
// claimed events with the same anchors, otherwise the file and the database
// disagree and the unit is failed instead of overwritten.
func shrinkClaim(claim *domain.AuditExportClaim, existing audit.ExportHeader) (*domain.AuditExportClaim, error) {
	events := claim.Events
	start := events[0].ChainSeq
	end := events[len(events)-1].ChainSeq
	if existing.BatchID != "" && (claim.Batch == nil || !audit.SameUUIDValue(existing.BatchID, claim.Batch.BatchID)) {
		return nil, fmt.Errorf("export file for batch %s collides with a different claim (batch %q)",
			existing.BatchID, batchIDOf(claim))
	}
	if existing.StartSeq < start || existing.EndSeq > end {
		return nil, fmt.Errorf(
			"export file covers chain_seq %d..%d but the current claim covers %d..%d; refusing to rewrite an immutable file",
			existing.StartSeq, existing.EndSeq, start, end)
	}
	if existing.EventCount != int(existing.EndSeq-existing.StartSeq+1) || existing.EventCount == 0 {
		return nil, fmt.Errorf("export file header has an inconsistent event_count (%d for chain_seq %d..%d)",
			existing.EventCount, existing.StartSeq, existing.EndSeq)
	}
	from := int(existing.StartSeq - start)
	to := from + existing.EventCount
	if to > len(events) {
		return nil, fmt.Errorf("export file covers chain_seq %d..%d beyond the claimed events",
			existing.StartSeq, existing.EndSeq)
	}
	subset := events[from:to]
	if subset[0].PrevRecordHash != existing.PrevRecordHash {
		return nil, fmt.Errorf("export file anchor %s does not match chain_seq %d prev_record_hash %s",
			existing.PrevRecordHash, subset[0].ChainSeq, subset[0].PrevRecordHash)
	}
	if subset[len(subset)-1].RecordHash != existing.HeadHash {
		return nil, fmt.Errorf("export file head %s does not match chain_seq %d record_hash %s",
			existing.HeadHash, subset[len(subset)-1].ChainSeq, subset[len(subset)-1].RecordHash)
	}
	return &domain.AuditExportClaim{Batch: claim.Batch, Events: subset}, nil
}

func batchIDOf(claim *domain.AuditExportClaim) string {
	if claim.Batch == nil {
		return ""
	}
	return claim.Batch.BatchID
}

// PurgeHot removes exported hot rows whose retention window ended. WORM files
// are the long-lived copy, so deleting from audit_events does not destroy the
// audit record; each deleted row leaves an audit_event_tombstone for dedup. Chain
// verification then uses the exported files from the persisted purge anchor.
func (e *Exporter) PurgeHot(ctx context.Context, hotRetention time.Duration, limit int) (int, error) {
	if hotRetention <= 0 {
		return 0, nil
	}
	cutoff := e.now().UTC().Add(-hotRetention)
	return e.repo.PurgePublishedAuditEvents(ctx, cutoff, limit)
}
