// Package worm implements the S7 append-only WORM export for the audit outbox.
//
// Export is deliberately separate from ingestion: the CA commits a PENDING
// audit row in the same transaction as the state change (and hash-chain append),
// and a worker later writes immutable JSONL envelopes. A failed write leaves
// the PENDING rows in place with an attempt count and a next retry time; a
// successful write marks them PUBLISHED. Files are never modified after the
// final rename, and every file has a detached SHA-256 sidecar for offline
// verification with cmd/ca-audit-verify.
package worm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// Config controls the export worker.
type Config struct {
	// Directory is the append-only WORM target. Empty disables the worker.
	Directory string
	// Limit bounds one claim transaction.
	Limit int
	// Backoff is added to now for the next_attempt_at of a failed row.
	Backoff time.Duration
}

// Result reports one export claim.
type Result struct {
	Exported int
	Failed   int
	Path     string
	Checksum string
	Err      string
}

// Exporter claims PENDING rows and writes them to an immutable JSONL file.
type Exporter struct {
	repo  domain.Repository
	cfg   Config
	now   func() time.Time
	write func(dir string, data []byte, now time.Time) (string, string, error)
}

// NewExporter builds an exporter. A zero Limit means 1000 rows.
func NewExporter(repo domain.Repository, cfg Config) *Exporter {
	if cfg.Limit <= 0 {
		cfg.Limit = 1000
	}
	if cfg.Backoff <= 0 {
		cfg.Backoff = 30 * time.Second
	}
	return &Exporter{
		repo:  repo,
		cfg:   cfg,
		now:   func() time.Time { return time.Now().UTC() },
		write: writeAtomic,
	}
}

// WithClock replaces the time source for deterministic tests.
func (e *Exporter) WithClock(now func() time.Time) *Exporter {
	e.now = now
	return e
}

// ExportPending claims due PENDING rows with FOR UPDATE SKIP LOCKED, writes one
// JSONL envelope per row, fsyncs and atomically renames the file, then marks the
// rows PUBLISHED. A file-system failure marks the same rows FAILED with an
// incremented attempt count and a retry time; the rows stay PENDING-eligible
// once next_attempt_at passes.
func (e *Exporter) ExportPending(ctx context.Context) (Result, error) {
	var result Result
	if strings.TrimSpace(e.cfg.Directory) == "" {
		return result, errors.New("WORM export directory is not configured")
	}
	var setupErr error
	if err := os.MkdirAll(e.cfg.Directory, 0o750); err != nil {
		setupErr = fmt.Errorf("create WORM export directory: %w", err)
	}

	err := e.repo.WithTx(ctx, func(repo domain.Repository) error {
		now := e.now().UTC()
		records, err := repo.ListPendingAuditExports(ctx, now, e.cfg.Limit)
		if err != nil {
			return err
		}
		if len(records) == 0 {
			return nil
		}
		ids := make([]string, 0, len(records))
		for _, record := range records {
			ids = append(ids, record.Event.EventID)
		}

		if setupErr != nil {
			if markErr := repo.MarkAuditExportFailed(ctx, ids, now, now.Add(e.cfg.Backoff), setupErr.Error()); markErr != nil {
				return markErr
			}
			result.Failed = len(records)
			result.Err = setupErr.Error()
			return nil
		}

		lines, err := encodeRecords(records)
		if err != nil {
			reason := err.Error()
			if markErr := repo.MarkAuditExportFailed(ctx, ids, now, now.Add(e.cfg.Backoff), reason); markErr != nil {
				return markErr
			}
			result.Failed = len(records)
			result.Err = reason
			return nil
		}
		path, checksum, err := e.write(e.cfg.Directory, lines, now)
		if err != nil {
			reason := err.Error()
			if markErr := repo.MarkAuditExportFailed(ctx, ids, now, now.Add(e.cfg.Backoff), reason); markErr != nil {
				return markErr
			}
			result.Failed = len(records)
			result.Err = reason
			return nil
		}
		if err := repo.MarkAuditExportPublished(ctx, ids, now); err != nil {
			return err
		}
		result.Exported = len(records)
		result.Path = path
		result.Checksum = checksum
		return nil
	})
	return result, err
}

func encodeRecords(records []domain.AuditExportRecord) ([]byte, error) {
	var builder strings.Builder
	for _, record := range records {
		projected, err := audit.ProjectEvent(record.Event)
		if err != nil {
			return nil, fmt.Errorf("project event %s: %w", record.Event.EventID, err)
		}
		envelope := audit.Envelope{
			Event:          projected,
			ChainSeq:       record.Event.ChainSeq,
			PrevRecordHash: record.Event.PrevRecordHash,
			RecordHash:     record.Event.RecordHash,
		}
		if record.Batch != nil {
			var signature audit.BatchSignature
			if err := json.Unmarshal(record.Batch.Signature, &signature); err != nil {
				return nil, fmt.Errorf("decode batch signature %s: %w", record.Batch.BatchID, err)
			}
			envelope.Batch = &audit.BatchEnvelope{
				BatchID:        record.Batch.BatchID,
				DeviceUUID:     record.Batch.DeviceUUID,
				CanonicalBytes: base64.StdEncoding.EncodeToString(record.Batch.CanonicalBytes),
				Signature:      signature,
			}
		}
		line, err := json.Marshal(envelope)
		if err != nil {
			return nil, fmt.Errorf("encode envelope %s: %w", record.Event.EventID, err)
		}
		builder.Write(line)
		builder.WriteByte('\n')
	}
	return []byte(builder.String()), nil
}

// writeAtomic writes data to a temp file in dir, fsyncs it, renames it to an
// immutable final name and writes a detached SHA-256 sidecar. The directory is
// fsynced after each rename so a crash cannot lose the directory entry.
func writeAtomic(dir string, data []byte, now time.Time) (string, string, error) {
	tmp, err := os.CreateTemp(dir, ".audit-*.tmp")
	if err != nil {
		return "", "", fmt.Errorf("create temporary WORM file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return "", "", fmt.Errorf("write WORM file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", "", fmt.Errorf("fsync WORM file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", "", fmt.Errorf("close WORM file: %w", err)
	}

	digest := sha256.Sum256(data)
	checksum := hex.EncodeToString(digest[:])
	finalName := fmt.Sprintf("audit-%s-%s.jsonl", now.UTC().Format("20060102T150405.000000000Z"), randomSuffix())
	finalPath := filepath.Join(dir, finalName)
	if err := os.Rename(tmpName, finalPath); err != nil {
		_ = os.Remove(tmpName)
		return "", "", fmt.Errorf("rename WORM file: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return "", "", fmt.Errorf("fsync WORM directory: %w", err)
	}
	if err := writeChecksum(dir, finalName, checksum); err != nil {
		return "", "", err
	}
	return finalPath, checksum, nil
}

func writeChecksum(dir, fileName, checksum string) error {
	tmp, err := os.CreateTemp(dir, ".audit-*.sha256.tmp")
	if err != nil {
		return fmt.Errorf("create checksum temp file: %w", err)
	}
	tmpName := tmp.Name()
	body := fmt.Sprintf("%s  %s\n", checksum, fileName)
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write checksum: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("fsync checksum: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close checksum: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, fileName+".sha256")); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename checksum: %w", err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

func randomSuffix() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

// VerifyFile checks one JSONL file against its .sha256 sidecar, then verifies
// every envelope chain from genesis and (when publicKeyPEM is supplied) every
// batch signature. It returns a parsed result for callers that verify a whole
// directory in order.
func VerifyFile(path, publicKeyPEM string) ([]audit.Envelope, error) {
	return VerifyFileFrom(path, publicKeyPEM, audit.GenesisAnchor())
}

// VerifyFileFrom is VerifyFile with an explicit purge anchor, for files whose
// earlier records were removed by WORM retention.
func VerifyFileFrom(path, publicKeyPEM string, anchor audit.ChainAnchor) ([]audit.Envelope, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sidecar, err := os.ReadFile(path + ".sha256")
	if err != nil {
		return nil, fmt.Errorf("read checksum for %s: %w", path, err)
	}
	fields := strings.Fields(string(sidecar))
	if len(fields) < 1 {
		return nil, fmt.Errorf("checksum for %s is empty", path)
	}
	digest := sha256.Sum256(body)
	if !strings.EqualFold(fields[0], hex.EncodeToString(digest[:])) {
		return nil, fmt.Errorf("checksum mismatch for %s", path)
	}
	envelopes, err := audit.DecodeEnvelopeJSONL(strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	if issue := audit.VerifyEnvelopes(envelopes, anchor, publicKeyPEM); issue != nil {
		return nil, issue
	}
	return envelopes, nil
}

// VerifyDirectory checks every JSONL file and its sidecar, then verifies the
// combined chain in chain_seq order. All files must be present from genesis;
// callers that intentionally purged old WORM files should use
// VerifyDirectoryFrom with the persisted purge anchor.
func VerifyDirectory(dir, publicKeyPEM string) ([]audit.Envelope, error) {
	return VerifyDirectoryFrom(dir, publicKeyPEM, audit.GenesisAnchor())
}

// VerifyDirectoryFrom is VerifyDirectory with an explicit purge anchor.
func VerifyDirectoryFrom(dir, publicKeyPEM string, anchor audit.ChainAnchor) ([]audit.Envelope, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var all []audit.Envelope
	for _, path := range paths {
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sidecar, err := os.ReadFile(path + ".sha256")
		if err != nil {
			return nil, fmt.Errorf("read checksum for %s: %w", path, err)
		}
		fields := strings.Fields(string(sidecar))
		if len(fields) < 1 {
			return nil, fmt.Errorf("checksum for %s is empty", path)
		}
		digest := sha256.Sum256(body)
		if !strings.EqualFold(fields[0], hex.EncodeToString(digest[:])) {
			return nil, fmt.Errorf("checksum mismatch for %s", path)
		}
		envelopes, err := audit.DecodeEnvelopeJSONL(strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		all = append(all, envelopes...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].ChainSeq < all[j].ChainSeq })
	if issue := audit.VerifyEnvelopes(all, anchor, publicKeyPEM); issue != nil {
		return nil, issue
	}
	return all, nil
}

// PurgeFiles removes WORM JSONL files older than retention. Deletion is only
// allowed after the WORM retention window; the caller must pass the configured
// seven-year cutoff. Returns the number of JSONL files removed.
func PurgeFiles(dir string, before time.Time) (int, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return removed, err
		}
		if !info.ModTime().Before(before) {
			continue
		}
		if err := os.Remove(path); err != nil {
			return removed, err
		}
		_ = os.Remove(path + ".sha256")
		removed++
	}
	if removed > 0 {
		if err := syncDir(dir); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// PurgeHot removes exported hot rows whose retention window ended. WORM files
// are the long-lived copy, so deleting from audit_events does not destroy the
// audit record; it does mean chain verification must use the exported files.
func (e *Exporter) PurgeHot(ctx context.Context, hotRetention time.Duration, limit int) (int, error) {
	if hotRetention <= 0 {
		return 0, nil
	}
	cutoff := e.now().UTC().Add(-hotRetention)
	return e.repo.PurgePublishedAuditEvents(ctx, cutoff, limit)
}
