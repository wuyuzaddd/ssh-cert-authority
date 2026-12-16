package loadtest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

type uuidKey [16]byte

func parseUUIDKey(s string) (uuidKey, error) {
	var key uuidKey
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return key, fmt.Errorf("invalid UUID %q", s)
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return key, fmt.Errorf("decode UUID %q: %w", s, err)
	}
	copy(key[:], raw)
	return key, nil
}

type auditLedger struct {
	mu        sync.Mutex
	eventKeys []uuidKey
	batchIDs  map[string]struct{}
}

func newAuditLedger() *auditLedger {
	return &auditLedger{batchIDs: make(map[string]struct{})}
}

func (l *auditLedger) Add(payload *AuditBatchPayload) error {
	if payload == nil {
		return fmt.Errorf("nil audit payload")
	}
	keys := make([]uuidKey, len(payload.EventIDs))
	for i, id := range payload.EventIDs {
		key, err := parseUUIDKey(id)
		if err != nil {
			return err
		}
		keys[i] = key
	}
	l.mu.Lock()
	l.eventKeys = append(l.eventKeys, keys...)
	l.batchIDs[payload.BatchID] = struct{}{}
	l.mu.Unlock()
	return nil
}

func (l *auditLedger) Snapshot() ([]uuidKey, map[string]struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	keys := append([]uuidKey(nil), l.eventKeys...)
	batches := make(map[string]struct{}, len(l.batchIDs))
	for id := range l.batchIDs {
		batches[id] = struct{}{}
	}
	return keys, batches
}

// ExportAllPending drains all pending audit outbox units to dir through the
// real WORM exporter (one file per complete device batch or contiguous CA run).
func ExportAllPending(ctx context.Context, store *postgres.Store, dir string) (int, int, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, 0, fmt.Errorf("create WORM export directory: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0, err
	}
	if len(entries) > 0 {
		return 0, 0, fmt.Errorf("WORM export directory %s is not empty", dir)
	}
	exporter := worm.NewExporter(store, worm.Config{
		Directory: dir,
		Limit:     1000,
		Backoff:   30 * time.Second,
		MaxClaims: 10_000_000,
	})
	exportedEvents := 0
	exportedFiles := 0
	for {
		result, err := exporter.ExportPending(ctx)
		if err != nil {
			return exportedEvents, exportedFiles, fmt.Errorf("export pending audit: %w", err)
		}
		exportedEvents += result.Exported
		exportedFiles += result.Files
		if result.Err != "" {
			return exportedEvents, exportedFiles, fmt.Errorf("export failed for unit: %s", result.Err)
		}
		if result.Exported == 0 && result.Failed == 0 && result.Files == 0 {
			break
		}
	}
	return exportedEvents, exportedFiles, nil
}

// VerifyRoundAudit streams the exported WORM directory through the shared
// worm.VerifyDirectoryFromWithKeys verifier (sidecars/manifest/chain/batch
// signatures and record hashes), then compares exported device-batch members
// with the exact sent event/batch set and the database chain head.
func VerifyRoundAudit(ctx context.Context, pool *pgxpool.Pool, dir string, ledger *auditLedger,
	lookup audit.DeviceKeyLookup, base *AuditIntegrity) *AuditIntegrity {
	out := &AuditIntegrity{}
	if base != nil {
		copyBase := *base
		copyBase.Errors = append([]string(nil), base.Errors...)
		out = &copyBase
	}
	addErr := func(format string, args ...any) {
		out.Errors = append(out.Errors, fmt.Sprintf(format, args...))
	}
	sentKeys, sentBatches := ledger.Snapshot()
	sentKeysSorted := append([]uuidKey(nil), sentKeys...)
	sortUUIDKeys(sentKeysSorted)
	sentUnique, sentDups := uniqueUUIDKeys(sentKeysSorted)
	out.SentUnique = int64(sentUnique)
	if sentDups > 0 {
		addErr("sent event stream contains %d duplicate IDs", sentDups)
	}
	if base != nil && int64(len(sentKeys)) != base.SentEvents {
		addErr("ledger directed event count %d != receipt sent total %d", len(sentKeys), base.SentEvents)
	}

	files, err := worm.VerifyDirectoryFromWithKeys(dir, lookup, audit.GenesisAnchor())
	if err != nil {
		addErr("verify WORM export directory: %v", err)
		out.ExportVerified = false
		return out
	}
	if len(sentKeys) > 0 && len(files) == 0 {
		addErr("sent %d audit events but export directory has no files", len(sentKeys))
	}

	var (
		exportedDeviceKeys []uuidKey
		exportedBatches    = make(map[string]struct{})
		prevSeq            int64
		prevHash           = audit.GenesisHash
		totalFiles         int
		deviceEvents       int
		deviceBatches      int
	)
	for _, file := range files {
		header := file.Header
		prevSeq = header.EndSeq
		prevHash = header.HeadHash
		totalFiles++
		if header.Source == audit.ExportSourceDevice {
			deviceBatches++
			if _, ok := sentBatches[header.BatchID]; !ok {
				addErr("export contains unsent batch %s", header.BatchID)
			}
			if _, duplicate := exportedBatches[header.BatchID]; duplicate {
				addErr("export contains duplicate batch %s", header.BatchID)
			}
			exportedBatches[header.BatchID] = struct{}{}
			for _, record := range file.Records {
				var event struct {
					EventID string `json:"EventID"`
				}
				if err := json.Unmarshal(record.Event, &event); err != nil {
					addErr("decode exported event in %s: %v", filepath.Base(file.Path), err)
					continue
				}
				key, err := parseUUIDKey(event.EventID)
				if err != nil {
					addErr("exported event ID invalid in %s: %v", filepath.Base(file.Path), err)
					continue
				}
				exportedDeviceKeys = append(exportedDeviceKeys, key)
				deviceEvents++
			}
		}
	}
	for batchID := range sentBatches {
		if _, ok := exportedBatches[batchID]; !ok {
			addErr("sent batch %s missing from export", batchID)
		}
	}
	if len(exportedBatches) != len(sentBatches) {
		addErr("exported device batches = %d, sent = %d", len(exportedBatches), len(sentBatches))
	}

	// Compare exported vs sent device event multiset.
	sortUUIDKeys(exportedDeviceKeys)
	_, exportedDups := uniqueUUIDKeys(exportedDeviceKeys)
	missing, extra := compareUUIDKeySets(sentKeysSorted, exportedDeviceKeys)
	out.ExportFiles = totalFiles
	out.ExportDeviceBatches = deviceBatches
	out.ExportDeviceEvents = int64(deviceEvents)
	out.Missing = int64(missing)
	out.Extra = int64(extra)
	out.Duplicates = int64(sentDups + exportedDups)
	if missing > 0 {
		addErr("export is missing %d accepted device events", missing)
	}
	if extra > 0 {
		addErr("export contains %d device events that were not sent", extra)
	}
	if exportedDups > 0 {
		addErr("export contains %d duplicate device events", exportedDups)
	}

	var headSeq int64
	var headHash string
	if pool == nil {
		addErr("read audit chain head: database pool is unavailable")
	} else if err := pool.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&headSeq, &headHash); err != nil {
		addErr("read audit chain head: %v", err)
	} else {
		out.ChainHeadSeq = headSeq
		out.ChainHeadHash = headHash
		if prevSeq != headSeq || prevHash != headHash {
			addErr("export chain head seq=%d hash=%s does not match audit_chain seq=%d hash=%s", prevSeq, prevHash, headSeq, headHash)
		}
	}
	out.ExportVerified = len(out.Errors) == 0
	return out
}

func sortUUIDKeys(keys []uuidKey) {
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i][:], keys[j][:]) < 0 })
}

func uniqueUUIDKeys(sorted []uuidKey) (unique int, duplicates int) {
	if len(sorted) == 0 {
		return 0, 0
	}
	unique = 1
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			duplicates++
		} else {
			unique++
		}
	}
	return unique, duplicates
}

func compareUUIDKeySets(sent []uuidKey, exported []uuidKey) (missing int, extra int) {
	i, j := 0, 0
	for i < len(sent) || j < len(exported) {
		for i > 0 && i < len(sent) && sent[i] == sent[i-1] {
			i++
		}
		for j > 0 && j < len(exported) && exported[j] == exported[j-1] {
			j++
		}
		switch {
		case i >= len(sent) && j >= len(exported):
			return missing, extra
		case i >= len(sent):
			extra++
			j++
		case j >= len(exported):
			missing++
			i++
		default:
			cmp := bytes.Compare(sent[i][:], exported[j][:])
			switch {
			case cmp == 0:
				i++
				j++
			case cmp < 0:
				missing++
				i++
			default:
				extra++
				j++
			}
		}
	}
	return missing, extra
}
