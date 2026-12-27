package loadtest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	if len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		if decodeUUIDPair(s[0:8], key[0:4]) && decodeUUIDPair(s[9:13], key[4:6]) &&
			decodeUUIDPair(s[14:18], key[6:8]) && decodeUUIDPair(s[19:23], key[8:10]) &&
			decodeUUIDPair(s[24:36], key[10:16]) {
			return key, nil
		}
	}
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

func decodeUUIDPair(src string, dst []byte) bool {
	for i := 0; i < len(dst); i++ {
		hi, ok1 := hexNibble(src[2*i])
		lo, ok2 := hexNibble(src[2*i+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = hi<<4 | lo
	}
	return true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

type auditLedgerEntry struct {
	batchID string
	phase   Phase
	keys    []uuidKey
}

type auditLedger struct {
	mu          sync.Mutex
	entries     []auditLedgerEntry
	keysByPhase map[Phase][]uuidKey
	batches     map[string]Phase
}

func newAuditLedger() *auditLedger {
	return &auditLedger{
		keysByPhase: make(map[Phase][]uuidKey),
		batches:     make(map[string]Phase),
	}
}

// Add records the exact event IDs of a batch at the point the harness commits
// to sending it (after build, before the HTTP attempt). A dispatch_timeout
// never reaches Add (never-sent); a sent-but-unaccepted batch remains in the
// ledger so loss is detected. phase is the scheduled phase; omitted defaults
// to measurement for unit tests.
func (l *auditLedger) Add(payload *AuditBatchPayload, phases ...Phase) error {
	if payload == nil {
		return fmt.Errorf("nil audit payload")
	}
	phase := PhaseMeasure
	if len(phases) > 0 && phases[0] != "" {
		phase = phases[0]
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
	l.entries = append(l.entries, auditLedgerEntry{batchID: payload.BatchID, phase: phase, keys: keys})
	l.keysByPhase[phase] = append(l.keysByPhase[phase], keys...)
	l.batches[payload.BatchID] = phase
	l.mu.Unlock()
	return nil
}

// Snapshot returns all sent event keys and batch IDs across phases.
func (l *auditLedger) Snapshot() ([]uuidKey, map[string]struct{}) {
	keys, batches := l.SnapshotPhased()
	var allKeys []uuidKey
	allBatches := make(map[string]struct{})
	for phase, phaseKeys := range keys {
		_ = phase
		allKeys = append(allKeys, phaseKeys...)
	}
	for batchID := range batches {
		allBatches[batchID] = struct{}{}
	}
	return allKeys, allBatches
}

// SnapshotPhased returns sent keys grouped by scheduled phase and a
// batchID->phase map so export verification can assert exact measurement
// membership while treating warmup/post-window events as excluded.
func (l *auditLedger) SnapshotPhased() (map[Phase][]uuidKey, map[string]Phase) {
	l.mu.Lock()
	defer l.mu.Unlock()
	keys := make(map[Phase][]uuidKey, len(l.keysByPhase))
	for phase, phaseKeys := range l.keysByPhase {
		keys[phase] = append([]uuidKey(nil), phaseKeys...)
	}
	batches := make(map[string]Phase, len(l.batches))
	for id, phase := range l.batches {
		batches[id] = phase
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
// signatures and record hashes), then asserts exact membership for the
// measurement-phase sent events/batches only. Warmup and post-window events
// accepted by the server are exported and chain-verified, but are reported in
// their own phase accounting and never fail measurement integrity.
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
	keysByPhase, batchPhase := ledger.SnapshotPhased()
	var allSentKeys []uuidKey
	measurementSet := make(map[uuidKey]struct{})
	nonMeasurementSet := make(map[uuidKey]struct{})
	measurementBatches := make(map[string]struct{})
	for phase, keys := range keysByPhase {
		allSentKeys = append(allSentKeys, keys...)
		for _, key := range keys {
			if phase == PhaseMeasure {
				measurementSet[key] = struct{}{}
			} else {
				nonMeasurementSet[key] = struct{}{}
			}
		}
	}
	for batchID, phase := range batchPhase {
		if phase == PhaseMeasure {
			measurementBatches[batchID] = struct{}{}
		}
	}
	allSentSorted := append([]uuidKey(nil), allSentKeys...)
	sortUUIDKeys(allSentSorted)
	allUnique, allDups := uniqueUUIDKeys(allSentSorted)
	out.SentUnique = int64(allUnique)
	if allDups > 0 {
		addErr("sent event stream contains %d duplicate IDs", allDups)
	}
	if base != nil && int64(len(allSentKeys)) != base.SentEvents {
		addErr("ledger directed event count %d != receipt sent total %d", len(allSentKeys), base.SentEvents)
	}
	measurementSorted := append([]uuidKey(nil), keysByPhase[PhaseMeasure]...)
	sortUUIDKeys(measurementSorted)
	measurementUnique, measurementSentDups := uniqueUUIDKeys(measurementSorted)
	out.MeasurementSentUnique = int64(measurementUnique)
	if measurementSentDups > 0 {
		addErr("measurement sent event stream contains %d duplicate IDs", measurementSentDups)
	}

	var (
		exportedMeasureKeys []uuidKey
		exportedBatches     = make(map[string]struct{})
		unknownExtra        int64
		nonMeasurementExp   int64
		prevSeq             int64
		prevHash            = audit.GenesisHash
		totalFiles          int
		deviceEvents        int
		deviceBatches       int
	)
	verifiedFiles, err := worm.VerifyDirectoryStreamFromWithKeys(dir, lookup, audit.GenesisAnchor(), func(file *worm.VerifiedFile) error {
		header := file.Header
		prevSeq = header.EndSeq
		prevHash = header.HeadHash
		totalFiles++
		if header.Source == audit.ExportSourceDevice {
			deviceBatches++
			if _, ok := batchPhase[header.BatchID]; !ok {
				addErr("export contains unsent batch %s", header.BatchID)
			}
			if _, duplicate := exportedBatches[header.BatchID]; duplicate {
				addErr("export contains duplicate batch %s", header.BatchID)
			}
			exportedBatches[header.BatchID] = struct{}{}
			for _, record := range file.Records {
				eventID := record.EventID
				if eventID == "" {
					var event struct {
						EventID string `json:"EventID"`
					}
					if unmarshalErr := json.Unmarshal(record.Event, &event); unmarshalErr != nil {
						addErr("decode exported event in %s: %v", filepath.Base(file.Path), unmarshalErr)
						continue
					}
					eventID = event.EventID
				}
				key, parseErr := parseUUIDKey(eventID)
				if parseErr != nil {
					addErr("exported event ID invalid in %s: %v", filepath.Base(file.Path), parseErr)
					continue
				}
				deviceEvents++
				if _, ok := measurementSet[key]; ok {
					exportedMeasureKeys = append(exportedMeasureKeys, key)
				} else if _, ok := nonMeasurementSet[key]; ok {
					nonMeasurementExp++
				} else {
					unknownExtra++
				}
			}
		}
		return nil
	})
	if err != nil {
		addErr("verify WORM export directory: %v", err)
		out.ExportVerified = false
		return out
	}
	if len(keysByPhase[PhaseMeasure]) > 0 && verifiedFiles == 0 {
		addErr("sent %d measurement audit events but export directory has no files", len(keysByPhase[PhaseMeasure]))
	}
	for batchID := range measurementBatches {
		if _, ok := exportedBatches[batchID]; !ok {
			addErr("measurement sent batch %s missing from export", batchID)
		}
	}
	if len(exportedBatches) > len(batchPhase) {
		addErr("exported device batches = %d, sent = %d", len(exportedBatches), len(batchPhase))
	}

	sortUUIDKeys(exportedMeasureKeys)
	_, exportedMeasureDups := uniqueUUIDKeys(exportedMeasureKeys)
	missing, extra := compareUUIDKeySets(measurementSorted, exportedMeasureKeys)
	out.ExportFiles = totalFiles
	out.ExportDeviceBatches = deviceBatches
	out.ExportDeviceEvents = int64(deviceEvents)
	out.MeasurementExported = int64(len(exportedMeasureKeys))
	out.NonMeasurementExported = nonMeasurementExp
	out.Missing = int64(missing)
	out.Extra = int64(extra) + unknownExtra
	out.Duplicates = int64(measurementSentDups + exportedMeasureDups)
	if missing > 0 {
		addErr("export is missing %d accepted measurement device events", missing)
	}
	if out.Extra > 0 {
		addErr("export contains %d device events that were not sent", out.Extra)
	}
	if exportedMeasureDups > 0 {
		addErr("export contains %d duplicate measurement device events", exportedMeasureDups)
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
	slices.SortFunc(keys, func(a, b uuidKey) int { return bytes.Compare(a[:], b[:]) })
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
