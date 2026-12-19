package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

type t157Counters struct {
	getEvent       atomic.Int64
	getTombstone   atomic.Int64
	appendAudit    atomic.Int64
	findExisting   atomic.Int64
	appendAuditSet atomic.Int64
	updateReceipt  atomic.Int64
}

type t157CountingRepo struct {
	domain.Repository
	counters        *t157Counters
	failAfterAppend bool
}

func (r *t157CountingRepo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(inner domain.Repository) error {
		return fn(&t157CountingRepo{Repository: inner, counters: r.counters, failAfterAppend: r.failAfterAppend})
	})
}

func (r *t157CountingRepo) GetAuditEvent(ctx context.Context, eventID string) (*audit.Event, *domain.AuditBatch, error) {
	r.counters.getEvent.Add(1)
	return r.Repository.GetAuditEvent(ctx, eventID)
}

func (r *t157CountingRepo) GetAuditEventTombstone(ctx context.Context, eventID string) (*domain.AuditEventTombstone, error) {
	r.counters.getTombstone.Add(1)
	return r.Repository.GetAuditEventTombstone(ctx, eventID)
}

func (r *t157CountingRepo) AppendAudit(ctx context.Context, event audit.Event) error {
	r.counters.appendAudit.Add(1)
	return r.Repository.AppendAudit(ctx, event)
}

func (r *t157CountingRepo) FindExistingAuditEvents(ctx context.Context, eventIDs []string) (map[string]struct{}, map[string]struct{}, error) {
	r.counters.findExisting.Add(1)
	bulk, ok := r.Repository.(interface {
		FindExistingAuditEvents(context.Context, []string) (map[string]struct{}, map[string]struct{}, error)
	})
	if !ok {
		return nil, nil, errors.New("underlying repository does not implement FindExistingAuditEvents")
	}
	return bulk.FindExistingAuditEvents(ctx, eventIDs)
}

func (r *t157CountingRepo) AppendAuditBatch(ctx context.Context, events []audit.Event) error {
	r.counters.appendAuditSet.Add(1)
	bulk, ok := r.Repository.(interface {
		AppendAuditBatch(context.Context, []audit.Event) error
	})
	if !ok {
		return errors.New("underlying repository does not implement AppendAuditBatch")
	}
	if err := bulk.AppendAuditBatch(ctx, events); err != nil {
		return err
	}
	if r.failAfterAppend {
		return errors.New("injected failure after audit append")
	}
	return nil
}

func (r *t157CountingRepo) UpdateAuditBatchReceipt(ctx context.Context, batchID string, receipt []byte) error {
	r.counters.updateReceipt.Add(1)
	return r.Repository.UpdateAuditBatchReceipt(ctx, batchID, receipt)
}

func t157GoldenDevice(t *testing.T) (*domain.Device, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("sshca-t157-golden-device-key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	return &domain.Device{
		UUID:                "d1570000-0000-4000-8000-000000000001",
		Hostname:            "cli-t157",
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SubjectUUID:         "a0000000-0000-4000-8000-000000000001",
		SigningPublicKeyPEM: t58PEM(t, public),
		CreatedAt:           time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC),
		UpdatedAt:           time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC),
	}, private
}

func t157T135Event(index int, activation bool, result, eventTime, recordedAt string) map[string]any {
	event := map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            fmt.Sprintf("e1350000-0000-4000-8000-%012d", index+1),
		"RequestID":          fmt.Sprintf("71350000-0000-4000-8000-%012d", index+1),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          eventTime,
		"RecordedAt":         recordedAt,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       "a1350000-0000-4000-8000-000000000001",
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     "c1350000-0000-4000-8000-000000000001",
		"Initiator_Hostname": "cli-alice",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        "81350000-0000-4000-8000-000000000001",
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
	if !activation {
		return event
	}
	event["EventType"] = "BREAK_GLASS_ACTIVATION"
	event["Certificate_Purpose"] = "BREAK_GLASS_CACHE"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
	event["Cached_Certificate_Serial"] = "1844674407370955162"
	event["Activation_Result"] = result
	event["Activation_Mode"] = "OFFLINE"
	event["Activation_Reason"] = "Primary CA outage; emergency maintenance access"
	event["Request_Origin"] = "BREAK_GLASS"
	if result == "SUCCEEDED" {
		event["Reauthenticated"] = true
		event["Explicit_Confirmed"] = true
		event["Reauth_Method"] = "WINDOWS_HELLO"
	} else {
		event["Failure_Reason"] = "Local re-authentication failed"
		event["Reauthenticated"] = false
		event["Explicit_Confirmed"] = false
	}
	return event
}

func t157T135ParsedBatch(t *testing.T, private ed25519.PrivateKey, deviceUUID, batchID, sentAt string, events []map[string]any) *audit.ParsedBatch {
	t.Helper()
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      events,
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
	batch, err := audit.ParseBatch(raw)
	if err != nil {
		t.Fatalf("ParseBatch: %v", err)
	}
	return batch
}

func t157GoldenBatch(t *testing.T, device *domain.Device, private ed25519.PrivateKey) *audit.ParsedBatch {
	t.Helper()
	return t157T135ParsedBatch(t, private, device.UUID, "b1570000-0000-4000-8000-000000000001",
		"2026-12-15T06:45:00Z", []map[string]any{
			t157T135Event(0, true, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
			t157T135Event(1, true, "SUCCEEDED", "2026-12-15T06:31:00Z", "2026-12-15T06:30:05Z"),
			t157T135Event(2, false, "", "2026-12-15T06:30:00Z", "2026-12-15T06:30:00Z"),
			t157T135Event(3, true, "FAILED", "2026-12-15T06:46:00Z", "2026-12-15T06:46:05Z"),
		})
}

func t157ReadEvents(t *testing.T, store *postgres.Store) []audit.Event {
	t.Helper()
	t162WaitAuditChainLinked(t, store)
	rows, err := store.Pool().Query(context.Background(), `
		SELECT e.event_id, e.schema_version, e.request_id, e.event_type, e.event_time, e.recorded_at,
		       e.payload, e.payload_compact, e.payload_encoding, e.chain_seq,
		       e.prev_record_hash, e.record_hash, e.batch_id, e.source,
		       `+t163LogicalStateSQL("e")+`, e.projection_version
		FROM audit_events e ORDER BY e.chain_seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []audit.Event
	for rows.Next() {
		var (
			event          audit.Event
			batchID        *string
			legacyPayload  []byte
			compactPayload []byte
			payloadEnc     int16
		)
		if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
			&event.EventTime, &event.RecordedAt, &legacyPayload, &compactPayload, &payloadEnc,
			&event.ChainSeq, &event.PrevRecordHash, &event.RecordHash, &batchID, &event.Source,
			&event.OutboxState, &event.ProjectionVersion); err != nil {
			t.Fatal(err)
		}
		event.Payload = t163DecodePayload(t, legacyPayload, compactPayload, payloadEnc)
		if batchID != nil {
			event.BatchID = *batchID
		}
		out = append(out, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIntegrationT157BulkIngestGoldenChainAndExportMatchesMemory(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t157GoldenDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}
	fixed := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	service := domain.NewAuditService(store).WithClock(func() time.Time { return fixed })
	batch := t157GoldenBatch(t, device, private)
	result, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if result.Replayed || result.Receipt.Accepted != 2 || len(result.Receipt.Rejected) != 2 {
		t.Fatalf("receipt = %+v, want accepted=2 rejected=2", result.Receipt)
	}
	if result.Receipt.Rejected[0].EventID != "e1350000-0000-4000-8000-000000000002" ||
		result.Receipt.Rejected[1].EventID != "e1350000-0000-4000-8000-000000000004" {
		t.Fatalf("rejected = %+v", result.Receipt.Rejected)
	}
	const (
		goldenFirstHash    = "0685aac9b7e9b99b573db7ccc6958de65078839007c768f166d30ce52500d29a"
		goldenSecondHash   = "da4d4fbc87f33f505bd53d26cd8bfee43bedec6ff4595b1848e7ca1a43ece351"
		goldenWORMChecksum = "51525aed5dd24132297ffb62bdf32c1af3a38724674e63903f3ebb05e8ed136d"
	)
	events := t157ReadEvents(t, store)
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	if events[0].ChainSeq != 1 || events[0].PrevRecordHash != audit.GenesisHash ||
		events[0].RecordHash != goldenFirstHash || events[0].ProjectionVersion != audit.ProjectionVersionCurrent ||
		events[0].Source != "DEVICE" || events[0].BatchID != batch.BatchID {
		t.Fatalf("event[0] = %+v", events[0])
	}
	if events[1].ChainSeq != 2 || events[1].PrevRecordHash != goldenFirstHash ||
		events[1].RecordHash != goldenSecondHash || events[1].ProjectionVersion != audit.ProjectionVersionCurrent {
		t.Fatalf("event[1] = %+v", events[1])
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
	var seq int64
	var hash string
	if err := store.Pool().QueryRow(ctx,
		`SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&seq, &hash); err != nil {
		t.Fatal(err)
	}
	if seq != 2 || hash != goldenSecondHash {
		t.Fatalf("chain head = (%d,%s), want (2,%s)", seq, hash, goldenSecondHash)
	}

	// Replay returns the original receipt without appending.
	replay, err := service.IngestBatch(ctx, device, batch)
	if err != nil || !replay.Replayed || replay.Receipt.Accepted != 2 {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 1000}).
		WithClock(func() time.Time { return fixed })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if exported.Exported != 2 || exported.Files != 1 || exported.Checksum != goldenWORMChecksum {
		t.Fatalf("export = %+v, want checksum %s", exported, goldenWORMChecksum)
	}
	if _, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM); err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "audit-v1-batch-*.jsonl"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("export files = %v, %v", paths, err)
	}
	raw, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != goldenWORMChecksum {
		t.Fatalf("WORM file checksum = %s, want %s", hex.EncodeToString(sum[:]), goldenWORMChecksum)
	}
}

func TestIntegrationT157BulkIngest500EventsSingleLookupAndAppend(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}
	counters := &t157Counters{}
	repo := &t157CountingRepo{Repository: store, counters: counters}
	service := domain.NewAuditService(repo)

	events := make([]map[string]any, 500)
	for i := range events {
		events[i] = t58Event(i, 300)
	}
	batch := t58ParseBatch(t, private, "b1570000-0000-4000-8000-000000000500", events)
	result, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("IngestBatch 500: %v", err)
	}
	if result.Replayed || result.Receipt.Accepted != 500 || len(result.Receipt.Rejected) != 0 {
		t.Fatalf("result = %+v, want accepted=500", result)
	}
	if got := counters.getEvent.Load(); got != 0 {
		t.Fatalf("per-event GetAuditEvent calls = %d, want 0", got)
	}
	if got := counters.getTombstone.Load(); got != 0 {
		t.Fatalf("per-event GetAuditEventTombstone calls = %d, want 0", got)
	}
	if got := counters.appendAudit.Load(); got != 0 {
		t.Fatalf("per-event AppendAudit calls = %d, want 0", got)
	}
	if got := counters.findExisting.Load(); got != 1 {
		t.Fatalf("bulk lookup calls = %d, want 1", got)
	}
	if got := counters.appendAuditSet.Load(); got != 1 {
		t.Fatalf("bulk append calls = %d, want 1", got)
	}
	if got := counters.updateReceipt.Load(); got != 0 {
		t.Fatalf("separate receipt updates = %d, want 0 (receipt is stored atomically by CreateAuditBatch)", got)
	}
	stored := t157ReadEvents(t, store)
	if len(stored) != 500 {
		t.Fatalf("stored events = %d, want 500", len(stored))
	}
	if issue := audit.VerifyChain(stored, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
	var seq int64
	var hash string
	if err := store.Pool().QueryRow(ctx,
		`SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&seq, &hash); err != nil {
		t.Fatal(err)
	}
	if seq != 500 || hash != stored[499].RecordHash {
		t.Fatalf("chain head = (%d,%s), want (500,%s)", seq, hash, stored[499].RecordHash)
	}
	var receiptAccepted, batchEvents int
	if err := store.Pool().QueryRow(ctx, `
		SELECT (SELECT (receipt->>'accepted')::int FROM audit_batches WHERE batch_id = $1),
		       (SELECT count(*) FROM audit_events WHERE batch_id = $1)`, batch.BatchID).
		Scan(&receiptAccepted, &batchEvents); err != nil {
		t.Fatal(err)
	}
	if receiptAccepted != 500 || batchEvents != 500 {
		t.Fatalf("receipt=%d batch events=%d, want 500/500", receiptAccepted, batchEvents)
	}
}

func TestIntegrationT157BulkIngestConcurrentBatchesNoForkAndAtomicConflicts(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}
	service := domain.NewAuditService(store)

	// Phase 1: independent batches commit concurrently with contiguous,
	// non-forked chain sequences.
	const workers = 6
	const perBatch = 20
	start := make(chan struct{})
	errs := make([]error, workers)
	results := make([]*domain.AuditIngestResult, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			events := make([]map[string]any, perBatch)
			for j := 0; j < perBatch; j++ {
				events[j] = t58Event(w*perBatch+j, 300)
			}
			batchID := fmt.Sprintf("b1570000-0000-4000-8000-%012d", 1000+w)
			batch := t58ParseBatch(t, private, batchID, events)
			<-start
			results[w], errs[w] = service.IngestBatch(ctx, device, batch)
		}(w)
	}
	close(start)
	wg.Wait()
	for w, err := range errs {
		if err != nil {
			t.Fatalf("concurrent batch %d: %v", w, err)
		}
		if results[w].Receipt.Accepted != perBatch || results[w].Replayed {
			t.Fatalf("concurrent batch %d result = %+v", w, results[w])
		}
	}
	stored := t157ReadEvents(t, store)
	if len(stored) != workers*perBatch {
		t.Fatalf("events after concurrent batches = %d, want %d", len(stored), workers*perBatch)
	}
	if issue := audit.VerifyChain(stored, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after concurrent batches: %v", issue)
	}
	var headSeq int64
	var headHash string
	if err := store.Pool().QueryRow(ctx,
		`SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&headSeq, &headHash); err != nil {
		t.Fatal(err)
	}
	if headSeq != int64(len(stored)) || headHash != stored[len(stored)-1].RecordHash {
		t.Fatalf("chain head = (%d,%s), want (%d,%s)", headSeq, headHash, len(stored), stored[len(stored)-1].RecordHash)
	}

	// Phase 2: two concurrent batches share one event_id. Exactly one wins; the
	// loser rolls back its batch row and its unique event as a whole.
	sharedEvent := t58Event(5000, 300)
	newEventA := t58Event(5001, 300)
	newEventB := t58Event(5002, 300)
	batchA := t58ParseBatch(t, private, "b1570000-0000-4000-8000-000000001101", []map[string]any{sharedEvent, newEventA})
	batchB := t58ParseBatch(t, private, "b1570000-0000-4000-8000-000000001102", []map[string]any{sharedEvent, newEventB})
	startConflict := make(chan struct{})
	var (
		conflictWG       sync.WaitGroup
		resultA, resultB *domain.AuditIngestResult
		errA, errB       error
	)
	conflictWG.Add(2)
	go func() {
		defer conflictWG.Done()
		<-startConflict
		resultA, errA = service.IngestBatch(ctx, device, batchA)
	}()
	go func() {
		defer conflictWG.Done()
		<-startConflict
		resultB, errB = service.IngestBatch(ctx, device, batchB)
	}()
	close(startConflict)
	conflictWG.Wait()
	if (errA == nil) == (errB == nil) {
		t.Fatalf("conflicting concurrent batches errA=%v errB=%v, want exactly one success", errA, errB)
	}
	loserErr := errA
	loserBatchID := batchA.BatchID
	loserUniqueID := newEventA["EventID"].(string)
	if errB != nil {
		loserErr = errB
		loserBatchID = batchB.BatchID
		loserUniqueID = newEventB["EventID"].(string)
	}
	if !errors.Is(loserErr, domain.ErrAuditEventConflict) {
		t.Fatalf("loser err = %v, want ErrAuditEventConflict", loserErr)
	}
	if errA == nil && resultA.Receipt.Accepted != 2 {
		t.Fatalf("winner result = %+v", resultA)
	}
	if errB == nil && resultB.Receipt.Accepted != 2 {
		t.Fatalf("winner result = %+v", resultB)
	}
	var loserBatches, loserEvents, sharedEvents int
	if err := store.Pool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_batches WHERE batch_id = $1),
		       (SELECT count(*) FROM audit_events WHERE event_id = $2),
		       (SELECT count(*) FROM audit_events WHERE event_id = $3)`,
		loserBatchID, loserUniqueID, sharedEvent["EventID"]).Scan(&loserBatches, &loserEvents, &sharedEvents); err != nil {
		t.Fatal(err)
	}
	if loserBatches != 0 || loserEvents != 0 || sharedEvents != 1 {
		t.Fatalf("loser rollback: batches=%d uniqueEvents=%d sharedEvents=%d, want 0/0/1",
			loserBatches, loserEvents, sharedEvents)
	}
	stored = t157ReadEvents(t, store)
	if len(stored) != workers*perBatch+2 {
		t.Fatalf("events after conflict = %d, want %d", len(stored), workers*perBatch+2)
	}
	if issue := audit.VerifyChain(stored, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after conflict: %v", issue)
	}

	// Phase 3: two concurrent replays of the same signed batch produce one write
	// and one canonical replay.
	replayEvents := make([]map[string]any, 10)
	for j := range replayEvents {
		replayEvents[j] = t58Event(6000+j, 300)
	}
	replayBatch := t58ParseBatch(t, private, "b1570000-0000-4000-8000-000000001201", replayEvents)
	startReplay := make(chan struct{})
	var (
		replayWG               sync.WaitGroup
		replayA, replayB       *domain.AuditIngestResult
		replayErrA, replayErrB error
	)
	replayWG.Add(2)
	go func() {
		defer replayWG.Done()
		<-startReplay
		replayA, replayErrA = service.IngestBatch(ctx, device, replayBatch)
	}()
	go func() {
		defer replayWG.Done()
		<-startReplay
		replayB, replayErrB = service.IngestBatch(ctx, device, replayBatch)
	}()
	close(startReplay)
	replayWG.Wait()
	if replayErrA != nil || replayErrB != nil {
		t.Fatalf("concurrent replay errors = %v, %v", replayErrA, replayErrB)
	}
	if replayA.Replayed == replayB.Replayed {
		t.Fatalf("concurrent replay flags = %v, %v; want one false and one true", replayA.Replayed, replayB.Replayed)
	}
	if replayA.Receipt.Accepted != 10 || replayB.Receipt.Accepted != 10 {
		t.Fatalf("concurrent replay receipts = %+v / %+v", replayA.Receipt, replayB.Receipt)
	}
	stored = t157ReadEvents(t, store)
	if len(stored) != workers*perBatch+2+10 {
		t.Fatalf("events after replay = %d, want %d", len(stored), workers*perBatch+2+10)
	}
	if issue := audit.VerifyChain(stored, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after replay: %v", issue)
	}
}

func TestIntegrationT157BulkIngestTombstoneConflictAndReceiptFailureRollback(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}

	// Seed two events, publish them, and purge them to tombstones.
	seed := t58ParseBatch(t, private, "b1570000-0000-4000-8000-000000002001",
		[]map[string]any{t58Event(0, 300), t58Event(1, 300)})
	if _, err := domain.NewAuditService(store).IngestBatch(ctx, device, seed); err != nil {
		t.Fatalf("seed ingest: %v", err)
	}
	var eventIDs []string
	rows, err := store.Pool().Query(ctx, `SELECT event_id::text FROM audit_events ORDER BY chain_seq`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		eventIDs = append(eventIDs, id)
	}
	rows.Close()
	if len(eventIDs) != 2 {
		t.Fatalf("seeded event ids = %v", eventIDs)
	}
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	if err := store.MarkAuditExportPublished(ctx, eventIDs, now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("mark published: %v", err)
	}
	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 100)
	if err != nil || removed != 2 {
		t.Fatalf("purge = %d, %v; want 2", removed, err)
	}

	// A new batch reusing a tombstoned event conflicts (bulk lookup) and writes
	// nothing.
	beforeSeq, beforeHash := t63ChainHead(t, store, ctx)
	tombstoneConflict := t58ParseBatch(t, private, "b1570000-0000-4000-8000-000000002002",
		[]map[string]any{t58Event(0, 300), t58Event(2, 300)})
	if _, err := domain.NewAuditService(store).IngestBatch(ctx, device, tombstoneConflict); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("tombstone conflict err = %v, want ErrAuditEventConflict", err)
	}
	t63RequireNoAuditWrite(t, store, ctx, tombstoneConflict.BatchID, 0, beforeSeq, beforeHash)

	// A failure after the bulk insert rolls back the batch row (including its
	// final receipt), events and chain head atomically.
	counters := &t157Counters{}
	faulty := &t157CountingRepo{Repository: store, counters: counters, failAfterAppend: true}
	failBatch := t58ParseBatch(t, private, "b1570000-0000-4000-8000-000000002003",
		[]map[string]any{t58Event(3, 300), t58Event(4, 300)})
	if _, err := domain.NewAuditService(faulty).IngestBatch(ctx, device, failBatch); err == nil {
		t.Fatal("IngestBatch succeeded despite injected failure after audit append")
	}
	t63RequireNoAuditWrite(t, store, ctx, failBatch.BatchID, 0, beforeSeq, beforeHash)

	// Retrying the same batch without the injected fault commits atomically.
	ok, err := domain.NewAuditService(store).IngestBatch(ctx, device, failBatch)
	if err != nil || ok.Receipt.Accepted != 2 {
		t.Fatalf("retry result = %+v, %v", ok, err)
	}
	afterSeq, afterHash := t63ChainHead(t, store, ctx)
	if afterSeq != beforeSeq+2 {
		t.Fatalf("chain seq after retry = %d, want %d", afterSeq, beforeSeq+2)
	}
	stored := t157ReadEvents(t, store)
	if len(stored) != 2 {
		t.Fatalf("stored events = %d, want 2", len(stored))
	}
	// The earlier purge advanced the chain anchor past the tombstoned prefix.
	var anchor audit.ChainAnchor
	if err := store.Pool().QueryRow(ctx,
		`SELECT start_seq, start_hash FROM audit_chain WHERE id = 1`).
		Scan(&anchor.StartSeq, &anchor.StartHash); err != nil {
		t.Fatal(err)
	}
	if issue := audit.VerifyChainHead(stored, anchor, audit.ChainHead{LastSeq: afterSeq, LastHash: afterHash}); issue != nil {
		t.Fatalf("VerifyChainHead: %v", issue)
	}

	// Direct bulk append conflict also maps to ErrAuditEventConflict and rolls
	// back the earlier row in the same batch.
	duplicate := t57PostgresEvent(700)
	if err := store.AppendAudit(ctx, duplicate); err != nil {
		t.Fatalf("append seed for bulk conflict: %v", err)
	}
	bulkConflict := t57PostgresEvent(701)
	bulkConflict.EventID = duplicate.EventID
	err = store.WithTx(ctx, func(repo domain.Repository) error {
		appender, ok := repo.(interface {
			AppendAuditBatch(context.Context, []audit.Event) error
		})
		if !ok {
			return errors.New("repository does not implement AppendAuditBatch")
		}
		return appender.AppendAuditBatch(ctx, []audit.Event{t57PostgresEvent(702), bulkConflict})
	})
	if !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("bulk append conflict err = %v, want ErrAuditEventConflict", err)
	}
	var rollbackCount int
	if err := store.Pool().QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE event_id = $1`, t57PostgresEvent(702).EventID).Scan(&rollbackCount); err != nil {
		t.Fatal(err)
	}
	if rollbackCount != 0 {
		t.Fatalf("bulk append conflict left partial row: %d", rollbackCount)
	}
}

// TestIntegrationT157BulkBatchStaysContiguousUnderConcurrentAppends pins the
// deferred-link batch ordering invariant: concurrent single CA appends must
// never interleave inside a signed device batch's chain sequence range, or the
// batch exporter would refuse the partial/non-contiguous batch.
func TestIntegrationT157BulkBatchStaysContiguousUnderConcurrentAppends(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	event := func(id string, requestID string) audit.Event {
		return audit.Event{
			EventID:       id,
			SchemaVersion: audit.SchemaVersion,
			RequestID:     requestID,
			EventType:     audit.EventTypeRequestReceived,
			EventTime:     base,
			RecordedAt:    base,
			Payload:       []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}`),
			Source:        "CA",
		}
	}
	const (
		batchWorkers = 4
		singleWorker = 8
		perWorker    = 8
		batchSize    = 20
	)
	start := make(chan struct{})
	errs := make(chan error, batchWorkers*perWorker+singleWorker*perWorker)
	var wg sync.WaitGroup
	for w := 0; w < batchWorkers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for j := 0; j < perWorker; j++ {
				batchID := fmt.Sprintf("b1580000-0000-4000-8000-%012d", w*1000+j+1)
				requestID := "11111111-1111-4111-8111-111111111111"
				events := make([]audit.Event, batchSize)
				for k := 0; k < batchSize; k++ {
					id := fmt.Sprintf("e158%04d-0000-4000-8000-%012d", w*1000+j, k+1)
					events[k] = event(id, requestID)
					events[k].BatchID = batchID
					events[k].Source = "DEVICE"
				}
				if err := store.AppendAuditBatch(ctx, events); err != nil {
					errs <- fmt.Errorf("batch %s: %w", batchID, err)
				}
			}
		}(w)
	}
	for w := 0; w < singleWorker; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for j := 0; j < perWorker; j++ {
				id := fmt.Sprintf("a158%04d-0000-4000-8000-%012d", w, j+1)
				if err := store.AppendAudit(ctx, event(id, "11111111-1111-4111-8111-111111111111")); err != nil {
					errs <- fmt.Errorf("single %s: %w", id, err)
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	t162WaitAuditChainLinked(t, store)
	rows, err := store.Pool().Query(ctx, `
		SELECT batch_id::text, count(*), min(chain_seq), max(chain_seq)
		FROM audit_events WHERE batch_id IS NOT NULL
		GROUP BY batch_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	batches := 0
	for rows.Next() {
		var batchID string
		var count int
		var minSeq, maxSeq int64
		if err := rows.Scan(&batchID, &count, &minSeq, &maxSeq); err != nil {
			t.Fatal(err)
		}
		batches++
		if count != batchSize || maxSeq-minSeq+1 != int64(batchSize) {
			t.Fatalf("batch %s is not contiguous: count=%d seq=%d..%d", batchID, count, minSeq, maxSeq)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if batches != batchWorkers*perWorker {
		t.Fatalf("batches = %d, want %d", batches, batchWorkers*perWorker)
	}
	stored := t157ReadEvents(t, store)
	if len(stored) != batchWorkers*perWorker*batchSize+singleWorker*perWorker {
		t.Fatalf("stored events = %d", len(stored))
	}
	if issue := audit.VerifyChain(stored, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
}

// TestIntegrationT157BackfillLinksUnlinkedOutboxRows covers crash recovery:
// an outbox row committed without chain fields (chain_seq=0) is linked by the
// startup backfill before verification, producing a valid single-row chain.
func TestIntegrationT157BackfillLinksUnlinkedOutboxRows(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source,
			 projection_version)
		VALUES ('c1570000-0000-4000-8000-000000000001','1.0',
		        '71570000-0000-4000-8000-000000000001','REQUEST_RECEIVED',
		        $1,$1,
		        '{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}',
		        0,'','','PENDING','CA',3)`, now); err != nil {
		t.Fatal(err)
	}
	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err != nil {
		t.Fatalf("BackfillAuditChain: %v", err)
	}
	var unlinked int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE chain_seq = 0`).Scan(&unlinked); err != nil {
		t.Fatal(err)
	}
	if unlinked != 0 {
		t.Fatalf("unlinked rows after backfill = %d", unlinked)
	}
	events := t157ReadEvents(t, store)
	if len(events) != 1 || events[0].ChainSeq != 1 || events[0].PrevRecordHash != audit.GenesisHash || events[0].RecordHash == "" {
		t.Fatalf("events after backfill = %+v", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
	seq, hash := t63ChainHead(t, store, ctx)
	if seq != 1 || hash != events[0].RecordHash {
		t.Fatalf("chain head = (%d,%s), want (1,%s)", seq, hash, events[0].RecordHash)
	}
}
