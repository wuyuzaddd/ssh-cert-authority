package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T169 R3 diagnostic/regression support: FindExistingAuditEvents and batch
// ingestion dedup classification (hot rows, purge tombstones and fresh IDs,
// 500-ID batches) under concurrent CHECKPOINT plus dirty-buffer write load.
// Every request is bounded below the contract 5 s client timeout and repeated
// across fresh batches; the test fails on any error/timeout or misclassified
// ID. The production query/index/migrations are intentionally unchanged.
func TestIntegrationT169CheckpointAuditTailDedupClassification(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}
	svc := domain.NewAuditService(store)

	const (
		seedEvents       = 60
		tombstonePrefix  = 30
		hotEvents        = seedEvents - tombstonePrefix
		probeBatchSize   = 500
		conflictBatch    = 500
		lookupTimeout    = 4 * time.Second
		maxClientTimeout = 5 * time.Second
		rounds           = 3
	)
	payload := bytes.Repeat([]byte{0xA5}, 128*1024)
	if _, err := store.Pool().Exec(ctx, `
		DROP TABLE IF EXISTS t169_checkpoint_dirty;
		CREATE TABLE t169_checkpoint_dirty (id integer PRIMARY KEY, payload bytea NOT NULL)`); err != nil {
		t.Fatalf("create dirty-buffer scratch table: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = store.Pool().Exec(cleanupCtx, `DROP TABLE IF EXISTS t169_checkpoint_dirty`)
	})
	for i := 0; i < 16; i++ {
		if _, err := store.Pool().Exec(ctx,
			`INSERT INTO t169_checkpoint_dirty (id, payload) VALUES ($1, $2)`, i, payload); err != nil {
			t.Fatalf("seed dirty row %d: %v", i, err)
		}
	}

	seedEventsRaw := make([]map[string]any, seedEvents)
	for i := range seedEventsRaw {
		seedEventsRaw[i] = t58Event(i, 300)
	}
	seedBatch := t58ParseBatch(t, private, "b1690000-0000-4000-8000-000000000001", seedEventsRaw)
	seedTimeoutCtx, cancelSeed := context.WithTimeout(ctx, maxClientTimeout)
	seedResult, err := svc.IngestBatch(seedTimeoutCtx, device, seedBatch)
	cancelSeed()
	if err != nil || seedResult.Receipt.Accepted != seedEvents {
		t.Fatalf("seed ingest result=%+v err=%v", seedResult, err)
	}
	t162WaitAuditChainLinked(t, store)

	hotIDs := make([]string, 0, hotEvents)
	var seededOrdered []string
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
		seededOrdered = append(seededOrdered, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(seededOrdered) != seedEvents {
		t.Fatalf("seeded events = %d, want %d", len(seededOrdered), seedEvents)
	}
	purgeIDs := append([]string(nil), seededOrdered[:tombstonePrefix]...)
	hotIDs = append(hotIDs, seededOrdered[tombstonePrefix:]...)
	publishedAt := time.Now().UTC().Add(-2 * time.Hour)
	if err := store.MarkAuditExportPublished(ctx, purgeIDs, publishedAt); err != nil {
		t.Fatalf("mark seed events published: %v", err)
	}
	removed, err := store.PurgePublishedAuditEvents(ctx, time.Now().UTC().Add(-time.Hour), 1000)
	if err != nil || removed != tombstonePrefix {
		t.Fatalf("purge classified events = %d, %v; want %d", removed, err, tombstonePrefix)
	}
	var hotCount, tombstoneCount int
	if err := store.Pool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_events),
		       (SELECT count(*) FROM audit_event_tombstones)`).Scan(&hotCount, &tombstoneCount); err != nil {
		t.Fatal(err)
	}
	if hotCount != hotEvents || tombstoneCount != tombstonePrefix {
		t.Fatalf("dedup sources hot=%d tombstones=%d, want %d/%d", hotCount, tombstoneCount, hotEvents, tombstonePrefix)
	}

	loadCtx, cancelLoad := context.WithCancel(ctx)
	var (
		loadWG          sync.WaitGroup
		checkpointStart atomic.Int64
		checkpoints     atomic.Int64
		dirtyUpdates    atomic.Int64
		loadErrMu       sync.Mutex
		loadErr         error
	)
	recordLoadErr := func(err error) {
		loadErrMu.Lock()
		if loadErr == nil {
			loadErr = err
		}
		loadErrMu.Unlock()
	}
	getLoadErr := func() error {
		loadErrMu.Lock()
		defer loadErrMu.Unlock()
		return loadErr
	}
	loadWG.Add(1)
	go func() {
		defer loadWG.Done()
		for cycle := 0; ; cycle++ {
			if loadCtx.Err() != nil {
				return
			}
			if _, err := store.Pool().Exec(loadCtx,
				`UPDATE t169_checkpoint_dirty SET payload = $1 WHERE id = $2`,
				payload, cycle%16); err != nil {
				if loadCtx.Err() == nil {
					recordLoadErr(fmt.Errorf("dirty-buffer update: %w", err))
				}
				return
			}
			dirtyUpdates.Add(1)
			if cycle%2 == 0 {
				checkpointStart.Add(1)
				if _, err := store.Pool().Exec(loadCtx, `CHECKPOINT`); err != nil {
					if loadCtx.Err() == nil {
						recordLoadErr(fmt.Errorf("checkpoint: %w", err))
					}
					return
				}
				checkpoints.Add(1)
			}
			select {
			case <-loadCtx.Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	var stopOnce sync.Once
	var loadFailure error
	stopLoad := func() error {
		stopOnce.Do(func() {
			cancelLoad()
			loadWG.Wait()
			loadFailure = getLoadErr()
		})
		return loadFailure
	}
	defer func() { _ = stopLoad() }()

	// Wait until at least one dirty-buffer update and CHECKPOINT have completed
	// (bounded deadline) so every measured lookup/ingest overlaps checkpoint
	// activity and a completed cycle is guaranteed.
	deadline := time.Now().Add(10 * time.Second)
	for (dirtyUpdates.Load() == 0 || checkpointStart.Load() == 0 || checkpoints.Load() == 0) &&
		time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if dirtyUpdates.Load() == 0 || checkpointStart.Load() == 0 || checkpoints.Load() == 0 {
		t.Fatalf("background dirty-buffer/checkpoint load did not complete a cycle: dirty_updates=%d checkpoint_starts=%d checkpoints_done=%d",
			dirtyUpdates.Load(), checkpointStart.Load(), checkpoints.Load())
	}
	if err := getLoadErr(); err != nil {
		t.Fatalf("background checkpoint/dirty-buffer load: %v", err)
	}

	for round := 1; round <= rounds; round++ {
		// Classification lookup: 30 live hot rows + 30 tombstones + 440 fresh
		// IDs in one 500-ID bulk lookup.
		base := 100000 + round*2000
		lookupIDs := make([]string, 0, probeBatchSize)
		lookupIDs = append(lookupIDs, hotIDs...)
		lookupIDs = append(lookupIDs, purgeIDs...)
		freshLookupIDs := make([]string, 0, probeBatchSize-hotEvents-tombstonePrefix)
		for i := 0; i < probeBatchSize-hotEvents-tombstonePrefix; i++ {
			id := t58Event(base+i, 300)["EventID"].(string)
			freshLookupIDs = append(freshLookupIDs, id)
			lookupIDs = append(lookupIDs, id)
		}
		if len(lookupIDs) != probeBatchSize {
			t.Fatalf("round %d lookup IDs = %d, want %d", round, len(lookupIDs), probeBatchSize)
		}
		lookupCtx, cancelLookup := context.WithTimeout(ctx, lookupTimeout)
		start := time.Now()
		hotMap, tombstoneMap, err := store.FindExistingAuditEvents(lookupCtx, lookupIDs)
		elapsed := time.Since(start)
		cancelLookup()
		if err != nil {
			t.Fatalf("round %d FindExistingAuditEvents 500-ID batch elapsed=%s: %v", round, elapsed, err)
		}
		lookupElapsed := elapsed
		if elapsed >= maxClientTimeout {
			t.Fatalf("round %d FindExistingAuditEvents elapsed=%s >= %s", round, elapsed, maxClientTimeout)
		}
		if len(hotMap) != hotEvents || len(tombstoneMap) != tombstonePrefix {
			t.Fatalf("round %d classification hot=%d tombstones=%d, want %d/%d",
				round, len(hotMap), len(tombstoneMap), hotEvents, tombstonePrefix)
		}
		for _, id := range hotIDs {
			if _, ok := hotMap[audit.UUIDValueKey(id)]; !ok {
				t.Fatalf("round %d hot id %s not classified HOT", round, id)
			}
		}
		for _, id := range purgeIDs {
			if _, ok := tombstoneMap[audit.UUIDValueKey(id)]; !ok {
				t.Fatalf("round %d tombstone id %s not classified TOMBSTONE", round, id)
			}
		}
		for _, id := range freshLookupIDs {
			if _, ok := hotMap[audit.UUIDValueKey(id)]; ok {
				t.Fatalf("round %d fresh id %s misclassified HOT", round, id)
			}
			if _, ok := tombstoneMap[audit.UUIDValueKey(id)]; ok {
				t.Fatalf("round %d fresh id %s misclassified TOMBSTONE", round, id)
			}
		}

		// Fresh 500-event device-signed batch ingestion succeeds under load.
		freshBase := base + 500
		events := make([]map[string]any, probeBatchSize)
		for i := range events {
			events[i] = t58Event(freshBase+i, 300)
		}
		batch := t58ParseBatch(t, private,
			fmt.Sprintf("b1690000-0000-4000-8000-%012d", 100+round), events)
		ingestCtx, cancelIngest := context.WithTimeout(ctx, lookupTimeout)
		start = time.Now()
		result, err := svc.IngestBatch(ingestCtx, device, batch)
		elapsed = time.Since(start)
		cancelIngest()
		if err != nil {
			t.Fatalf("round %d IngestBatch fresh 500 elapsed=%s: %v", round, elapsed, err)
		}
		if elapsed >= maxClientTimeout {
			t.Fatalf("round %d IngestBatch fresh 500 elapsed=%s >= %s", round, elapsed, maxClientTimeout)
		}
		ingestElapsed := elapsed
		if result.Replayed || result.Receipt.Accepted != probeBatchSize || len(result.Receipt.Rejected) != 0 {
			t.Fatalf("round %d fresh ingest receipt = %+v, want accepted=500", round, result.Receipt)
		}
		// Let the fresh batch link before taking the pre-conflict snapshot so
		// the conflict assertion isolates the rejected batch only.
		t162WaitAuditChainLinked(t, store)

		var eventsBefore int
		var chainSeqBefore int64
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&eventsBefore); err != nil {
			t.Fatal(err)
		}
		if err := store.Pool().QueryRow(ctx, `SELECT last_seq FROM audit_chain WHERE id = 1`).Scan(&chainSeqBefore); err != nil {
			t.Fatal(err)
		}

		// A 500-event batch containing one hot row, one tombstone and 498 fresh
		// IDs conflicts as a whole without writing a batch/event row or moving
		// the audit chain head.
		conflictBase := base + 1500
		conflictEvents := make([]map[string]any, 0, conflictBatch)
		hotEvent := t58Event(10000+round, 300)
		hotEvent["EventID"] = hotIDs[0]
		tombstoneEvent := t58Event(20000+round, 300)
		tombstoneEvent["EventID"] = purgeIDs[0]
		conflictEvents = append(conflictEvents, hotEvent, tombstoneEvent)
		for i := 0; i < conflictBatch-2; i++ {
			conflictEvents = append(conflictEvents, t58Event(conflictBase+i, 300))
		}
		conflictBatchParsed := t58ParseBatch(t, private,
			fmt.Sprintf("b1690000-0000-4000-8000-%012d", 200+round), conflictEvents)
		conflictCtx, cancelConflict := context.WithTimeout(ctx, lookupTimeout)
		start = time.Now()
		_, err = svc.IngestBatch(conflictCtx, device, conflictBatchParsed)
		elapsed = time.Since(start)
		cancelConflict()
		conflictElapsed := elapsed
		if !errors.Is(err, domain.ErrAuditEventConflict) {
			t.Fatalf("round %d mixed dedup conflict err=%v elapsed=%s, want ErrAuditEventConflict", round, err, elapsed)
		}
		if elapsed >= maxClientTimeout {
			t.Fatalf("round %d conflict IngestBatch elapsed=%s >= %s", round, elapsed, maxClientTimeout)
		}
		var conflictBatchRows, conflictEventRows, eventsAfter int
		var chainSeqAfter int64
		if err := store.Pool().QueryRow(ctx, `
			SELECT (SELECT count(*) FROM audit_batches WHERE batch_id = $1),
			       (SELECT count(*) FROM audit_events WHERE batch_id = $1),
			       (SELECT count(*) FROM audit_events),
			       (SELECT last_seq FROM audit_chain WHERE id = 1)`,
			conflictBatchParsed.BatchID).
			Scan(&conflictBatchRows, &conflictEventRows, &eventsAfter, &chainSeqAfter); err != nil {
			t.Fatal(err)
		}
		if conflictBatchRows != 0 || conflictEventRows != 0 {
			t.Fatalf("round %d conflicted batch wrote audit_batches=%d audit_events=%d", round, conflictBatchRows, conflictEventRows)
		}
		if eventsAfter != eventsBefore || chainSeqAfter != chainSeqBefore {
			t.Fatalf("round %d conflicted batch mutated audit state: events %d->%d chain_seq %d->%d",
				round, eventsBefore, eventsAfter, chainSeqBefore, chainSeqAfter)
		}
		if err := getLoadErr(); err != nil {
			t.Fatalf("background load failed during round %d: %v", round, err)
		}
		t.Logf("T169 R3 diagnostic round=%d lookup_ms=%.3f ingest_ms=%.3f conflict_ms=%.3f checkpoint_starts=%d checkpoints_done=%d dirty_updates=%d",
			round, float64(lookupElapsed.Microseconds())/1000.0,
			float64(ingestElapsed.Microseconds())/1000.0, float64(conflictElapsed.Microseconds())/1000.0,
			checkpointStart.Load(), checkpoints.Load(), dirtyUpdates.Load())
	}

	// Final tombstone/hot lookup after the repeated load still classifies both
	// persisted identities correctly.
	if err := stopLoad(); err != nil {
		t.Fatalf("background checkpoint/dirty-buffer load: %v", err)
	}
	postCtx, cancelPost := context.WithTimeout(ctx, lookupTimeout)
	defer cancelPost()
	hotAfter, tombstoneAfter, err := store.FindExistingAuditEvents(postCtx, append(append([]string{}, hotIDs...), purgeIDs...))
	if err != nil || len(hotAfter) != hotEvents || len(tombstoneAfter) != tombstonePrefix {
		t.Fatalf("post-load classification hot=%d tombstones=%d err=%v", len(hotAfter), len(tombstoneAfter), err)
	}
	t.Logf("T169 R3 diagnostic complete rounds=%d checkpoints_done=%d checkpoint_starts=%d dirty_updates=%d hot=%d tombstones=%d",
		rounds, checkpoints.Load(), checkpointStart.Load(), dirtyUpdates.Load(), len(hotAfter), len(tombstoneAfter))
}
