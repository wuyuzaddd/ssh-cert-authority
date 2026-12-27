package domain_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// t157Counters records repository calls made by one AuditService ingest. It
// exists to pin the T157 regression: a 500-event batch must not fan out into
// per-event GetAuditEvent/GetAuditEventTombstone/AppendAudit calls.
type t157Counters struct {
	getEvent       atomic.Int64
	getTombstone   atomic.Int64
	appendAudit    atomic.Int64
	findExisting   atomic.Int64
	appendAuditSet atomic.Int64
}

type t157CountingRepo struct {
	domain.Repository
	counters *t157Counters
}

func (r *t157CountingRepo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(inner domain.Repository) error {
		return fn(&t157CountingRepo{Repository: inner, counters: r.counters})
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
	return bulk.AppendAuditBatch(ctx, events)
}

func t157GoldenDevice() (*domain.Device, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("sshca-t157-golden-device-key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		panic(err)
	}
	return &domain.Device{
		UUID:                "d1570000-0000-4000-8000-000000000001",
		SigningPublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}, private
}

// t157GoldenBatch is the deterministic fixture whose chain hashes and WORM file
// checksum were captured from the pre-T157 single-append implementation. The
// literals below are an independent oracle: a projection/order/field drift in
// the bulk path changes them.
func t157GoldenBatch(t *testing.T, device *domain.Device, private ed25519.PrivateKey) *audit.ParsedBatch {
	t.Helper()
	return t135ParsedBatch(t, private, device.UUID, "b1570000-0000-4000-8000-000000000001",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135DomainEvent(0, true, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
			t135DomainEvent(1, true, "SUCCEEDED", "2026-12-15T06:31:00Z", "2026-12-15T06:30:05Z"),
			t135DomainEvent(2, false, "", "2026-12-15T06:30:00Z", "2026-12-15T06:30:00Z"),
			t135DomainEvent(3, true, "FAILED", "2026-12-15T06:46:00Z", "2026-12-15T06:46:05Z"),
		})
}

func TestT157IngestBatchUsesSingleBulkLookupAndAppend(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	counters := &t157Counters{}
	repo := &t157CountingRepo{Repository: store, counters: counters}
	fixed := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	service := domain.NewAuditService(repo).WithClock(func() time.Time { return fixed })
	device, private := t157GoldenDevice()
	batch := t157GoldenBatch(t, device, private)

	result, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if result.Replayed || result.Receipt.Accepted != 2 || len(result.Receipt.Rejected) != 2 {
		t.Fatalf("result = %+v, want accepted=2 rejected=2", result)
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
		t.Fatalf("bulk event lookup calls = %d, want 1", got)
	}
	if got := counters.appendAuditSet.Load(); got != 1 {
		t.Fatalf("bulk append calls = %d, want 1", got)
	}

	// A canonical replay returns the stored receipt without any event lookup or
	// chain append.
	beforeFind := counters.findExisting.Load()
	beforeAppendSet := counters.appendAuditSet.Load()
	beforeAppend := counters.appendAudit.Load()
	beforeGetEvent := counters.getEvent.Load()
	beforeGetTombstone := counters.getTombstone.Load()
	replay, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 2 || len(replay.Receipt.Rejected) != 2 {
		t.Fatalf("replay = %+v, want original receipt", replay)
	}
	if counters.findExisting.Load() != beforeFind ||
		counters.appendAuditSet.Load() != beforeAppendSet ||
		counters.appendAudit.Load() != beforeAppend ||
		counters.getEvent.Load() != beforeGetEvent ||
		counters.getTombstone.Load() != beforeGetTombstone {
		t.Fatalf("replay performed audit event work")
	}
}

func TestT157BulkIngestGoldenChainAndExport(t *testing.T) {
	ctx := context.Background()
	fixed := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	store := memory.New()
	service := domain.NewAuditService(store).WithClock(func() time.Time { return fixed })
	device, private := t157GoldenDevice()
	batch := t157GoldenBatch(t, device, private)
	result, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if result.Replayed || result.Receipt.Accepted != 2 || result.Receipt.Duplicates != 0 {
		t.Fatalf("receipt = %+v, want accepted=2 duplicates=0", result.Receipt)
	}
	if len(result.Receipt.Rejected) != 2 ||
		result.Receipt.Rejected[0].EventID != "e1350000-0000-4000-8000-000000000002" ||
		result.Receipt.Rejected[1].EventID != "e1350000-0000-4000-8000-000000000004" {
		t.Fatalf("rejected = %+v", result.Receipt.Rejected)
	}
	events := store.Events()
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	const (
		goldenFirstHash    = "0685aac9b7e9b99b573db7ccc6958de65078839007c768f166d30ce52500d29a"
		goldenSecondHash   = "da4d4fbc87f33f505bd53d26cd8bfee43bedec6ff4595b1848e7ca1a43ece351"
		goldenWORMChecksum = "51525aed5dd24132297ffb62bdf32c1af3a38724674e63903f3ebb05e8ed136d"
	)
	if events[0].ChainSeq != 1 || events[0].PrevRecordHash != audit.GenesisHash ||
		events[0].RecordHash != goldenFirstHash || events[0].ProjectionVersion != audit.ProjectionVersionCurrent {
		t.Fatalf("event[0] = %+v", events[0])
	}
	if events[1].ChainSeq != 2 || events[1].PrevRecordHash != goldenFirstHash ||
		events[1].RecordHash != goldenSecondHash || events[1].ProjectionVersion != audit.ProjectionVersionCurrent {
		t.Fatalf("event[1] = %+v", events[1])
	}
	if head := store.ChainHead(); head.LastSeq != 2 || head.LastHash != goldenSecondHash {
		t.Fatalf("head = %+v", head)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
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

func TestT157BulkIngestErrorPrecedencePreservesStoredConflictOverLaterDuplicate(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	service := domain.NewAuditService(store)
	device, private := t157GoldenDevice()

	seed := t135ParsedBatch(t, private, device.UUID, "b1570000-0000-4000-8000-000000000010",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135DomainEvent(0, true, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
		})
	if _, err := service.IngestBatch(ctx, device, seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Event 0 is already stored and event 1 is repeated inside the batch. The
	// old per-event loop reported the stored conflict at index 0 first; the
	// bulk path must keep that precedence.
	repeated := t135ParsedBatch(t, private, device.UUID, "b1570000-0000-4000-8000-000000000011",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135DomainEvent(0, true, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
			t135DomainEvent(5, false, "", "2026-12-15T06:30:00Z", "2026-12-15T06:30:00Z"),
			t135DomainEvent(5, false, "", "2026-12-15T06:30:00Z", "2026-12-15T06:30:00Z"),
		})
	_, err := service.IngestBatch(ctx, device, repeated)
	if !errors.Is(err, domain.ErrAuditEventConflict) || !strings.Contains(err.Error(), "already stored") {
		t.Fatalf("err = %v, want stored event conflict", err)
	}
	if _, err := store.GetAuditBatch(ctx, repeated.BatchID); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("conflicting batch wrote a row: %v", err)
	}
	if len(store.Events()) != 1 {
		t.Fatalf("events = %d, want 1", len(store.Events()))
	}

	// With no stored conflict, the repeated in-batch identity is reported.
	inBatchDup := t135ParsedBatch(t, private, device.UUID, "b1570000-0000-4000-8000-000000000012",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135DomainEvent(6, false, "", "2026-12-15T06:30:00Z", "2026-12-15T06:30:00Z"),
			t135DomainEvent(6, false, "", "2026-12-15T06:30:00Z", "2026-12-15T06:30:00Z"),
		})
	_, err = service.IngestBatch(ctx, device, inBatchDup)
	if !errors.Is(err, domain.ErrAuditEventConflict) || !strings.Contains(err.Error(), "appears more than once") {
		t.Fatalf("err = %v, want in-batch duplicate conflict", err)
	}
	if len(store.Events()) != 1 {
		t.Fatalf("events = %d after duplicate, want 1", len(store.Events()))
	}
}

func TestT157BulkAppendMatchesSequentialSingleAppends(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	events := make([]audit.Event, 5)
	for i := range events {
		events[i] = audit.Event{
			EventID:       fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1),
			SchemaVersion: audit.SchemaVersion,
			RequestID:     "11111111-1111-4111-8111-111111111111",
			EventType:     audit.EventTypeRequestReceived,
			EventTime:     base.Add(time.Duration(i) * time.Second),
			RecordedAt:    base.Add(time.Duration(i)*time.Second + time.Millisecond),
			Payload:       []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}`),
			BatchID:       "",
			Source:        "CA",
		}
	}
	// Exercise projection input normalization: the bulk path must validate the
	// caller's explicit version and still write the current projection.
	events[0].ProjectionVersion = audit.ProjectionVersionLegacy
	events[1].ProjectionVersion = audit.ProjectionVersionV14
	events[3].ProjectionVersion = audit.ProjectionVersionCurrent

	sequential := memory.New()
	for _, event := range events {
		if err := sequential.WithTx(ctx, func(repo domain.Repository) error {
			return repo.AppendAudit(ctx, event)
		}); err != nil {
			t.Fatalf("sequential append: %v", err)
		}
	}
	bulk := memory.New()
	if err := bulk.WithTx(ctx, func(repo domain.Repository) error {
		appender, ok := repo.(interface {
			AppendAuditBatch(context.Context, []audit.Event) error
		})
		if !ok {
			return errors.New("repository does not implement AppendAuditBatch")
		}
		return appender.AppendAuditBatch(ctx, events)
	}); err != nil {
		t.Fatalf("bulk append: %v", err)
	}
	if !reflect.DeepEqual(sequential.Events(), bulk.Events()) {
		t.Fatalf("bulk events differ from sequential:\nseq=%+v\nbulk=%+v", sequential.Events(), bulk.Events())
	}
	if sequential.ChainHead() != bulk.ChainHead() {
		t.Fatalf("chain heads differ: seq=%+v bulk=%+v", sequential.ChainHead(), bulk.ChainHead())
	}
	if issue := audit.VerifyChain(bulk.Events(), audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
}

func TestT157BulkAppendInvalidProjectionRollsBack(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	base := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	event := func(id string) audit.Event {
		return audit.Event{
			EventID:       id,
			SchemaVersion: audit.SchemaVersion,
			RequestID:     "11111111-1111-4111-8111-111111111111",
			EventType:     audit.EventTypeRequestReceived,
			EventTime:     base,
			RecordedAt:    base,
			Payload:       []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}`),
			Source:        "CA",
		}
	}
	bad := event("00000000-0000-4000-8000-000000000199")
	bad.ProjectionVersion = 99
	err := store.WithTx(ctx, func(repo domain.Repository) error {
		appender, ok := repo.(interface {
			AppendAuditBatch(context.Context, []audit.Event) error
		})
		if !ok {
			return errors.New("repository does not implement AppendAuditBatch")
		}
		return appender.AppendAuditBatch(ctx, []audit.Event{
			event("00000000-0000-4000-8000-000000000198"), bad,
		})
	})
	if err == nil {
		t.Fatal("AppendAuditBatch accepted an unknown projection version")
	}
	if events := store.Events(); len(events) != 0 {
		t.Fatalf("events = %d after failed bulk append, want 0", len(events))
	}
	if head := store.ChainHead(); head.LastSeq != 0 || head.LastHash != audit.GenesisHash {
		t.Fatalf("head advanced after failed bulk append: %+v", head)
	}
}
