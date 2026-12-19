package loadtest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func TestCompareUUIDKeySetsDetectsMissingExtraAndDuplicates(t *testing.T) {
	key := func(b byte) uuidKey { var k uuidKey; k[15] = b; return k }
	sent := []uuidKey{key(1), key(2), key(3)}
	sortUUIDKeys(sent)
	if missing, extra := compareUUIDKeySets(sent, []uuidKey{key(1), key(3)}); missing != 1 || extra != 0 {
		t.Fatalf("missing/extra = %d/%d, want 1/0", missing, extra)
	}
	exported := []uuidKey{key(1), key(2), key(4)}
	sortUUIDKeys(exported)
	if missing, extra := compareUUIDKeySets(sent, exported); missing != 1 || extra != 1 {
		t.Fatalf("missing/extra = %d/%d, want 1/1", missing, extra)
	}
	dup := []uuidKey{key(1), key(2), key(2), key(3)}
	sortUUIDKeys(dup)
	if unique, dups := uniqueUUIDKeys(dup); unique != 3 || dups != 1 {
		t.Fatalf("unique/dups = %d/%d, want 3/1", unique, dups)
	}
	if missing, extra := compareUUIDKeySets(sent, dup); missing != 0 || extra != 0 {
		t.Fatalf("duplicate set comparison = %d/%d, want 0/0", missing, extra)
	}
	if missing, extra := compareUUIDKeySets(nil, []uuidKey{key(1), key(2)}); missing != 0 || extra != 2 {
		t.Fatalf("empty sent comparison = %d/%d, want 0/2", missing, extra)
	}
}

func TestVerifyRoundAuditFailsClosedOnMissingOrCorruptExport(t *testing.T) {
	ledger := newAuditLedger()
	eventID := scopedUUID(nil, "export-event", 1, 0)
	batchID := scopedUUID(nil, "export-batch", 1, 0)
	if err := ledger.Add(&AuditBatchPayload{BatchID: batchID, EventIDs: []string{eventID}}); err != nil {
		t.Fatal(err)
	}
	base := &AuditIntegrity{SentEvents: 1}
	lookup := audit.SingleDeviceKey("")

	emptyDir := t.TempDir()
	out := VerifyRoundAudit(context.Background(), nil, emptyDir, ledger, lookup, base)
	if out.ExportVerified || len(out.Errors) == 0 {
		t.Fatalf("missing export directory did not fail closed: %+v", out)
	}
	if out.Missing != 1 || out.ExportDeviceEvents != 0 {
		t.Fatalf("missing export integrity = %+v, want 1 missing", out)
	}
	joined := strings.Join(out.Errors, "; ")
	if !strings.Contains(joined, "no files") || !strings.Contains(joined, "missing 1 accepted measurement device events") {
		t.Fatalf("missing export errors = %q", joined)
	}

	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, "audit-v1-corrupt.jsonl"), []byte("not a valid export\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out = VerifyRoundAudit(context.Background(), nil, corruptDir, ledger, lookup, base)
	if out.ExportVerified || len(out.Errors) == 0 {
		t.Fatalf("corrupt export did not fail closed: %+v", out)
	}

	// ExportAllPending refuses a non-empty export directory instead of mixing
	// stale or duplicated evidence into a new round.
	if _, _, err := ExportAllPending(context.Background(), nil, corruptDir); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("non-empty export directory error = %v, want not empty", err)
	}
}
