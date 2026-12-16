package loadtest

import (
	"testing"
)

func TestCompareUUIDKeySetsDetectsMissingExtraAndDuplicates(t *testing.T) {
	key := func(b byte) uuidKey { var k uuidKey; k[15] = b; return k }
	sent := []uuidKey{key(1), key(2), key(3)}
	sortUUIDKeys(sent)
	if missing, extra := compareUUIDKeySets(sent, 3, []uuidKey{key(1), key(3)}, 2); missing != 1 || extra != 0 {
		t.Fatalf("missing/extra = %d/%d, want 1/0", missing, extra)
	}
	exported := []uuidKey{key(1), key(2), key(4)}
	sortUUIDKeys(exported)
	if missing, extra := compareUUIDKeySets(sent, 3, exported, 3); missing != 1 || extra != 1 {
		t.Fatalf("missing/extra = %d/%d, want 1/1", missing, extra)
	}
	dup := []uuidKey{key(1), key(2), key(2), key(3)}
	sortUUIDKeys(dup)
	if unique, dups := uniqueUUIDKeys(dup); unique != 3 || dups != 1 {
		t.Fatalf("unique/dups = %d/%d, want 3/1", unique, dups)
	}
	if missing, extra := compareUUIDKeySets(sent, 3, dup, 3); missing != 0 || extra != 0 {
		t.Fatalf("duplicate set comparison = %d/%d, want 0/0", missing, extra)
	}
}
