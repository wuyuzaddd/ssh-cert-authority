package postgres_test

import (
	"os"
	"strings"
	"testing"
)

// TestT161TrustLockSourceGuards pins the published migration history and the
// lock modes on each side of the issuance/mutation boundary: migration 0023 is
// immutable and still holds the original exclusive helper, migration 0024
// replaces only the helper body with the shared lock on the same advisory key,
// LockTrust stays exclusive, and the signing guard has no exclusive fallback.
func TestT161TrustLockSourceGuards(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(data)
	}

	migration0023 := read("migrations/0023_s13_lock_and_get_issuance.sql")
	if !strings.Contains(migration0023, "PERFORM pg_advisory_xact_lock(1397966915);") {
		t.Error("migration 0023 lost its published exclusive trust lock call")
	}
	if strings.Contains(migration0023, "pg_advisory_xact_lock_shared") {
		t.Error("published migration 0023 must not be edited to shared mode; 0024 owns that change")
	}

	migration0024 := read("migrations/0024_s13_shared_trust_lock.sql")
	if !strings.Contains(migration0024, "PERFORM pg_advisory_xact_lock_shared(1397966915);") {
		t.Error("migration 0024 does not acquire the shared trust advisory lock")
	}
	if strings.Contains(migration0024, "PERFORM pg_advisory_xact_lock(1397966915);") {
		t.Error("migration 0024 must not acquire the exclusive trust advisory lock in the issuance helper")
	}
	if !strings.Contains(migration0024, "CREATE OR REPLACE FUNCTION sshca_lock_trust_and_get_ca_key(") {
		t.Error("migration 0024 must replace the existing issuance lock-and-get helper API")
	}

	trust := read("trust.go")
	if !strings.Contains(trust, "pg_advisory_xact_lock($1)") {
		t.Error("LockTrust must keep the exclusive pg_advisory_xact_lock for mutations")
	}
	if !strings.Contains(trust, "FROM sshca_lock_trust_and_get_ca_key($1)") {
		t.Error("LockTrustAndGetCAKey must call the shared lock-and-get SQL helper")
	}
	advisory := read("postgres.go")
	if strings.Contains(advisory, "1397966915") {
		t.Error("unrelated advisory lock users must not reuse the trust lock key 1397966915")
	}

	guard := read("../../trustguard/guard.go")
	if strings.Contains(guard, "repo.LockTrust(") {
		t.Error("issuance guard must not fall back to the exclusive LockTrust path")
	}
	if !strings.Contains(guard, "LockTrustAndGetCAKey(ctx, g.guard.keyID)") {
		t.Error("issuance guard must use the shared LockTrustAndGetCAKey helper")
	}
}
