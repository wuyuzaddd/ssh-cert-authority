package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/admin"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestIntegrationT147EnrollmentTokenBootstrapAndReplayRejected(t *testing.T) {
	store, _ := integrationStore(t)
	deviceSvc := integrationDeviceService(t, store)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)
	trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
		WithClock(func() time.Time { return now })
	adminSvc := admin.NewService(store, trust)

	const (
		deviceUUID  = "d1470000-0000-4000-8000-000000000011"
		subjectUUID = "c1470000-0000-4000-8000-000000000011"
	)
	issued, err := adminSvc.IssueEnrollmentToken(ctx, admin.IssueEnrollmentTokenRequest{
		DeviceUUID:     deviceUUID,
		ClientType:     string(domain.ClientTypeLinuxHeadless),
		SubjectUUID:    subjectUUID,
		SubjectAccount: "ops@corp.example.com",
		SubjectType:    string(domain.SubjectTypeHuman),
		TTL:            time.Hour,
		Actor:          "operator@corp.example.com",
	})
	if err != nil {
		t.Fatalf("issue enrollment token: %v", err)
	}
	if issued.Token == "" || issued.Actor != "operator@corp.example.com" {
		t.Fatalf("issued = %+v", issued)
	}

	sum := sha256.Sum256([]byte(issued.Token))
	wantHash := hex.EncodeToString(sum[:])
	var tokenHash, createdBy string
	var expiresAt time.Time
	if err := store.Pool().QueryRow(ctx, `
		SELECT token_hash, created_by, expires_at
		FROM enrollment_tokens WHERE device_uuid = $1`, deviceUUID).
		Scan(&tokenHash, &createdBy, &expiresAt); err != nil {
		t.Fatalf("read stored enrollment token: %v", err)
	}
	if tokenHash != wantHash {
		t.Fatalf("stored token_hash = %q, want SHA-256 of plaintext", tokenHash)
	}
	if tokenHash == issued.Token {
		t.Fatal("plaintext token was stored")
	}
	if createdBy != "operator@corp.example.com" {
		t.Fatalf("created_by = %q", createdBy)
	}
	if !expiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("expires_at = %s, want %s", expiresAt, now.Add(time.Hour))
	}

	enrollInput := domain.EnrollInput{
		DeviceUUID:     deviceUUID,
		Hostname:       "linux-headless-01",
		Platform:       domain.PlatformLinux,
		ClientType:     domain.ClientTypeLinuxHeadless,
		SubjectUUID:    subjectUUID,
		SubjectAccount: "ops@corp.example.com",
		CSRPEM:         integrationCSR(t),
	}
	enrolled, _, err := deviceSvc.Enroll(ctx, enrollInput, issued.Token,
		"t147-enroll-000001", "t147-enroll-hash-000001")
	if err != nil {
		t.Fatalf("enroll with issued token: %v", err)
	}
	if enrolled.DeviceUUID != deviceUUID {
		t.Fatalf("enrolled device = %q", enrolled.DeviceUUID)
	}

	_, _, err = deviceSvc.Enroll(ctx, enrollInput, issued.Token,
		"t147-enroll-000002", "t147-enroll-hash-000002")
	if !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("replay error = %v, want ErrEnrollmentTokenInvalid", err)
	}

	var plaintextRows int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM enrollment_tokens
		WHERE token_hash = $1 OR created_by = $1`, issued.Token).Scan(&plaintextRows); err != nil {
		t.Fatal(err)
	}
	if plaintextRows != 0 {
		t.Fatalf("plaintext token found in enrollment_tokens: %d rows", plaintextRows)
	}
}
