package domain_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestEnrollmentTokenExpires(t *testing.T) {
	h := newDeviceHarness(t)
	spec := humanSpec(devGUI, domain.ClientTypeWindowsGUI)
	spec.TTL = time.Minute
	issued, err := h.dev.IssueEnrollmentTokenResult(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if !issued.ExpiresAt.Equal(h.now.Add(time.Minute)) || !issued.CreatedAt.Equal(h.now) {
		t.Fatalf("issued times = created %s expires %s", issued.CreatedAt, issued.ExpiresAt)
	}
	h.now = h.now.Add(2 * time.Minute)
	_, _, err = h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, issued.Token, "idem-key-t147-expired", "hash-t147-expired")
	if !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("expired token error = %v, want ErrEnrollmentTokenInvalid", err)
	}
}

func TestEnrollmentTokenIsBoundToDevice(t *testing.T) {
	h := newDeviceHarness(t)
	token := h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI))
	_, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI2,
		Hostname:       "win-gui-02",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, token, "idem-key-t147-bound", "hash-t147-bound")
	if !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("wrong-device token error = %v, want ErrEnrollmentTokenInvalid", err)
	}
}

func TestEnrollmentTokenIssueStoresHashMetadataAndOperator(t *testing.T) {
	h := newDeviceHarness(t)
	spec := humanSpec(devGUI, domain.ClientTypeWindowsGUI)
	spec.TTL = 2 * time.Hour
	spec.CreatedBy = "operator@corp.example.com"
	issued, err := h.dev.IssueEnrollmentTokenResult(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Token == "" || issued.DeviceUUID != devGUI || issued.ClientType != domain.ClientTypeWindowsGUI ||
		issued.SubjectUUID != subjHuman || issued.SubjectAccount != "alice@corp.example.com" ||
		issued.SubjectType != domain.SubjectTypeHuman || issued.CreatedBy != "operator@corp.example.com" {
		t.Fatalf("issued metadata = %+v", issued)
	}
	sum := sha256.Sum256([]byte(issued.Token))
	hash := hex.EncodeToString(sum[:])
	// The stored key must be the SHA-256 hash, never the plaintext token.
	if _, err := h.store.ConsumeEnrollmentToken(context.Background(), issued.Token, devGUI, h.now); !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("plaintext token lookup error = %v, want ErrEnrollmentTokenInvalid", err)
	}
	stored, err := h.store.ConsumeEnrollmentToken(context.Background(), hash, devGUI, h.now)
	if err != nil {
		t.Fatalf("hash lookup failed: %v", err)
	}
	if stored.CreatedBy != "operator@corp.example.com" || !stored.ExpiresAt.Equal(h.now.Add(2*time.Hour)) {
		t.Fatalf("stored token = %+v", stored)
	}
}
