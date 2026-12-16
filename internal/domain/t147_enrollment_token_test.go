package domain_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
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

func TestEnrollmentTokenValidationHelpersRejectInvalidUTF8(t *testing.T) {
	if err := domain.ValidateEnrollmentTokenActor("ops\xffadmin"); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("ValidateEnrollmentTokenActor error = %v, want ErrInvalidRequest", err)
	}
	if err := domain.ValidateSubjectAccount("alice\xff@corp.example.com"); !errors.Is(err, domain.ErrSubjectInvalid) {
		t.Fatalf("ValidateSubjectAccount error = %v, want ErrSubjectInvalid", err)
	}
}

func TestEnrollmentTokenValidationRejectsControlAndOverlongText(t *testing.T) {
	h := newDeviceHarness(t)
	base := humanSpec(devGUI, domain.ClientTypeWindowsGUI)
	cases := []struct {
		name   string
		mutate func(*domain.EnrollmentTokenSpec)
		want   error
	}{
		{name: "account NUL", mutate: func(s *domain.EnrollmentTokenSpec) { s.SubjectAccount = "alice\x00admin" }, want: domain.ErrSubjectInvalid},
		{name: "account CR", mutate: func(s *domain.EnrollmentTokenSpec) { s.SubjectAccount = "alice\radmin" }, want: domain.ErrSubjectInvalid},
		{name: "account LF", mutate: func(s *domain.EnrollmentTokenSpec) { s.SubjectAccount = "alice\nadmin" }, want: domain.ErrSubjectInvalid},
		{name: "account too long", mutate: func(s *domain.EnrollmentTokenSpec) { s.SubjectAccount = strings.Repeat("a", 257) }, want: domain.ErrSubjectInvalid},
		{name: "account invalid UTF-8", mutate: func(s *domain.EnrollmentTokenSpec) { s.SubjectAccount = "alice\xff@corp.example.com" }, want: domain.ErrSubjectInvalid},
		{name: "actor NUL", mutate: func(s *domain.EnrollmentTokenSpec) { s.CreatedBy = "ops\x00admin" }, want: domain.ErrInvalidRequest},
		{name: "actor CR", mutate: func(s *domain.EnrollmentTokenSpec) { s.CreatedBy = "ops\radmin" }, want: domain.ErrInvalidRequest},
		{name: "actor LF", mutate: func(s *domain.EnrollmentTokenSpec) { s.CreatedBy = "ops\nadmin" }, want: domain.ErrInvalidRequest},
		{name: "actor too long", mutate: func(s *domain.EnrollmentTokenSpec) { s.CreatedBy = strings.Repeat("a", 257) }, want: domain.ErrInvalidRequest},
		{name: "actor invalid UTF-8", mutate: func(s *domain.EnrollmentTokenSpec) { s.CreatedBy = "ops\xffadmin" }, want: domain.ErrInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := base
			tc.mutate(&spec)
			if _, err := h.dev.IssueEnrollmentTokenResult(context.Background(), spec); !errors.Is(err, tc.want) {
				t.Fatalf("IssueEnrollmentTokenResult error = %v, want %v", err, tc.want)
			}
			if tokens := h.store.EnrollmentTokens(); len(tokens) != 0 {
				t.Fatalf("invalid spec stored %d enrollment tokens, want 0", len(tokens))
			}
		})
	}
}
