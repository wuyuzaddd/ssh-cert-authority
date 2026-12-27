package admin_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/admin"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestIssueEnrollmentTokenRejectsInvalidActorAndAccountWithoutWrites(t *testing.T) {
	const (
		deviceUUID  = "d1470000-0000-4000-8000-000000000021"
		subjectUUID = "c1470000-0000-4000-8000-000000000021"
	)
	cases := []struct {
		name   string
		mutate func(*admin.IssueEnrollmentTokenRequest)
		want   error
	}{
		{name: "actor NUL", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.Actor = "ops\x00admin" }, want: domain.ErrInvalidRequest},
		{name: "actor CR", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.Actor = "ops\radmin" }, want: domain.ErrInvalidRequest},
		{name: "actor LF", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.Actor = "ops\nadmin" }, want: domain.ErrInvalidRequest},
		{name: "actor too long", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.Actor = strings.Repeat("a", 257) }, want: domain.ErrInvalidRequest},
		{name: "actor invalid UTF-8", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.Actor = "ops\xffadmin" }, want: domain.ErrInvalidRequest},
		{name: "account NUL", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.SubjectAccount = "alice\x00admin" }, want: domain.ErrSubjectInvalid},
		{name: "account CR", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.SubjectAccount = "alice\radmin" }, want: domain.ErrSubjectInvalid},
		{name: "account LF", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.SubjectAccount = "alice\nadmin" }, want: domain.ErrSubjectInvalid},
		{name: "account too long", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.SubjectAccount = strings.Repeat("a", 257) }, want: domain.ErrSubjectInvalid},
		{name: "account invalid UTF-8", mutate: func(r *admin.IssueEnrollmentTokenRequest) { r.SubjectAccount = "alice\xff@corp.example.com" }, want: domain.ErrSubjectInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdminHarness(t)
			req := admin.IssueEnrollmentTokenRequest{
				DeviceUUID:     deviceUUID,
				ClientType:     string(domain.ClientTypeLinuxHeadless),
				SubjectUUID:    subjectUUID,
				SubjectAccount: "ops@corp.example.com",
				SubjectType:    string(domain.SubjectTypeHuman),
				TTL:            time.Hour,
				Actor:          "operator@corp.example.com",
			}
			tc.mutate(&req)
			result, err := h.svc.IssueEnrollmentToken(context.Background(), req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("IssueEnrollmentToken error = %v, want %v", err, tc.want)
			}
			if result != nil {
				t.Fatalf("invalid request returned a result: %+v", result)
			}
			if tokens := h.store.EnrollmentTokens(); len(tokens) != 0 {
				t.Fatalf("invalid request stored %d enrollment tokens, want 0", len(tokens))
			}
			if devices := h.store.Devices(); len(devices) != 0 {
				t.Fatalf("invalid request stored %d devices, want 0", len(devices))
			}
		})
	}
}

func TestIssueEnrollmentTokenDryRunDoesNotWrite(t *testing.T) {
	h := newAdminHarness(t)
	result, err := h.svc.IssueEnrollmentToken(context.Background(), admin.IssueEnrollmentTokenRequest{
		DeviceUUID:     "d1470000-0000-4000-8000-000000000022",
		ClientType:     string(domain.ClientTypeWindowsGUI),
		SubjectUUID:    "c1470000-0000-4000-8000-000000000022",
		SubjectAccount: "alice@corp.example.com",
		SubjectType:    string(domain.SubjectTypeHuman),
		TTL:            time.Hour,
		Actor:          "operator@corp.example.com",
		DryRun:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.DryRun || result.Token != "" {
		t.Fatalf("dry-run result = %+v", result)
	}
	if tokens := h.store.EnrollmentTokens(); len(tokens) != 0 {
		t.Fatalf("dry-run stored %d enrollment tokens, want 0", len(tokens))
	}
	if devices := h.store.Devices(); len(devices) != 0 {
		t.Fatalf("dry-run stored %d devices, want 0", len(devices))
	}
}
