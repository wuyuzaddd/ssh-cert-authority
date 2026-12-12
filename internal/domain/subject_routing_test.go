package domain_test

import (
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T30: Subject_Owner_UUID is a fallback only for SERVICE requests. The
// predicate is shared by create-time routing, approval fallback and the
// in-memory pending inbox, so its edge cases are pinned here.
func TestAuditContextSubjectIsRequesterOrOwner(t *testing.T) {
	const (
		requester = "11111111-1111-4111-8111-111111111111"
		owner     = "22222222-2222-4222-8222-222222222222"
		other     = "33333333-3333-4333-8333-333333333333"
		service   = "99999999-9999-4999-8999-999999999999"
	)

	tests := []struct {
		name    string
		audit   domain.AuditContext
		subject string
		want    bool
	}{
		{
			name:    "human requester",
			audit:   domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman},
			subject: requester,
			want:    true,
		},
		{
			name:    "human unrelated subject",
			audit:   domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman},
			subject: other,
			want:    false,
		},
		{
			name: "human owner field is ignored",
			audit: domain.AuditContext{
				SubjectUUID:      requester,
				SubjectType:      domain.SubjectTypeHuman,
				SubjectOwnerUUID: owner,
			},
			subject: owner,
			want:    false,
		},
		{
			name:    "service requester",
			audit:   domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService, SubjectOwnerUUID: owner},
			subject: service,
			want:    true,
		},
		{
			name:    "service owner",
			audit:   domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService, SubjectOwnerUUID: owner},
			subject: owner,
			want:    true,
		},
		{
			name:    "service unrelated subject",
			audit:   domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService, SubjectOwnerUUID: owner},
			subject: other,
			want:    false,
		},
		{
			name:    "service without owner",
			audit:   domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService},
			subject: owner,
			want:    false,
		},
		{
			name:    "empty subject never matches",
			audit:   domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman, SubjectOwnerUUID: owner},
			subject: "",
			want:    false,
		},
		{
			name:    "empty owner never matches empty subject",
			audit:   domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService},
			subject: "",
			want:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.audit.SubjectIsRequesterOrOwner(tc.subject); got != tc.want {
				t.Fatalf("SubjectIsRequesterOrOwner(%q) = %t, want %t", tc.subject, got, tc.want)
			}
		})
	}
}
