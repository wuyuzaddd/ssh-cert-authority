package api

import (
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// T30: primary-route eligibility, fallback eligibility and the memory inbox
// share one owner/Subject predicate. The audit reason is the only routing
// outcome create persists; there is no second Kind/semantic to drift.
func TestPrimaryRouteAuditAndFallbackShareOwnerPredicate(t *testing.T) {
	const (
		requester = "11111111-1111-4111-8111-111111111111"
		owner     = "22222222-2222-4222-8222-222222222222"
		other     = "33333333-3333-4333-8333-333333333333"
		service   = "99999999-9999-4999-8999-999999999999"
	)

	tests := []struct {
		name             string
		req              *domain.Request
		approverSubject  string
		wantAllowed      bool
		wantAuditReason  string
		wantDenialDetail string
		wantFallback     bool
	}{
		{
			name:            "same human subject",
			req:             &domain.Request{Audit: domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman}},
			approverSubject: requester,
			wantAllowed:     true,
			wantFallback:    true,
		},
		{
			name:            "same service subject",
			req:             &domain.Request{Audit: domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService, SubjectOwnerUUID: owner}},
			approverSubject: service,
			wantAllowed:     true,
			wantFallback:    true,
		},
		{
			name:            "service owner is the default owner route",
			req:             &domain.Request{Audit: domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService, SubjectOwnerUUID: owner}},
			approverSubject: owner,
			wantAllowed:     true,
			wantAuditReason: policy.ReasonApproverOwnerRoute,
			wantFallback:    true,
		},
		{
			name:             "service without owner denies the owner arm",
			req:              &domain.Request{Audit: domain.AuditContext{SubjectUUID: service, SubjectType: domain.SubjectTypeService}},
			approverSubject:  owner,
			wantDenialDetail: "cross-Subject approval routing is disabled by policy",
		},
		{
			name:             "human owner field is not a route",
			req:              &domain.Request{Audit: domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman, SubjectOwnerUUID: owner}},
			approverSubject:  owner,
			wantDenialDetail: "cross-Subject approval routing is disabled by policy",
		},
		{
			name:            "policy-authorized cross-Subject route",
			req:             &domain.Request{Audit: domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman}, PrimaryApproverRoute: domain.ApproverRoute{Kind: domain.ApproverRouteRule, RuleName: "cross-team", AllowCrossSubject: true}},
			approverSubject: other,
			wantAllowed:     true,
			wantAuditReason: policy.ReasonApproverCrossSubject,
		},
		{
			name:             "body-explicit cross-Subject device is not authorization",
			req:              &domain.Request{Audit: domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman}, PrimaryApproverRoute: domain.ApproverRoute{Kind: domain.ApproverRouteExplicit, AllowCrossSubject: true}},
			approverSubject:  other,
			wantDenialDetail: "cross-Subject approval routing requires a policy rule or designated approver device",
		},
		{
			name:             "nil request",
			req:              nil,
			approverSubject:  requester,
			wantDenialDetail: "request is missing",
		},
		{
			name:             "approver device without a stored subject",
			req:              &domain.Request{Audit: domain.AuditContext{SubjectUUID: requester, SubjectType: domain.SubjectTypeHuman}},
			approverSubject:  "",
			wantDenialDetail: "approver device has no stored Subject",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			route := approverSubjectRoutingDenial(tc.req, tc.approverSubject)
			if tc.wantAllowed {
				if !route.Allowed() {
					t.Fatalf("allowed route denied with %q", route.DenialReason)
				}
			} else {
				if route.Allowed() {
					t.Fatal("denied route returned an empty denial detail")
				}
				if route.DenialReason != tc.wantDenialDetail {
					t.Fatalf("denial = %q, want %q", route.DenialReason, tc.wantDenialDetail)
				}
			}
			if route.AuditReason != tc.wantAuditReason {
				t.Fatalf("audit reason = %q, want %q", route.AuditReason, tc.wantAuditReason)
			}
			if got := fallbackSubjectAllowed(tc.req, tc.approverSubject); got != tc.wantFallback {
				t.Fatalf("fallback allowed = %t, want %t", got, tc.wantFallback)
			}
		})
	}
}

// T38: approverSubjectRoute follows the T37 result convention. The zero value
// is a denial, an allowed route always reports Matched, and only a missing
// request is a no-match denial.
func TestApproverSubjectRouteResultContract(t *testing.T) {
	var zero approverSubjectRoute
	if zero.Allowed() {
		t.Fatal("zero-value approverSubjectRoute is allowed, want denied")
	}
	if zero.Matched {
		t.Fatal("zero-value approverSubjectRoute matched, want no match")
	}

	sameSubject := &domain.Request{Audit: domain.AuditContext{SubjectUUID: s5Subject1, SubjectType: domain.SubjectTypeHuman}}
	route := approverSubjectRoutingDenial(sameSubject, s5Subject1)
	if !route.Allowed() || !route.Matched || route.DenialReason != "" {
		t.Fatalf("own-Subject route = %+v, want Matched=true with no denial", route)
	}

	service := &domain.Request{Audit: domain.AuditContext{SubjectUUID: t20ServiceSubject, SubjectType: domain.SubjectTypeService, SubjectOwnerUUID: s5Subject1}}
	owner := approverSubjectRoutingDenial(service, s5Subject1)
	if !owner.Allowed() || !owner.Matched {
		t.Fatalf("owner route = %+v, want Matched=true and allowed", owner)
	}

	cross := &domain.Request{
		Audit:                domain.AuditContext{SubjectUUID: s5Subject1, SubjectType: domain.SubjectTypeHuman},
		PrimaryApproverRoute: domain.ApproverRoute{Kind: domain.ApproverRouteRule, AllowCrossSubject: true},
	}
	crossRoute := approverSubjectRoutingDenial(cross, s5Subject2)
	if !crossRoute.Allowed() || !crossRoute.Matched {
		t.Fatalf("cross-Subject route = %+v, want Matched=true and allowed", crossRoute)
	}

	missing := approverSubjectRoutingDenial(nil, s5Subject1)
	if missing.Allowed() || missing.Matched {
		t.Fatalf("missing-request route = %+v, want unmatched denial", missing)
	}
}

// T30/T37: approvalRoutingDenial returns one result type. Allowed is defined as
// Matched && DenialReason == "", so callers can neither observe an empty denial
// as a failure nor a non-empty denial as success, and a denial always carries a
// reason while an allowed decision always matched.
func TestApprovalRoutingDenialResultContract(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	req := &domain.Request{
		Status:    domain.StatusPending,
		CreatedAt: now,
		Audit: domain.AuditContext{
			SubjectUUID:        "11111111-1111-4111-8111-111111111111",
			SubjectType:        domain.SubjectTypeHuman,
			ApproverDeviceUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		},
		RequiredApprovals: 1,
	}
	device := &domain.Device{UUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", SubjectUUID: req.Audit.SubjectUUID, ApprovalCapable: true, ClientType: domain.ClientTypeWindowsGUI}

	result := approvalRoutingDenial(req, device, nil, now, 15*time.Second, true)
	if !result.Allowed() || !result.Matched || result.DenialReason != "" {
		t.Fatalf("routed device = %+v, want Matched=true with no denial", result)
	}

	other := &domain.Device{UUID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", SubjectUUID: "22222222-2222-4222-8222-222222222222", ApprovalCapable: true, ClientType: domain.ClientTypeWindowsGUI}
	result = approvalRoutingDenial(req, other, nil, now, 15*time.Second, true)
	if result.Allowed() || result.DenialReason == "" {
		t.Fatalf("unrouted device = %+v, want denied with a reason", result)
	}
}
