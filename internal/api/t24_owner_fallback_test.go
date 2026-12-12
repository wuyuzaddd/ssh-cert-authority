package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

const t24ServiceApprover = "ffffffff-ffff-4fff-8fff-ffffffffffff"

// addServiceApproverDevice registers an approval-capable GUI device owned by
// the SERVICE Subject itself. T24 needs the routed primary to belong to the
// service while the fallback device belongs to the service owner.
func (h *s5Harness) addServiceApproverDevice(t *testing.T) *domain.Device {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:                t24ServiceApprover,
		Hostname:            "win-svc-01",
		Platform:            domain.PlatformWindows,
		ClientType:          domain.ClientTypeWindowsGUI,
		ApprovalCapable:     true,
		SubjectUUID:         t20ServiceSubject,
		SigningPublicKeyPEM: publicKeyPEM(t, pub),
	}
	h.devs.byUUID[t24ServiceApprover] = device
	h.keys[t24ServiceApprover] = priv
	return device
}

// T24: after the fallback window a SERVICE request opens to a device owned by
// Subject_Owner_UUID. The owner must be able to discover the request in the
// pending inbox and then decide it; create, list and decide share the route.
func TestServiceOwnerFallbackVisibleAndUsableAfterWindow(t *testing.T) {
	h := newS5Harness(t, 1)
	h.addServiceSubject(t, s5Subject1)
	h.addServiceApproverDevice(t)
	h.policy.decision.ApproverDeviceUUID = t24ServiceApprover
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}

	body := serviceCreateBody(t24ServiceApprover, s5Subject1)
	resp, payload := h.postCertificate("t24-owner-fallback-create", body, "dev:"+t20ServiceDevice)
	receipt := createReceipt(t, resp, payload)
	requestID := string(receipt.RequestID)

	// The routed service device owns the exclusive window, so the owner's GUI
	// is neither visible nor eligible before it elapses.
	if list := h.pendingFor(t, s5Approver1); len(list.Items) != 0 {
		t.Fatalf("owner inbox before window = %+v, want empty", list.Items)
	}
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t24-owner-fallback-early")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	h.advance(16 * time.Second)

	list := h.pendingFor(t, s5Approver1)
	if len(list.Items) != 1 || string(list.Items[0].RequestID) != requestID {
		t.Fatalf("owner fallback inbox = %+v, want request %s", list.Items, requestID)
	}

	resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t24-owner-fallback-decide")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner fallback decision status=%d body=%s", resp.StatusCode, payload)
	}

	stored, err := h.svc.GetRequest(t.Context(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status == domain.StatusPending {
		t.Fatal("owner fallback approval did not advance the request")
	}
	if stored.Audit.SubjectType != domain.SubjectTypeService || stored.Audit.SubjectOwnerUUID != s5Subject1 {
		t.Fatalf("SERVICE owner was not preserved: %+v", stored.Audit)
	}
}

// T24: the owner fallback must not open the window to an unrelated Subject.
func TestServiceOwnerFallbackRejectsNonOwnerCrossSubject(t *testing.T) {
	h := newS5Harness(t, 1)
	h.addServiceSubject(t, s5Subject1)
	h.addServiceApproverDevice(t)
	h.policy.decision.ApproverDeviceUUID = t24ServiceApprover
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}

	body := serviceCreateBody(t24ServiceApprover, s5Subject1)
	resp, payload := h.postCertificate("t24-nonowner-create", body, "dev:"+t20ServiceDevice)
	receipt := createReceipt(t, resp, payload)
	requestID := string(receipt.RequestID)

	h.advance(16 * time.Second)

	if list := h.pendingFor(t, s5Approver2); len(list.Items) != 0 {
		t.Fatalf("non-owner inbox = %+v, want empty", list.Items)
	}
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", receipt.Revision), "t24-nonowner-decide")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")
}

// T24: the owner fallback applies to the first/primary decision of a two-person
// request and never to the second approver.
func TestServiceOwnerFallbackOnlyPrimaryDecision(t *testing.T) {
	h := newS5Harness(t, 2)
	h.addServiceSubject(t, s5Subject1)
	h.addServiceApproverDevice(t)
	h.policy.decision.ApproverDeviceUUID = t24ServiceApprover
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}
	h.policy.decision.ApproverDeviceUUIDs = []string{t24ServiceApprover, s5Approver2}

	body := serviceCreateBody(t24ServiceApprover, s5Subject1)
	resp, payload := h.postCertificate("t24-two-person-create", body, "dev:"+t20ServiceDevice)
	receipt := createReceipt(t, resp, payload)
	requestID := string(receipt.RequestID)

	h.advance(16 * time.Second)

	// The owner's GUI may take the first decision through the fallback.
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t24-two-person-owner-first")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner first decision status=%d body=%s", resp.StatusCode, payload)
	}

	// The second decision is unchanged: only a policy-routed device qualifies.
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", receipt.Revision+1), "t24-two-person-second")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("routed second decision status=%d body=%s", resp.StatusCode, payload)
	}
}

// T24: an owner device that is not in the routed approver set can never fill
// the second slot, even with the fallback window open.
func TestServiceOwnerFallbackNotAppliedToSecondApprover(t *testing.T) {
	h := newS5Harness(t, 2)
	h.addServiceSubject(t, s5Subject1)
	h.addServiceApproverDevice(t)
	h.policy.decision.ApproverDeviceUUID = t24ServiceApprover
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}
	h.policy.decision.ApproverDeviceUUIDs = []string{t24ServiceApprover, s5Approver2}

	body := serviceCreateBody(t24ServiceApprover, s5Subject1)
	resp, payload := h.postCertificate("t24-second-not-owner-create", body, "dev:"+t20ServiceDevice)
	receipt := createReceipt(t, resp, payload)
	requestID := string(receipt.RequestID)

	h.advance(16 * time.Second)

	resp, payload = h.postDecision(requestID, "appr:"+t24ServiceApprover,
		h.signedDecision(t24ServiceApprover, requestID, "APPROVE", receipt.Revision), "t24-second-not-owner-first")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("routed first decision status=%d body=%s", resp.StatusCode, payload)
	}

	// s5Approver1 belongs to the owner and the window is open, but it is not
	// routed for the second slot.
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision+1), "t24-second-not-owner-second")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")
}

// T24: the primary route kind and its audit reason come from one decision
// function, so create persists the same reason the eligibility check used.
func TestPrimaryRouteKindSelectsAuditReason(t *testing.T) {
	service := &domain.Request{
		Status: domain.StatusPending,
		Audit: domain.AuditContext{
			SubjectUUID:      t20ServiceSubject,
			SubjectType:      domain.SubjectTypeService,
			SubjectOwnerUUID: s5Subject1,
		},
	}
	route, reason, ok := approverSubjectRoutingDenial(service, s5Subject1)
	if !ok {
		t.Fatalf("owner route denied: %s", reason)
	}
	if route.Kind != approverRouteOwner || route.AuditReason != policy.ReasonApproverOwnerRoute {
		t.Fatalf("owner route = %+v, want kind owner with %s", route, policy.ReasonApproverOwnerRoute)
	}

	cross := &domain.Request{
		Status: domain.StatusPending,
		Audit: domain.AuditContext{
			SubjectUUID: s5Subject1,
			SubjectType: domain.SubjectTypeHuman,
		},
		PrimaryApproverRoute: domain.ApproverRoute{
			Kind:              domain.ApproverRouteRule,
			AllowCrossSubject: true,
		},
	}
	route, reason, ok = approverSubjectRoutingDenial(cross, s5Subject2)
	if !ok {
		t.Fatalf("policy-resolved cross-Subject route denied: %s", reason)
	}
	if route.Kind != approverRouteCrossSubject || route.AuditReason != policy.ReasonApproverCrossSubject {
		t.Fatalf("cross route = %+v, want kind cross with %s", route, policy.ReasonApproverCrossSubject)
	}

	same, _, ok := approverSubjectRoutingDenial(&domain.Request{
		Status: domain.StatusPending,
		Audit:  domain.AuditContext{SubjectUUID: s5Subject1, SubjectType: domain.SubjectTypeHuman},
	}, s5Subject1)
	if !ok || same.Kind != approverRouteSubject || same.AuditReason != "" {
		t.Fatalf("same-Subject route = %+v/%t, want kind subject with no audit reason", same, ok)
	}
}

// T24: policy reasons remain byte-for-byte compatible with the pre-T24 list.
func TestPrimaryRoutePolicyReasonsStayCompatible(t *testing.T) {
	h := newS5Harness(t, 1)
	h.addServiceSubject(t, s5Subject1)
	h.policy.decision.ApproverDeviceUUID = s5Approver1
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}

	body := serviceCreateBody(s5Approver1, s5Subject1)
	resp, payload := h.postCertificate("t24-reason-compat-create", body, "dev:"+t20ServiceDevice)
	receipt := createReceipt(t, resp, payload)

	stored, err := h.svc.GetRequest(t.Context(), string(receipt.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(stored.PolicyReasons, policy.ReasonApproverOwnerRoute) {
		t.Fatalf("policy reasons = %v, want %s", stored.PolicyReasons, policy.ReasonApproverOwnerRoute)
	}
	if stored.PrimaryApproverRoute.Reason() != policy.ApproverRoutingRule {
		t.Fatalf("persisted route reason = %q, want %q", stored.PrimaryApproverRoute.Reason(), policy.ApproverRoutingRule)
	}
}
