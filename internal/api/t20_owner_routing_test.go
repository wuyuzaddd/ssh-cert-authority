package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

const (
	t20ServiceSubject = "99999999-9999-4999-8999-999999999999"
	t20ServiceAccount = "svc_deploy@corp.example.com"
	t20ServiceDevice  = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

// addServiceSubject registers a SERVICE Subject owned by owner plus a headless
// initiator device for it.
func (h *s5Harness) addServiceSubject(t *testing.T, owner string) *domain.Device {
	t.Helper()
	h.devs.subjects[t20ServiceSubject] = &domain.Subject{
		UUID:             t20ServiceSubject,
		Account:          t20ServiceAccount,
		Type:             domain.SubjectTypeService,
		OwnerSubjectUUID: owner,
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:                t20ServiceDevice,
		Hostname:            "svc-deploy-01",
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		ApprovalCapable:     false,
		SubjectUUID:         t20ServiceSubject,
		SigningPublicKeyPEM: publicKeyPEM(t, pub),
	}
	h.devs.byUUID[t20ServiceDevice] = device
	h.keys[t20ServiceDevice] = priv
	return device
}

func serviceCreateBody(approver, owner string) contract.CertificateRequest {
	body := createBody(approver)
	body.Principals = []string{"deploy"}
	body.Audit.SubjectUUID = contract.UUID(t20ServiceSubject)
	body.Audit.SubjectAccount = t20ServiceAccount
	body.Audit.SubjectType = "SERVICE"
	body.Audit.InitiatorUUID = contract.UUID(t20ServiceDevice)
	body.Audit.InitiatorPlatform = "LINUX"
	body.Audit.InitiatorHostname = "svc-deploy-01"
	if owner != "" {
		value := contract.UUID(owner)
		body.Audit.SubjectOwnerUUID = &value
	}
	return body
}

func createReceipt(t *testing.T, resp *http.Response, payload []byte) contract.RequestReceipt {
	t.Helper()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func (h *s5Harness) pendingFor(t *testing.T, deviceUUID string) contract.PendingApprovalList {
	t.Helper()
	resp, payload := h.request(http.MethodGet, "/v1/approvals/pending", "appr:"+deviceUUID, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending status=%d body=%s", resp.StatusCode, payload)
	}
	var list contract.PendingApprovalList
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatal(err)
	}
	return list
}

// T20: a SERVICE request's primary approver may belong to the SERVICE owner.
// This is the default owner route and does not need allow_cross_subject.
func TestServiceOwnerPrimaryRouteAllowed(t *testing.T) {
	h := newS5Harness(t, 1)
	h.addServiceSubject(t, s5Subject1)
	h.policy.decision.ApproverDeviceUUID = s5Approver1
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}

	body := serviceCreateBody(s5Approver1, s5Subject1)
	resp, payload := h.postCertificate("t20-service-owner-create", body, "dev:"+t20ServiceDevice)
	receipt := createReceipt(t, resp, payload)
	requestID := string(receipt.RequestID)

	stored, err := h.store.GetRequest(t.Context(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Audit.SubjectType != domain.SubjectTypeService || stored.Audit.SubjectOwnerUUID != s5Subject1 {
		t.Fatalf("service owner not persisted: %+v", stored.Audit)
	}
	if stored.Audit.ApproverDeviceUUID != s5Approver1 {
		t.Fatalf("primary approver = %q, want %q", stored.Audit.ApproverDeviceUUID, s5Approver1)
	}
	if stored.PrimaryApproverRoute.AllowCrossSubject {
		t.Fatal("owner route must not depend on allow_cross_subject")
	}

	// create, pending list and decide must agree: the owner is routed.
	list := h.pendingFor(t, s5Approver1)
	if len(list.Items) != 1 || string(list.Items[0].RequestID) != requestID {
		t.Fatalf("owner pending inbox = %+v, want request %s", list.Items, requestID)
	}
	resp, payload = h.request(http.MethodGet, "/v1/approvals/"+requestID, "appr:"+s5Approver1, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner pending detail status=%d body=%s", resp.StatusCode, payload)
	}

	resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t20-service-owner-decide")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner decision status=%d body=%s", resp.StatusCode, payload)
	}
}

// T20: a SERVICE request routed to a device that is neither the SERVICE Subject
// nor its owner is rejected with FORBIDDEN, not DEVICE_MISMATCH.
func TestServiceNonOwnerRejected(t *testing.T) {
	h := newS5Harness(t, 1)
	h.addServiceSubject(t, s5Subject1)
	h.policy.decision.ApproverDeviceUUID = s5Approver2
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}

	resp, payload := h.postCertificate("t20-service-nonowner-create",
		serviceCreateBody(s5Approver2, s5Subject1), "dev:"+t20ServiceDevice)
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	// The denial is persisted with the routing reason for audit.
	events := h.store.Events()
	if len(events) == 0 {
		t.Fatal("routing denial did not produce an audit event")
	}
}

// T20: a HUMAN cross-Subject primary route is only accepted when the policy
// switch is on AND the device was resolved by a policy rule or designated
// device. A body-supplied device never qualifies.
func TestHumanCrossSubjectPrimaryRouteMatrix(t *testing.T) {
	tests := []struct {
		name        string
		allowCross  bool
		reason      string
		wantStatus  int
		wantProblem bool
	}{
		{name: "switch off, policy rule", allowCross: false, reason: policy.ApproverRoutingRule + ":cross-team", wantStatus: http.StatusForbidden, wantProblem: true},
		{name: "switch on, explicit body device", allowCross: true, reason: policy.ApproverRoutingExplicit, wantStatus: http.StatusForbidden, wantProblem: true},
		{name: "switch on, policy rule", allowCross: true, reason: policy.ApproverRoutingRule + ":cross-team", wantStatus: http.StatusAccepted},
		{name: "switch on, designated device", allowCross: true, reason: policy.ApproverRoutingDesignated, wantStatus: http.StatusAccepted},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newS5Harness(t, 1)
			h.policy.decision.ApproverDeviceUUID = s5Approver2
			h.policy.decision.PrimaryApproverRoute = domain.ParseApproverRoute(tc.reason, tc.allowCross)

			resp, payload := h.postCertificate("t20-human-matrix-"+string(rune('a'+i)), createBody(s5Approver2), "dev:"+s5Initiator)
			if tc.wantProblem {
				requireProblemCode(t, resp, payload, tc.wantStatus, "FORBIDDEN")
				return
			}
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
			}
			receipt := createReceipt(t, resp, payload)
			if tc.allowCross {
				stored, err := h.store.GetRequest(t.Context(), string(receipt.RequestID))
				if err != nil {
					t.Fatal(err)
				}
				if !stored.PrimaryApproverRoute.AllowCrossSubject {
					t.Fatal("create-time allow_cross_subject snapshot was not persisted")
				}
				if !stored.PrimaryApproverRoute.PolicyAuthorized() {
					t.Fatalf("route = %+v, want policy-authorized", stored.PrimaryApproverRoute)
				}
			}
		})
	}
}

// T20: the shared eligibility path must enforce the same primary-route subject
// rule for pending list and decide, including a body-explicit cross-Subject
// device when the switch is on.
func TestApprovalRoutingDenialAppliesPrimarySubjectRule(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	req := &domain.Request{
		Status:    domain.StatusPending,
		CreatedAt: now,
		Audit: domain.AuditContext{
			SubjectUUID:        s5Subject1,
			SubjectType:        domain.SubjectTypeHuman,
			ApproverDeviceUUID: s5Approver2,
		},
		RequiredApprovals:       1,
		ApproverFallbackEnabled: false,
	}
	device := &domain.Device{UUID: s5Approver2, SubjectUUID: s5Subject2, ClientType: domain.ClientTypeWindowsGUI}

	if canApproveRequest(req, device, nil, now, 15*time.Second, true) {
		t.Fatal("cross-Subject primary route was eligible with the policy switch off")
	}

	req.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteExplicit, AllowCrossSubject: true}
	if canApproveRequest(req, device, nil, now, 15*time.Second, true) {
		t.Fatal("body-explicit cross-Subject device was treated as policy authorization")
	}

	req.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule, RuleName: "cross-team", AllowCrossSubject: true}
	if !canApproveRequest(req, device, nil, now, 15*time.Second, true) {
		t.Fatal("policy-resolved cross-Subject route was not eligible")
	}
}

// T20: allow_cross_subject only affects the primary routing target. It must
// never gate the second approver, whose device belongs to its own Subject.
func TestSecondApproverNotGatedByCrossSubjectSwitch(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.ApproverDeviceUUID = s5Approver1
	h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}
	h.policy.decision.ApproverDeviceUUIDs = []string{s5Approver1, s5Approver2}

	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t20-two-person-first")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first decision status=%d body=%s", resp.StatusCode, payload)
	}

	// The second Subject's routed device is eligible even though
	// allow_cross_subject is false and the request Subject is Subject 1.
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", receipt.Revision+1), "t20-two-person-second")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second decision status=%d body=%s", resp.StatusCode, payload)
	}
}
