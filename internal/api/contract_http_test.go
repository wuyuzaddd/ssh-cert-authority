package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// contractDeviceService is a minimal S2 service double for contract tests.
// It returns contract-shaped results without touching a database.
type contractDeviceService struct{}

func (contractDeviceService) Enroll(_ context.Context, in domain.EnrollInput, _, _, _ string) (*domain.EnrollResult, bool, error) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	return &domain.EnrollResult{
		DeviceUUID:         in.DeviceUUID,
		ClientType:         in.ClientType,
		ApprovalCapable:    true,
		MTLSCertificatePEM: strings.Repeat("A", 80),
		MTLSCAChainPEM:     []string{strings.Repeat("B", 80)},
		DeviceToken:        strings.Repeat("t", 40),
		TokenExpiresAt:     now.Add(15 * time.Minute),
		RegisteredAt:       now,
	}, false, nil
}

func (contractDeviceService) Revoke(_ context.Context, deviceUUID string, _ domain.RevokeInput, _, _ string) (*domain.RevokeResult, bool, error) {
	return &domain.RevokeResult{
		DeviceUUID:          deviceUUID,
		RevokedAt:           time.Date(2026, 12, 9, 8, 1, 0, 0, time.UTC),
		ApprovalCapable:     false,
		CertificatesRevoked: 0,
		KRLVersionPending:   true,
	}, false, nil
}

func (contractDeviceService) AuthenticateDevice(context.Context, string, string) (*domain.Device, error) {
	return nil, domain.ErrDeviceTokenInvalid
}

func (contractDeviceService) GetSubject(context.Context, string) (*domain.Subject, error) {
	return nil, domain.ErrNotFound
}

func (contractDeviceService) GetDevice(_ context.Context, deviceUUID string) (*domain.Device, error) {
	if !domain.IsUUID(deviceUUID) {
		return nil, domain.ErrDeviceNotFound
	}
	return &domain.Device{
		UUID:            deviceUUID,
		Hostname:        "win-alice-01.corp.example.com",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
	}, nil
}

func (contractDeviceService) AuthorizeApprover(context.Context, string) (*domain.Device, error) {
	return nil, domain.ErrForbidden
}

func (contractDeviceService) RecordApprovalActivity(context.Context, string) error { return nil }

func (contractDeviceService) GetDeviceStatus(_ context.Context, deviceUUID string) (*domain.DeviceStatus, error) {
	now := time.Date(2026, 12, 15, 7, 59, 30, 0, time.UTC)
	created := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	account := "alice@corp.example.com"
	return &domain.DeviceStatus{
		DeviceUUID:                      deviceUUID,
		SubjectUUID:                     "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
		SubjectAccount:                  &account,
		ClientType:                      domain.ClientTypeWindowsGUI,
		Platform:                        domain.PlatformWindows,
		Hostname:                        "win-alice-01.corp.example.com",
		ApprovalCapable:                 true,
		LastSeenAt:                      &now,
		Revision:                        3,
		CreatedAt:                       created,
		UpdatedAt:                       now,
		ApprovalIdleRevokeAfterSeconds:  5184000,
		HeartbeatIdleRevokeAfterSeconds: 2592000,
	}, nil
}

func (contractDeviceService) ListDeviceEvents(_ context.Context, deviceUUID string, _ *domain.DeviceEventCursor, _ int) ([]domain.DeviceEvent, error) {
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	return []domain.DeviceEvent{{
		ID:         "e5f6a7b8-c9d0-4e1f-9a2b-3c4d5e6f7081",
		DeviceUUID: deviceUUID,
		EventType:  domain.DeviceEventEnrolled,
		Actor:      "mdm:cmdb-sync",
		Reason:     "Initial device enrollment via MDM one-time token",
		Details: map[string]any{
			"client_type":                "WINDOWS_GUI",
			"platform":                   "WINDOWS",
			"hostname":                   "win-alice-01.corp.example.com",
			"approval_capable":           true,
			"approver_token_ttl_seconds": float64(3600),
			"subject_uuid":               "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
			"approval_capability_policy": "legacy-policy",
		},
		CreatedAt: now,
	}}, nil
}

func assertContractResponse(t *testing.T, docs *contractDocs, method, path string, resp *http.Response, payload []byte, wantStatus int) {
	t.Helper()

	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s status = %d, want %d: %s", method, path, resp.StatusCode, wantStatus, payload)
	}
	status := strconv.Itoa(wantStatus)
	if !docs.responseDeclared(t, method, path, status) {
		t.Fatalf("OpenAPI does not declare response %s for %s %s", status, method, path)
	}
	if wantStatus == http.StatusNotModified {
		if len(payload) != 0 {
			t.Fatalf("304 must not carry a body: %s", payload)
		}
		return
	}
	ref, ok := docs.responseSchemaRef(t, method, path, status)
	if !ok {
		t.Fatalf("OpenAPI response %s for %s %s has no JSON schema", status, method, path)
	}
	contentType := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(contentType, "application/json") && !strings.HasPrefix(contentType, "application/problem+json") {
		t.Fatalf("%s %s content type = %q, want JSON", method, path, contentType)
	}
	if failures := docs.validateRef(t, docs.openAPIPath, ref, decodeJSONValue(t, payload)); len(failures) > 0 {
		t.Fatalf("%s %s response does not match %s:\n%s\nbody: %s",
			method, path, ref, strings.Join(failures, "\n"), payload)
	}
	if strings.HasPrefix(contentType, "application/problem+json") {
		var problem Problem
		if err := json.Unmarshal(payload, &problem); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		if !contractProblemCodes[problem.Code] {
			t.Fatalf("%s %s problem code %q is not in problem.schema.json enum", method, path, problem.Code)
		}
	}
}

func assertContractRequest(t *testing.T, docs *contractDocs, method, path string, body any) {
	t.Helper()

	ref, ok := docs.requestSchemaRef(t, method, path)
	if !ok {
		t.Fatalf("OpenAPI request for %s %s has no JSON schema", method, path)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if failures := docs.validateRef(t, docs.openAPIPath, ref, decodeJSONValue(t, raw)); len(failures) > 0 {
		t.Fatalf("%s %s request does not match %s:\n%s\nbody: %s",
			method, path, ref, strings.Join(failures, "\n"), raw)
	}
}

// TestContractRequestFixturesMatchSchemas keeps the HTTP drivers honest: every
// request used by the API tests must be a valid instance of the frozen schema.
func TestContractRequestFixturesMatchSchemas(t *testing.T) {
	docs := loadContractDocs(t)
	h := newS5Harness(t, 1)
	requestID := "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123"

	assertContractRequest(t, docs, http.MethodPost, "/v1/certificates", createBody(s5Approver1))
	assertContractRequest(t, docs, http.MethodPost, "/v1/approvals/{request_id}/decision",
		h.signedDecision(s5Approver1, requestID, "APPROVE", 1))
	assertContractRequest(t, docs, http.MethodPost, "/v1/devices/enroll", contract.DeviceEnrollmentRequest{
		DeviceUUID:     contract.UUID(s5Initiator),
		Hostname:       "win-gui-01",
		Platform:       contract.PlatformWindows,
		ClientType:     contract.ClientTypeWindowsGUI,
		SubjectUUID:    contract.UUID(s5Subject1),
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         "-----BEGIN CERTIFICATE REQUEST-----\n" + strings.Repeat("MIIB", 32) + "\n-----END CERTIFICATE REQUEST-----\n",
	})
	assertContractRequest(t, docs, http.MethodPost, "/v1/devices/{device_uuid}/revoke",
		contract.DeviceRevocationRequest{Reason: "lost device"})
	bgNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	assertContractRequest(t, docs, http.MethodPost, "/v1/break-glass/entitlements",
		contract.BreakGlassEntitlementCreateRequest{
			SubjectUUID: contract.UUID("c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f"),
			TargetUUIDs: []contract.UUID{"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"},
			TTLSeconds:  86400,
			NotBefore:   bgNow,
			NotAfter:    bgNow.Add(5 * 24 * time.Hour),
			ApprovedBy:  "alice.admin@corp.example.com",
			Reason:      "Regional CA outage contingency",
		})
	assertContractRequest(t, docs, http.MethodPost, "/v1/break-glass/entitlements/{entitlement_id}/revoke",
		contract.BreakGlassEntitlementRevokeRequest{Reason: "Primary CA restored"})
}

// TestImplementedResponsesMatchContract drives every S2-S5 handler through its
// success and error paths and validates the wire response against the real
// OpenAPI response schema and the problem taxonomy.
func TestImplementedResponsesMatchContract(t *testing.T) {
	docs := loadContractDocs(t)

	t.Run("create certificate", func(t *testing.T) {
		h := newS5Harness(t, 1)
		resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
			createBody(s5Approver1), map[string]string{"Idempotency-Key": "contract-create-0001"})
		assertContractResponse(t, docs, http.MethodPost, "/v1/certificates", resp, payload, http.StatusAccepted)
	})

	t.Run("create rejects missing token", func(t *testing.T) {
		h := newS5Harness(t, 1)
		resp, payload := h.request(http.MethodPost, "/v1/certificates", "", createBody(s5Approver1),
			map[string]string{"Idempotency-Key": "contract-create-0002"})
		assertContractResponse(t, docs, http.MethodPost, "/v1/certificates", resp, payload, http.StatusUnauthorized)
	})

	t.Run("create rejects missing idempotency key", func(t *testing.T) {
		h := newS5Harness(t, 1)
		resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, createBody(s5Approver1), nil)
		assertContractResponse(t, docs, http.MethodPost, "/v1/certificates", resp, payload, http.StatusBadRequest)
	})

	t.Run("create rejects invalid public key", func(t *testing.T) {
		h := newS5Harness(t, 1)
		body := createBody(s5Approver1)
		body.PublicKey = "not-an-openssh-key"
		resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, body,
			map[string]string{"Idempotency-Key": "contract-create-0003"})
		assertContractResponse(t, docs, http.MethodPost, "/v1/certificates", resp, payload, http.StatusUnprocessableEntity)
	})

	t.Run("create rejects policy denial", func(t *testing.T) {
		h := newS5Harness(t, 1)
		h.policy.decision = policy.Denied("contract-policy", policy.ReasonTargetNotAllowed)
		resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, createBody(s5Approver1),
			map[string]string{"Idempotency-Key": "contract-create-0004"})
		assertContractResponse(t, docs, http.MethodPost, "/v1/certificates", resp, payload, http.StatusForbidden)
	})

	t.Run("status pending and issued", func(t *testing.T) {
		h := newS5Harness(t, 1)
		receipt := h.create(s5Approver1)
		requestID := string(receipt.RequestID)

		resp, payload := h.status(requestID)
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusOK)
		var status contract.CertificateStatusResponse
		if err := json.Unmarshal(payload, &status); err != nil {
			t.Fatal(err)
		}

		resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
			h.signedDecision(s5Approver1, requestID, "APPROVE", status.Revision), "contract-decide-0001")
		assertContractResponse(t, docs, http.MethodPost, "/v1/approvals/{request_id}/decision", resp, payload, http.StatusOK)

		resp, payload = h.status(requestID)
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusOK)
		var issued contract.CertificateStatusResponse
		if err := json.Unmarshal(payload, &issued); err != nil {
			t.Fatal(err)
		}
		if issued.Status != contract.RequestStatusIssued || issued.Certificate == nil {
			t.Fatalf("issued status = %+v", issued)
		}

		resp, payload = h.request(http.MethodGet, "/v1/certificates/"+requestID, "dev:"+s5Initiator, nil,
			map[string]string{"If-None-Match": resp.Header.Get("ETag")})
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusNotModified)
	})

	t.Run("status errors", func(t *testing.T) {
		h := newS5Harness(t, 1)
		resp, payload := h.status("not-a-uuid")
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusBadRequest)

		resp, payload = h.status("99999999-9999-4999-8999-999999999999")
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusNotFound)

		receipt := h.create(s5Approver1)
		resp, payload = h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Headless, nil, nil)
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusForbidden)
	})

	t.Run("status gone after purge", func(t *testing.T) {
		h := newS5Harness(t, 1)
		receipt := h.create(s5Approver1)
		h.advance(3 * time.Minute)
		if n, err := h.svc.ExpireDue(context.Background(), 10); err != nil || n != 1 {
			t.Fatalf("ExpireDue = %d, %v", n, err)
		}
		h.advance(31 * time.Minute)
		if n, err := h.svc.PurgeExpired(context.Background(), 30*time.Minute, 10); err != nil || n != 1 {
			t.Fatalf("PurgeExpired = %d, %v", n, err)
		}
		resp, payload := h.status(string(receipt.RequestID))
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusGone)
	})

	t.Run("pending list and detail", func(t *testing.T) {
		h := newS5Harness(t, 1)
		receipt := h.create(s5Approver1)
		requestID := string(receipt.RequestID)

		resp, payload := h.request(http.MethodGet, "/v1/approvals/pending", "appr:"+s5Approver1, nil, nil)
		assertContractResponse(t, docs, http.MethodGet, "/v1/approvals/pending", resp, payload, http.StatusOK)

		resp, payload = h.request(http.MethodGet, "/v1/approvals/"+requestID, "appr:"+s5Approver1, nil, nil)
		assertContractResponse(t, docs, http.MethodGet, "/v1/approvals/{request_id}", resp, payload, http.StatusOK)

		resp, payload = h.request(http.MethodGet, "/v1/approvals/pending", "", nil, nil)
		assertContractResponse(t, docs, http.MethodGet, "/v1/approvals/pending", resp, payload, http.StatusUnauthorized)

		resp, payload = h.request(http.MethodGet, "/v1/approvals/pending", "appr:"+s5Headless, nil, nil)
		assertContractResponse(t, docs, http.MethodGet, "/v1/approvals/pending", resp, payload, http.StatusForbidden)

		resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
			h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "contract-decide-0002")
		assertContractResponse(t, docs, http.MethodPost, "/v1/approvals/{request_id}/decision", resp, payload, http.StatusOK)

		resp, payload = h.request(http.MethodGet, "/v1/approvals/"+requestID, "appr:"+s5Approver1, nil, nil)
		assertContractResponse(t, docs, http.MethodGet, "/v1/approvals/{request_id}", resp, payload, http.StatusConflict)
	})

	t.Run("decision errors", func(t *testing.T) {
		h := newS5Harness(t, 1)
		receipt := h.create(s5Approver1)
		requestID := string(receipt.RequestID)

		resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
			decisionBody(s5Approver1, "APPROVE", receipt.Revision), "contract-decide-0003")
		assertContractResponse(t, docs, http.MethodPost, "/v1/approvals/{request_id}/decision", resp, payload, http.StatusForbidden)

		resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
			h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision+7), "contract-decide-0004")
		assertContractResponse(t, docs, http.MethodPost, "/v1/approvals/{request_id}/decision", resp, payload, http.StatusConflict)

		deny := h.signedDecision(s5Approver1, requestID, "DENY", receipt.Revision)
		deny.Reason = ""
		resp, payload = h.postDecision(requestID, "appr:"+s5Approver1, deny, "contract-decide-0005")
		assertContractResponse(t, docs, http.MethodPost, "/v1/approvals/{request_id}/decision", resp, payload, http.StatusUnprocessableEntity)
	})

	t.Run("device enrollment and revocation", func(t *testing.T) {
		handler := NewHandlerWithDevices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), DeviceOptions{
			Service: contractDeviceService{},
			Admin:   func(token string) (string, error) { return "admin@corp.example.com", nil },
		})

		enroll := contract.DeviceEnrollmentRequest{
			DeviceUUID:     contract.UUID(s5Initiator),
			Hostname:       "win-gui-01",
			Platform:       contract.PlatformWindows,
			ClientType:     contract.ClientTypeWindowsGUI,
			SubjectUUID:    contract.UUID(s5Subject1),
			SubjectAccount: "alice@corp.example.com",
			CSRPEM:         "-----BEGIN CERTIFICATE REQUEST-----\n" + strings.Repeat("MIIB", 32) + "\n-----END CERTIFICATE REQUEST-----\n",
		}
		raw, err := json.Marshal(enroll)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/devices/enroll", strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer enrollment-token")
		req.Header.Set("Idempotency-Key", "contract-enroll-0001")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertContractResponse(t, docs, http.MethodPost, "/v1/devices/enroll", rec.Result(), rec.Body.Bytes(), http.StatusCreated)

		req = httptest.NewRequest(http.MethodPost, "/v1/devices/enroll", strings.NewReader(string(raw)))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertContractResponse(t, docs, http.MethodPost, "/v1/devices/enroll", rec.Result(), rec.Body.Bytes(), http.StatusUnauthorized)

		revoke := contract.DeviceRevocationRequest{Reason: "lost device"}
		raw, err = json.Marshal(revoke)
		if err != nil {
			t.Fatal(err)
		}
		path := "/v1/devices/" + s5Initiator + "/revoke"
		req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer admin-token")
		req.Header.Set("Idempotency-Key", "contract-revoke-0001")
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertContractResponse(t, docs, http.MethodPost, "/v1/devices/{device_uuid}/revoke", rec.Result(), rec.Body.Bytes(), http.StatusAccepted)

		req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertContractResponse(t, docs, http.MethodPost, "/v1/devices/{device_uuid}/revoke", rec.Result(), rec.Body.Bytes(), http.StatusUnauthorized)

		statusReq := httptest.NewRequest(http.MethodGet, "/v1/devices/"+s5Initiator, nil)
		statusReq.Header.Set("Authorization", "Bearer admin-token")
		statusRec := httptest.NewRecorder()
		handler.ServeHTTP(statusRec, statusReq)
		assertContractResponse(t, docs, http.MethodGet, "/v1/devices/{device_uuid}", statusRec.Result(), statusRec.Body.Bytes(), http.StatusOK)

		eventsReq := httptest.NewRequest(http.MethodGet, "/v1/devices/"+s5Initiator+"/events?limit=50", nil)
		eventsReq.Header.Set("Authorization", "Bearer admin-token")
		eventsRec := httptest.NewRecorder()
		handler.ServeHTTP(eventsRec, eventsReq)
		assertContractResponse(t, docs, http.MethodGet, "/v1/devices/{device_uuid}/events", eventsRec.Result(), eventsRec.Body.Bytes(), http.StatusOK)

		eventsReq = httptest.NewRequest(http.MethodGet, "/v1/devices/"+s5Initiator+"/events?limit=0", nil)
		eventsReq.Header.Set("Authorization", "Bearer admin-token")
		eventsRec = httptest.NewRecorder()
		handler.ServeHTTP(eventsRec, eventsReq)
		assertContractResponse(t, docs, http.MethodGet, "/v1/devices/{device_uuid}/events", eventsRec.Result(), eventsRec.Body.Bytes(), http.StatusBadRequest)
	})

	t.Run("break glass entitlement create get revoke", func(t *testing.T) {
		store := memory.New()
		bgNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
		bgClock := bgNow
		bgService := domain.NewBreakGlassService(store, slog.New(slog.NewTextHandler(io.Discard, nil))).
			WithClock(func() time.Time { return bgClock })
		admin := func(string) (string, error) { return "admin@corp.example.com", nil }
		handler := NewHandlerWithAll(nil, nil, DeviceOptions{Admin: admin}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{
			Service: bgService,
			Admin:   admin,
		})
		doJSON := func(method, path string, body any, idemKey string) (*http.Response, []byte) {
			var reader io.Reader
			if body != nil {
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				reader = strings.NewReader(string(raw))
			}
			req := httptest.NewRequest(method, path, reader)
			req.Header.Set("Authorization", "Bearer admin-token")
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			if idemKey != "" {
				req.Header.Set("Idempotency-Key", idemKey)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), rec.Body.Bytes()
		}

		createReq := contract.BreakGlassEntitlementCreateRequest{
			SubjectUUID: contract.UUID("c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f"),
			TargetUUIDs: []contract.UUID{"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"},
			TTLSeconds:  86400,
			NotBefore:   bgNow,
			NotAfter:    bgNow.Add(5 * 24 * time.Hour),
			ApprovedBy:  "alice.admin@corp.example.com",
			Reason:      "Regional CA outage contingency",
		}
		resp, payload := doJSON(http.MethodPost, "/v1/break-glass/entitlements", createReq, "contract-bg-create-0001")
		assertContractResponse(t, docs, http.MethodPost, "/v1/break-glass/entitlements", resp, payload, http.StatusCreated)
		var created contract.BreakGlassEntitlement
		if err := json.Unmarshal(payload, &created); err != nil {
			t.Fatal(err)
		}

		// Same key + body replay is a 201 with recomputed status.
		bgClock = bgNow.Add(6 * 24 * time.Hour)
		resp, payload = doJSON(http.MethodPost, "/v1/break-glass/entitlements", createReq, "contract-bg-create-0001")
		assertContractResponse(t, docs, http.MethodPost, "/v1/break-glass/entitlements", resp, payload, http.StatusCreated)
		var replay contract.BreakGlassEntitlement
		if err := json.Unmarshal(payload, &replay); err != nil {
			t.Fatal(err)
		}
		if replay.Status != contract.BreakGlassEntitlementStatusExpired {
			t.Fatalf("replayed status = %s, want EXPIRED", replay.Status)
		}

		// Invalid body is 400 VALIDATION_FAILED.
		invalidCreate := createReq
		invalidCreate.NotAfter = createReq.NotBefore.Add(16 * 24 * time.Hour)
		resp, payload = doJSON(http.MethodPost, "/v1/break-glass/entitlements", invalidCreate, "contract-bg-create-0002")
		assertContractResponse(t, docs, http.MethodPost, "/v1/break-glass/entitlements", resp, payload, http.StatusBadRequest)

		bgClock = bgNow
		getPath := "/v1/break-glass/entitlements/" + string(created.EntitlementID)
		resp, payload = doJSON(http.MethodGet, getPath, nil, "")
		assertContractResponse(t, docs, http.MethodGet, "/v1/break-glass/entitlements/{entitlement_id}", resp, payload, http.StatusOK)

		resp, payload = doJSON(http.MethodGet, "/v1/break-glass/entitlements/does-not-exist", nil, "")
		assertContractResponse(t, docs, http.MethodGet, "/v1/break-glass/entitlements/{entitlement_id}", resp, payload, http.StatusNotFound)

		revokeReq := contract.BreakGlassEntitlementRevokeRequest{Reason: "Primary CA restored"}
		resp, payload = doJSON(http.MethodPost, getPath+"/revoke", revokeReq, "contract-bg-revoke-0001")
		assertContractResponse(t, docs, http.MethodPost, "/v1/break-glass/entitlements/{entitlement_id}/revoke", resp, payload, http.StatusOK)

		resp, payload = doJSON(http.MethodPost, getPath+"/revoke", revokeReq, "contract-bg-revoke-0002")
		assertContractResponse(t, docs, http.MethodPost, "/v1/break-glass/entitlements/{entitlement_id}/revoke", resp, payload, http.StatusConflict)
		requireProblemCode(t, resp, payload, http.StatusConflict, "BREAK_GLASS_ENTITLEMENT_ALREADY_REVOKED")

		conflictReq := contract.BreakGlassEntitlementRevokeRequest{Reason: "different"}
		resp, payload = doJSON(http.MethodPost, getPath+"/revoke", conflictReq, "contract-bg-revoke-0001")
		assertContractResponse(t, docs, http.MethodPost, "/v1/break-glass/entitlements/{entitlement_id}/revoke", resp, payload, http.StatusConflict)
		requireProblemCode(t, resp, payload, http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	})
}

// TestOpenAPIOperationsAreOwned covers every contract operation exactly once:
// S2-S6 endpoints reach a real handler (never the 501 stub), while the S7 audit
// endpoint keeps the contract stub.
func TestOpenAPIOperationsAreOwned(t *testing.T) {
	docs := loadContractDocs(t)

	implemented := map[string]bool{
		"POST /v1/certificates":                                     true,
		"GET /v1/certificates/{request_id}":                         true,
		"GET /v1/approvals/pending":                                 true,
		"GET /v1/approvals/{request_id}":                            true,
		"POST /v1/approvals/{request_id}/decision":                  true,
		"POST /v1/devices/enroll":                                   true,
		"GET /v1/devices/{device_uuid}":                             true,
		"GET /v1/devices/{device_uuid}/events":                      true,
		"POST /v1/devices/{device_uuid}/revoke":                     true,
		"GET /v1/ca/public-keys":                                    true,
		"GET /v1/revocations/krl":                                   true,
		"POST /v1/audit/events":                                     true,
		"POST /v1/break-glass/entitlements":                         true,
		"GET /v1/break-glass/entitlements/{entitlement_id}":         true,
		"POST /v1/break-glass/entitlements/{entitlement_id}/revoke": true,
	}
	unimplemented := map[string]bool{}

	certHandler := newS5Harness(t, 1).server.Config.Handler
	deviceHandler := NewHandlerWithDevices(nil, nil, DeviceOptions{
		Service: contractDeviceService{},
		Admin:   func(string) (string, error) { return "admin", nil },
	})
	trustHarness := newTrustAPIHarness(t, false)
	trustHarness.addKey(t, "ca-2026-01")
	trustHandler := trustHarness.handler
	auditHandler := NewHandlerWithAll(nil, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{
		Service: contractAuditService{},
		Devices: &fakeDevices{byUUID: map[string]*domain.Device{}},
	}, BreakGlassOptions{})
	breakGlassHandler := NewHandlerWithAll(nil, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{
		Service: contractBreakGlassService{},
		Admin:   func(string) (string, error) { return "admin", nil },
	})
	stubHandler := NewHandler(nil, nil)

	seen := make(map[string]bool)
	for _, op := range docs.operations() {
		key := op.Method + " " + op.Path
		seen[key] = true
		handler := certHandler
		switch {
		case unimplemented[key]:
			handler = stubHandler
		case strings.Contains(key, "/devices/"):
			handler = deviceHandler
		case strings.HasPrefix(key, "GET /v1/ca/"), strings.HasPrefix(key, "GET /v1/revocations/"):
			handler = trustHandler
		case key == "POST /v1/audit/events":
			handler = auditHandler
		case strings.HasPrefix(key, "POST /v1/break-glass/"), strings.HasPrefix(key, "GET /v1/break-glass/"):
			handler = breakGlassHandler
		case implemented[key]:
			handler = certHandler
		default:
			t.Fatalf("OpenAPI operation %s is not classified as implemented or 501", key)
		}

		path := strings.ReplaceAll(op.Path, "{request_id}", "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123")
		path = strings.ReplaceAll(path, "{device_uuid}", s5Initiator)
		path = strings.ReplaceAll(path, "{entitlement_id}", "bge-2026-12-15-001")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(op.Method, path, nil))

		if implemented[key] && rec.Code == http.StatusNotImplemented {
			t.Fatalf("%s is implemented but still routed to the 501 stub", key)
		}
		if unimplemented[key] && rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s is not implemented yet but returned %d, want 501", key, rec.Code)
		}
	}

	for key := range implemented {
		if !seen[key] {
			t.Fatalf("implemented operation %s is no longer in the OpenAPI contract", key)
		}
	}
	for key := range unimplemented {
		if !seen[key] {
			t.Fatalf("unimplemented operation %s is no longer in the OpenAPI contract", key)
		}
	}
	if len(seen) != len(implemented)+len(unimplemented) {
		t.Fatalf("OpenAPI declares %d operations, classified %d", len(seen), len(implemented)+len(unimplemented))
	}
}

type contractBreakGlassService struct{}

func (contractBreakGlassService) Create(context.Context, domain.BreakGlassEntitlementInput, string, string, string) (*domain.BreakGlassEntitlement, bool, error) {
	return nil, false, domain.ErrForbidden
}

func (contractBreakGlassService) GetEntitlement(context.Context, string) (*domain.BreakGlassEntitlement, error) {
	return nil, domain.ErrBreakGlassEntitlementNotFound
}

func (contractBreakGlassService) Revoke(context.Context, string, string, string, string, string) (*domain.BreakGlassEntitlementRevocationResponse, bool, error) {
	return nil, false, domain.ErrBreakGlassEntitlementNotFound
}

type contractAuditService struct{}

func (contractAuditService) IngestBatch(context.Context, *domain.Device, *audit.ParsedBatch) (*domain.AuditIngestResult, error) {
	return &domain.AuditIngestResult{Receipt: domain.AuditBatchReceipt{Rejected: []domain.AuditRejection{}}}, nil
}
