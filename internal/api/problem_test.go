package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestWriteDomainProblemMappings(t *testing.T) {
	docs := loadContractDocs(t)
	tests := []struct {
		name       string
		err        error
		ctx        problemContext
		wantStatus int
		wantCode   string
	}{
		{name: "device revoked in device flow", err: domain.ErrDeviceRevoked, ctx: problemDevice, wantStatus: http.StatusForbidden, wantCode: "FORBIDDEN"},
		{name: "device revoked in certificate flow", err: domain.ErrDeviceRevoked, ctx: problemCertificate, wantStatus: http.StatusUnauthorized, wantCode: "UNAUTHENTICATED"},
		{name: "device not found", err: domain.ErrDeviceNotFound, ctx: problemDevice, wantStatus: http.StatusNotFound, wantCode: "REQUEST_NOT_FOUND"},
		{name: "request not found", err: domain.ErrNotFound, ctx: problemCertificate, wantStatus: http.StatusNotFound, wantCode: "REQUEST_NOT_FOUND"},
		{name: "invalid CSR", err: domain.ErrCSRInvalid, ctx: problemDevice, wantStatus: http.StatusUnprocessableEntity, wantCode: "PUBLIC_KEY_INVALID"},
		{name: "device already registered", err: domain.ErrDeviceAlreadyExists, ctx: problemDevice, wantStatus: http.StatusConflict, wantCode: "VALIDATION_FAILED"},
		{name: "device subject mismatch", err: domain.ErrSubjectMismatch, ctx: problemDevice, wantStatus: http.StatusUnprocessableEntity, wantCode: "VALIDATION_FAILED"},
		{name: "enrollment token invalid", err: domain.ErrEnrollmentTokenInvalid, ctx: problemDevice, wantStatus: http.StatusUnauthorized, wantCode: "UNAUTHENTICATED"},
		{name: "revision conflict device", err: domain.ErrRevisionConflict, ctx: problemDevice, wantStatus: http.StatusConflict, wantCode: "REVISION_CONFLICT"},
		{name: "revision conflict certificate", err: domain.ErrRevisionConflict, ctx: problemCertificate, wantStatus: http.StatusConflict, wantCode: "REVISION_CONFLICT"},
		{name: "idempotency conflict device", err: domain.ErrIdempotencyConflict, ctx: problemDevice, wantStatus: http.StatusConflict, wantCode: "IDEMPOTENCY_CONFLICT"},
		{name: "idempotency conflict certificate", err: domain.ErrIdempotencyConflict, ctx: problemCertificate, wantStatus: http.StatusConflict, wantCode: "IDEMPOTENCY_CONFLICT"},
		{name: "request expired", err: domain.ErrRequestExpired, ctx: problemCertificate, wantStatus: http.StatusGone, wantCode: "REQUEST_EXPIRED"},
		{name: "not pending", err: domain.ErrRequestNotPending, ctx: problemCertificate, wantStatus: http.StatusConflict, wantCode: "APPROVAL_ALREADY_DECIDED"},
		{name: "duplicate approval", err: domain.ErrDuplicateApproval, ctx: problemCertificate, wantStatus: http.StatusConflict, wantCode: "APPROVAL_ALREADY_DECIDED"},
		{name: "deny reason missing", err: domain.ErrDenyReasonRequired, ctx: problemCertificate, wantStatus: http.StatusUnprocessableEntity, wantCode: "VALIDATION_FAILED"},
		{name: "invalid principal", err: domain.ErrInvalidPrincipal, ctx: problemCertificate, wantStatus: http.StatusUnprocessableEntity, wantCode: "PRINCIPAL_INVALID"},
		{name: "ttl out of policy", err: domain.ErrTTLOutOfPolicy, ctx: problemCertificate, wantStatus: http.StatusUnprocessableEntity, wantCode: "TTL_OUT_OF_POLICY"},
		{name: "invalid request device", err: domain.ErrInvalidRequest, ctx: problemDevice, wantStatus: http.StatusUnprocessableEntity, wantCode: "VALIDATION_FAILED"},
		{name: "invalid request certificate", err: domain.ErrInvalidRequest, ctx: problemCertificate, wantStatus: http.StatusUnprocessableEntity, wantCode: "VALIDATION_FAILED"},
		{name: "unknown device", err: errors.New("boom"), ctx: problemDevice, wantStatus: http.StatusInternalServerError, wantCode: "INTERNAL_ERROR"},
		{name: "unknown certificate", err: errors.New("boom"), ctx: problemCertificate, wantStatus: http.StatusInternalServerError, wantCode: "INTERNAL_ERROR"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/v1/test", nil)
			writeDomainProblem(rec, req, tc.err, tc.ctx)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			var problem Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if problem.Code != tc.wantCode {
				t.Fatalf("code = %s, want %s", problem.Code, tc.wantCode)
			}
			if !contractProblemCodes[problem.Code] {
				t.Fatalf("code %s is not in problem.schema.json enum", problem.Code)
			}
			failures := docs.validateRef(t, docs.openAPIPath, "../schemas/problem.schema.json",
				decodeJSONValue(t, rec.Body.Bytes()))
			if len(failures) > 0 {
				t.Fatalf("problem is not contract-valid:\n%s", strings.Join(failures, "\n"))
			}
		})
	}
}
