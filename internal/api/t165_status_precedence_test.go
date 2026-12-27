package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

type t165RequestAuthDevices struct {
	*fakeDevices
	requests   RequestService
	requestErr error
}

func (f *t165RequestAuthDevices) AuthenticateDeviceWithRequest(ctx context.Context, token, mtlsFingerprint, requestID string) (*domain.Device, *domain.Request, error) {
	device, err := f.fakeDevices.AuthenticateDevice(ctx, token, mtlsFingerprint)
	if err != nil {
		return nil, nil, err
	}
	if f.requestErr != nil {
		return device, nil, f.requestErr
	}
	req, err := f.requests.GetRequest(ctx, requestID)
	if err != nil {
		return device, nil, err
	}
	if req.PurgedAt != nil {
		return device, nil, domain.ErrRequestExpired
	}
	return device, req, nil
}

func newT165FastStatusHarness(t *testing.T) (*s5Harness, *t165RequestAuthDevices) {
	t.Helper()
	var fast *t165RequestAuthDevices
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		base, ok := opts.Devices.(*fakeDevices)
		if !ok {
			t.Fatalf("unexpected device service type %T", opts.Devices)
		}
		fast = &t165RequestAuthDevices{fakeDevices: base, requests: opts.Requests}
		opts.Devices = fast
	})
	return h, fast
}

// T165 A6: the combined status auth/request lookup must preserve the original
// error precedence: auth failures first, then wait_seconds validation, then
// request lookup errors (missing/expired), then request visibility.
func TestT165StatusFastPathErrorPrecedence(t *testing.T) {
	h, fast := newT165FastStatusHarness(t)
	receipt := h.create(s5Approver1)
	missingID := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

	// Auth failure is immediate even with invalid wait_seconds and a missing
	// request.
	resp, payload := h.request(http.MethodGet,
		"/v1/certificates/"+missingID+"?wait_seconds=999", "not-a-device-token", nil, nil)
	requireProblemCode(t, resp, payload, http.StatusUnauthorized, "UNAUTHENTICATED")

	// Missing request + invalid wait_seconds -> wait_seconds validation wins
	// (the legacy path validates wait_seconds before loadRequest).
	resp, payload = h.request(http.MethodGet,
		"/v1/certificates/"+missingID+"?wait_seconds=999", "dev:"+s5Initiator, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusBadRequest, "VALIDATION_FAILED")

	// Without the wait_seconds error the deferred missing-request error is 404.
	resp, payload = h.request(http.MethodGet,
		"/v1/certificates/"+missingID, "dev:"+s5Initiator, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusNotFound, "REQUEST_NOT_FOUND")

	// Forbidden request + invalid wait_seconds -> wait_seconds validation still
	// runs before request visibility (legacy ordering).
	resp, payload = h.request(http.MethodGet,
		"/v1/certificates/"+string(receipt.RequestID)+"?wait_seconds=999", "dev:"+s5Approver2, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusBadRequest, "VALIDATION_FAILED")

	// Valid wait_seconds reaches the visibility check and returns 403.
	resp, payload = h.request(http.MethodGet,
		"/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Approver2, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	// Expired request lookup failure is also deferred behind wait_seconds.
	fast.requestErr = domain.ErrRequestExpired
	resp, payload = h.request(http.MethodGet,
		"/v1/certificates/"+string(receipt.RequestID)+"?wait_seconds=999", "dev:"+s5Initiator, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusBadRequest, "VALIDATION_FAILED")
	resp, payload = h.request(http.MethodGet,
		"/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusGone, "REQUEST_EXPIRED")
}
