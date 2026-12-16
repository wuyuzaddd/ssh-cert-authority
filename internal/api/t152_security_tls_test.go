package api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const t152TokenSecret = "0123456789abcdef0123456789abcdef"

func t152JWT(t *testing.T, header map[string]any, claims map[string]any) string {
	t.Helper()
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	head := encode(header)
	payload := encode(claims)
	if header["alg"] == "none" {
		return head + "." + payload + "."
	}
	mac := hmac.New(sha256.New, []byte(t152TokenSecret))
	mac.Write([]byte(head + "." + payload))
	return head + "." + payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func t152DeviceClaims(deviceUUID, fp string) map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"sub": deviceUUID, "aud": "sshca-device", "role": "cli",
		"mtls_fingerprint_sha256": fp, "iss": "sshca",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "t152-jti",
	}
}

func t152TamperSignature(t *testing.T, token string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	idx := strings.IndexByte(alphabet, token[len(token)-1])
	if idx < 0 {
		t.Fatalf("token has invalid base64url final character: %q", token[len(token)-1])
	}
	return token[:len(token)-1] + string(alphabet[(idx+4)%len(alphabet)])
}

func t152AdminClaims() map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"sub": "admin@corp.example.com", "aud": "sshca-admin", "role": "admin",
		"iss": "sshca", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "t152-admin-jti",
	}
}

func t152ApproverClaims(deviceUUID, fp string) map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"sub": "CORP\\alice", "aud": "sshca-approver", "role": "approver",
		"device_uuid": deviceUUID, "amr": "WINDOWS_HELLO",
		"auth_time": now.Unix(), "mtls_fingerprint_sha256": fp, "iss": "sshca",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "t152-approver-jti",
	}
}

func t152Problem(t *testing.T, raw []byte) api.Problem {
	t.Helper()
	var problem api.Problem
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, raw)
	}
	return problem
}

func t152EnrollGUI(t *testing.T, h *tlsHarness, deviceUUID, idemPrefix string) (*contract.DeviceEnrollmentResponse, []byte, string) {
	t.Helper()
	csr, key := makeCSR(t)
	enrolled, status := h.enroll(deviceUUID, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(deviceUUID, string(domain.ClientTypeWindowsGUI)), csr, idemPrefix)
	if status != http.StatusCreated || enrolled == nil {
		t.Fatalf("enroll %s status = %d", deviceUUID, status)
	}
	device, err := h.store.GetDevice(context.Background(), deviceUUID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enrolled.MTLSCertificatePEM, "PRIVATE KEY") {
		t.Fatal("enrollment response contains private key material")
	}
	return enrolled, key, device.MTLSFingerprintSHA256
}

func TestT152TLSBoundaryAndTokenNegatives(t *testing.T) {
	h := newTLSHarness(t)
	deviceA := "d1520000-0000-4000-8000-0000000000a1"
	deviceB := "d1520000-0000-4000-8000-0000000000b2"
	enrolledA, keyA, fpA := t152EnrollGUI(t, h, deviceA, "t152-enroll-a-0001")
	enrolledB, keyB, fpB := t152EnrollGUI(t, h, deviceB, "t152-enroll-b-0001")
	clientA := h.clientWithCert(enrolledA.MTLSCertificatePEM, keyA)
	clientB := h.clientWithCert(enrolledB.MTLSCertificatePEM, keyB)
	noCert := h.server.Client()
	statusPathA := "/v1/devices/" + deviceA
	statusPathB := "/v1/devices/" + deviceB

	t.Run("missing and wrong mTLS certificates are rejected", func(t *testing.T) {
		code, raw := h.do(noCert, http.MethodGet, statusPathA, enrolledA.DeviceToken, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("missing mTLS status = %d, want 401: %s", code, raw)
		}
		requireProblemCode(t, raw, "UNAUTHENTICATED")

		// A valid device token paired with another device's certificate fails
		// the token/fingerprint and stored-device binding.
		code, raw = h.do(clientB, http.MethodGet, statusPathA, enrolledA.DeviceToken, nil, "")
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("wrong device cert status = %d, want 401/403: %s", code, raw)
		}
		if strings.Contains(string(raw), enrolledA.DeviceToken) {
			t.Fatal("auth failure response echoed the bearer token")
		}

		// A certificate signed by a different device CA must fail the TLS
		// handshake before any HTTP handler runs.
		otherCA, err := deviceca.NewEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		csr, otherKey := makeCSR(t)
		otherCert, err := otherCA.IssueClientCertificate(csr, deviceA, "win-gui-01", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		wrongCA := h.clientWithCert(otherCert.CertPEM, otherKey)
		resp, err := wrongCA.Get(h.server.URL + statusPathA)
		if err == nil {
			resp.Body.Close()
			t.Fatal("certificate from a different CA completed the TLS handshake")
		}
	})

	t.Run("token tamper expiry alg role audience issuer and claim negatives", func(t *testing.T) {
		now := time.Now().UTC()
		baseHeader := map[string]any{"alg": "HS256", "typ": "JWT"}
		valid := t152DeviceClaims(deviceA, fpA)

		cases := []struct {
			name  string
			token string
		}{
			{"tampered signature", enrolledA.DeviceToken + "x"},
			{"alg none", t152JWT(t, map[string]any{"alg": "none", "typ": "JWT"}, valid)},
			{"expired", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				c["exp"] = now.Add(-time.Second).Unix()
				return c
			}())},
			{"exp at exact boundary", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				c["exp"] = time.Now().Unix()
				return c
			}())},
			{"wrong issuer", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				c["iss"] = "evil"
				return c
			}())},
			{"wrong audience", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				c["aud"] = "sshca-admin"
				return c
			}())},
			{"wrong role", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				c["role"] = "admin"
				return c
			}())},
			{"wrong fingerprint", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpB)
				return c
			}())},
			{"missing fingerprint", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				delete(c, "mtls_fingerprint_sha256")
				return c
			}())},
			{"missing exp", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				delete(c, "exp")
				return c
			}())},
			{"future iat", t152JWT(t, baseHeader, func() map[string]any {
				c := t152DeviceClaims(deviceA, fpA)
				c["iat"] = now.Add(2 * time.Minute).Unix()
				return c
			}())},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				code, raw := h.do(clientA, http.MethodGet, statusPathA, tc.token, nil, "")
				if code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401: %s", code, raw)
				}
				requireProblemCode(t, raw, "UNAUTHENTICATED")
				if tc.token != "" && strings.Contains(string(raw), tc.token) {
					t.Fatal("problem response echoed the token")
				}
			})
		}

		// An admin token is not a device token for certificate issuance.
		body, _ := json.Marshal(t152CertBody())
		code, raw := h.do(clientA, http.MethodPost, "/v1/certificates", h.adminTok, body, "t152-admin-on-device-plain")
		if code != http.StatusUnauthorized {
			t.Fatalf("admin token on certificate create status = %d, want 401: %s", code, raw)
		}
		requireProblemCode(t, raw, "UNAUTHENTICATED")
	})

	t.Run("admin and approver HTTP token negative matrices", func(t *testing.T) {
		now := time.Now().UTC()
		baseHeader := map[string]any{"alg": "HS256", "typ": "JWT"}
		adminPath := "/v1/devices/" + deviceA + "/revoke"
		revokeBody := []byte(`{"reason":"stolen"}`)
		approverPath := "/v1/approvals/pending"

		adminCases := []struct {
			name  string
			token string
		}{
			{"expired", t152JWT(t, baseHeader, func() map[string]any {
				c := t152AdminClaims()
				c["exp"] = now.Add(-time.Second).Unix()
				return c
			}())},
			{"tampered", t152TamperSignature(t, t152JWT(t, baseHeader, t152AdminClaims()))},
			{"wrong issuer", t152JWT(t, baseHeader, func() map[string]any {
				c := t152AdminClaims()
				c["iss"] = "evil"
				return c
			}())},
			{"wrong audience", t152JWT(t, baseHeader, func() map[string]any {
				c := t152AdminClaims()
				c["aud"] = "sshca-approver"
				return c
			}())},
			{"wrong role", t152JWT(t, baseHeader, func() map[string]any {
				c := t152AdminClaims()
				c["role"] = "approver"
				return c
			}())},
			{"device token as admin", enrolledA.DeviceToken},
			{"approver token as admin", func() string {
				tok, _, err := h.tokens.IssueApproverToken("CORP\\alice", deviceA, "WINDOWS_HELLO", fpA)
				if err != nil {
					t.Fatal(err)
				}
				return tok
			}()},
		}
		for i, tc := range adminCases {
			t.Run("admin "+tc.name, func(t *testing.T) {
				code, raw := h.do(clientA, http.MethodPost, adminPath, tc.token, revokeBody, "t152-admin-neg-"+string(rune('a'+i))+"001")
				if code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401: %s", code, raw)
				}
				requireProblemCode(t, raw, "UNAUTHENTICATED")
				device, err := h.store.GetDevice(context.Background(), deviceA)
				if err != nil || device.Revoked() {
					t.Fatalf("rejected admin token revoked device: %+v err=%v", device, err)
				}
			})
		}

		approverCases := []struct {
			name  string
			token string
		}{
			{"expired", t152JWT(t, baseHeader, func() map[string]any {
				c := t152ApproverClaims(deviceA, fpA)
				c["exp"] = now.Add(-time.Second).Unix()
				return c
			}())},
			{"tampered", t152TamperSignature(t, t152JWT(t, baseHeader, t152ApproverClaims(deviceA, fpA)))},
			{"wrong issuer", t152JWT(t, baseHeader, func() map[string]any {
				c := t152ApproverClaims(deviceA, fpA)
				c["iss"] = "evil"
				return c
			}())},
			{"wrong audience", t152JWT(t, baseHeader, func() map[string]any {
				c := t152ApproverClaims(deviceA, fpA)
				c["aud"] = "sshca-admin"
				return c
			}())},
			{"wrong role", t152JWT(t, baseHeader, func() map[string]any {
				c := t152ApproverClaims(deviceA, fpA)
				c["role"] = "admin"
				return c
			}())},
			{"future auth_time", t152JWT(t, baseHeader, func() map[string]any {
				c := t152ApproverClaims(deviceA, fpA)
				c["auth_time"] = now.Add(2 * time.Minute).Unix()
				return c
			}())},
			{"missing auth_time", t152JWT(t, baseHeader, func() map[string]any {
				c := t152ApproverClaims(deviceA, fpA)
				delete(c, "auth_time")
				return c
			}())},
			{"device token as approver", enrolledA.DeviceToken},
			{"admin token as approver", h.adminTok},
		}
		for _, tc := range approverCases {
			t.Run("approver "+tc.name, func(t *testing.T) {
				code, raw := h.do(clientA, http.MethodGet, approverPath, tc.token, nil, "")
				if code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401: %s", code, raw)
				}
				requireProblemCode(t, raw, "UNAUTHENTICATED")
			})
		}

		// Approver token is not accepted by the device-status verifier.
		approverToken, _, err := h.tokens.IssueApproverToken("CORP\\alice", deviceA, "WINDOWS_HELLO", fpA)
		if err != nil {
			t.Fatal(err)
		}
		code, raw := h.do(clientA, http.MethodGet, statusPathA, approverToken, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("approver token on device status status = %d, want 401: %s", code, raw)
		}
		requireProblemCode(t, raw, "UNAUTHENTICATED")
	})

	t.Run("replay semantics are bound to mTLS and device state", func(t *testing.T) {
		for i := 0; i < 2; i++ {
			code, raw := h.do(clientA, http.MethodGet, statusPathA, enrolledA.DeviceToken, nil, "")
			if code != http.StatusOK {
				t.Fatalf("valid bound token replay %d status = %d: %s", i, code, raw)
			}
		}
		// Replaying the same token with the other device's certificate fails.
		code, raw := h.do(clientB, http.MethodGet, statusPathA, enrolledA.DeviceToken, nil, "")
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("cross-device replay status = %d, want 401/403: %s", code, raw)
		}
	})

	t.Run("non-self device query returns the same 404 as a missing device", func(t *testing.T) {
		missing := "d1520000-0000-4000-8000-00000000ffff"
		codeOther, rawOther := h.do(clientA, http.MethodGet, statusPathB, enrolledA.DeviceToken, nil, "")
		codeMissing, rawMissing := h.do(clientA, http.MethodGet, "/v1/devices/"+missing, enrolledA.DeviceToken, nil, "")
		if codeOther != http.StatusNotFound || codeMissing != http.StatusNotFound {
			t.Fatalf("statuses = %d/%d, want 404/404", codeOther, codeMissing)
		}
		other := t152Problem(t, rawOther)
		missingProblem := t152Problem(t, rawMissing)
		if other.Code != "REQUEST_NOT_FOUND" || missingProblem.Code != "REQUEST_NOT_FOUND" || other.Detail != missingProblem.Detail {
			t.Fatalf("404 responses leak existence: existing=%+v missing=%+v", other, missingProblem)
		}
	})

	t.Run("adminToken requires both bearer token and mTLS", func(t *testing.T) {
		revokeBody := []byte(`{"reason":"stolen"}`)
		path := "/v1/devices/" + deviceA + "/revoke"
		code, raw := h.do(noCert, http.MethodPost, path, h.adminTok, revokeBody, "t152-revoke-nomtls-0001")
		if code != http.StatusUnauthorized {
			t.Fatalf("admin token without mTLS status = %d, want 401: %s", code, raw)
		}
		code, raw = h.do(clientA, http.MethodPost, path, "", revokeBody, "t152-revoke-notoken-0001")
		if code != http.StatusUnauthorized {
			t.Fatalf("mTLS without bearer status = %d, want 401: %s", code, raw)
		}
		code, raw = h.do(clientA, http.MethodPost, path, enrolledA.DeviceToken, revokeBody, "t152-revoke-devtok-0001")
		if code != http.StatusUnauthorized {
			t.Fatalf("device token on admin revoke status = %d, want 401: %s", code, raw)
		}
		device, err := h.store.GetDevice(context.Background(), deviceA)
		if err != nil || device.Revoked() {
			t.Fatalf("rejected admin requests revoked the device: %+v err=%v", device, err)
		}
		// BreakGlass management likewise rejects bearer-only and mTLS-only calls.
		bgBody, _ := json.Marshal(t133CreateBody(h.testClock.Now(), tlsSubject))
		code, raw, _ = t133Do(noCert, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, bgBody, "t152-bg-nomtls-0001")
		if code != http.StatusUnauthorized {
			t.Fatalf("break-glass admin without mTLS status = %d: %s", code, raw)
		}
	})

	t.Run("cookie credentials are not accepted and no session cookie is issued", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, h.server.URL+statusPathA, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Cookie", "session=forged-cookie-session")
		resp, err := clientA.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("cookie-only request status = %d, want 401: %s", resp.StatusCode, raw)
		}
		if cookies := resp.Header.Values("Set-Cookie"); len(cookies) != 0 {
			t.Fatalf("auth response issued cookies: %v", cookies)
		}
		req, _ = http.NewRequest(http.MethodGet, h.server.URL+statusPathA, nil)
		req.Header.Set("Authorization", "Bearer "+enrolledA.DeviceToken)
		resp, err = clientA.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("valid mTLS request status = %d", resp.StatusCode)
		}
		if cookies := resp.Header.Values("Set-Cookie"); len(cookies) != 0 {
			t.Fatalf("successful auth response issued cookies: %v", cookies)
		}
	})

	t.Run("approver token binding, headless rejection, and device/subject mismatch", func(t *testing.T) {
		// Token issued for A with A fingerprint works only on A's certificate.
		approverA, _, err := h.tokens.IssueApproverToken("CORP\\alice", deviceA, "WINDOWS_HELLO", fpA)
		if err != nil {
			t.Fatal(err)
		}
		code, raw := h.do(clientA, http.MethodGet, "/v1/approvals/pending", approverA, nil, "")
		if code != http.StatusOK {
			t.Fatalf("valid approver token status = %d: %s", code, raw)
		}
		code, raw = h.do(clientB, http.MethodGet, "/v1/approvals/pending", approverA, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("approver token with wrong cert status = %d, want 401: %s", code, raw)
		}
		// Device token is not an approver token.
		code, raw = h.do(clientA, http.MethodGet, "/v1/approvals/pending", enrolledA.DeviceToken, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("device token on approver endpoint status = %d, want 401: %s", code, raw)
		}
		// Crafted token whose fingerprint matches A's peer certificate but whose
		// device_uuid names B must be rejected by the stored device binding.
		now := time.Now().UTC()
		mismatched := t152JWT(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{
			"sub": "CORP\\alice", "aud": "sshca-approver", "role": "approver",
			"device_uuid": deviceB, "amr": "WINDOWS_HELLO",
			"mtls_fingerprint_sha256": fpA, "iss": "sshca",
			"iat": now.Unix(), "auth_time": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"jti": "t152-mismatch",
		})
		code, raw = h.do(clientA, http.MethodGet, "/v1/approvals/pending", mismatched, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("approver token stored-binding mismatch status = %d, want 401: %s", code, raw)
		}

		// Empty or corrupt stored device fingerprints must fail closed for
		// both approver and device mTLS authentication.
		hCorrupt := newTLSHarness(t)
		corruptID := "d1520000-0000-4000-8000-0000000000d4"
		enrolledC, keyC, fpC := t152EnrollGUI(t, hCorrupt, corruptID, "t152-enroll-c-0001")
		clientC := hCorrupt.clientWithCert(enrolledC.MTLSCertificatePEM, keyC)
		approverC, _, err := hCorrupt.tokens.IssueApproverToken("CORP\\alice", corruptID, "WINDOWS_HELLO", fpC)
		if err != nil {
			t.Fatal(err)
		}
		for _, corrupted := range []string{"", "corrupt-fingerprint"} {
			deviceC, err := hCorrupt.store.GetDevice(context.Background(), corruptID)
			if err != nil {
				t.Fatal(err)
			}
			deviceC.MTLSFingerprintSHA256 = corrupted
			if err := hCorrupt.store.UpdateDevice(context.Background(), deviceC, deviceC.Revision); err != nil {
				t.Fatal(err)
			}
			code, raw := hCorrupt.do(clientC, http.MethodGet, "/v1/approvals/pending", approverC, nil, "")
			if code != http.StatusUnauthorized {
				t.Fatalf("corrupt stored fingerprint %q approver status = %d, want 401: %s", corrupted, code, raw)
			}
			requireProblemCode(t, raw, "UNAUTHENTICATED")
			code, raw = hCorrupt.do(clientC, http.MethodGet, "/v1/devices/"+corruptID, enrolledC.DeviceToken, nil, "")
			if code != http.StatusForbidden {
				t.Fatalf("corrupt stored fingerprint %q device status = %d, want 403: %s", corrupted, code, raw)
			}
			requireProblemCode(t, raw, "DEVICE_MISMATCH")
		}

		// Headless devices are never approval capable even with a valid token.
		csrH, keyH := makeCSR(t)
		headlessID := "d1520000-0000-4000-8000-0000000000c3"
		headless, status := h.enroll(headlessID, string(domain.ClientTypeLinuxHeadless),
			h.enrollmentToken(headlessID, string(domain.ClientTypeLinuxHeadless)), csrH, "t152-enroll-h-0001")
		if status != http.StatusCreated {
			t.Fatalf("headless enroll status = %d", status)
		}
		headlessDevice, err := h.store.GetDevice(context.Background(), headlessID)
		if err != nil {
			t.Fatal(err)
		}
		headlessToken, _, err := h.tokens.IssueApproverToken("CORP\\alice", headlessID, "WINDOWS_HELLO", headlessDevice.MTLSFingerprintSHA256)
		if err != nil {
			t.Fatal(err)
		}
		headlessClient := h.clientWithCert(headless.MTLSCertificatePEM, keyH)
		code, raw = h.do(headlessClient, http.MethodGet, "/v1/approvals/pending", headlessToken, nil, "")
		if code != http.StatusForbidden {
			t.Fatalf("headless approver status = %d, want 403: %s", code, raw)
		}
		requireProblemCode(t, raw, "FORBIDDEN")

		// A real authenticated device cannot forge Subject or Initiator.
		forgedSubject := t152CertBody()
		forgedSubject.Audit.SubjectUUID = contract.UUID("c1520000-0000-4000-8000-0000000000ff")
		body, _ := json.Marshal(forgedSubject)
		code, raw = h.do(clientA, http.MethodPost, "/v1/certificates", enrolledA.DeviceToken, body, "t152-forged-subject-1")
		if code != http.StatusForbidden {
			t.Fatalf("forged subject status = %d, want 403: %s", code, raw)
		}
		requireProblemCode(t, raw, "DEVICE_MISMATCH")

		forgedInitiator := t152CertBody()
		forgedInitiator.Audit.InitiatorUUID = contract.UUID(deviceB)
		body, _ = json.Marshal(forgedInitiator)
		code, raw = h.do(clientA, http.MethodPost, "/v1/certificates", enrolledA.DeviceToken, body, "t152-forged-initiator")
		if code != http.StatusForbidden {
			t.Fatalf("forged initiator status = %d, want 403: %s", code, raw)
		}
		requireProblemCode(t, raw, "DEVICE_MISMATCH")
	})

	t.Run("revoked device loses both certificate handshake and token", func(t *testing.T) {
		// Revoke B using A's valid mTLS cert + admin token.
		if code := h.revoke(clientA, deviceB); code != http.StatusAccepted {
			t.Fatalf("revoke B status = %d", code)
		}
		// A fresh client forces a new TLS handshake instead of reusing an
		// already-established keep-alive connection.
		revokedClient := h.clientWithCert(enrolledB.MTLSCertificatePEM, keyB)
		resp, err := revokedClient.Get(h.server.URL + statusPathB)
		if err == nil {
			resp.Body.Close()
			t.Fatal("revoked device certificate completed a new TLS handshake")
		}
		// Even if a handler is reached, the database revocation check rejects the
		// still-valid token + cert pair.
		h2 := newTLSHarnessWithOptions(t, false)
		enrolled2, key2, _ := t152EnrollGUI(t, h2, deviceB, "t152-enroll-rev-0001")
		client2 := h2.clientWithCert(enrolled2.MTLSCertificatePEM, key2)
		if code := h2.revoke(client2, deviceB); code != http.StatusAccepted {
			t.Fatalf("revoke h2 status = %d", code)
		}
		code, raw := h2.do(client2, http.MethodGet, "/v1/devices/"+deviceB, enrolled2.DeviceToken, nil, "")
		if code != http.StatusForbidden {
			t.Fatalf("revoked token status = %d, want 403: %s", code, raw)
		}
	})
}

func t152CertBody() contract.CertificateRequest {
	return contract.CertificateRequest{
		PublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Audit: contract.AuditContext{
			ConnectionMode:    "DIRECT",
			SubjectUUID:       contract.UUID(tlsSubject),
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       "HUMAN",
			InitiatorUUID:     contract.UUID("d1520000-0000-4000-8000-0000000000a1"),
			InitiatorHostname: "win-gui-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: "WINDOWS",
			TargetUUID:        contract.UUID("9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"),
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  "DECLARED",
		},
	}
}

func t152PostEnroll(t *testing.T, h *tlsHarness, deviceUUID, clientType, subjectUUID, subjectAccount, token string, csrPEM []byte, idemKey string) (int, []byte) {
	t.Helper()
	body, err := json.Marshal(contract.DeviceEnrollmentRequest{
		DeviceUUID:     contract.UUID(deviceUUID),
		Hostname:       "enroll-host",
		Platform:       contract.PlatformWindows,
		ClientType:     contract.ClientType(clientType),
		SubjectUUID:    contract.UUID(subjectUUID),
		SubjectAccount: subjectAccount,
		CSRPEM:         string(csrPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/devices/enroll", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", idemKey)
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestT152EnrollmentTokenNegatives(t *testing.T) {
	h := newTLSHarness(t)
	deviceID := "d1520000-0000-4000-8000-0000000000e1"
	otherDevice := "d1520000-0000-4000-8000-0000000000e2"
	otherSubject := "c1520000-0000-4000-8000-0000000000f1"
	csr, _ := makeCSR(t)

	issue := func(device, clientType, subject, account string, ttl time.Duration) string {
		t.Helper()
		spec := domain.EnrollmentTokenSpec{
			DeviceUUID:     device,
			ClientType:     domain.ClientType(clientType),
			SubjectUUID:    subject,
			SubjectAccount: account,
			SubjectType:    domain.SubjectTypeHuman,
			TTL:            ttl,
		}
		token, err := h.service.IssueEnrollmentToken(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	baseTime := h.testClock.Now()

	t.Run("expired and exact-boundary tokens are rejected without issuing", func(t *testing.T) {
		token := issue(deviceID, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", time.Second)
		h.testClock.Set(baseTime.Add(time.Second))
		code, raw := t152PostEnroll(t, h, deviceID, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", token, csr, "t152-enroll-expired-1")
		if code != http.StatusUnauthorized {
			t.Fatalf("expired token status = %d, want 401: %s", code, raw)
		}
		requireProblemCode(t, raw, "UNAUTHENTICATED")
		if _, err := h.store.GetDevice(context.Background(), deviceID); !errors.Is(err, domain.ErrDeviceNotFound) {
			t.Fatalf("expired token created a device: %v", err)
		}
		if events := h.store.DeviceEvents(); len(events) != 0 {
			t.Fatalf("expired token wrote device events: %+v", events)
		}
		h.testClock.Set(baseTime)
	})

	t.Run("unknown tampered and device-binding mismatch tokens fail", func(t *testing.T) {
		token := issue(deviceID, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", time.Hour)
		unknown := strings.Repeat("a", 43)
		for name, candidate := range map[string]string{
			"unknown":  unknown,
			"tampered": token + "x",
		} {
			code, raw := t152PostEnroll(t, h, deviceID, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", candidate, csr, "t152-enroll-"+name+"-001")
			if code != http.StatusUnauthorized {
				t.Fatalf("%s token status = %d, want 401: %s", name, code, raw)
			}
			requireProblemCode(t, raw, "UNAUTHENTICATED")
		}
		// Correct token presented for another device UUID must not consume or
		// issue anything for either device.
		code, raw := t152PostEnroll(t, h, otherDevice, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", token, csr, "t152-enroll-wrongdev-1")
		if code != http.StatusUnauthorized {
			t.Fatalf("wrong device binding status = %d, want 401: %s", code, raw)
		}
		for _, id := range []string{deviceID, otherDevice} {
			if _, err := h.store.GetDevice(context.Background(), id); !errors.Is(err, domain.ErrDeviceNotFound) {
				t.Fatalf("device-binding mismatch created %s: %v", id, err)
			}
		}
		// The token was not consumed, so the correctly bound body succeeds.
		status, raw := t152PostEnroll(t, h, deviceID, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", token, csr, "t152-enroll-good-0001")
		if status != http.StatusCreated {
			t.Fatalf("correct binding after mismatch status = %d: %s", status, raw)
		}
		// Replay with a new Idempotency-Key must not issue a second device/event.
		replayCode, replayRaw := t152PostEnroll(t, h, deviceID, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", token, csr, "t152-enroll-replay-001")
		if replayCode != http.StatusUnauthorized {
			t.Fatalf("token replay status = %d, want 401: %s", replayCode, replayRaw)
		}
		if events := h.store.DeviceEvents(); len(events) != 1 {
			t.Fatalf("device events after replay = %d, want 1", len(events))
		}
	})

	t.Run("subject account client_type and body mismatches return DEVICE_MISMATCH", func(t *testing.T) {
		h2 := newTLSHarness(t)
		id := "d1520000-0000-4000-8000-0000000000e3"
		token, err := h2.service.IssueEnrollmentToken(context.Background(), domain.EnrollmentTokenSpec{
			DeviceUUID:     id,
			ClientType:     domain.ClientTypeWindowsGUI,
			SubjectUUID:    tlsSubject,
			SubjectAccount: "alice@corp.example.com",
			SubjectType:    domain.SubjectTypeHuman,
			TTL:            time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name        string
			clientType  string
			subjectUUID string
			account     string
		}{
			{"subject uuid", string(domain.ClientTypeWindowsGUI), otherSubject, "alice@corp.example.com"},
			{"subject account", string(domain.ClientTypeWindowsGUI), tlsSubject, "mallory@corp.example.com"},
			{"client type", string(domain.ClientTypeLinuxHeadless), tlsSubject, "alice@corp.example.com"},
		}
		for i, tc := range cases {
			code, raw := t152PostEnroll(t, h2, id, tc.clientType, tc.subjectUUID, tc.account, token, csr, "t152-enroll-mismatch-"+string(rune('a'+i))+"001")
			if code != http.StatusForbidden {
				t.Fatalf("%s mismatch status = %d, want 403: %s", tc.name, code, raw)
			}
			requireProblemCode(t, raw, "DEVICE_MISMATCH")
			if _, err := h2.store.GetDevice(context.Background(), id); !errors.Is(err, domain.ErrDeviceNotFound) {
				t.Fatalf("%s mismatch issued a device: %v", tc.name, err)
			}
		}
		// Failed validation rolls back consumption; the provisioning binding works.
		code, raw := t152PostEnroll(t, h2, id, string(domain.ClientTypeWindowsGUI), tlsSubject, "alice@corp.example.com", token, csr, "t152-enroll-mismatch-ok1")
		if code != http.StatusCreated {
			t.Fatalf("valid binding after mismatches status = %d: %s", code, raw)
		}
	})
}

func TestT152EnrollmentRevocationLogsRedacted(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := newTLSHarnessWithDepsAndLogger(t, false, tlsCertificateDeps{}, logger)
	deviceID := "d1520000-0000-4000-8000-0000000000f1"
	csr, key := makeCSR(t)
	enrollToken := h.enrollmentToken(deviceID, string(domain.ClientTypeWindowsGUI))
	enrolled, status := h.enroll(deviceID, string(domain.ClientTypeWindowsGUI), enrollToken, csr, "t152-redact-enroll-01")
	if status != http.StatusCreated {
		t.Fatalf("enroll status = %d", status)
	}
	if strings.Contains(enrolled.MTLSCertificatePEM, "PRIVATE KEY") {
		t.Fatal("enrollment response included a private key")
	}
	client := h.clientWithCert(enrolled.MTLSCertificatePEM, key)

	// Auth failure with a distinctive supplied token must not be logged or
	// echoed back.
	badToken := "Bearer t152-log-redaction-token-value"
	code, raw := h.do(client, http.MethodGet, "/v1/devices/"+deviceID, badToken, nil, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("bad token status = %d, want 401: %s", code, raw)
	}
	if strings.Contains(string(raw), "t152-log-redaction-token-value") {
		t.Fatalf("auth error response echoed the token: %s", raw)
	}
	if code := h.revoke(client, deviceID); code != http.StatusAccepted {
		t.Fatalf("revoke status = %d", code)
	}

	logText := logs.String()
	if logText == "" {
		t.Fatal("captured no logs; redaction scan would be vacuous")
	}
	for _, secret := range []string{
		enrollToken, enrolled.DeviceToken, h.adminTok,
		"t152-log-redaction-token-value", "PRIVATE KEY", "Authorization", "Bearer",
	} {
		if strings.Contains(logText, secret) {
			t.Fatalf("logs leaked %q: %s", secret, logText)
		}
	}
	for _, event := range h.store.DeviceEvents() {
		details, _ := json.Marshal(event.Details)
		for _, secret := range []string{enrollToken, enrolled.DeviceToken, h.adminTok, "PRIVATE KEY", "device_token", "enrollment_token", "Bearer "} {
			if strings.Contains(string(details), secret) {
				t.Fatalf("device event leaked %q: %s", secret, details)
			}
		}
	}
}
