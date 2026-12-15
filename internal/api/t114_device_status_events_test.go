package api_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	t114Device  = "d0000000-0000-4000-8000-000000000114"
	t114Other   = "d0000000-0000-4000-8000-000000000115"
	t114Missing = "d0000000-0000-4000-8000-000000000199"
)

func requireProblemCode114(t *testing.T, raw []byte, want string) {
	t.Helper()
	var problem api.Problem
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatalf("decode problem response: %v (%s)", err, raw)
	}
	if problem.Code != want {
		t.Fatalf("problem code = %q, want %q (%s)", problem.Code, want, raw)
	}
}

func TestT114DeviceStatusAuthAndFields(t *testing.T) {
	h := newTLSHarnessWithOptions(t, false)
	csrA, keyA := makeCSR(t)
	enrolledA, status := h.enroll(t114Device, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(t114Device, string(domain.ClientTypeWindowsGUI)), csrA, "t114-enroll-a-0001")
	if status != http.StatusCreated {
		t.Fatalf("enroll A status = %d", status)
	}
	csrB, keyB := makeCSR(t)
	enrolledB, status := h.enroll(t114Other, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(t114Other, string(domain.ClientTypeWindowsGUI)), csrB, "t114-enroll-b-0001")
	if status != http.StatusCreated {
		t.Fatalf("enroll B status = %d", status)
	}
	clientA := h.clientWithCert(enrolledA.MTLSCertificatePEM, keyA)
	clientB := h.clientWithCert(enrolledB.MTLSCertificatePEM, keyB)
	noCertClient := h.server.Client()

	t.Run("device reads own status", func(t *testing.T) {
		code, raw := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device, enrolledA.DeviceToken, nil, "")
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", code, raw)
		}
		var got contract.DeviceStatus
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if string(got.DeviceUUID) != t114Device || string(got.SubjectUUID) != tlsSubject {
			t.Fatalf("unexpected identity: %+v", got)
		}
		if got.SubjectAccount == nil || *got.SubjectAccount != "alice@corp.example.com" {
			t.Fatalf("subject_account = %v", got.SubjectAccount)
		}
		if got.ClientType != contract.ClientTypeWindowsGUI || got.Platform != contract.PlatformWindows || got.Hostname != "win-gui-01" {
			t.Fatalf("unexpected registration fields: %+v", got)
		}
		if !got.ApprovalCapable || got.LastSeenAt == nil {
			t.Fatalf("approval_capable/last_seen_at wrong: %+v", got)
		}
		if got.ApprovalIdleRevokeAfterSeconds != 5184000 || got.HeartbeatIdleRevokeAfterSeconds != 2592000 {
			t.Fatalf("thresholds = %d/%d", got.ApprovalIdleRevokeAfterSeconds, got.HeartbeatIdleRevokeAfterSeconds)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"revision", "created_at", "updated_at"} {
			if _, ok := fields[key]; !ok {
				t.Fatalf("response missing %s: %s", key, raw)
			}
		}
	})

	t.Run("non-self device returns 404", func(t *testing.T) {
		code, raw := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Other, enrolledA.DeviceToken, nil, "")
		if code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404: %s", code, raw)
		}
		requireProblemCode114(t, raw, "REQUEST_NOT_FOUND")

		code, raw = h.do(clientA, http.MethodGet, "/v1/devices/"+t114Missing, enrolledA.DeviceToken, nil, "")
		if code != http.StatusNotFound {
			t.Fatalf("missing non-self status = %d, want 404: %s", code, raw)
		}
	})

	t.Run("admin reads any existing device", func(t *testing.T) {
		code, raw := h.do(clientB, http.MethodGet, "/v1/devices/"+t114Device, h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("admin status = %d, want 200: %s", code, raw)
		}
		var got contract.DeviceStatus
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if string(got.DeviceUUID) != t114Device {
			t.Fatalf("device_uuid = %s", got.DeviceUUID)
		}
		code, raw = h.do(clientB, http.MethodGet, "/v1/devices/"+t114Missing, h.adminTok, nil, "")
		if code != http.StatusNotFound {
			t.Fatalf("admin missing status = %d, want 404: %s", code, raw)
		}
		requireProblemCode114(t, raw, "REQUEST_NOT_FOUND")
	})

	t.Run("auth and mTLS are required", func(t *testing.T) {
		code, _ := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device, "", nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("missing token status = %d, want 401", code)
		}
		code, _ = h.do(noCertClient, http.MethodGet, "/v1/devices/"+t114Device, enrolledA.DeviceToken, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("device token without mTLS status = %d, want 401", code)
		}
		code, _ = h.do(noCertClient, http.MethodGet, "/v1/devices/"+t114Device, h.adminTok, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("admin token without mTLS status = %d, want 401", code)
		}
		code, raw := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device, "not-a-token", nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("bad token status = %d, want 401: %s", code, raw)
		}
	})

	t.Run("revoked device status is reported to admin", func(t *testing.T) {
		if code := h.revoke(clientA, t114Device); code != http.StatusAccepted {
			t.Fatalf("revoke status = %d", code)
		}
		code, raw := h.do(clientB, http.MethodGet, "/v1/devices/"+t114Device, h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("admin revoked status = %d, want 200: %s", code, raw)
		}
		var got contract.DeviceStatus
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.ApprovalCapable || got.RevokedAt == nil || got.ApprovalRevokedAt == nil {
			t.Fatalf("revoked status fields wrong: %+v", got)
		}
		if got.RevocationReason == nil || *got.RevocationReason != "device stolen" {
			t.Fatalf("revocation_reason = %v", got.RevocationReason)
		}

		// The revoked device token can no longer read its own status.
		code, raw = h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device, enrolledA.DeviceToken, nil, "")
		if code != http.StatusForbidden {
			t.Fatalf("revoked device token status = %d, want 403: %s", code, raw)
		}
		requireProblemCode114(t, raw, "FORBIDDEN")

		// Revocation emits DEVICE_REVOKED into the lifecycle stream.
		code, raw = h.do(clientB, http.MethodGet, "/v1/devices/"+t114Device+"/events", h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("admin revoked events = %d, want 200: %s", code, raw)
		}
		var list contract.DeviceLifecycleEventList
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, item := range list.Items {
			if item.EventType == contract.DeviceLifecycleEventDeviceRevoked && item.Reason == "device stolen" {
				found = true
			}
		}
		if !found {
			t.Fatalf("DEVICE_REVOKED event missing from revoked device stream: %s", raw)
		}
	})
}

func TestT114DeviceEventsPaginationMappingAndAuth(t *testing.T) {
	h := newTLSHarnessWithOptions(t, false)
	csrA, keyA := makeCSR(t)
	enrolledA, status := h.enroll(t114Device, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(t114Device, string(domain.ClientTypeWindowsGUI)), csrA, "t114-enroll-e-0001")
	if status != http.StatusCreated {
		t.Fatalf("enroll A status = %d", status)
	}
	csrB, keyB := makeCSR(t)
	enrolledB, status := h.enroll(t114Other, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(t114Other, string(domain.ClientTypeWindowsGUI)), csrB, "t114-enroll-e-0002")
	if status != http.StatusCreated {
		t.Fatalf("enroll B status = %d", status)
	}
	clientA := h.clientWithCert(enrolledA.MTLSCertificatePEM, keyA)
	clientB := h.clientWithCert(enrolledB.MTLSCertificatePEM, keyB)
	noCertClient := h.server.Client()

	enrolledEvents := h.store.DeviceEvents()
	if len(enrolledEvents) != 2 {
		t.Fatalf("enrollment events = %d, want 2", len(enrolledEvents))
	}
	var enrolledAt time.Time
	for _, event := range enrolledEvents {
		if event.DeviceUUID == t114Device {
			enrolledAt = event.CreatedAt
		}
	}
	base := enrolledAt
	ctx := context.Background()
	lastApproval := base.Add(30 * time.Minute)
	lastSeen := base.Add(29 * time.Minute)
	events := []domain.DeviceEvent{
		{
			ID: "e0000000-0000-4000-8000-000000000101", DeviceUUID: t114Device,
			EventType: domain.DeviceEventRevoked, Actor: "admin@corp.example.com", Reason: "manual revoke",
			Details: map[string]any{
				"client_type":                "WINDOWS_GUI",
				"platform":                   "WINDOWS",
				"hostname":                   "win-gui-01",
				"approval_capable":           false,
				"approver_token_ttl_seconds": 3600,
				"revocation_reason":          "stolen",
				"revoked_by":                 "admin@corp.example.com",
				// Legacy keys outside the v1.4.0 Details whitelist.
				"subject_uuid":                tlsSubject,
				"policy_id":                   "legacy-policy",
				"approval_capability_reasons": []string{"LEGACY"},
				"certificate_serials":         []string{"1", "2"},
			},
			CreatedAt: base.Add(time.Minute),
		},
		{
			ID: "e0000000-0000-4000-8000-000000000102", DeviceUUID: t114Device,
			EventType: domain.DeviceEventApprovalCapabilityRevoked, Actor: "SYSTEM", Reason: "60d without approval or 30d without heartbeat",
			Details: map[string]any{
				"approval_capable":           false,
				"approver_token_ttl_seconds": 300,
				"last_approval_at":           lastApproval,
				"last_seen_at":               lastSeen,
				"subject_uuid":               tlsSubject,
			},
			CreatedAt: base.Add(2 * time.Minute),
		},
		{
			ID: "e0000000-0000-4000-8000-000000000103", DeviceUUID: t114Device,
			EventType: domain.DeviceEventEnrolled, Actor: "", Reason: "",
			Details:   map[string]any{"subject_uuid": tlsSubject, "policy_id": "ignored"},
			CreatedAt: base.Add(3 * time.Minute),
		},
	}
	for i := range events {
		if err := h.store.CreateDeviceEvent(ctx, &events[i]); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("newest first with whitelisted details", func(t *testing.T) {
		code, raw := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device+"/events", enrolledA.DeviceToken, nil, "")
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", code, raw)
		}
		var list contract.DeviceLifecycleEventList
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 4 {
			t.Fatalf("items = %d, want 4: %s", len(list.Items), raw)
		}
		if list.NextCursor != nil {
			t.Fatalf("next_cursor = %v, want nil", *list.NextCursor)
		}
		wantIDs := []string{
			"e0000000-0000-4000-8000-000000000103",
			"e0000000-0000-4000-8000-000000000102",
			"e0000000-0000-4000-8000-000000000101",
		}
		for i, want := range wantIDs {
			if string(list.Items[i].EventID) != want {
				t.Fatalf("item %d event id = %s, want %s", i, list.Items[i].EventID, want)
			}
			if list.Items[i].SchemaVersion != "1.0" {
				t.Fatalf("SchemaVersion = %q", list.Items[i].SchemaVersion)
			}
			if string(list.Items[i].DeviceUUID) != t114Device || string(list.Items[i].SubjectUUID) != tlsSubject {
				t.Fatalf("item %d identity fields wrong: %+v", i, list.Items[i])
			}
		}
		// Legacy empty reason/actor are normalized so the strict schema holds.
		if list.Items[0].Reason == "" || list.Items[0].Actor == "" {
			t.Fatalf("empty legacy reason/actor not normalized: %+v", list.Items[0])
		}
		if list.Items[0].Details != nil {
			t.Fatalf("details with only legacy keys should be omitted: %+v", list.Items[0].Details)
		}
		if list.Items[2].Actor != "admin@corp.example.com" || list.Items[2].Reason != "manual revoke" {
			t.Fatalf("actor/reason wrong: %+v", list.Items[2])
		}
		details := list.Items[2].Details
		if details == nil || details.ClientType != contract.ClientTypeWindowsGUI || details.Platform != contract.PlatformWindows ||
			details.Hostname != "win-gui-01" || details.ApprovalCapable == nil || *details.ApprovalCapable ||
			details.ApproverTokenTTLSeconds == nil || *details.ApproverTokenTTLSeconds != 3600 ||
			details.RevocationReason != "stolen" || details.RevokedBy != "admin@corp.example.com" {
			t.Fatalf("whitelisted details mapping wrong: %+v", details)
		}
		lifecycle := list.Items[1].Details
		if lifecycle == nil || lifecycle.LastApprovalAt == nil || !lifecycle.LastApprovalAt.Equal(lastApproval) ||
			lifecycle.LastSeenAt == nil || !lifecycle.LastSeenAt.Equal(lastSeen) {
			t.Fatalf("timestamp details mapping wrong: %+v", lifecycle)
		}

		// Raw JSON must not expose legacy / unknown Details keys.
		var rawDoc struct {
			Items []struct {
				Details map[string]any `json:"Details"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &rawDoc); err != nil {
			t.Fatal(err)
		}
		allowed := map[string]bool{
			"client_type": true, "platform": true, "hostname": true,
			"approval_capable": true, "approver_token_ttl_seconds": true,
			"last_seen_at": true, "last_approval_at": true, "approval_revoked_at": true,
			"revocation_reason": true, "revoked_by": true,
		}
		for _, item := range rawDoc.Items {
			for key := range item.Details {
				if !allowed[key] {
					t.Fatalf("non-whitelisted Details key %q leaked: %s", key, raw)
				}
			}
		}
	})

	t.Run("pagination cursor walks all events once", func(t *testing.T) {
		var seen []string
		cursor := ""
		for page := 0; page < 10; page++ {
			path := "/v1/devices/" + t114Device + "/events?limit=2"
			if cursor != "" {
				path += "&cursor=" + cursor
			}
			code, raw := h.do(clientA, http.MethodGet, path, enrolledA.DeviceToken, nil, "")
			if code != http.StatusOK {
				t.Fatalf("page %d status = %d: %s", page, code, raw)
			}
			var body struct {
				Items      []contract.DeviceLifecycleEvent `json:"items"`
				NextCursor *string                         `json:"next_cursor"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			if len(body.Items) > 2 {
				t.Fatalf("page %d has %d items, want <=2", page, len(body.Items))
			}
			for _, item := range body.Items {
				seen = append(seen, string(item.EventID))
			}
			if body.NextCursor == nil {
				break
			}
			cursor = *body.NextCursor
		}
		if len(seen) != 4 {
			t.Fatalf("walked %d events, want 4: %v", len(seen), seen)
		}
		for i := 1; i < len(seen); i++ {
			if seen[i] == seen[i-1] {
				t.Fatalf("duplicate event across pages: %v", seen)
			}
		}
	})

	t.Run("invalid limit and cursor return 400", func(t *testing.T) {
		for _, query := range []string{"limit=0", "limit=201", "limit=abc", "limit=-1"} {
			code, raw := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device+"/events?"+query, enrolledA.DeviceToken, nil, "")
			if code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400: %s", query, code, raw)
			}
			requireProblemCode114(t, raw, "VALIDATION_FAILED")
		}
		badCursor := base64.RawURLEncoding.EncodeToString([]byte(`{"created_at":"not-a-time","event_id":"x"}`))
		for _, query := range []string{"cursor=not-a-cursor", "cursor=" + badCursor} {
			code, raw := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device+"/events?"+query, enrolledA.DeviceToken, nil, "")
			if code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400: %s", query, code, raw)
			}
			requireProblemCode114(t, raw, "VALIDATION_FAILED")
		}
		code, _ := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device+"/events?limit=200", enrolledA.DeviceToken, nil, "")
		if code != http.StatusOK {
			t.Fatalf("limit=200 status = %d, want 200", code)
		}
	})

	t.Run("events auth and non-self", func(t *testing.T) {
		code, raw := h.do(clientA, http.MethodGet, "/v1/devices/"+t114Other+"/events", enrolledA.DeviceToken, nil, "")
		if code != http.StatusNotFound {
			t.Fatalf("non-self events status = %d, want 404: %s", code, raw)
		}
		requireProblemCode114(t, raw, "REQUEST_NOT_FOUND")

		code, raw = h.do(clientB, http.MethodGet, "/v1/devices/"+t114Device+"/events", h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("admin events status = %d, want 200: %s", code, raw)
		}
		code, raw = h.do(clientB, http.MethodGet, "/v1/devices/"+t114Missing+"/events", h.adminTok, nil, "")
		if code != http.StatusNotFound {
			t.Fatalf("admin missing events status = %d, want 404: %s", code, raw)
		}
		code, _ = h.do(clientA, http.MethodGet, "/v1/devices/"+t114Device+"/events", "", nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("missing token events status = %d, want 401", code)
		}
		code, _ = h.do(noCertClient, http.MethodGet, "/v1/devices/"+t114Device+"/events", enrolledA.DeviceToken, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("no mTLS events status = %d, want 401", code)
		}
		code, _ = h.do(noCertClient, http.MethodGet, "/v1/devices/"+t114Device+"/events", h.adminTok, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("no mTLS admin events status = %d, want 401", code)
		}
	})

	t.Run("default limit is 50", func(t *testing.T) {
		now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
		bulkDevice := &domain.Device{
			UUID:        "d0000000-0000-4000-8000-000000000189",
			Hostname:    "linux-bulk",
			Platform:    domain.PlatformLinux,
			ClientType:  domain.ClientTypeLinuxHeadless,
			SubjectUUID: tlsSubject,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := h.store.CreateDevice(context.Background(), bulkDevice); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 52; i++ {
			event := &domain.DeviceEvent{
				ID:         fmt.Sprintf("e0000000-0000-4000-8000-%012x", i+1),
				DeviceUUID: bulkDevice.UUID,
				EventType:  domain.DeviceEventEnrolled,
				Actor:      "SYSTEM",
				Reason:     "bulk",
				CreatedAt:  now.Add(time.Duration(i) * time.Second),
			}
			if err := h.store.CreateDeviceEvent(context.Background(), event); err != nil {
				t.Fatal(err)
			}
		}
		code, raw := h.do(clientB, http.MethodGet, "/v1/devices/"+bulkDevice.UUID+"/events", h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("default limit status = %d: %s", code, raw)
		}
		var list contract.DeviceLifecycleEventList
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 50 || list.NextCursor == nil {
			t.Fatalf("default page len=%d next=%v, want 50 and cursor", len(list.Items), list.NextCursor)
		}
		if string(list.Items[0].EventID) != fmt.Sprintf("e0000000-0000-4000-8000-%012x", 52) {
			t.Fatalf("first item = %s, want newest", list.Items[0].EventID)
		}
		code, raw = h.do(clientB, http.MethodGet, "/v1/devices/"+bulkDevice.UUID+"/events?cursor="+*list.NextCursor, h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("second page status = %d: %s", code, raw)
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 2 || list.NextCursor != nil {
			t.Fatalf("second page len=%d next=%v, want 2 and nil", len(list.Items), list.NextCursor)
		}
	})

	t.Run("empty event stream is an empty array and null cursor", func(t *testing.T) {
		now := time.Now().UTC()
		emptyDevice := &domain.Device{
			UUID:        "d0000000-0000-4000-8000-000000000188",
			Hostname:    "linux-empty",
			Platform:    domain.PlatformLinux,
			ClientType:  domain.ClientTypeLinuxHeadless,
			SubjectUUID: tlsSubject,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := h.store.CreateDevice(context.Background(), emptyDevice); err != nil {
			t.Fatal(err)
		}
		code, raw := h.do(clientB, http.MethodGet, "/v1/devices/"+emptyDevice.UUID+"/events", h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("empty events status = %d, want 200: %s", code, raw)
		}
		var list contract.DeviceLifecycleEventList
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		if list.Items == nil || len(list.Items) != 0 || list.NextCursor != nil {
			t.Fatalf("empty list wrong: %+v", list)
		}
		if !strings.Contains(string(raw), `"items":[]`) || !strings.Contains(string(raw), `"next_cursor":null`) {
			t.Fatalf("empty list JSON wrong: %s", raw)
		}
		if list.ServerTime.IsZero() {
			t.Fatal("server_time missing")
		}
	})
}
