package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T153: end-to-end verification of the S13 audit chain, WORM JSONL export and
// offline verification against the real CA HTTP/mTLS boundary and a real
// Postgres database. The test covers CA-originated events, multi-device signed
// batches, BreakGlass activation success/failure and per-event timing
// rejection, idempotency/conflict paths, export header/manifest/sidecar chain
// ordering, rejected_event_ids recomputation, purge anchor/head, and
// fail-closed tamper detection.

type t153EnrolledDevice struct {
	uuid        string
	subjectUUID string
	account     string
	hostname    string
	private     ed25519.PrivateKey
	publicPEM   string
	token       string
	client      *http.Client
}

type t153RealCA struct {
	server   *httptest.Server
	serverCA *x509.CertPool
	store    *postgres.Store
	devices  *domain.DeviceService
	policy   *t153AuditPolicy
}

var errT153ApproverAuthNotConfigured = errors.New("approver auth is not configured in the audit export E2E")

type t153AuditPolicy struct {
	approverDeviceUUID string
}

func (p *t153AuditPolicy) Evaluate(context.Context, policy.Input) (policy.Decision, error) {
	return policy.Decision{
		Effect:             policy.EffectAllow,
		PolicyID:           "t153-audit-e2e-policy",
		Reasons:            []string{"TARGET_GROUP_MATCHED:t153"},
		TTLCap:             5 * time.Minute,
		RequiredApprovals:  1,
		ApproverDeviceUUID: p.approverDeviceUUID,
		ApproverFallback:   15 * time.Second,
	}, nil
}

func t153SetupRealCA(t *testing.T) *t153RealCA {
	t.Helper()
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	ca, err := deviceca.NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := devicetoken.NewManager([]byte("0123456789abcdef0123456789abcdef"), devicetoken.TTLs{
		Device:   time.Hour,
		Admin:    time.Hour,
		Approver: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	tokens = tokens.WithClock(clock)
	devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), ca, tokens).WithClock(clock)
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
	auditSvc := domain.NewAuditService(store).WithClock(clock)
	adminAuth := func(token string) (string, error) {
		claims, err := tokens.VerifyAdminToken(token)
		if err != nil {
			return "", err
		}
		return claims.Subject, nil
	}
	auditPolicy := &t153AuditPolicy{}
	handler := api.NewHandlerWithAll(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), api.DeviceOptions{
		Service:         devices,
		Admin:           adminAuth,
		RequirePeerCert: true,
		Clock:           fixedClock{now: now},
	}, api.CertificateOptions{
		Requests:        requests,
		Devices:         devices,
		Policy:          auditPolicy,
		Issuer:          t13Issuer{},
		RequirePeerCert: true,
		Clock:           fixedClock{now: now},
		SourceIP:        mustSourceIPResolver(t),
		ApproverAuth: func(string, string) (api.ApproverPrincipal, error) {
			return api.ApproverPrincipal{}, errT153ApproverAuthNotConfigured
		},
	}, api.TrustOptions{}, api.AuditOptions{
		Service:         auditSvc,
		Devices:         devices,
		RequirePeerCert: true,
	}, api.BreakGlassOptions{})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientCAs:  ca.ClientCAPool(),
		ClientAuth: tls.VerifyClientCertIfGiven,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return nil
			}
			device, err := store.GetDevice(ctx, state.PeerCertificates[0].Subject.CommonName)
			if err != nil {
				return err
			}
			if device.Revoked() {
				return domain.ErrDeviceRevoked
			}
			return nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	serverCA := x509.NewCertPool()
	serverCA.AddCert(server.Certificate())
	return &t153RealCA{server: server, serverCA: serverCA, store: store, devices: devices, policy: auditPolicy}
}

func mustSourceIPResolver(t *testing.T) *api.SourceIPResolver {
	t.Helper()
	resolver, err := api.NewSourceIPResolver(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resolver
}

func (h *t153RealCA) enroll(t *testing.T, uuid, subjectUUID, account, hostname string) *t153EnrolledDevice {
	t.Helper()
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostname},
	}, private)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	token, err := h.devices.IssueEnrollmentToken(ctx, domain.EnrollmentTokenSpec{
		DeviceUUID:     uuid,
		ClientType:     domain.ClientTypeLinuxGUI,
		SubjectUUID:    subjectUUID,
		SubjectAccount: account,
		SubjectType:    domain.SubjectTypeHuman,
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollBody := contract.DeviceEnrollmentRequest{
		DeviceUUID:     contract.UUID(uuid),
		Hostname:       hostname,
		Platform:       contract.PlatformLinux,
		ClientType:     contract.ClientTypeLinuxGUI,
		SubjectUUID:    contract.UUID(subjectUUID),
		SubjectAccount: account,
		CSRPEM:         string(csrPEM),
	}
	status, raw := t153RequestJSON(t, h.server.Client(), http.MethodPost, h.server.URL+"/v1/devices/enroll",
		token, "t153-enroll-"+uuid, enrollBody)
	if status != http.StatusCreated {
		t.Fatalf("enroll %s status=%d body=%s", uuid, status, raw)
	}
	var response contract.DeviceEnrollmentResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatal(err)
	}
	if response.MTLSCertificatePEM == "" || response.DeviceToken == "" {
		t.Fatalf("enrollment response for %s lacks cert/token: %s", uuid, raw)
	}
	block, _ := pem.Decode([]byte(response.MTLSCertificatePEM))
	if block == nil {
		t.Fatalf("enrollment response for %s has no certificate PEM", uuid)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      h.serverCA,
				Certificates: []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: private}},
			},
		},
	}
	t.Cleanup(client.CloseIdleConnections)
	return &t153EnrolledDevice{
		uuid:        uuid,
		subjectUUID: subjectUUID,
		account:     account,
		hostname:    hostname,
		private:     private,
		publicPEM:   publicPEM,
		token:       response.DeviceToken,
		client:      client,
	}
}

func t153RequestJSON(t *testing.T, client *http.Client, method, url, token, idempotencyKey string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func (h *t153RealCA) createRequestViaHTTP(t *testing.T, device *t153EnrolledDevice, idemKey string) contract.RequestReceipt {
	t.Helper()
	body := contract.CertificateRequest{
		PublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Audit: contract.AuditContext{
			ConnectionMode:    "DIRECT",
			SubjectUUID:       contract.UUID(device.subjectUUID),
			SubjectAccount:    device.account,
			SubjectType:       "HUMAN",
			InitiatorUUID:     contract.UUID(device.uuid),
			InitiatorHostname: device.hostname,
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: "LINUX",
			TargetUUID:        contract.UUID("33333333-3333-4333-8333-333333333333"),
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  "DECLARED",
		},
	}
	status, raw := t153RequestJSON(t, device.client, http.MethodPost, h.server.URL+"/v1/certificates",
		device.token, idemKey, body)
	if status != http.StatusAccepted {
		t.Fatalf("create certificate request via real CA status=%d body=%s", status, raw)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func t153EventBase(eventID, requestID, eventTime, recordedAt string) map[string]any {
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            eventID,
		"RequestID":          requestID,
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          eventTime,
		"RecordedAt":         recordedAt,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       "a0000000-0000-4000-8000-000000000001",
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     "c0000000-0000-4000-8000-000000000001",
		"Initiator_Hostname": "cli-alice",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        "80000000-0000-4000-8000-000000000001",
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
}

func t153ActivationEvent(eventID, requestID, result, eventTime, recordedAt string) map[string]any {
	event := t153EventBase(eventID, requestID, eventTime, recordedAt)
	event["EventType"] = "BREAK_GLASS_ACTIVATION"
	event["Request_Origin"] = "BREAK_GLASS"
	event["Certificate_Purpose"] = "BREAK_GLASS_CACHE"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
	event["Cached_Certificate_Serial"] = "1844674407370955162"
	event["Activation_Result"] = result
	event["Activation_Mode"] = "OFFLINE"
	event["Activation_Reason"] = "Primary CA outage; emergency maintenance access"
	switch result {
	case "SUCCEEDED":
		event["Reauthenticated"] = true
		event["Explicit_Confirmed"] = true
		event["Reauth_Method"] = "WINDOWS_HELLO"
	case "FAILED":
		event["Failure_Reason"] = "Local re-authentication failed"
		event["Reauthenticated"] = false
		event["Explicit_Confirmed"] = false
	}
	return event
}

func t153CanonicalEvent(t *testing.T, event map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var cloned map[string]any
	if err := json.Unmarshal(raw, &cloned); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"EventTime", "RecordedAt", "ApprovedAt", "AttemptedAt",
		"Approval_Authenticated_At", "Certificate_Valid_After", "Certificate_Valid_Before",
	} {
		text, ok := cloned[field].(string)
		if !ok {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			t.Fatalf("normalize %s=%q: %v", field, text, err)
		}
		cloned[field] = parsed.UTC().Format(time.RFC3339Nano)
	}
	if attestation, ok := cloned["Attestation"].(map[string]any); ok {
		if text, ok := attestation["signed_at"].(string); ok {
			parsed, err := time.Parse(time.RFC3339Nano, text)
			if err != nil {
				t.Fatal(err)
			}
			attestation["signed_at"] = parsed.UTC().Format(time.RFC3339Nano)
		}
	}
	return cloned
}

func t153BuildSignedBatch(t *testing.T, private ed25519.PrivateKey, deviceUUID, batchID, sentAtWire string, events []map[string]any) (raw []byte, canonical []byte) {
	t.Helper()
	eventValues := make([]any, 0, len(events))
	for _, event := range events {
		eventValues = append(eventValues, t153CanonicalEvent(t, event))
	}
	parsedSent, err := time.Parse(time.RFC3339Nano, sentAtWire)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err = audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     parsedSent.UTC().Format(time.RFC3339Nano),
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAtWire,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     deviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			"signed_at":  sentAtWire,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	}
	raw, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw, canonical
}

func (h *t153RealCA) postBatch(t *testing.T, device *t153EnrolledDevice, idemKey string, raw []byte) (int, []byte) {
	t.Helper()
	status, body := t153RequestJSON(t, device.client, http.MethodPost, h.server.URL+"/v1/audit/events",
		device.token, idemKey, json.RawMessage(raw))
	return status, body
}

func t153DecodeReceipt(t *testing.T, raw []byte) contract.AuditBatchReceipt {
	t.Helper()
	var receipt contract.AuditBatchReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatalf("decode receipt %s: %v", raw, err)
	}
	return receipt
}

func t153ChainHead(t *testing.T, store *postgres.Store) audit.ChainHead {
	t.Helper()
	t162WaitAuditChainLinked(t, store)
	var head audit.ChainHead
	if err := store.Pool().QueryRow(context.Background(),
		`SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).
		Scan(&head.LastSeq, &head.LastHash); err != nil {
		t.Fatal(err)
	}
	return head
}

func t153ChainAnchor(t *testing.T, store *postgres.Store) audit.ChainAnchor {
	t.Helper()
	t162WaitAuditChainLinked(t, store)
	var anchor audit.ChainAnchor
	if err := store.Pool().QueryRow(context.Background(),
		`SELECT start_seq, start_hash FROM audit_chain WHERE id = 1`).
		Scan(&anchor.StartSeq, &anchor.StartHash); err != nil {
		t.Fatal(err)
	}
	return anchor
}

func t153EventCount(t *testing.T, store *postgres.Store) int {
	t.Helper()
	var n int
	if err := store.Pool().QueryRow(context.Background(), `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func t153BatchCount(t *testing.T, store *postgres.Store, batchID string) int {
	t.Helper()
	var n int
	if err := store.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM audit_batches WHERE batch_id = $1`, batchID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func t153ReadJSONLines(t *testing.T, path string) (map[string]any, []map[string]any) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("%s has %d lines, want header and records", path, len(lines))
	}
	var header map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		t.Fatal(err)
	}
	records := make([]map[string]any, 0, len(lines)-1)
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return header, records
}

func t153WriteJSONLines(t *testing.T, path string, header map[string]any, records []map[string]any) {
	t.Helper()
	var builder strings.Builder
	raw, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	builder.Write(raw)
	builder.WriteByte('\n')
	for _, record := range records {
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		builder.Write(raw)
		builder.WriteByte('\n')
	}
	body := []byte(builder.String())
	if err := os.WriteFile(path, body, 0o640); err != nil {
		t.Fatal(err)
	}
	checksum := audit.SHA256Hex(body)
	if err := os.WriteFile(path+".sha256", []byte(checksum+"  "+filepath.Base(path)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
}

func t153SealExportedFile(t *testing.T, path string) {
	t.Helper()
	header, records := t153ReadJSONLines(t, path)
	prev := header["prev_record_hash"].(string)
	seq := int64(header["start_seq"].(float64))
	for _, record := range records {
		event := record["event"].(map[string]any)
		event["Prev_Record_Hash"] = prev
		rawEvent, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := audit.RecordHash(rawEvent, prev)
		if err != nil {
			t.Fatal(err)
		}
		event["Record_Hash"] = hash
		record["event"] = event
		record["chain_seq"] = seq
		record["prev_record_hash"] = prev
		record["record_hash"] = hash
		prev = hash
		seq++
	}
	header["end_seq"] = seq - 1
	header["head_hash"] = prev
	header["event_count"] = len(records)
	t153WriteJSONLines(t, path, header, records)
}

func t153CopyExportFile(t *testing.T, src string) string {
	t.Helper()
	body, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, filepath.Base(src))
	if err := os.WriteFile(dst, body, 0o640); err != nil {
		t.Fatal(err)
	}
	checksum := audit.SHA256Hex(body)
	if err := os.WriteFile(dst+".sha256", []byte(checksum+"  "+filepath.Base(src)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	return dst
}

func t153CopyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		body, err := os.ReadFile(filepath.Join(src, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, entry.Name()), body, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func t153RewrittenBatchFile(t *testing.T, batch1Path string, mutate func(header map[string]any, records []map[string]any) (bool, bool)) string {
	t.Helper()
	path := t153CopyExportFile(t, batch1Path)
	header, records := t153ReadJSONLines(t, path)
	seal, freshSidecar := mutate(header, records)
	t153WriteJSONLines(t, path, header, records)
	if seal {
		t153SealExportedFile(t, path)
		if freshSidecar {
			return path
		}
	}
	if !freshSidecar {
		if err := os.WriteFile(path+".sha256", []byte(strings.Repeat("0", 64)+"  "+filepath.Base(path)+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestIntegrationT153AuditChainWORMExportAndOfflineVerifyE2E(t *testing.T) {
	h := t153SetupRealCA(t)
	ctx := context.Background()
	store := h.store

	device1 := h.enroll(t, "d1530000-0000-4000-8000-000000000001",
		"a1530000-0000-4000-8000-000000000001", "alice@corp.example.com", "linux-audit-01")
	device2 := h.enroll(t, "d1530000-0000-4000-8000-000000000002",
		"a1530000-0000-4000-8000-000000000002", "bob@corp.example.com", "linux-audit-02")
	h.policy.approverDeviceUUID = device1.uuid

	// 1. Real CA-originated event via the HTTPS/mTLS certificate create API.
	firstRequest := h.createRequestViaHTTP(t, device1, "t153-ca-create-0001")
	if firstRequest.RequestID == "" {
		t.Fatal("CA create response has no request id")
	}

	// 2. Device1 signed batch with BreakGlass activation success/failure and
	// per-event timing rejections. Events stay in wire order.
	validSuccessID := "e1530000-0000-4000-8000-000000000001"
	invalidEventTimeID := "e1530000-0000-4000-8000-000000000002"
	plainAcceptedID := "e1530000-0000-4000-8000-000000000003"
	invalidRecordedAtID := "e1530000-0000-4000-8000-000000000004"
	validFailedID := "e1530000-0000-4000-8000-000000000005"
	batch1ID := "b1530000-0000-4000-8000-000000000001"
	batch1Events := []map[string]any{
		t153ActivationEvent(validSuccessID, "71530000-0000-4000-8000-000000000001", "SUCCEEDED",
			"2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
		t153ActivationEvent(invalidEventTimeID, "71530000-0000-4000-8000-000000000002", "SUCCEEDED",
			"2026-12-15T06:31:00Z", "2026-12-15T06:30:05Z"),
		t153EventBase(plainAcceptedID, "71530000-0000-4000-8000-000000000003",
			"2026-12-15T06:30:10Z", "2026-12-15T06:30:11Z"),
		t153ActivationEvent(invalidRecordedAtID, "71530000-0000-4000-8000-000000000004", "FAILED",
			"2026-12-15T06:46:00Z", "2026-12-15T06:46:05Z"),
		t153ActivationEvent(validFailedID, "71530000-0000-4000-8000-000000000005", "FAILED",
			"2026-12-15T06:30:12Z", "2026-12-15T06:30:14Z"),
	}
	batch1Raw, batch1Canonical := t153BuildSignedBatch(t, device1.private, device1.uuid, batch1ID,
		"2026-12-15T06:45:00Z", batch1Events)
	status, raw := h.postBatch(t, device1, "t153-audit-batch-0001", batch1Raw)
	if status != http.StatusAccepted {
		t.Fatalf("batch1 status=%d body=%s", status, raw)
	}
	receipt1 := t153DecodeReceipt(t, raw)
	if receipt1.Accepted != 3 || receipt1.Duplicates != 0 || len(receipt1.Rejected) != 2 {
		t.Fatalf("batch1 receipt = %+v, want accepted=3 rejected=2", receipt1)
	}
	if receipt1.Rejected[0].EventID != contract.UUID(invalidEventTimeID) ||
		receipt1.Rejected[1].EventID != contract.UUID(invalidRecordedAtID) ||
		receipt1.Rejected[0].Code != "VALIDATION_FAILED" || receipt1.Rejected[1].Code != "VALIDATION_FAILED" {
		t.Fatalf("batch1 rejections = %+v", receipt1.Rejected)
	}
	if !strings.Contains(receipt1.Rejected[0].Message, "EventTime") ||
		!strings.Contains(receipt1.Rejected[1].Message, "sent_at") {
		t.Fatalf("batch1 rejection messages = %q / %q", receipt1.Rejected[0].Message, receipt1.Rejected[1].Message)
	}
	if receipt1.BatchID != contract.UUID(batch1ID) {
		t.Fatalf("batch1 receipt batch_id = %s", receipt1.BatchID)
	}

	// 3. HTTP idempotency: exact replay returns the same receipt and advances
	// nothing. Conflicting batch_id and cross-batch event_id reuse are 422 and do
	// not pollute the chain.
	headAfterBatch1 := t153ChainHead(t, store)
	countAfterBatch1 := t153EventCount(t, store)
	status, raw = h.postBatch(t, device1, "t153-audit-batch-0001", batch1Raw)
	if status != http.StatusAccepted {
		t.Fatalf("batch1 replay status=%d body=%s", status, raw)
	}
	replayReceipt := t153DecodeReceipt(t, raw)
	if replayReceipt.Accepted != receipt1.Accepted || len(replayReceipt.Rejected) != len(receipt1.Rejected) ||
		replayReceipt.Rejected[0].EventID != receipt1.Rejected[0].EventID {
		t.Fatalf("batch1 replay receipt = %+v, want %+v", replayReceipt, receipt1)
	}
	if got := t153ChainHead(t, store); got != headAfterBatch1 || t153EventCount(t, store) != countAfterBatch1 {
		t.Fatalf("batch1 replay changed chain: %+v count=%d", got, t153EventCount(t, store))
	}

	conflictEvents := []map[string]any{t153EventBase("e1530000-0000-4000-8000-000000000099",
		"71530000-0000-4000-8000-000000000099", "2026-12-15T06:31:00Z", "2026-12-15T06:31:01Z")}
	conflictRaw, _ := t153BuildSignedBatch(t, device1.private, device1.uuid, batch1ID, "2026-12-15T06:45:00Z", conflictEvents)
	status, raw = h.postBatch(t, device1, "t153-audit-batch-conflict", conflictRaw)
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "IDEMPOTENCY_CONFLICT") {
		t.Fatalf("conflicting batch status=%d body=%s, want 422 IDEMPOTENCY_CONFLICT", status, raw)
	}
	if got := t153ChainHead(t, store); got != headAfterBatch1 || t153EventCount(t, store) != countAfterBatch1 {
		t.Fatalf("conflicting batch changed chain: %+v count=%d", got, t153EventCount(t, store))
	}

	crossBatchID := "b1530000-0000-4000-8000-000000000002"
	crossEvents := []map[string]any{
		// Reuse an accepted event_id in a brand-new batch.
		t153EventBase(plainAcceptedID, "71530000-0000-4000-8000-000000000003",
			"2026-12-15T06:30:10Z", "2026-12-15T06:30:11Z"),
		t153EventBase("e1530000-0000-4000-8000-000000000098", "71530000-0000-4000-8000-000000000098",
			"2026-12-15T06:31:00Z", "2026-12-15T06:31:01Z"),
	}
	crossRaw, _ := t153BuildSignedBatch(t, device1.private, device1.uuid, crossBatchID, "2026-12-15T06:45:00Z", crossEvents)
	status, raw = h.postBatch(t, device1, "t153-audit-batch-cross", crossRaw)
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "IDEMPOTENCY_CONFLICT") {
		t.Fatalf("cross-batch event reuse status=%d body=%s, want 422 IDEMPOTENCY_CONFLICT", status, raw)
	}
	if t153BatchCount(t, store, crossBatchID) != 0 {
		t.Fatal("cross-batch conflict wrote an audit_batches row")
	}
	if got := t153ChainHead(t, store); got != headAfterBatch1 || t153EventCount(t, store) != countAfterBatch1 {
		t.Fatalf("cross-batch conflict changed chain: %+v count=%d", got, t153EventCount(t, store))
	}

	// 4. A second device uploads a batch with RFC3339 timezone offsets in the
	// wire body; the signed canonical bytes still use UTC RFC3339Nano and wire
	// event order. A second CA-originated event follows it.
	device2BatchID := "b1530000-0000-4000-8000-000000000003"
	device2Events := []map[string]any{
		t153EventBase("e1530000-0000-4000-8000-000000000011", "71530000-0000-4000-8000-000000000011",
			"2026-12-15T14:00:00+08:00", "2026-12-15T14:00:05+08:00"),
		t153ActivationEvent("e1530000-0000-4000-8000-000000000012", "71530000-0000-4000-8000-000000000012",
			"FAILED", "2026-12-15T06:40:00Z", "2026-12-15T06:40:05Z"),
	}
	device2Raw, device2Canonical := t153BuildSignedBatch(t, device2.private, device2.uuid, device2BatchID,
		"2026-12-15T14:45:00+08:00", device2Events)
	if !bytes.Contains(device2Raw, []byte("+08:00")) {
		t.Fatal("device2 wire body did not retain its offset timestamps")
	}
	status, raw = h.postBatch(t, device2, "t153-audit-batch-device2", device2Raw)
	if status != http.StatusAccepted {
		t.Fatalf("device2 batch status=%d body=%s", status, raw)
	}
	receipt2 := t153DecodeReceipt(t, raw)
	if receipt2.Accepted != 2 || len(receipt2.Rejected) != 0 {
		t.Fatalf("device2 receipt = %+v, want accepted=2", receipt2)
	}
	h.createRequestViaHTTP(t, device1, "t153-ca-create-0002")

	// The CA persisted device2 canonical bytes normalized to UTC Z.
	var storedLegacy, storedCompact []byte
	var storedEncoding int16
	if err := store.Pool().QueryRow(ctx, `
		SELECT canonical_bytes, canonical_compact, canonical_encoding
		FROM audit_batches WHERE batch_id = $1`, device2BatchID).
		Scan(&storedLegacy, &storedCompact, &storedEncoding); err != nil {
		t.Fatal(err)
	}
	storedCanonical, err := postgres.DecodeStoredAuditCanonical(storedEncoding, storedCompact, storedLegacy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedCanonical, device2Canonical) || bytes.Contains(storedCanonical, []byte("+08:00")) {
		t.Fatalf("stored canonical bytes were not normalized UTC JCS:\n%s", storedCanonical)
	}

	// 5. Export the real CA chain to a local temporary WORM directory with a
	// fixed clock (deterministic ReceivedAt/PublishedAt; no wall clock).
	exportDir := t.TempDir()
	exportNow := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	exporter := worm.NewExporter(store, worm.Config{Directory: exportDir, Limit: 100}).
		WithClock(func() time.Time { return exportNow })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export real CA chain: %v", err)
	}
	if result.Exported != 7 || result.Failed != 0 || result.Files != 4 {
		t.Fatalf("export result = %+v, want 7 events in 4 files (CA + batch1 + batch2 + CA)", result)
	}

	keyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(keyDir, device1.uuid+".pem"), []byte(device1.publicPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, device2.uuid+".pem"), []byte(device2.publicPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	keyring, err := worm.LoadDeviceKeyDirectory(keyDir)
	if err != nil {
		t.Fatalf("load device key directory: %v", err)
	}

	verified, err := worm.VerifyDirectoryWithKeys(exportDir, keyring.LookupFunc())
	if err != nil {
		t.Fatalf("offline verifier rejected the real CA export: %v", err)
	}
	if len(verified) != 4 {
		t.Fatalf("verified files = %d, want 4", len(verified))
	}
	dbEvents := t57ReadEvents(t, store.Pool())
	dbHead := t153ChainHead(t, store)
	if issue := audit.VerifyChainHead(dbEvents, audit.GenesisAnchor(), dbHead); issue != nil {
		t.Fatalf("database chain verification failed: %v", issue)
	}
	if got := verified[len(verified)-1].Head(); got != dbHead {
		t.Fatalf("verified export head = %+v, want persisted DB head %+v", got, dbHead)
	}

	// File/header/manifest/sidecar structural checks and cross-file ordering.
	manifest, err := worm.LoadManifest(exportDir)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if len(manifest.Entries) != 4 {
		t.Fatalf("manifest entries = %d, want 4", len(manifest.Entries))
	}
	var sidecars int
	entries, err := os.ReadDir(exportDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".jsonl") && entry.Name() != worm.ManifestFileName {
			body, err := os.ReadFile(filepath.Join(exportDir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			sidecar, err := os.ReadFile(filepath.Join(exportDir, entry.Name()+".sha256"))
			if err != nil {
				t.Fatal(err)
			}
			fields := strings.Fields(string(sidecar))
			if len(fields) < 1 || fields[0] != audit.SHA256Hex(body) {
				t.Fatalf("sidecar for %s = %q, want lowercase SHA-256 of file bytes", entry.Name(), sidecar)
			}
			sidecars++
			header, records := t153ReadJSONLines(t, filepath.Join(exportDir, entry.Name()))
			if header["format_version"] != float64(1) {
				t.Fatalf("%s format_version = %v, want 1", entry.Name(), header["format_version"])
			}
			if header["event_count"] != float64(len(records)) {
				t.Fatalf("%s event_count = %v, records = %d", entry.Name(), header["event_count"], len(records))
			}
			if int(header["end_seq"].(float64))-int(header["start_seq"].(float64))+1 != len(records) {
				t.Fatalf("%s chain range does not match record count", entry.Name())
			}
		}
	}
	if sidecars != 4 {
		t.Fatalf("sidecars = %d, want 4", sidecars)
	}
	prev := audit.GenesisHash
	seq := int64(1)
	for index, file := range verified {
		header := file.Header
		if header.StartSeq != seq || header.PrevRecordHash != prev {
			t.Fatalf("file %d header anchor = seq %d prev %s, want seq %d prev %s",
				index, header.StartSeq, header.PrevRecordHash, seq, prev)
		}
		if header.EventCount != len(file.Records) || int(header.EndSeq-header.StartSeq)+1 != len(file.Records) {
			t.Fatalf("file %d header count/range mismatch: %+v records=%d", index, header, len(file.Records))
		}
		for i, record := range file.Records {
			if record.ChainSeq != seq+int64(i) || record.PrevRecordHash != prev {
				t.Fatalf("file %d record %d chain link mismatch", index, i)
			}
			wantHash, err := audit.RecordHash(record.Event, prev)
			if err != nil {
				t.Fatal(err)
			}
			if record.RecordHash != wantHash {
				t.Fatalf("file %d record %d record_hash = %s, want %s", index, i, record.RecordHash, wantHash)
			}
			var eventMap map[string]any
			if err := json.Unmarshal(record.Event, &eventMap); err != nil {
				t.Fatal(err)
			}
			for key := range eventMap {
				if !containsString(audit.ContractPayloadKeys(), key) {
					t.Fatalf("exported event has non-contract field %s", key)
				}
			}
			if eventMap["Prev_Record_Hash"] != record.PrevRecordHash ||
				eventMap["Record_Hash"] != record.RecordHash {
				t.Fatalf("exported event chain fields do not match record columns: %s", record.Event)
			}
			prev = record.RecordHash
		}
		seq = header.EndSeq + 1
		if header.HeadHash != prev {
			t.Fatalf("file %d header head_hash %s != last record hash %s", index, header.HeadHash, prev)
		}
		if index > 0 && header.PrevRecordHash != verified[index-1].Header.HeadHash {
			t.Fatalf("file %d does not link to previous file head", index)
		}
	}
	if seq-1 != dbHead.LastSeq || prev != dbHead.LastHash {
		t.Fatalf("export chain end seq=%d hash=%s, want DB head %+v", seq-1, prev, dbHead)
	}

	sources := []string{audit.ExportSourceCA, audit.ExportSourceDevice, audit.ExportSourceDevice, audit.ExportSourceCA}
	batchIDs := []string{"", batch1ID, device2BatchID, ""}
	for index, file := range verified {
		if file.Header.Source != sources[index] || file.Header.BatchID != batchIDs[index] {
			t.Fatalf("file %d header source/batch = %q/%q, want %q/%q", index,
				file.Header.Source, file.Header.BatchID, sources[index], batchIDs[index])
		}
	}
	batch1File := verified[1]
	if len(batch1File.Header.RejectedEventIDs) != 2 ||
		batch1File.Header.RejectedEventIDs[0] != invalidEventTimeID ||
		batch1File.Header.RejectedEventIDs[1] != invalidRecordedAtID {
		t.Fatalf("batch1 header rejected_event_ids = %v", batch1File.Header.RejectedEventIDs)
	}
	if !bytes.Equal(mustBase64Decode(t, batch1File.Header.CanonicalBytes), batch1Canonical) {
		t.Fatal("batch1 exported canonical_bytes differ from signed canonical bytes")
	}
	if batch1File.Header.BatchHash != audit.SHA256Hex(batch1Canonical) ||
		batch1File.Header.Signature == nil || batch1File.Header.Signature.BatchHash != batch1File.Header.BatchHash {
		t.Fatal("batch1 exported batch_hash/signature metadata mismatch")
	}
	acceptedIDs := map[string]bool{}
	for _, record := range batch1File.Records {
		var event map[string]any
		if err := json.Unmarshal(record.Event, &event); err != nil {
			t.Fatal(err)
		}
		id := event["EventID"].(string)
		acceptedIDs[id] = true
		if id == invalidEventTimeID || id == invalidRecordedAtID {
			t.Fatalf("timing-rejected event %s was exported", id)
		}
	}
	if len(acceptedIDs) != 3 || !acceptedIDs[validSuccessID] || !acceptedIDs[plainAcceptedID] || !acceptedIDs[validFailedID] {
		t.Fatalf("batch1 accepted exported ids = %v", acceptedIDs)
	}
	if got := batch1File.Header.RejectedEventIDs; len(got) != 2 || strings.Contains(strings.Join(got, ","), validSuccessID) {
		t.Fatalf("rejected_event_ids = %v", got)
	}
	// BreakGlass activation success/failure fields survive export projection.
	activationKeys := []string{
		"Activation_Mode", "Activation_Reason", "Activation_Result",
		"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial",
		"Explicit_Confirmed", "Reauthenticated",
	}
	for index, record := range batch1File.Records {
		var event map[string]any
		if err := json.Unmarshal(record.Event, &event); err != nil {
			t.Fatal(err)
		}
		if event["EventType"] != "BREAK_GLASS_ACTIVATION" {
			continue
		}
		for _, key := range activationKeys {
			if _, ok := event[key]; !ok {
				t.Fatalf("exported activation record %d missing %s: %s", index, key, record.Event)
			}
		}
		switch event["Activation_Result"] {
		case "SUCCEEDED":
			if event["Reauth_Method"] != "WINDOWS_HELLO" || event["Reauthenticated"] != true || event["Explicit_Confirmed"] != true {
				t.Fatalf("exported SUCCEEDED activation fields = %s", record.Event)
			}
		case "FAILED":
			if event["Failure_Reason"] != "Local re-authentication failed" ||
				event["Reauthenticated"] != false || event["Explicit_Confirmed"] != false {
				t.Fatalf("exported FAILED activation fields = %s", record.Event)
			}
		default:
			t.Fatalf("unexpected activation result: %v", event["Activation_Result"])
		}
	}
	if !bytes.Equal(mustBase64Decode(t, verified[2].Header.CanonicalBytes), device2Canonical) {
		t.Fatal("device2 exported canonical_bytes differ from signed canonical bytes")
	}
	if manifest.Entries[0].Source != audit.ExportSourceCA ||
		manifest.Entries[1].BatchID != batch1ID || manifest.Entries[2].BatchID != device2BatchID ||
		manifest.Entries[3].Source != audit.ExportSourceCA {
		t.Fatalf("manifest ordering/source entries = %+v", manifest.Entries)
	}

	// Stored receipts, chain projection versions and activation projection.
	var wrongVersion int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events WHERE projection_version <> $1`,
		audit.ProjectionVersionCurrent).Scan(&wrongVersion); err != nil {
		t.Fatal(err)
	}
	if wrongVersion != 0 {
		t.Fatalf("audit_events with non-current projection_version = %d", wrongVersion)
	}
	var storedReceiptRaw []byte
	if err := store.Pool().QueryRow(ctx, `SELECT receipt FROM audit_batches WHERE batch_id = $1`, batch1ID).
		Scan(&storedReceiptRaw); err != nil {
		t.Fatal(err)
	}
	var storedReceipt domain.AuditBatchReceipt
	if err := json.Unmarshal(storedReceiptRaw, &storedReceipt); err != nil {
		t.Fatal(err)
	}
	if storedReceipt.Accepted != 3 || len(storedReceipt.Rejected) != 2 ||
		storedReceipt.Rejected[0].EventID != invalidEventTimeID ||
		storedReceipt.Rejected[1].EventID != invalidRecordedAtID {
		t.Fatalf("stored batch1 receipt = %+v", storedReceipt)
	}

	// 6. Negative/tamper matrix against the real exported file and manifest.
	batch1Path := filepath.Join(exportDir, filepath.Base(batch1File.Path))
	batch1Anchor := audit.ChainAnchor{StartSeq: batch1File.Header.StartSeq, StartHash: batch1File.Header.PrevRecordHash}
	t.Run("implicit verifier rejects non-genesis header anchor", func(t *testing.T) {
		if _, err := worm.VerifyFileWithKeys(batch1Path, keyring.LookupFunc()); err == nil {
			t.Fatal("single-file verifier trusted the non-genesis header anchor without explicit -start-seq/-start-hash")
		}
	})
	t.Run("tamper event payload fails checksum and record hash", func(t *testing.T) {
		path := t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			event := records[0]["event"].(map[string]any)
			event["Activation_Reason"] = "tampered reason"
			return false, false
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil {
			t.Fatal("verifier accepted a tampered event with a stale sidecar")
		} else if !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("tampered event error = %v, want checksum mismatch", err)
		}
		path = t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			event := records[0]["event"].(map[string]any)
			event["Activation_Reason"] = "tampered reason"
			return false, true
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil || !strings.Contains(err.Error(), "RECORD_HASH") {
			t.Fatalf("rehashed event tamper error = %v, want RECORD_HASH", err)
		}
	})

	t.Run("tamper event chain fields fails even with fresh sidecar", func(t *testing.T) {
		path := t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			records[0]["event"].(map[string]any)["Record_Hash"] = strings.Repeat("a", 64)
			return false, true
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil {
			t.Fatal("verifier accepted an event Record_Hash that differs from the record chain column")
		}
	})

	t.Run("tamper header metadata fails", func(t *testing.T) {
		for name, mutate := range map[string]func(map[string]any){
			"head_hash": func(header map[string]any) { header["head_hash"] = strings.Repeat("b", 64) },
			"event_count": func(header map[string]any) {
				header["event_count"] = header["event_count"].(float64) + 1
			},
			"rejected_event_ids": func(header map[string]any) {
				header["rejected_event_ids"] = []any{}
			},
			"unknown_field": func(header map[string]any) { header["unexpected"] = "x" },
		} {
			t.Run(name, func(t *testing.T) {
				path := t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
					mutate(header)
					return false, true
				})
				if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil {
					t.Fatalf("verifier accepted tampered header %s", name)
				}
			})
		}
	})

	t.Run("tamper signature fails", func(t *testing.T) {
		path := t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			signature := header["signature"].(map[string]any)
			signature["signature"] = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			return false, true
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil {
			t.Fatal("verifier accepted a tampered batch signature")
		}
	})

	t.Run("rejected_event_ids legal recomputation fails", func(t *testing.T) {
		path := t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			header["rejected_event_ids"] = []any{invalidEventTimeID}
			return false, true
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil {
			t.Fatal("verifier accepted a rejected_event_ids list omitting a signed rejected event")
		}
		path = t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			header["rejected_event_ids"] = []any{invalidEventTimeID, validSuccessID, invalidRecordedAtID}
			return false, true
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil {
			t.Fatal("verifier accepted a legal activation listed as rejected")
		}
		path = t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			header["rejected_event_ids"] = []any{invalidEventTimeID, invalidRecordedAtID, plainAcceptedID}
			return false, true
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil {
			t.Fatal("verifier accepted a non-activation event listed as rejected")
		}
	})

	t.Run("reordered members fail", func(t *testing.T) {
		path := t153RewrittenBatchFile(t, batch1Path, func(header map[string]any, records []map[string]any) (bool, bool) {
			records[1], records[2] = records[2], records[1]
			return true, true
		})
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil || !strings.Contains(err.Error(), "order") {
			t.Fatalf("reordered member error = %v, want order failure", err)
		}
	})

	t.Run("omitted accepted member fails", func(t *testing.T) {
		path := t153CopyExportFile(t, batch1Path)
		header, records := t153ReadJSONLines(t, path)
		records = records[:len(records)-1]
		t153WriteJSONLines(t, path, header, records)
		// Recompute the chain/header so only membership completeness can catch
		// the omitted accepted signed event.
		t153SealExportedFile(t, path)
		if _, err := worm.VerifyFileFromWithKeys(path, keyring.LookupFunc(), batch1Anchor); err == nil ||
			!strings.Contains(err.Error(), "missing from the export file") {
			t.Fatalf("omitted member error = %v, want missing signed event", err)
		}
	})

	t.Run("manifest tamper fails directory verification", func(t *testing.T) {
		dir := t153CopyDir(t, exportDir)
		manifestPath := filepath.Join(dir, worm.ManifestFileName)
		body, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
		if len(lines) != 4 {
			t.Fatalf("manifest lines = %d, want 4", len(lines))
		}
		// Unknown field.
		var entry map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
			t.Fatal(err)
		}
		entry["unexpected"] = true
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		lines[0] = string(raw)
		if err := os.WriteFile(manifestPath, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := worm.VerifyDirectoryWithKeys(dir, keyring.LookupFunc()); err == nil {
			t.Fatal("verifier accepted a manifest with an unknown field")
		}
		// Unsorted manifest order.
		dir = t153CopyDir(t, exportDir)
		body, err = os.ReadFile(filepath.Join(dir, worm.ManifestFileName))
		if err != nil {
			t.Fatal(err)
		}
		lines = strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
		lines[0], lines[1] = lines[1], lines[0]
		if err := os.WriteFile(filepath.Join(dir, worm.ManifestFileName), []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := worm.VerifyDirectoryWithKeys(dir, keyring.LookupFunc()); err == nil {
			t.Fatal("verifier accepted an unsorted manifest")
		}
		// Extra unlisted export file.
		dir = t153CopyDir(t, exportDir)
		src := filepath.Join(dir, filepath.Base(batch1File.Path))
		extra := filepath.Join(dir, "audit-v1-extra.jsonl")
		if err := os.Link(src, extra); err != nil {
			t.Fatal(err)
		}
		sidecar, err := os.ReadFile(src + ".sha256")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extra+".sha256", sidecar, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := worm.VerifyDirectoryWithKeys(dir, keyring.LookupFunc()); err == nil {
			t.Fatal("verifier accepted an export file missing from the manifest")
		}
	})

	t.Run("missing device key fails closed", func(t *testing.T) {
		emptyKeyDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(emptyKeyDir, "not-a-device.pem"), []byte(device1.publicPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := worm.LoadDeviceKeyDirectory(emptyKeyDir); err == nil {
			t.Fatal("ambiguous device key directory was accepted")
		}
		if _, err := worm.VerifyFileFromWithKeys(batch1Path, keyring.LookupFunc(), batch1Anchor); err != nil {
			t.Fatalf("baseline batch1 verify failed: %v", err)
		}
		wrongDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(wrongDir, device1.uuid+".pem"), []byte(device2.publicPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		wrongRing, err := worm.LoadDeviceKeyDirectory(wrongDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := worm.VerifyFileFromWithKeys(batch1Path, wrongRing.LookupFunc(), batch1Anchor); err == nil {
			t.Fatal("verifier accepted the wrong device public key")
		}
		missingRing := worm.NewDeviceKeyring(nil)
		if _, err := worm.VerifyFileFromWithKeys(batch1Path, missingRing.LookupFunc(), batch1Anchor); err == nil ||
			!strings.Contains(err.Error(), "public key") {
			t.Fatalf("missing device key error = %v, want explicit key failure", err)
		}
	})

	// 7. WORM retention purge moves the export anchor; the verifier accepts the
	// surviving suffix only with the explicit anchor and still checks the head.
	t.Run("purge anchor and head", func(t *testing.T) {
		dir := t153CopyDir(t, exportDir)
		first := verified[0]
		// Use fixed times relative to exportNow, never the wall clock, so the
		// retention window is deterministic regardless of when the test runs.
		oldTime := exportNow.Add(-48 * time.Hour)
		newerTime := exportNow.Add(-time.Hour)
		cutoff := exportNow.Add(-24 * time.Hour)
		firstPath := filepath.Join(dir, filepath.Base(first.Path))
		if err := os.Chtimes(firstPath, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		for _, file := range verified[1:] {
			path := filepath.Join(dir, filepath.Base(file.Path))
			if err := os.Chtimes(path, newerTime, newerTime); err != nil {
				t.Fatal(err)
			}
		}
		removed, err := worm.PurgeFiles(dir, cutoff)
		if err != nil || removed != 1 {
			t.Fatalf("PurgeFiles = %d, %v; want 1 purged prefix file", removed, err)
		}
		if _, err := worm.VerifyDirectoryFromWithKeys(dir, keyring.LookupFunc(), audit.GenesisAnchor()); err == nil {
			t.Fatal("verifier accepted a purged directory from genesis")
		}
		anchor := audit.ChainAnchor{StartSeq: first.Header.EndSeq + 1, StartHash: first.Header.HeadHash}
		remaining, err := worm.VerifyDirectoryFromWithKeys(dir, keyring.LookupFunc(), anchor)
		if err != nil {
			t.Fatalf("verifier rejected purged directory with explicit anchor %+v: %v", anchor, err)
		}
		if len(remaining) != 3 {
			t.Fatalf("remaining verified files = %d, want 3", len(remaining))
		}
		if got := remaining[len(remaining)-1].Head(); got != dbHead {
			t.Fatalf("purged export head = %+v, want expected DB head %+v", got, dbHead)
		}
		wrongAnchor := audit.ChainAnchor{StartSeq: anchor.StartSeq, StartHash: strings.Repeat("c", 64)}
		if _, err := worm.VerifyDirectoryFromWithKeys(dir, keyring.LookupFunc(), wrongAnchor); err == nil {
			t.Fatal("verifier accepted a wrong purge anchor hash")
		}
	})

	// 8. Hot-row purge advances the persisted DB anchor while preserving the
	// head; an empty hot chain still verifies against {anchor, head}.
	removed, err := store.PurgePublishedAuditEvents(ctx, exportNow.Add(time.Hour), 1000)
	if err != nil {
		t.Fatalf("PurgePublishedAuditEvents: %v", err)
	}
	if removed != 7 {
		t.Fatalf("hot purge removed %d rows, want 7", removed)
	}
	if got := t153EventCount(t, store); got != 0 {
		t.Fatalf("hot rows after purge = %d, want 0", got)
	}
	anchor := t153ChainAnchor(t, store)
	if anchor.StartSeq != dbHead.LastSeq+1 || anchor.StartHash != dbHead.LastHash {
		t.Fatalf("DB purge anchor = %+v, want seq %d hash %s", anchor, dbHead.LastSeq+1, dbHead.LastHash)
	}
	if issue := audit.VerifyChainHead(nil, anchor, t153ChainHead(t, store)); issue != nil {
		t.Fatalf("fully purged hot chain head verification failed: %v", issue)
	}
	// The immutable WORM directory remains verifiable offline after hot purge.
	if _, err := worm.VerifyDirectoryWithKeys(exportDir, keyring.LookupFunc()); err != nil {
		t.Fatalf("WORM directory verification after hot purge: %v", err)
	}
}

func mustBase64Decode(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
