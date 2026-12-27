package domain_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const (
	devGUI      = "d0000000-0000-4000-8000-000000000001"
	devGUI2     = "d0000000-0000-4000-8000-000000000002"
	devHeadless = "d0000000-0000-4000-8000-000000000003"
	devService  = "d0000000-0000-4000-8000-000000000004"
	subjHuman   = "c0000000-0000-4000-8000-000000000001"
	subjService = "c0000000-0000-4000-8000-000000000002"
	subjOwner   = "c0000000-0000-4000-8000-000000000003"
	caKeyID     = "ca-test-01"
)

type fakeCertIssuer struct {
	now func() time.Time
}

func (f fakeCertIssuer) IssueClientCertificate(csrPEM []byte, deviceUUID, hostname string, ttl time.Duration) (domain.IssuedDeviceCertificate, error) {
	if len(csrPEM) == 0 {
		return domain.IssuedDeviceCertificate{}, domain.ErrCSRInvalid
	}
	sum := sha256HexTest(csrPEM)
	return domain.IssuedDeviceCertificate{
		CertPEM:     "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----",
		ChainPEM:    []string{"ca-pem"},
		Fingerprint: sum,
		NotAfter:    f.now().Add(ttl),
	}, nil
}

const fakeDeviceSigningKeyPEM = "-----BEGIN PUBLIC KEY-----\nfake-device-signing-key\n-----END PUBLIC KEY-----\n"

func (f fakeCertIssuer) SigningPublicKeyPEM(csrPEM []byte) (string, error) {
	if len(csrPEM) == 0 {
		return "", domain.ErrCSRInvalid
	}
	return fakeDeviceSigningKeyPEM, nil
}

type fakeApprovalPolicy struct {
	decision domain.ApprovalCapabilityDecision
	err      error
	calls    int
}

func (f *fakeApprovalPolicy) EvaluateApprovalCapability(_ context.Context, _ domain.ApprovalCapabilityInput) (domain.ApprovalCapabilityDecision, error) {
	f.calls++
	return f.decision, f.err
}

type fakeTokenIssuer struct {
	now func() time.Time
}

func (f fakeTokenIssuer) IssueDeviceToken(deviceUUID, mtlsFingerprint string) (string, time.Time, error) {
	return "tok|" + deviceUUID + "|" + mtlsFingerprint, f.now().Add(15 * time.Minute), nil
}

func (f fakeTokenIssuer) VerifyDeviceToken(token, mtlsFingerprint string) (string, error) {
	parts := strings.Split(token, "|")
	if len(parts) != 3 || parts[0] != "tok" || parts[2] != mtlsFingerprint {
		return "", domain.ErrDeviceTokenInvalid
	}
	return parts[1], nil
}

func sha256HexTest(b []byte) string {
	const hexdigits = "0123456789abcdef"
	sum := make([]byte, 32)
	for i, v := range b {
		sum[i%32] ^= v
	}
	out := make([]byte, 64)
	for i, v := range sum {
		out[i*2] = hexdigits[v>>4]
		out[i*2+1] = hexdigits[v&0x0f]
	}
	return string(out)
}

type deviceHarness struct {
	t     *testing.T
	store *memory.Store
	dev   *domain.DeviceService
	req   *domain.Service
	now   time.Time
}

func newDeviceHarness(t *testing.T) *deviceHarness {
	t.Helper()
	return newDeviceHarnessWithConfig(t, domain.DefaultDeviceConfig())
}

func newDeviceHarnessWithConfig(t *testing.T, cfg domain.DeviceConfig) *deviceHarness {
	t.Helper()
	h := &deviceHarness{
		t:     t,
		store: memory.New(),
		now:   time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
	}
	h.dev = domain.NewDeviceService(h.store, cfg, fakeCertIssuer{now: func() time.Time { return h.now }}, fakeTokenIssuer{now: func() time.Time { return h.now }}).
		WithClock(func() time.Time { return h.now })
	h.req = domain.NewService(h.store, domain.DefaultConfig()).WithClock(func() time.Time { return h.now })
	return h
}

func (h *deviceHarness) issueToken(spec domain.EnrollmentTokenSpec) string {
	h.t.Helper()
	token, err := h.dev.IssueEnrollmentToken(context.Background(), spec)
	if err != nil {
		h.t.Fatalf("issue enrollment token: %v", err)
	}
	return token
}

func (h *deviceHarness) enroll(deviceUUID, clientType string, subjectUUID string, token string) *domain.EnrollResult {
	h.t.Helper()
	result, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     deviceUUID,
		Hostname:       "host-" + deviceUUID[len(deviceUUID)-4:],
		Platform:       domain.PlatformLinux,
		ClientType:     domain.ClientType(clientType),
		SubjectUUID:    subjectUUID,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----"),
	}, token, fmt.Sprintf("idem-%s", deviceUUID), "hash-"+deviceUUID)
	if err != nil {
		h.t.Fatalf("enrol %s: %v", deviceUUID, err)
	}
	return result
}

func humanSpec(deviceUUID string, clientType domain.ClientType) domain.EnrollmentTokenSpec {
	return domain.EnrollmentTokenSpec{
		DeviceUUID:     deviceUUID,
		ClientType:     clientType,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		SubjectType:    domain.SubjectTypeHuman,
	}
}

func TestEnrollStoresDeviceSigningPublicKey(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))

	device, err := h.store.GetDevice(context.Background(), devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if device.SigningPublicKeyPEM != fakeDeviceSigningKeyPEM {
		t.Fatalf("stored signing key = %q, want the CSR-derived device key", device.SigningPublicKeyPEM)
	}
}

func TestEnrollApprovalCapabilityIsServerDecided(t *testing.T) {
	h := newDeviceHarness(t)

	gui := h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	if !gui.ApprovalCapable {
		t.Fatal("GUI device should be approval capable")
	}
	headless := h.enroll(devHeadless, string(domain.ClientTypeLinuxHeadless), subjHuman, h.issueToken(humanSpec(devHeadless, domain.ClientTypeLinuxHeadless)))
	if headless.ApprovalCapable {
		t.Fatal("LINUX_HEADLESS must never be approval capable")
	}
}

func TestEnrollmentTokenReplayRejectedButIdempotencyKeyReplays(t *testing.T) {
	h := newDeviceHarness(t)
	token := h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI))

	first, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, token, "idem-key-0000000001", "hash-1")
	if err != nil {
		t.Fatal(err)
	}

	replay, replayed, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, token, "idem-key-0000000001", "hash-1")
	if err != nil || !replayed || replay.DeviceToken != first.DeviceToken {
		t.Fatalf("idempotent replay failed: err=%v replayed=%v", err, replayed)
	}

	_, _, err = h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, token, "idem-key-0000000002", "hash-2")
	if !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("got %v, want ErrEnrollmentTokenInvalid", err)
	}
}

func TestEnrollSubjectMismatchRollsBackToken(t *testing.T) {
	h := newDeviceHarness(t)
	token := h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI))
	otherSubject := "c0000000-0000-4000-8000-0000000000ff"

	_, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    otherSubject,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, token, "idem-key-0000000010", "hash-10")
	if !errors.Is(err, domain.ErrDeviceMismatch) {
		t.Fatalf("got %v, want ErrDeviceMismatch", err)
	}

	// The failed attempt must roll back the token consumption.
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, token)
}

func TestEnrollRejectsBodyClientTypeMismatch(t *testing.T) {
	h := newDeviceHarness(t)

	// GUI token + headless body: the body cannot downgrade the provisioned
	// capability and is rejected as a mismatch.
	guiToken := h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI))
	_, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeLinuxHeadless,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, guiToken, "idem-key-0000000030", "hash-30")
	if !errors.Is(err, domain.ErrDeviceMismatch) {
		t.Fatalf("got %v, want ErrDeviceMismatch", err)
	}
	// The failed attempt rolls back token consumption, so the correct body works.
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, guiToken)

	// Headless token + GUI body: a headless device can never register as GUI.
	headlessToken := h.issueToken(humanSpec(devHeadless, domain.ClientTypeLinuxHeadless))
	_, _, err = h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devHeadless,
		Hostname:       "linux-01",
		Platform:       domain.PlatformLinux,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, headlessToken, "idem-key-0000000031", "hash-31")
	if !errors.Is(err, domain.ErrDeviceMismatch) {
		t.Fatalf("got %v, want ErrDeviceMismatch", err)
	}
}

func TestHeadlessTokenNeverApprovalCapable(t *testing.T) {
	h := newDeviceHarness(t)
	result := h.enroll(devHeadless, string(domain.ClientTypeLinuxHeadless), subjHuman,
		h.issueToken(humanSpec(devHeadless, domain.ClientTypeLinuxHeadless)))
	if result.ClientType != domain.ClientTypeLinuxHeadless || result.ApprovalCapable {
		t.Fatalf("unexpected headless enrolment: %+v", result)
	}
}

func TestPolicyDeniedGUIEnrollsWithoutApprovalCapability(t *testing.T) {
	h := newDeviceHarness(t)
	policy := &fakeApprovalPolicy{decision: domain.ApprovalCapabilityDecision{
		Allowed:  false,
		PolicyID: "deny-approval",
		Reasons:  []string{"APPROVAL_CAPABILITY_DENIED_BY_POLICY"},
	}}
	h.dev.WithApprovalPolicy(policy)

	result := h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman,
		h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	if result.ApprovalCapable {
		t.Fatal("policy-denied GUI must not be approval capable")
	}
	if policy.calls != 1 {
		t.Fatalf("policy calls = %d, want 1", policy.calls)
	}
	event := h.store.DeviceEvents()[0]
	if event.Details["approval_capability_policy_id"] != "deny-approval" {
		t.Fatalf("missing policy id in audit: %+v", event.Details)
	}
	reasons, ok := event.Details["approval_capability_reasons"].([]any)
	if !ok || len(reasons) != 1 || reasons[0] != "APPROVAL_CAPABILITY_DENIED_BY_POLICY" {
		t.Fatalf("missing policy reasons in audit: %+v", event.Details)
	}
}

func TestPolicyCannotGrantHeadlessApproval(t *testing.T) {
	h := newDeviceHarness(t)
	policy := &fakeApprovalPolicy{decision: domain.ApprovalCapabilityDecision{Allowed: true, PolicyID: "allow-all"}}
	h.dev.WithApprovalPolicy(policy)

	result := h.enroll(devHeadless, string(domain.ClientTypeLinuxHeadless), subjHuman,
		h.issueToken(humanSpec(devHeadless, domain.ClientTypeLinuxHeadless)))
	if result.ApprovalCapable {
		t.Fatal("policy must not grant approval capability to a headless device")
	}
	if policy.calls != 0 {
		t.Fatalf("policy should not be consulted for headless devices, calls=%d", policy.calls)
	}
}

func TestPolicyErrorFailsClosed(t *testing.T) {
	h := newDeviceHarness(t)
	h.dev.WithApprovalPolicy(&fakeApprovalPolicy{err: errors.New("policy unavailable")})

	result := h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman,
		h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	if result.ApprovalCapable {
		t.Fatal("policy error must fail closed")
	}
	event := h.store.DeviceEvents()[0]
	reasons, ok := event.Details["approval_capability_reasons"].([]any)
	if !ok || len(reasons) != 1 || reasons[0] != domain.ReasonApprovalCapabilityPolicyUnavailable {
		t.Fatalf("missing fail-closed audit reason: %+v", event.Details)
	}
}

func TestApprovalCapabilityInputHasNoBodyPlatformField(t *testing.T) {
	if _, ok := reflect.TypeOf(domain.ApprovalCapabilityInput{}).FieldByName("Platform"); ok {
		t.Fatal("ApprovalCapabilityInput must not contain a body-derived Platform field")
	}
}

func TestBodyPlatformDoesNotAffectApprovalCapability(t *testing.T) {
	h := newDeviceHarness(t)
	policy := &fakeApprovalPolicy{decision: domain.ApprovalCapabilityDecision{Allowed: true, PolicyID: "allow-all"}}
	h.dev.WithApprovalPolicy(policy)

	enrollWithPlatform := func(deviceUUID string, platform domain.Platform) *domain.EnrollResult {
		result, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
			DeviceUUID:     deviceUUID,
			Hostname:       "host-" + deviceUUID[len(deviceUUID)-4:],
			Platform:       platform,
			ClientType:     domain.ClientTypeWindowsGUI,
			SubjectUUID:    subjHuman,
			SubjectAccount: "alice@corp.example.com",
			CSRPEM:         []byte("csr"),
		}, h.issueToken(humanSpec(deviceUUID, domain.ClientTypeWindowsGUI)),
			"idem-platform-"+deviceUUID, "hash-platform-"+deviceUUID)
		if err != nil {
			t.Fatalf("enrol %s: %v", deviceUUID, err)
		}
		return result
	}

	windowsResult := enrollWithPlatform(devGUI, domain.PlatformWindows)
	linuxResult := enrollWithPlatform(devGUI2, domain.PlatformLinux)
	if !windowsResult.ApprovalCapable || !linuxResult.ApprovalCapable {
		t.Fatalf("body platform changed approval capability: windows=%v linux=%v",
			windowsResult.ApprovalCapable, linuxResult.ApprovalCapable)
	}
	if policy.calls != 2 {
		t.Fatalf("policy calls = %d, want 2", policy.calls)
	}
}

func TestEnrollRejectsTokenWithoutClientType(t *testing.T) {
	h := newDeviceHarness(t)
	const plaintext = "legacy-token-without-client-type"
	sum := sha256.Sum256([]byte(plaintext))
	if err := h.store.CreateEnrollmentToken(context.Background(), &domain.EnrollmentToken{
		TokenHash:        hex.EncodeToString(sum[:]),
		DeviceUUID:       devGUI,
		SubjectUUID:      subjHuman,
		SubjectAccount:   "alice@corp.example.com",
		SubjectType:      domain.SubjectTypeHuman,
		OwnerSubjectUUID: "",
		ExpiresAt:        h.now.Add(time.Hour),
		CreatedAt:        h.now,
	}); err != nil {
		t.Fatal(err)
	}
	_, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         []byte("csr"),
	}, plaintext, "idem-key-0000000032", "hash-32")
	if !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("got %v, want ErrEnrollmentTokenInvalid for a token without client_type", err)
	}
}

func TestEnrollmentAuditUsesTokenSubject(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman,
		h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))

	events := h.store.DeviceEvents()
	if len(events) != 1 || events[0].EventType != domain.DeviceEventEnrolled {
		t.Fatalf("unexpected device events: %+v", events)
	}
	details := events[0].Details
	if details["subject_uuid"] != subjHuman || details["subject_account"] != "alice@corp.example.com" {
		t.Fatalf("audit did not use the token subject: %+v", details)
	}
	if events[0].Actor != subjHuman {
		t.Fatalf("actor = %q, want token subject", events[0].Actor)
	}
}

func TestRevocationAuditUsesStoredSubject(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman,
		h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	if _, _, err := h.dev.Revoke(context.Background(), devGUI, domain.RevokeInput{
		Reason: "lost",
		Actor:  "admin@corp.example.com",
	}, "idem-revoke-00000003", "hash-revoke-3"); err != nil {
		t.Fatal(err)
	}
	for _, event := range h.store.DeviceEvents() {
		if event.EventType != domain.DeviceEventRevoked {
			continue
		}
		if event.Details["subject_uuid"] != subjHuman ||
			event.Details["subject_account"] != "alice@corp.example.com" {
			t.Fatalf("revocation audit did not use the stored subject: %+v", event.Details)
		}
		if event.Details["approval_capable"] != false {
			t.Fatalf("revocation audit must record approval_capable=false: %+v", event.Details)
		}
		if got := auditSeconds(t, event.Details, "approver_token_ttl_seconds"); got != 300 {
			t.Fatalf("approver token ttl in revocation audit = %d, want 300", got)
		}
		return
	}
	t.Fatal("DEVICE_REVOKED event not found")
}

// TestApprovalCapabilityAuditRecordsApproverTokenTTL covers user story 12: the
// approver token lifetime that applies to a capability grant/change, together
// with the capability value itself, is visible in the device audit trail.
func TestApprovalCapabilityAuditRecordsApproverTokenTTL(t *testing.T) {
	cfg := domain.DefaultDeviceConfig()
	cfg.ApproverTokenTTL = 7 * time.Minute
	h := newDeviceHarnessWithConfig(t, cfg)

	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman,
		h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	enrolled := h.store.DeviceEvents()[0]
	if enrolled.EventType != domain.DeviceEventEnrolled {
		t.Fatalf("unexpected event: %+v", enrolled)
	}
	if enrolled.Details["approval_capable"] != true {
		t.Fatalf("enrolment audit approval_capable = %v, want true", enrolled.Details["approval_capable"])
	}
	if got := auditSeconds(t, enrolled.Details, "approver_token_ttl_seconds"); got != 420 {
		t.Fatalf("enrolment audit approver token ttl = %d, want 420", got)
	}

	h.now = h.now.Add(31 * 24 * time.Hour)
	if _, err := h.dev.RevokeStaleApprovalCapability(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	for _, event := range h.store.DeviceEvents() {
		if event.EventType != domain.DeviceEventApprovalCapabilityRevoked {
			continue
		}
		if event.Details["approval_capable"] != false {
			t.Fatalf("capability change audit approval_capable = %v, want false", event.Details["approval_capable"])
		}
		if event.Details["subject_uuid"] != subjHuman {
			t.Fatalf("capability change audit did not use the stored subject: %+v", event.Details)
		}
		if got := auditSeconds(t, event.Details, "approver_token_ttl_seconds"); got != 420 {
			t.Fatalf("capability change audit approver token ttl = %d, want 420", got)
		}
		return
	}
	t.Fatal("APPROVAL_CAPABILITY_REVOKED event not found")
}

func auditSeconds(t *testing.T, details map[string]any, key string) int {
	t.Helper()
	switch v := details[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	default:
		t.Fatalf("audit detail %q missing or not numeric: %#v", key, details[key])
		return 0
	}
}

func TestValidateSubjectBindingRules(t *testing.T) {
	valid := domain.Subject{UUID: subjHuman, Account: "alice", Type: domain.SubjectTypeHuman}
	if err := domain.ValidateSubjectBinding(valid); err != nil {
		t.Fatalf("valid human: %v", err)
	}
	humanWithOwner := valid
	humanWithOwner.OwnerSubjectUUID = subjOwner
	if !errors.Is(domain.ValidateSubjectBinding(humanWithOwner), domain.ErrSubjectInvalid) {
		t.Fatal("HUMAN with OwnerSubjectUUID must be rejected")
	}
	service := domain.Subject{UUID: subjService, Account: "svc", Type: domain.SubjectTypeService, OwnerSubjectUUID: subjOwner}
	if err := domain.ValidateSubjectBinding(service); err != nil {
		t.Fatalf("valid service: %v", err)
	}
	serviceSelfOwned := service
	serviceSelfOwned.OwnerSubjectUUID = subjService
	if !errors.Is(domain.ValidateSubjectBinding(serviceSelfOwned), domain.ErrSubjectInvalid) {
		t.Fatal("SERVICE owner equal to self must be rejected")
	}
	serviceNoOwner := service
	serviceNoOwner.OwnerSubjectUUID = ""
	if !errors.Is(domain.ValidateSubjectBinding(serviceNoOwner), domain.ErrSubjectInvalid) {
		t.Fatal("SERVICE without owner must be rejected")
	}

	unknownType := valid
	unknownType.Type = domain.SubjectType("MACHINE")
	if !errors.Is(domain.ValidateSubjectBinding(unknownType), domain.ErrSubjectInvalid) {
		t.Fatal("unknown SubjectType must be rejected")
	}

	blankAccount := valid
	blankAccount.Account = "   "
	if !errors.Is(domain.ValidateSubjectBinding(blankAccount), domain.ErrSubjectInvalid) {
		t.Fatal("blank account must be rejected")
	}
}

func TestServiceSubjectRequiresOwner(t *testing.T) {
	h := newDeviceHarness(t)
	_, err := h.dev.IssueEnrollmentToken(context.Background(), domain.EnrollmentTokenSpec{
		DeviceUUID:     devService,
		ClientType:     domain.ClientTypeLinuxHeadless,
		SubjectUUID:    subjService,
		SubjectAccount: "svc_deploy",
		SubjectType:    domain.SubjectTypeService,
	})
	if !errors.Is(err, domain.ErrSubjectInvalid) {
		t.Fatalf("got %v, want ErrSubjectInvalid", err)
	}
	token, err := h.dev.IssueEnrollmentToken(context.Background(), domain.EnrollmentTokenSpec{
		DeviceUUID:       devService,
		ClientType:       domain.ClientTypeLinuxHeadless,
		SubjectUUID:      subjService,
		SubjectAccount:   "svc_deploy",
		SubjectType:      domain.SubjectTypeService,
		OwnerSubjectUUID: subjOwner,
	})
	if err != nil {
		t.Fatalf("service token with owner: %v", err)
	}
	result, _, err := h.dev.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devService,
		Hostname:       "svc-host",
		Platform:       domain.PlatformLinux,
		ClientType:     domain.ClientTypeLinuxHeadless,
		SubjectUUID:    subjService,
		SubjectAccount: "svc_deploy",
		CSRPEM:         []byte("csr"),
	}, token, "idem-key-0000000020", "hash-20")
	if err != nil {
		t.Fatal(err)
	}
	if result.ApprovalCapable {
		t.Fatal("service headless device must not be approval capable")
	}
}

func TestRevokeQueuesCertificatesAndClearsBreakGlass(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))

	issued := h.issueCertificateForDevice(devGUI, "42")
	cacheRequest := h.createCacheRequest("e0000000-0000-4000-8000-000000000001")
	if err := h.store.CreateBreakGlassCacheEntry(context.Background(), &domain.BreakGlassCacheEntry{
		ID:         "f0000000-0000-4000-8000-000000000001",
		DeviceUUID: devGUI,
		RequestID:  cacheRequest.ID,
		Serial:     "43",
		CAKeyID:    caKeyID,
		ExpiresAt:  h.now.Add(24 * time.Hour),
		CreatedAt:  h.now,
	}); err != nil {
		t.Fatal(err)
	}

	result, _, err := h.dev.Revoke(context.Background(), devGUI, domain.RevokeInput{
		Reason: "device stolen",
		Actor:  "admin@corp.example.com",
	}, "idem-revoke-00000001", "hash-revoke")
	if err != nil {
		t.Fatal(err)
	}
	if result.CertificatesRevoked != 2 || !result.KRLVersionPending || result.ApprovalCapable {
		t.Fatalf("unexpected revoke result: %+v", result)
	}

	pending := h.store.PendingRevocations()
	if len(pending) != 2 {
		t.Fatalf("pending revocations = %d, want 2: %+v", len(pending), pending)
	}
	serials := map[string]bool{}
	for _, p := range pending {
		serials[p.Serial] = true
	}
	if !serials["42"] || !serials["43"] {
		t.Fatalf("missing expected serials: %+v", pending)
	}

	cache, err := h.store.ListBreakGlassCacheForDevice(context.Background(), devGUI, h.now)
	if err != nil || len(cache) != 0 {
		t.Fatalf("break-glass cache should be cleared: %v %+v", err, cache)
	}

	var certRevokedEvents int
	auditedSerials := map[string]bool{}
	for _, event := range h.store.Events() {
		if event.EventType != audit.EventTypeCertificateRevoked {
			continue
		}
		certRevokedEvents++
		var payload map[string]any
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			t.Fatalf("decode certificate audit payload: %v", err)
		}
		serial, _ := payload["Certificate_Serial"].(string)
		auditedSerials[serial] = true
		if payload["Reason"] != "device stolen" {
			t.Fatalf("certificate audit reason = %v, want device stolen", payload["Reason"])
		}
	}
	if certRevokedEvents != 2 {
		t.Fatalf("CERTIFICATE_REVOKED audit events = %d, want 2", certRevokedEvents)
	}
	if !auditedSerials["42"] || !auditedSerials["43"] {
		t.Fatalf("certificate audit missing affected serials: %+v", auditedSerials)
	}

	var revokedDeviceEvents int
	var revokedEvent *domain.DeviceEvent
	deviceEvents := h.store.DeviceEvents()
	for i := range deviceEvents {
		if deviceEvents[i].EventType == domain.DeviceEventRevoked {
			revokedDeviceEvents++
			revokedEvent = &deviceEvents[i]
		}
	}
	if revokedDeviceEvents != 1 {
		t.Fatalf("DEVICE_REVOKED events = %d, want 1", revokedDeviceEvents)
	}
	if revokedEvent == nil {
		t.Fatal("DEVICE_REVOKED event not found")
	}
	if revokedEvent.Details["subject_uuid"] != subjHuman ||
		revokedEvent.Details["subject_account"] != "alice@corp.example.com" {
		t.Fatalf("device audit did not record the stored subject: %+v", revokedEvent.Details)
	}
	detailSerials := map[string]bool{}
	switch serials := revokedEvent.Details["certificate_serials"].(type) {
	case []any:
		for _, item := range serials {
			if serial, ok := item.(string); ok {
				detailSerials[serial] = true
			}
		}
	case []string:
		for _, serial := range serials {
			detailSerials[serial] = true
		}
	default:
		t.Fatalf("device audit certificate_serials has unexpected type %T: %+v", revokedEvent.Details["certificate_serials"], revokedEvent.Details)
	}
	if !detailSerials["42"] || !detailSerials["43"] {
		t.Fatalf("device audit missing affected serials: %+v", revokedEvent.Details)
	}

	device, err := h.store.GetDevice(context.Background(), devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if device.RevokedAt == nil || device.ApprovalCapable || device.ApprovalRevokedAt == nil {
		t.Fatalf("device revocation not persisted: %+v", device)
	}
	_ = issued
}

func TestRevokeIsIdempotentAcrossRetries(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	h.issueCertificateForDevice(devGUI, "42")
	cacheRequest := h.createCacheRequest("e0000000-0000-4000-8000-000000000002")
	if err := h.store.CreateBreakGlassCacheEntry(context.Background(), &domain.BreakGlassCacheEntry{
		ID:         "f0000000-0000-4000-8000-000000000002",
		DeviceUUID: devGUI,
		RequestID:  cacheRequest.ID,
		Serial:     "43",
		CAKeyID:    caKeyID,
		ExpiresAt:  h.now.Add(24 * time.Hour),
		CreatedAt:  h.now,
	}); err != nil {
		t.Fatal(err)
	}

	input := domain.RevokeInput{Reason: "device stolen", Actor: "admin@corp.example.com"}
	first, replayed, err := h.dev.Revoke(context.Background(), devGUI, input, "idem-revoke-repeat-01", "hash-repeat-1")
	if err != nil {
		t.Fatal(err)
	}
	if replayed {
		t.Fatal("first revocation must not be a replay")
	}
	if first.CertificatesRevoked != 2 || !first.KRLVersionPending {
		t.Fatalf("unexpected first revocation result: %+v", first)
	}
	assertRevocationState(t, h, 2, 2, 1)

	// A retry with the same Idempotency-Key replays the first response verbatim
	// and performs no second queue or audit write.
	replay, replayed, err := h.dev.Revoke(context.Background(), devGUI, input, "idem-revoke-repeat-01", "hash-repeat-1")
	if err != nil {
		t.Fatal(err)
	}
	if !replayed {
		t.Fatal("same-key retry must be reported as a replay")
	}
	if !replay.RevokedAt.Equal(first.RevokedAt) ||
		replay.CertificatesRevoked != first.CertificatesRevoked ||
		replay.KRLVersionPending != first.KRLVersionPending {
		t.Fatalf("replay result = %+v, want %+v", replay, first)
	}
	assertRevocationState(t, h, 2, 2, 1)

	// A new key for an already revoked device is still a no-op: the KRL queue
	// and audit trail must not gain duplicate entries.
	repeated, replayed, err := h.dev.Revoke(context.Background(), devGUI, input, "idem-revoke-repeat-02", "hash-repeat-2")
	if err != nil {
		t.Fatal(err)
	}
	if replayed {
		t.Fatal("a new key must execute rather than replay")
	}
	if repeated.CertificatesRevoked != 0 || repeated.KRLVersionPending {
		t.Fatalf("repeat revocation reported new work: %+v", repeated)
	}
	if !repeated.RevokedAt.Equal(first.RevokedAt) {
		t.Fatalf("repeat revocation changed revoked_at: %s -> %s", first.RevokedAt, repeated.RevokedAt)
	}
	assertRevocationState(t, h, 2, 2, 1)
}

func assertRevocationState(t *testing.T, h *deviceHarness, wantPending, wantCertAudit, wantDeviceEvents int) {
	t.Helper()
	if got := len(h.store.PendingRevocations()); got != wantPending {
		t.Fatalf("pending revocations = %d, want %d", got, wantPending)
	}
	var certAudits int
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeCertificateRevoked {
			certAudits++
		}
	}
	if certAudits != wantCertAudit {
		t.Fatalf("CERTIFICATE_REVOKED audit events = %d, want %d", certAudits, wantCertAudit)
	}
	var revokedEvents int
	for _, event := range h.store.DeviceEvents() {
		if event.EventType == domain.DeviceEventRevoked {
			revokedEvents++
		}
	}
	if revokedEvents != wantDeviceEvents {
		t.Fatalf("DEVICE_REVOKED events = %d, want %d", revokedEvents, wantDeviceEvents)
	}
}

// createCacheRequest persists the request that a BreakGlass cache entry refers
// to. Revocation audit loads this aggregate for the contract-required context.
func (h *deviceHarness) createCacheRequest(requestID string) *domain.Request {
	h.t.Helper()
	req := &domain.Request{
		ID:                  requestID,
		RequestedTTLSeconds: 300,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit: domain.AuditContext{
			ConnectionMode:    domain.ConnectionModeDirect,
			SubjectUUID:       subjHuman,
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       domain.SubjectTypeHuman,
			InitiatorUUID:     devGUI,
			InitiatorHostname: "win-gui-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        "33333333-3333-4333-8333-333333333333",
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  domain.AppContextSourceDeclared,
		},
		RequiredApprovals:  0,
		AutoSignAuthorized: true,
	}
	created, _, err := h.req.CreateRequest(context.Background(), req, "cache-create-"+requestID, "cache-hash-"+requestID)
	if err != nil {
		h.t.Fatal(err)
	}
	return created
}

func (h *deviceHarness) issueCertificateForDevice(deviceUUID, serial string) *domain.Request {
	h.t.Helper()
	req := &domain.Request{
		RequestedTTLSeconds: 300,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit: domain.AuditContext{
			ConnectionMode:    domain.ConnectionModeDirect,
			SubjectUUID:       subjHuman,
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       domain.SubjectTypeHuman,
			InitiatorUUID:     deviceUUID,
			InitiatorHostname: "win-gui-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        "33333333-3333-4333-8333-333333333333",
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  domain.AppContextSourceDeclared,
		},
		RequiredApprovals:  0,
		AutoSignAuthorized: true, // fixture: exercise issuance without a human approval row
	}
	created, _, err := h.req.CreateRequest(context.Background(), req, "cert-create-"+serial, "cert-hash-"+serial)
	if err != nil {
		h.t.Fatal(err)
	}
	certJSON := fmt.Sprintf(`{"certificate":"ssh-ed25519-cert-v01@openssh.com AAAA","ca_key_id":%q,"serial":%q,"key_id":"sshca:%s","principals":["alice"],"valid_after":%q,"valid_before":%q,"fingerprint_sha256":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","certificate_type":"user","issued_at":%q}`,
		caKeyID, serial, created.ID, h.now.Format(time.RFC3339), h.now.Add(5*time.Minute).Format(time.RFC3339), h.now.Format(time.RFC3339))
	if err := h.req.MarkIssued(context.Background(), created.ID, created.Revision, []byte(certJSON)); err != nil {
		h.t.Fatal(err)
	}
	return created
}

// TestGetDeviceReadsEnrolledDeviceWithoutApprovalFilter locks the T19 lookup
// boundary: TransportHop resolution must see non-approval-capable devices, and
// unknown/invalid UUIDs stay device-not-found rather than surfacing the raw repo
// error.
func TestGetDeviceReadsEnrolledDeviceWithoutApprovalFilter(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devHeadless, string(domain.ClientTypeLinuxHeadless), subjHuman, h.issueToken(humanSpec(devHeadless, domain.ClientTypeLinuxHeadless)))

	device, err := h.dev.GetDevice(context.Background(), devHeadless)
	if err != nil {
		t.Fatalf("GetDevice(%s) = %v, want enrolled headless device", devHeadless, err)
	}
	if device.UUID != devHeadless || device.Hostname == "" {
		t.Fatalf("GetDevice = %+v, want stored device identity", device)
	}
	if _, err := h.dev.GetDevice(context.Background(), "99999999-9999-4999-8999-999999999999"); !errors.Is(err, domain.ErrDeviceNotFound) {
		t.Fatalf("unknown GetDevice = %v, want ErrDeviceNotFound", err)
	}
	if _, err := h.dev.GetDevice(context.Background(), "not-a-uuid"); !errors.Is(err, domain.ErrDeviceNotFound) {
		t.Fatalf("invalid GetDevice = %v, want ErrDeviceNotFound", err)
	}
}

func TestAuthorizeApproverRejectsHeadlessAndRevoked(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	h.enroll(devHeadless, string(domain.ClientTypeLinuxHeadless), subjHuman, h.issueToken(humanSpec(devHeadless, domain.ClientTypeLinuxHeadless)))

	if _, err := h.dev.AuthorizeApprover(context.Background(), devGUI); err != nil {
		t.Fatalf("GUI approver rejected: %v", err)
	}
	if _, err := h.dev.AuthorizeApprover(context.Background(), devHeadless); !errors.Is(err, domain.ErrDeviceNotApprovalCapable) {
		t.Fatalf("got %v, want ErrDeviceNotApprovalCapable", err)
	}
	if _, _, err := h.dev.Revoke(context.Background(), devGUI, domain.RevokeInput{Reason: "lost", Actor: "admin"}, "idem-revoke-00000002", "hash-revoke-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.dev.AuthorizeApprover(context.Background(), devGUI); !errors.Is(err, domain.ErrDeviceRevoked) {
		t.Fatalf("got %v, want ErrDeviceRevoked", err)
	}
}

func TestAuthenticateDeviceBindsTokenToFingerprint(t *testing.T) {
	h := newDeviceHarness(t)
	result := h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))

	device, err := h.dev.AuthenticateDevice(context.Background(), result.DeviceToken, result.MTLSCAChainPEM[0])
	_ = device
	if !errors.Is(err, domain.ErrDeviceTokenInvalid) {
		t.Fatalf("got %v, want ErrDeviceTokenInvalid for wrong fingerprint", err)
	}

	// The fake issuer binds the fingerprint returned by the fake cert issuer.
	fingerprint := sha256HexTest([]byte("-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----"))
	device, err = h.dev.AuthenticateDevice(context.Background(), result.DeviceToken, fingerprint)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if device.UUID != devGUI {
		t.Fatalf("device uuid = %s", device.UUID)
	}
}

// TestApprovalCapableDeviceTokenVerification wires the real HMAC token manager
// to an enrolled GUI device: the device token authenticates, an approver token
// issued for the same device/fingerprint verifies, and revocation invalidates
// both the device token and the approval capability at the service boundary.
func TestApprovalCapableDeviceTokenVerification(t *testing.T) {
	store := memory.New()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tokens, err := devicetoken.NewManager([]byte("0123456789abcdef0123456789abcdef"), devicetoken.TTLs{
		Device:   15 * time.Minute,
		Admin:    15 * time.Minute,
		Approver: 5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	tokens = tokens.WithClock(clock)
	svc := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), fakeCertIssuer{now: clock}, tokens).
		WithClock(clock)

	csr := []byte("-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----")
	enrollmentToken, err := svc.IssueEnrollmentToken(context.Background(), humanSpec(devGUI, domain.ClientTypeWindowsGUI))
	if err != nil {
		t.Fatal(err)
	}
	result, _, err := svc.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     devGUI,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjHuman,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         csr,
	}, enrollmentToken, "idem-approver-0000001", "hash-approver-1")
	if err != nil {
		t.Fatal(err)
	}
	if !result.ApprovalCapable {
		t.Fatal("GUI device should be approval capable")
	}

	fingerprint := sha256HexTest(csr)
	if _, err := svc.AuthenticateDevice(context.Background(), result.DeviceToken, fingerprint); err != nil {
		t.Fatalf("device token verification failed: %v", err)
	}

	approverToken, expiresAt, err := tokens.IssueApproverToken("CORP\\alice", devGUI, "WINDOWS_HELLO", fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if got := expiresAt.Sub(now); got != 5*time.Minute {
		t.Fatalf("approver token lifetime = %s, want the approver TTL 5m", got)
	}
	claims, err := tokens.VerifyApproverToken(approverToken, fingerprint)
	if err != nil {
		t.Fatalf("approver token verification failed: %v", err)
	}
	if claims.DeviceUUID != devGUI || claims.Subject != "CORP\\alice" {
		t.Fatalf("unexpected approver claims: %+v", claims)
	}
	if _, err := svc.AuthorizeApprover(context.Background(), claims.DeviceUUID); err != nil {
		t.Fatalf("approval-capable device rejected: %v", err)
	}
	if _, err := tokens.VerifyApproverToken(approverToken, strings.Repeat("0", 64)); err == nil {
		t.Fatal("approver token accepted with a different mTLS fingerprint")
	}

	if _, _, err := svc.Revoke(context.Background(), devGUI, domain.RevokeInput{
		Reason: "lost",
		Actor:  "admin@corp.example.com",
	}, "idem-approver-revoke-0001", "hash-approver-revoke-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthorizeApprover(context.Background(), devGUI); !errors.Is(err, domain.ErrDeviceRevoked) {
		t.Fatalf("approver guard after revocation = %v, want ErrDeviceRevoked", err)
	}
	if _, err := svc.AuthenticateDevice(context.Background(), result.DeviceToken, fingerprint); !errors.Is(err, domain.ErrDeviceRevoked) {
		t.Fatalf("device token after revocation = %v, want ErrDeviceRevoked", err)
	}
}

func TestRevokeStaleApprovalCapability(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	h.enroll(devGUI2, string(domain.ClientTypeLinuxGUI), subjHuman, h.issueToken(humanSpec(devGUI2, domain.ClientTypeLinuxGUI)))

	// 31 days: heartbeat rule (30d) fires, approval rule (60d) does not.
	h.now = h.now.Add(31 * 24 * time.Hour)
	count, err := h.dev.RevokeStaleApprovalCapability(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("revoked %d devices, want 2", count)
	}
	for _, deviceUUID := range []string{devGUI, devGUI2} {
		device, err := h.store.GetDevice(context.Background(), deviceUUID)
		if err != nil {
			t.Fatal(err)
		}
		if device.ApprovalCapable || device.ApprovalRevokedAt == nil {
			t.Fatalf("device %s should have lost approval capability: %+v", deviceUUID, device)
		}
		if _, err := h.dev.AuthorizeApprover(context.Background(), deviceUUID); !errors.Is(err, domain.ErrDeviceNotApprovalCapable) {
			t.Fatalf("device %s approver guard = %v, want ErrDeviceNotApprovalCapable", deviceUUID, err)
		}
	}
}

// missingRequestRepository delegates to the real store but hides one request
// from GetRequest so the revocation audit path can be driven into its
// fail-closed branch.
type missingRequestRepository struct {
	domain.Repository
	missingRequestID string
}

func (r missingRequestRepository) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(tx domain.Repository) error {
		return fn(missingRequestRepository{Repository: tx, missingRequestID: r.missingRequestID})
	})
}

func (r missingRequestRepository) GetRequest(ctx context.Context, id string) (*domain.Request, error) {
	if id == r.missingRequestID {
		return nil, domain.ErrNotFound
	}
	return r.Repository.GetRequest(ctx, id)
}

// TestRevokeFailsClosedWhenRequestMissing covers the T42 gap: revocation loads
// the request aggregate to build the CERTIFICATE_REVOKED audit event. If that
// request is missing the whole revocation must fail closed instead of queueing
// a serial with no forwardable audit trail.
func TestRevokeFailsClosedWhenRequestMissing(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	issued := h.issueCertificateForDevice(devGUI, "42")

	before, err := h.store.GetDevice(context.Background(), devGUI)
	if err != nil {
		t.Fatal(err)
	}

	repo := missingRequestRepository{Repository: h.store, missingRequestID: issued.ID}
	dev := domain.NewDeviceService(repo, domain.DefaultDeviceConfig(), fakeCertIssuer{now: func() time.Time { return h.now }}, fakeTokenIssuer{now: func() time.Time { return h.now }}).
		WithClock(func() time.Time { return h.now })

	_, _, err = dev.Revoke(context.Background(), devGUI, domain.RevokeInput{
		Reason: "device stolen",
		Actor:  "admin@corp.example.com",
	}, "idem-revoke-missing", "hash-revoke-missing")
	if err == nil {
		t.Fatal("Revoke must fail closed when the referenced request is missing")
	}
	if !strings.Contains(err.Error(), issued.ID) {
		t.Fatalf("Revoke error = %v, want it to name missing request %s", err, issued.ID)
	}

	// enqueue/emit run before UpdateDevice, and runIdempotent wraps the whole
	// cascade in a transaction, so the device record is untouched rather than
	// rolled back from an already-applied revocation.
	if pending := h.store.PendingRevocations(); len(pending) != 0 {
		t.Fatalf("pending revocations = %d, want 0 after fail-closed revoke", len(pending))
	}
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeCertificateRevoked {
			t.Fatalf("unexpected CERTIFICATE_REVOKED event after fail-closed revoke: %+v", event)
		}
	}
	for _, event := range h.store.DeviceEvents() {
		if event.EventType == domain.DeviceEventRevoked {
			t.Fatalf("unexpected DEVICE_REVOKED event after fail-closed revoke: %+v", event)
		}
	}

	after, err := h.store.GetDevice(context.Background(), devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("device record changed after fail-closed revoke:\nbefore: %+v\nafter:  %+v", before, after)
	}
}

func TestT152AuthenticateDeviceRejectsEmptyOrCorruptStoredFingerprint(t *testing.T) {
	h := newDeviceHarness(t)
	result := h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	fingerprint := sha256HexTest([]byte("-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----"))

	for _, corrupted := range []string{"", "corrupt-fingerprint"} {
		device, err := h.store.GetDevice(context.Background(), devGUI)
		if err != nil {
			t.Fatal(err)
		}
		device.MTLSFingerprintSHA256 = corrupted
		if err := h.store.UpdateDevice(context.Background(), device, device.Revision); err != nil {
			t.Fatal(err)
		}
		if _, err := h.dev.AuthenticateDevice(context.Background(), result.DeviceToken, fingerprint); !errors.Is(err, domain.ErrDeviceMismatch) {
			t.Fatalf("stored fingerprint %q error = %v, want ErrDeviceMismatch", corrupted, err)
		}
	}
	if err := domain.ValidateDeviceMTLSFingerprint(nil, fingerprint); !errors.Is(err, domain.ErrDeviceMismatch) {
		t.Fatalf("nil device error = %v, want ErrDeviceMismatch", err)
	}
}
