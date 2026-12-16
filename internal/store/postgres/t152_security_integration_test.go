package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

func TestIntegrationT152ReadyzAndPostgresFailureFailClosed(t *testing.T) {
	store, _ := integrationStore(t)
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("integrationStore passed but SSHCA_TEST_DATABASE_URL is empty")
	}
	ctx := context.Background()

	broken, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open broken test store: %v", err)
	}
	broken.Close()

	okProbe := func(context.Context) error { return nil }
	makeHandler := func(db func(context.Context) error) http.Handler {
		return api.NewHandlerWithProbes(api.Probes{
			Database: db,
			Signer:   okProbe,
		}, nil, api.DeviceOptions{}, api.CertificateOptions{}, api.TrustOptions{}, api.AuditOptions{}, api.BreakGlassOptions{})
	}

	rec := httptest.NewRecorder()
	makeHandler(store.Ping).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ready with live Postgres = %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	makeHandler(broken.Ping).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready with unavailable Postgres = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	var readyProblem api.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &readyProblem); err != nil {
		t.Fatalf("decode readyz problem: %v (%s)", err, rec.Body.String())
	}
	if readyProblem.Code != "SERVICE_UNAVAILABLE" || readyProblem.Detail != "service not ready" {
		t.Fatalf("readyz problem = %+v, want stable SERVICE_UNAVAILABLE", readyProblem)
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "pool") {
		t.Fatalf("readyz 503 leaked storage detail: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	makeHandler(broken.Ping).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz with unavailable Postgres = %d, want 200 liveness", rec.Code)
	}

	// Business writes against the unavailable store fail closed with the
	// storage-unavailable sentinel and leave no state behind.
	brokenSvc := domain.NewService(broken, domain.DefaultConfig())
	req := integrationRequest()
	_, _, err = brokenSvc.CreateRequest(ctx, req, "t152-pg-unavailable-0001", "t152-pg-unavailable-hash")
	if err == nil || !errors.Is(err, domain.ErrStorageUnavailable) {
		t.Fatalf("write against closed store error = %v, want ErrStorageUnavailable", err)
	}
	var requests, events int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM certificate_requests`).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if requests != 0 || events != 0 {
		t.Fatalf("failed write left state: requests=%d events=%d", requests, events)
	}

	// Startup connectivity failure also fails closed without falling back.
	badCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	badDSN, err := unreachablePostgresDSN(dsn)
	if err != nil {
		t.Fatalf("construct unreachable DSN: %v", err)
	}
	if _, err := postgres.Open(badCtx, badDSN); err == nil {
		t.Fatal("postgres.Open succeeded against an unreachable address")
	}
}

func unreachablePostgresDSN(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", errors.New("postgres DSN must be a URL with scheme and host")
	}
	u.Host = "127.0.0.1:1"
	return u.String(), nil
}

func TestT152UnreachablePostgresDSNReplacesHost(t *testing.T) {
	got, err := unreachablePostgresDSN("postgres://test:test@postgres:5432/sshca?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	want := "postgres://test:test@127.0.0.1:1/sshca?sslmode=disable"
	if got != want {
		t.Fatalf("unreachable DSN = %q, want %q", got, want)
	}
	if _, err := unreachablePostgresDSN("host=postgres port=5432 dbname=sshca"); err == nil {
		t.Fatal("keyword DSN accepted, want URL parsing error")
	}
}

func TestIntegrationT152StorageCancellationDistinctFromOutage(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.GetRequest(canceled, "e1520000-0000-4000-8000-000000000101"); !errors.Is(err, context.Canceled) || errors.Is(err, domain.ErrStorageUnavailable) {
		t.Fatalf("canceled query error = %v, want context.Canceled distinct from ErrStorageUnavailable", err)
	}
	if err := store.WithTx(canceled, func(domain.Repository) error {
		t.Fatal("transaction callback ran with a canceled context")
		return nil
	}); !errors.Is(err, context.Canceled) || errors.Is(err, domain.ErrStorageUnavailable) {
		t.Fatalf("canceled transaction error = %v, want context.Canceled distinct from ErrStorageUnavailable", err)
	}

	deadline, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	if _, err := store.GetRequest(deadline, "e1520000-0000-4000-8000-000000000102"); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, domain.ErrStorageUnavailable) {
		t.Fatalf("expired deadline query error = %v, want context.DeadlineExceeded distinct from ErrStorageUnavailable", err)
	}

	// A genuinely unavailable store still returns the storage sentinel.
	broken, err := postgres.Open(ctx, os.Getenv("SSHCA_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	broken.Close()
	if _, err := broken.GetRequest(ctx, "e1520000-0000-4000-8000-000000000103"); err == nil || !errors.Is(err, domain.ErrStorageUnavailable) {
		t.Fatalf("closed store error = %v, want ErrStorageUnavailable", err)
	}
}

func TestIntegrationT152EnrollmentTokenExpiryAndBinding(t *testing.T) {
	store, _ := integrationStore(t)
	deviceSvc := integrationDeviceService(t, store)
	ctx := context.Background()

	const (
		deviceUUID  = "d1520000-0000-4000-8000-000000000101"
		otherDevice = "d1520000-0000-4000-8000-000000000102"
		subjectUUID = "c1520000-0000-4000-8000-000000000101"
		otherSub    = "c1520000-0000-4000-8000-000000000102"
	)
	issue := func() string {
		t.Helper()
		token, err := deviceSvc.IssueEnrollmentToken(ctx, domain.EnrollmentTokenSpec{
			DeviceUUID:     deviceUUID,
			ClientType:     domain.ClientTypeWindowsGUI,
			SubjectUUID:    subjectUUID,
			SubjectAccount: "alice@corp.example.com",
			SubjectType:    domain.SubjectTypeHuman,
			TTL:            time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	input := func(device, subject, account string, clientType domain.ClientType) domain.EnrollInput {
		return domain.EnrollInput{
			DeviceUUID:     device,
			Hostname:       "win-gui-01",
			Platform:       domain.PlatformWindows,
			ClientType:     clientType,
			SubjectUUID:    subject,
			SubjectAccount: account,
			CSRPEM:         integrationCSR(t),
		}
	}

	// Expired token at exact boundary (expires_at <= now) is rejected.
	expired := issue()
	sum := sha256.Sum256([]byte(expired))
	var rowHash, device string
	if err := store.Pool().QueryRow(ctx, `SELECT token_hash, device_uuid FROM enrollment_tokens WHERE device_uuid = $1`, deviceUUID).Scan(&rowHash, &device); err != nil {
		t.Fatal(err)
	}
	if rowHash != hex.EncodeToString(sum[:]) || device != deviceUUID {
		t.Fatalf("stored token row = %s/%s, want hash for %s", rowHash, device, deviceUUID)
	}
	if _, err := store.Pool().Exec(ctx,
		`UPDATE enrollment_tokens SET expires_at = now() WHERE token_hash = $1`, rowHash); err != nil {
		t.Fatal(err)
	}
	if _, _, err := deviceSvc.Enroll(ctx, input(deviceUUID, subjectUUID, "alice@corp.example.com", domain.ClientTypeWindowsGUI),
		expired, "t152-pg-enroll-exp-0001", "t152-pg-enroll-exp-hash"); !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("expired token error = %v, want ErrEnrollmentTokenInvalid", err)
	}
	var devices int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&devices); err != nil {
		t.Fatal(err)
	}
	if devices != 0 {
		t.Fatalf("expired token created %d devices", devices)
	}

	// Wrong device UUID is rejected without consuming; wrong Subject is rolled
	// back; the correct binding then enrolls exactly once.
	token := issue()
	if _, _, err := deviceSvc.Enroll(ctx, input(otherDevice, subjectUUID, "alice@corp.example.com", domain.ClientTypeWindowsGUI),
		token, "t152-pg-enroll-dev-0001", "t152-pg-enroll-dev-hash"); !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("wrong device error = %v, want ErrEnrollmentTokenInvalid", err)
	}
	if _, _, err := deviceSvc.Enroll(ctx, input(deviceUUID, otherSub, "alice@corp.example.com", domain.ClientTypeWindowsGUI),
		token, "t152-pg-enroll-sub-0001", "t152-pg-enroll-sub-hash"); !errors.Is(err, domain.ErrDeviceMismatch) {
		t.Fatalf("wrong subject error = %v, want ErrDeviceMismatch", err)
	}
	var usedAt *time.Time
	if err := store.Pool().QueryRow(ctx, `SELECT used_at FROM enrollment_tokens WHERE device_uuid = $1 AND token_hash = $2`, deviceUUID, func() string {
		s := sha256.Sum256([]byte(token))
		return hex.EncodeToString(s[:])
	}()).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt != nil {
		t.Fatalf("failed binding consumed token at %s", usedAt)
	}
	if _, _, err := deviceSvc.Enroll(ctx, input(deviceUUID, subjectUUID, "alice@corp.example.com", domain.ClientTypeWindowsGUI),
		token, "t152-pg-enroll-ok-0001", "t152-pg-enroll-ok-hash"); err != nil {
		t.Fatalf("valid binding enroll: %v", err)
	}
	if _, _, err := deviceSvc.Enroll(ctx, input(deviceUUID, subjectUUID, "alice@corp.example.com", domain.ClientTypeWindowsGUI),
		token, "t152-pg-enroll-replay-01", "t152-pg-enroll-replay-hash"); !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("token replay error = %v, want ErrEnrollmentTokenInvalid", err)
	}
	var events int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM device_events WHERE device_uuid = $1`, deviceUUID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("device events after replay = %d, want 1", events)
	}
}

func TestIntegrationT152AuditStorageFailureRollsBack(t *testing.T) {
	store, svc := integrationStore(t)
	ctx := context.Background()

	if _, err := store.Pool().Exec(ctx, `
		CREATE OR REPLACE FUNCTION t152_fail_audit_insert() RETURNS trigger AS $$
		BEGIN
			RAISE EXCEPTION 'audit storage unavailable for test';
		END;
		$$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `
		CREATE TRIGGER t152_fail_audit_insert_trigger
		BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION t152_fail_audit_insert()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS t152_fail_audit_insert_trigger ON audit_events`)
		_, _ = store.Pool().Exec(context.Background(), `DROP FUNCTION IF EXISTS t152_fail_audit_insert()`)
	})

	req := integrationRequest()
	_, _, err := svc.CreateRequest(ctx, req, "t152-pg-audit-fail-0001", "t152-pg-audit-fail-hash")
	if err == nil {
		t.Fatal("CreateRequest succeeded while audit_events rejects writes")
	}
	if !errors.Is(err, domain.ErrStorageUnavailable) {
		t.Fatalf("audit storage failure error = %v, want ErrStorageUnavailable", err)
	}
	var requests, events, idem int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM certificate_requests`).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM idempotency_keys`).Scan(&idem); err != nil {
		t.Fatal(err)
	}
	if requests != 0 || events != 0 || idem != 0 {
		t.Fatalf("audit storage failure left partial state: requests=%d events=%d idempotency=%d", requests, events, idem)
	}
}
