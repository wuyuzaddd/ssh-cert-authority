package loadtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

type e2eFailureInjector struct {
	next           http.Handler
	failCreate     atomic.Bool
	failAuditFirst atomic.Int64
}

func (f *e2eFailureInjector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.failCreate.Load() && r.Method == http.MethodPost && r.URL.Path == "/v1/certificates" {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Internal Server Error","status":500,"code":"INTERNAL_ERROR","request_id":"e2e-injected"}`)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/audit/events" && f.takeAuditFailure() {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Service Unavailable","status":503,"code":"AUDIT_INGEST_UNAVAILABLE","request_id":"e2e-warmup-audit-injected"}`)
		return
	}
	f.next.ServeHTTP(w, r)
}

func (f *e2eFailureInjector) takeAuditFailure() bool {
	for {
		n := f.failAuditFirst.Load()
		if n <= 0 {
			return false
		}
		if f.failAuditFirst.CompareAndSwap(n, n-1) {
			return true
		}
	}
}

type e2eCAFixture struct {
	t           *testing.T
	profile     BenchmarkProfile
	ds          *Dataset
	dsn         string
	caURL       string
	serverCAPEM []byte
	deviceCert  []byte
	deviceKey   []byte
	tokenSecret []byte
	adminBin    string
	logPath     string
	injector    *e2eFailureInjector
	shutdown    func()
}

func e2eSmallProfile() BenchmarkProfile {
	base, _ := ProfileSpec("smoke")
	spec := base
	spec.Name = "e2e-fixture"
	spec.Devices = 30
	spec.Subjects = 6
	spec.Targets = 6
	spec.HTTPRate = 20
	spec.Warmup = 600 * time.Millisecond
	spec.Duration = 1800 * time.Millisecond
	spec.Rounds = 1
	spec.AuditBatchSize = 5
	spec.AuditEventsPerSec = 20
	// This fixture is a correctness/E2E test, not a fixed baseline profile.
	// Throughput thresholds for the fixed smoke/ci/full profiles are covered by
	// profile_test and the slow-drain test; the tiny fixture keeps correctness,
	// ETag, audit-integrity, resource, and cleanup assertions enabled.
	spec.Thresholds.MinHTTPRate = 0
	spec.Thresholds.MinAuditEventRate = 0
	spec.Thresholds.EnforceLatency = false
	spec.Thresholds.RequireETagChange = true
	spec.Budgets.PostgresCPUCores = 4
	spec.Budgets.PostgresRSSBytes = 2 << 30
	spec.Budgets.CACores = 4
	spec.Budgets.CARSSBytes = 2 << 30
	spec.Budgets.MocksCPUCores = 4
	spec.Budgets.MocksRSSBytes = 2 << 30
	spec.Budgets.HarnessCPUCores = 4
	spec.Budgets.HarnessRSSBytes = 2 << 30
	spec.Budgets.PostgresDataMaxBytes = 0
	spec.Budgets.TempMaxBytes = 0
	spec.Budgets.LocalPeakBytes = 1 << 30
	spec.Budgets.FreeSpaceMinBytes = 0
	return spec
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func withTestSearchPath(dsn, schema string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	q := u.Query()
	opts := q.Get("options")
	addition := "-c search_path=" + schema
	if opts != "" {
		opts += " " + addition
	} else {
		opts = addition
	}
	q.Set("options", opts)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func makeTLSServerCert(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "loadtest-e2e-server-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvPub, srvKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(srvPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, tlsCert
}

func newE2ECAFixture(t *testing.T) *e2eCAFixture {
	t.Helper()
	baseDSN := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if baseDSN == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	profile := e2eSmallProfile()
	schema := fmt.Sprintf("loadtest_e2e_%d", time.Now().UnixNano())
	adminPool, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		adminPool.Close()
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanCancel()
		_, _ = adminPool.Exec(cleanupCtx, `DROP SCHEMA `+schema+` CASCADE`)
		adminPool.Close()
	})
	dsn, err := withTestSearchPath(baseDSN, schema)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(store.Close)

	dir := t.TempDir()
	deviceCertPath := filepath.Join(dir, "device-ca.crt")
	deviceKeyPath := filepath.Join(dir, "device-ca.key")
	if err := GenerateDeviceCA(deviceCertPath, deviceKeyPath); err != nil {
		t.Fatal(err)
	}
	deviceCertPEM, err := os.ReadFile(deviceCertPath)
	if err != nil {
		t.Fatal(err)
	}
	deviceKeyPEM, err := os.ReadFile(deviceKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	deviceAuthority, err := deviceca.Load(deviceCertPath, deviceKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := NewDataset(profile, deviceCertPEM, deviceKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Real CA signing key (file signer explicitly in dev mode for the test
	// fixture), imported through the external ca-admin CLI below.
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, err := ssh.MarshalPrivateKey(caPriv, "loadtest-ca")
	if err != nil {
		t.Fatal(err)
	}
	signerKeyPath := filepath.Join(dir, "ca-key")
	if err := os.WriteFile(signerKeyPath, pem.EncodeToMemory(keyBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(caPub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "ca.pub")
	if err := os.WriteFile(pubPath, ssh.MarshalAuthorizedKey(sshPub), 0o600); err != nil {
		t.Fatal(err)
	}
	caSigner, err := signer.Open(ctx, signer.Config{
		Backend: signer.BackendFile, KeyID: "loadtest-ca", DevMode: true, FilePath: signerKeyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := signer.NewIssuer(caSigner, signer.IssuerConfig{
		MaxStandardTTL: time.Hour, MaxBreakGlassTTL: 7 * 24 * time.Hour, ClockSkew: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	tokenSecret := []byte("0123456789abcdef0123456789abcdef")
	tokenManager, err := devicetoken.NewManager(tokenSecret, devicetoken.TTLs{
		Device: 6 * time.Hour, Admin: 15 * time.Minute, Approver: 6 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	attrs := policy.StaticAttributeProvider{
		BySubject: make(map[string]policy.Attributes),
		ByTarget:  make(map[string]policy.Attributes),
	}
	for i := 0; i < ds.SubjectCount(); i++ {
		attrs.BySubject[ds.SubjectUUID(i)] = policy.Attributes{IDPGroups: []string{"team-a"}}
	}
	for i := ds.DeviceCount() - ds.TargetCount(); i < ds.DeviceCount(); i++ {
		attrs.ByTarget[ds.DeviceUUID(i)] = policy.Attributes{CMDBGroups: []string{"dev"}}
	}
	yamlProvider, err := policy.LoadYAMLFile(filepath.Join(repoRoot(t), "deploy", "compose", "policy.yaml"), attrs)
	if err != nil {
		t.Fatalf("load shared T148 compose policy: %v", err)
	}

	requests := domain.NewService(store, domain.DefaultConfig())
	deviceSvc := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), deviceAuthority, tokenManager).WithApprovalPolicy(yamlProvider)
	trustSvc := domain.NewTrustService(store, domain.TrustConfig{MaxTTL: time.Hour, ClockSkew: 30 * time.Second})
	auditSvc := domain.NewAuditService(store)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	breakGlassSvc := domain.NewBreakGlassService(store, logger)
	sourceResolver, err := api.NewSourceIPResolver(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireAssertion := true
	requirePeerCert := true
	baseHandler := api.NewHandlerWithProbes(api.Probes{
		Database: store.Ping,
		Signer:   func(ctx context.Context) error { return signer.ProbeSigning(ctx, caSigner) },
	}, logger, api.DeviceOptions{
		Service: deviceSvc, RequirePeerCert: requirePeerCert,
	}, api.CertificateOptions{
		Requests: requests, Devices: deviceSvc, Policy: yamlProvider, Issuer: issuer,
		BreakGlass: breakGlassSvc, RequirePeerCert: requirePeerCert, PollAfterSeconds: 1,
		RequireApprovalAssertion: &requireAssertion, SourceIP: sourceResolver, Logger: logger,
		ApproverAuth: func(token, fingerprint string) (api.ApproverPrincipal, error) {
			claims, err := tokenManager.VerifyApproverToken(token, fingerprint)
			if err != nil {
				return api.ApproverPrincipal{}, err
			}
			return api.ApproverPrincipal{Account: claims.Subject, DeviceUUID: claims.DeviceUUID, AuthMethod: claims.AMR}, nil
		},
	}, api.TrustOptions{Service: trustSvc, Devices: deviceSvc, RequirePeerCert: requirePeerCert},
		api.AuditOptions{Service: auditSvc, Devices: deviceSvc, RequirePeerCert: requirePeerCert},
		api.BreakGlassOptions{Service: breakGlassSvc, Devices: deviceSvc, RequirePeerCert: requirePeerCert})
	injector := &e2eFailureInjector{next: baseHandler}

	serverCAPEM, tlsCert := makeTLSServerCert(t)
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
		ClientCAs:    deviceAuthority.ClientCAPool(),
		ClientAuth:   tls.VerifyClientCertIfGiven,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return nil
			}
			deviceUUID := state.PeerCertificates[0].Subject.CommonName
			if !domain.IsUUID(deviceUUID) {
				return fmt.Errorf("client certificate does not carry a device UUID")
			}
			device, err := store.GetDevice(context.Background(), deviceUUID)
			if err != nil {
				return fmt.Errorf("unknown device certificate: %w", err)
			}
			if device.Revoked() {
				return fmt.Errorf("device is revoked")
			}
			return nil
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: injector, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		_ = server.Serve(tls.NewListener(ln, tlsConfig))
	}()

	// Build the real external ca-admin CLI used for key bootstrap and the
	// controlled bundle/ETag change.
	adminBin := filepath.Join(dir, "ca-admin")
	build := exec.Command("go", "build", "-o", adminBin, "./cmd/ca-admin")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build ca-admin: %v: %s", err, out)
	}
	addCmd := exec.Command(adminBin, "--actor", "e2e-bootstrap", "key", "add", "--key-id", "loadtest-ca", "--public-key-file", pubPath, "--reason", "e2e loadtest CA key")
	addCmd.Env = append(filteredEnv("SSHCA_DATABASE_URL"), "SSHCA_DATABASE_URL="+dsn)
	if out, err := addCmd.CombinedOutput(); err != nil {
		t.Fatalf("ca-admin key add: %v: %s", err, out)
	}

	workAndLog := dir
	logPath := filepath.Join(workAndLog, "ca.log")
	if err := os.WriteFile(logPath, []byte("bootstrap\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f := &e2eCAFixture{
		t: t, profile: profile, ds: ds, dsn: dsn,
		caURL: "https://" + ln.Addr().String(), serverCAPEM: serverCAPEM,
		deviceCert: deviceCertPEM, deviceKey: deviceKeyPEM, tokenSecret: tokenSecret,
		adminBin: adminBin, logPath: logPath, injector: injector,
	}
	f.shutdown = func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		_ = ln.Close()
	}
	t.Cleanup(f.shutdown)
	return f
}

func filteredEnv(key string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	prefix := key + "="
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

func (f *e2eCAFixture) config(t *testing.T, evidenceDir, workDir string) *RunConfig {
	t.Helper()
	storageDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(storageDir, "placeholder"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &RunConfig{
		ProfileName: f.profile.Name,
		DatabaseURL: f.dsn, CAURL: f.caURL, ServerCAPEM: f.serverCAPEM,
		DeviceCACertPEM: f.deviceCert, DeviceCAKeyPEM: f.deviceKey, TokenSecret: f.tokenSecret,
		EvidenceDir: evidenceDir, WorkDir: workDir, AdminBinary: f.adminBin,
		LogFiles: []string{f.logPath},
		Components: []ComponentSpec{
			{Name: "postgres", Self: true}, {Name: "ca", Self: true},
			{Name: "mocks", Self: true}, {Name: "harness", Self: true},
		},
		Storage:   StorageConfig{PostgresDataDir: storageDir, TempDirs: []string{storageDir}, FreeSpacePath: storageDir},
		GitCommit: "e2e-test", ContractTag: "contract-v1.5.2",
	}
}

func assertNoRoundStaging(t *testing.T, workDir string) {
	t.Helper()
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "round-") {
			t.Fatalf("local round staging directory was not removed: %s", entry.Name())
		}
	}
}

func TestIntegrationLoadtestRealCAE2EAndFailurePaths(t *testing.T) {
	fixture := newE2ECAFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	t.Run("real CA HTTP/mTLS harness succeeds with per-round archive and cleanup", func(t *testing.T) {
		evidence := t.TempDir()
		work := t.TempDir()
		report, err := runProfile(ctx, fixture.config(t, evidence, work), fixture.profile)
		if err != nil {
			t.Fatalf("runProfile: %v", err)
		}
		if report == nil || !report.Passed {
			t.Fatalf("E2E report failed: findings=%+v notes=%v", report.Findings, report.Notes)
		}
		if report.Environment.ReferenceCPUCores != ReferenceCPUCores || report.Environment.ReferenceMemoryMB != ReferenceMemoryMB {
			t.Fatalf("environment assessment missing reference: %+v", report.Environment)
		}
		if len(report.Rounds) != 1 || report.Rounds[0].Metrics == nil {
			t.Fatalf("rounds = %+v", report.Rounds)
		}
		round := report.Rounds[0]
		m := round.Metrics
		if m.Endpoints[string(EndpointPending)].Requests == 0 || m.Endpoints[string(EndpointPending)].Legal != m.Endpoints[string(EndpointPending)].Requests {
			t.Fatalf("pending 200 snapshot requests not legal: %+v", m.Endpoints[string(EndpointPending)])
		}
		if m.ETag == nil || m.ETag.Expected304 == 0 || m.ETag.Expected304 != m.ETag.Got304 {
			t.Fatalf("ETag/304 metrics = %+v", m.ETag)
		}
		if m.ETagChange == nil || !m.ETagChange.Attempted || !m.ETagChange.First200OK || !m.ETagChange.Next304OK || m.ETagChange.Error != "" {
			t.Fatalf("controlled ETag change = %+v", m.ETagChange)
		}
		if m.AuditIntegrity == nil || !m.AuditIntegrity.ExportVerified || m.AuditIntegrity.Missing != 0 || m.AuditIntegrity.Duplicates != 0 {
			t.Fatalf("audit integrity = %+v", m.AuditIntegrity)
		}
		if m.Cleanup == nil || !m.Cleanup.Passed || !m.Cleanup.Vacuumed || !m.Cleanup.Checkpointed || !m.Cleanup.LocalStageRemoved {
			t.Fatalf("cleanup = %+v", m.Cleanup)
		}
		if round.Artifacts.WormDirectory == "" || round.Artifacts.LogsDirectory == "" || round.Artifacts.ArchiveManifest == "" {
			t.Fatalf("round artifacts = %+v", round.Artifacts)
		}
		if _, err := os.Stat(filepath.Join(evidence, "round-1", "logs", "ca.log")); err != nil {
			t.Fatalf("per-round log archive missing: %v", err)
		}
		if _, err := os.Stat(filepath.Join(evidence, "round-1", "archive.json")); err != nil {
			t.Fatalf("per-round archive manifest missing: %v", err)
		}
		assertNoRoundStaging(t, work)

		// The persisted report is machine readable and contains the environment
		// and archive fields.
		raw, err := ReadEvidenceFile(evidence, "report.json")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"environment"`) || !strings.Contains(string(raw), `"archive_manifest"`) {
			t.Fatalf("report missing environment/archive fields: %s", raw)
		}
	})

	t.Run("warmup audit failures excluded from measurement export integrity", func(t *testing.T) {
		fixture.injector.failCreate.Store(false)
		fixture.injector.failAuditFirst.Store(5)
		defer fixture.injector.failAuditFirst.Store(0)
		prof := fixture.profile
		prof.Name = "e2e-warmup-audit-fail"
		prof.Warmup = 3 * time.Second
		prof.Duration = 3 * time.Second
		prof.HTTPRate = 20
		prof.AuditEventsPerSec = 10 // 2 audit POST/s with batch 5: 6 warmup, 6 measurement batches; first 5 warmup failures have >=1s margin to the measurement boundary under race scheduling
		evidence := t.TempDir()
		work := t.TempDir()
		report, err := runProfile(ctx, fixture.config(t, evidence, work), prof)
		if err != nil {
			t.Fatalf("runProfile: %v", err)
		}
		if report == nil || !report.Passed {
			t.Fatalf("warmup audit failures polluted measurement integrity: findings=%+v notes=%v", report.Findings, report.Notes)
		}
		if len(report.Rounds) != 1 || report.Rounds[0].Metrics == nil || report.Rounds[0].Metrics.AuditIntegrity == nil {
			t.Fatalf("round metrics/audit integrity missing: %+v", report.Rounds)
		}
		m := report.Rounds[0].Metrics
		ai := m.AuditIntegrity
		if ai.Warmup.ReceiptErrors < 5 || ai.Warmup.SentUnacceptedEvents < 25 {
			t.Fatalf("warmup shipped-unaccepted accounting = %+v, want at least 5 receipt errors/25 unaccepted events", ai.Warmup)
		}
		if ai.Warmup.SentUnacceptedEvents != ai.Warmup.SentEvents-ai.Warmup.ReceiptAccepted {
			t.Fatalf("warmup sent/accepted/unaccepted accounting does not reconcile: %+v", ai.Warmup)
		}
		if ai.Warmup.NeverSentBatches != 0 || ai.Warmup.SentBatches != 6 {
			t.Fatalf("warmup scheduled/sent accounting = %+v, want 6 sent batches and 0 never-sent", ai.Warmup)
		}
		if ai.Measurement.SentEvents != ai.Measurement.ReceiptAccepted || ai.Measurement.SentEvents == 0 || ai.Measurement.ReceiptErrors != 0 {
			t.Fatalf("measurement audit accounting = %+v, want exact sent=accepted with no errors", ai.Measurement)
		}
		if !ai.ExportVerified || ai.Missing != 0 || ai.Duplicates != 0 || ai.Extra != 0 || len(ai.Errors) != 0 {
			t.Fatalf("measurement export verification failed: %+v", ai)
		}
		if ai.MeasurementExported != ai.Measurement.SentEvents {
			t.Fatalf("measurement exported events = %d, want sent %d (warmup excluded from measurement membership)", ai.MeasurementExported, ai.Measurement.SentEvents)
		}
		if ai.NonMeasurementExported == 0 {
			t.Fatalf("accepted warmup events were not present in chain-verified export: %+v", ai)
		}
		// Warmup unexpected 5xx is reported separately and must not be counted
		// as measurement / post-window 5xx or trigger an AUDIT_* finding.
		if m.Unexpected5xx != 0 || m.PostWindow.Unexpected5xx != 0 || m.Warmup.Unexpected5xx == 0 {
			t.Fatalf("5xx phase separation = measure %d post %d warmup %d", m.Unexpected5xx, m.PostWindow.Unexpected5xx, m.Warmup.Unexpected5xx)
		}
		for _, finding := range report.Findings {
			if strings.HasPrefix(finding.Code, "AUDIT_") {
				t.Fatalf("unexpected audit finding from warmup failures: %+v", finding)
			}
		}
		assertNoRoundStaging(t, work)
	})

	t.Run("HTTP 500 failures fail assertions", func(t *testing.T) {
		fixture.injector.failCreate.Store(true)
		defer fixture.injector.failCreate.Store(false)
		evidence := t.TempDir()
		work := t.TempDir()
		report, err := runProfile(ctx, fixture.config(t, evidence, work), fixture.profile)
		if err != nil {
			t.Fatalf("runProfile: %v", err)
		}
		if report.Passed {
			t.Fatal("injected HTTP 500 run passed")
		}
		codes := map[string]bool{}
		for _, finding := range report.Findings {
			codes[finding.Code] = true
		}
		if !codes["UNEXPECTED_5XX"] || !codes["SUCCESS_RATE"] {
			t.Fatalf("findings = %+v, want UNEXPECTED_5XX and SUCCESS_RATE", report.Findings)
		}
		assertNoRoundStaging(t, work)
	})

	t.Run("controlled ETag change admin failure fails assertions", func(t *testing.T) {
		fixture.injector.failCreate.Store(false)
		evidence := t.TempDir()
		work := t.TempDir()
		cfg := fixture.config(t, evidence, work)
		cfg.AdminBinary = "/bin/false"
		report, err := runProfile(ctx, cfg, fixture.profile)
		if err != nil {
			t.Fatalf("runProfile: %v", err)
		}
		if report.Passed {
			t.Fatal("failed admin bundle change run passed")
		}
		found := false
		for _, finding := range report.Findings {
			if finding.Code == "ETAG_CHANGE" {
				found = true
			}
		}
		if !found {
			t.Fatalf("findings = %+v, want ETAG_CHANGE", report.Findings)
		}
	})

	t.Run("export failure fails closed", func(t *testing.T) {
		fixture.injector.failCreate.Store(false)
		evidence := t.TempDir()
		work := t.TempDir()
		staleDir := filepath.Join(evidence, "round-1", "worm")
		if err := os.MkdirAll(staleDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staleDir, "stale.jsonl"), []byte("stale\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := runProfile(ctx, fixture.config(t, evidence, work), fixture.profile)
		if err != nil {
			t.Fatalf("runProfile: %v", err)
		}
		if report.Passed {
			t.Fatal("non-empty stale WORM export directory passed")
		}
		found := false
		for _, finding := range report.Findings {
			if finding.Code == "AUDIT_EXPORT" || finding.Code == "AUDIT_INTEGRITY" {
				found = true
			}
		}
		if !found {
			t.Fatalf("findings = %+v, want AUDIT_EXPORT/AUDIT_INTEGRITY", report.Findings)
		}
		assertNoRoundStaging(t, work)
	})
}
