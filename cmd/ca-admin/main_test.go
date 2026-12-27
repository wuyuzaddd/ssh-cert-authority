package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func cliHarness(t *testing.T) (*memory.Store, repositoryOpener) {
	t.Helper()
	store := memory.New()
	return store, func(_ context.Context, _ string) (domain.Repository, func(), error) {
		return store, func() {}, nil
	}
}

func cliKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func cliPrivateKey(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "do-not-import")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func cliRun(t *testing.T, opener repositoryOpener, args ...string) (int, string, string) {
	t.Helper()
	args = append([]string{"--database-url", "memory://"}, args...)
	var stdout, stderr bytes.Buffer
	code := runWithOpener(args, &stdout, &stderr, opener)
	return code, stdout.String(), stderr.String()
}

func TestCLIDryRunKeyAddWritesNothing(t *testing.T) {
	store, opener := cliHarness(t)
	_, line := cliKey(t)
	path := filepath.Join(t.TempDir(), "ca.pub")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := cliRun(t, opener, "--dry-run", "key", "add",
		"--key-id", "ca-2026-01", "--public-key-file", path, "--actor", "test-admin")
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "dry-run: no database writes") {
		t.Fatalf("stdout = %q", stdout)
	}
	if !strings.Contains(stdout, "[ok] no private key material") {
		t.Fatalf("stdout missing invariant checks: %q", stdout)
	}
	if keys, _ := store.ListCAKeys(t.Context()); len(keys) != 0 {
		t.Fatalf("dry-run wrote keys: %+v", keys)
	}
	if len(store.TrustEvents()) != 0 {
		t.Fatal("dry-run wrote trust events")
	}

	code, stdout, stderr = cliRun(t, opener, "key", "add",
		"--key-id", "ca-2026-01", "--public-key-file", path, "--actor", "test-admin")
	if code != 0 {
		t.Fatalf("apply exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "applied: key add") {
		t.Fatalf("stdout = %q", stdout)
	}
	if keys, _ := store.ListCAKeys(t.Context()); len(keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(keys))
	}
}

func TestCLIKeyAddExistingReturnsStructuredExitCode(t *testing.T) {
	store, opener := cliHarness(t)
	_, line := cliKey(t)
	path := filepath.Join(t.TempDir(), "ca.pub")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := cliRun(t, opener, "key", "add", "--key-id", "ca-dup", "--public-key-file", path); code != 0 {
		t.Fatalf("first add exit=%d stderr=%s", code, stderr)
	}
	code, _, stderr := cliRun(t, opener, "key", "add", "--key-id", "ca-dup", "--public-key-file", path)
	if code != 3 {
		t.Fatalf("duplicate key add exit=%d, want 3 (stderr=%s)", code, stderr)
	}
	if !strings.Contains(stderr, "CA key already exists") {
		t.Fatalf("duplicate key add stderr = %q", stderr)
	}
	if keys, _ := store.ListCAKeys(t.Context()); len(keys) != 1 {
		t.Fatalf("duplicate add changed keys: %+v", keys)
	}
}

func TestCLIRejectsPrivateKeyAndLastActiveRotation(t *testing.T) {
	store, opener := cliHarness(t)
	privatePath := filepath.Join(t.TempDir(), "ca")
	if err := os.WriteFile(privatePath, cliPrivateKey(t), 0o600); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := cliRun(t, opener, "key", "add",
		"--key-id", "ca-2026-01", "--public-key-file", privatePath)
	if code != 1 || !strings.Contains(stderr, "private key material") {
		t.Fatalf("private key exit=%d stderr=%q", code, stderr)
	}
	if keys, _ := store.ListCAKeys(t.Context()); len(keys) != 0 {
		t.Fatalf("private key import wrote keys: %+v", keys)
	}

	_, line := cliKey(t)
	keyPath := filepath.Join(t.TempDir(), "ca.pub")
	if err := os.WriteFile(keyPath, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := cliRun(t, opener, "key", "add", "--key-id", "ca-2026-01", "--public-key-file", keyPath); code != 0 {
		t.Fatalf("add exit=%d stderr=%s", code, stderr)
	}
	code, _, stderr = cliRun(t, opener, "--dry-run", "key", "revoke", "--key-id", "ca-2026-01", "--reason", "compromise")
	if code != 1 || !strings.Contains(stderr, "last ACTIVE") {
		t.Fatalf("last active exit=%d stderr=%q", code, stderr)
	}
	if key, err := store.GetCAKey(t.Context(), "ca-2026-01"); err != nil || key.Status != domain.CAKeyActive {
		t.Fatalf("failed rotation changed key: %+v %v", key, err)
	}
}

func TestCLIDeprecatedRevokeGraceGateAndEmergencyFlag(t *testing.T) {
	store, opener := cliHarness(t)
	_, line1 := cliKey(t)
	_, line2 := cliKey(t)
	path1 := filepath.Join(t.TempDir(), "ca1.pub")
	path2 := filepath.Join(t.TempDir(), "ca2.pub")
	if err := os.WriteFile(path1, []byte(line1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path2, []byte(line2), 0o644); err != nil {
		t.Fatal(err)
	}
	for keyID, path := range map[string]string{"ca-2026-01": path1, "ca-2026-02": path2} {
		if code, _, stderr := cliRun(t, opener, "key", "add", "--key-id", keyID, "--public-key-file", path); code != 0 {
			t.Fatalf("add %s exit=%d stderr=%s", keyID, code, stderr)
		}
	}
	if code, _, stderr := cliRun(t, opener, "key", "deprecate",
		"--key-id", "ca-2026-01", "--replaced-by-key-id", "ca-2026-02",
		"--reason", "rotation"); code != 0 {
		t.Fatalf("deprecate exit=%d stderr=%s", code, stderr)
	}
	bundlesBefore := len(store.Bundles())
	code, _, stderr := cliRun(t, opener, "key", "revoke",
		"--key-id", "ca-2026-01", "--reason", "too early")
	if code != 1 || !strings.Contains(stderr, "cannot be revoked before grace_period_ends_at") {
		t.Fatalf("premature revoke exit=%d stderr=%q", code, stderr)
	}
	if key, err := store.GetCAKey(t.Context(), "ca-2026-01"); err != nil || key.Status != domain.CAKeyDeprecated || key.RevokedAt != nil {
		t.Fatalf("premature revoke changed key: %+v %v", key, err)
	}
	if len(store.Bundles()) != bundlesBefore {
		t.Fatalf("premature revoke wrote bundles: %d -> %d", bundlesBefore, len(store.Bundles()))
	}
	code, stdout, stderr := cliRun(t, opener, "key", "revoke",
		"--key-id", "ca-2026-01", "--reason", "key compromise", "--emergency")
	if code != 0 || !strings.Contains(stdout, "REVOKED") {
		t.Fatalf("emergency revoke exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestCLIExportsBundleAndKRLParsableBySSHKeygen(t *testing.T) {
	store, opener := cliHarness(t)
	signer, line := cliKey(t)
	keyPath := filepath.Join(t.TempDir(), "ca.pub")
	if err := os.WriteFile(keyPath, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := cliRun(t, opener, "key", "add", "--key-id", "ca-2026-01", "--public-key-file", keyPath); code != 0 {
		t.Fatalf("add exit=%d stderr=%s", code, stderr)
	}
	if _, err := store.CreatePendingRevocation(t.Context(), &domain.PendingRevocation{
		ID: "rev-42", Serial: "42", CAKeyID: "ca-2026-01", Reason: "test",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "ca-bundle.json")
	code, stdout, stderr := cliRun(t, opener, "bundle", "generate", "--output", bundlePath)
	if code != 0 {
		t.Fatalf("bundle exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "bundle_version:") {
		t.Fatalf("bundle stdout = %q", stdout)
	}
	bundle, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(bundle, []byte(`"bundle_version"`)) {
		t.Fatalf("bad bundle file: %s", bundle)
	}

	krlPath := filepath.Join(dir, "revoked_keys")
	code, stdout, stderr = cliRun(t, opener, "krl", "generate", "--output", krlPath)
	if code != 0 {
		t.Fatalf("krl exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "krl_version:") {
		t.Fatalf("krl stdout = %q", stdout)
	}
	assertCLIKRL(t, krlPath, signer, 42)

	exportPath := filepath.Join(dir, "exported.krl")
	code, stdout, stderr = cliRun(t, opener, "krl", "export", "--output", exportPath)
	if code != 0 {
		t.Fatalf("krl export exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "applied: krl export") && !strings.Contains(stdout, "action: krl export") {
		t.Fatalf("krl export stdout = %q", stdout)
	}
	got, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(krlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("krl export differs from generated KRL")
	}
}

func TestCLIDryRunBundleWritesNoFile(t *testing.T) {
	_, opener := cliHarness(t)
	_, line := cliKey(t)
	keyPath := filepath.Join(t.TempDir(), "ca.pub")
	if err := os.WriteFile(keyPath, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := cliRun(t, opener, "key", "add", "--key-id", "ca-2026-01", "--public-key-file", keyPath); code != 0 {
		t.Fatalf("add exit=%d stderr=%s", code, stderr)
	}
	out := filepath.Join(t.TempDir(), "dry-bundle.json")
	code, stdout, stderr := cliRun(t, opener, "--dry-run", "bundle", "generate", "--output", out)
	if code != 0 {
		t.Fatalf("dry-run bundle exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "dry-run: no database writes") {
		t.Fatalf("stdout = %q", stdout)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote output file: %v", err)
	}
}

func assertCLIKRL(t *testing.T, path string, ca ssh.Signer, serial uint64) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is unavailable")
	}
	list, err := exec.Command("ssh-keygen", "-Q", "-l", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Q -l rejected KRL: %v\n%s", err, list)
	}
	if !bytes.Contains(list, []byte("serial: "+strconv.FormatUint(serial, 10))) {
		t.Fatalf("KRL listing missing serial %d:\n%s", serial, list)
	}

	_, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	user, err := ssh.NewSignerFromKey(userPriv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             user.PublicKey(),
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           "t56-cli",
		ValidPrincipals: []string{"alice"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(filepath.Dir(path), "cert.pub")
	if err := os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("ssh-keygen", "-Q", "-f", path, certPath).CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte("REVOKED")) {
		t.Fatalf("serial %d not revoked: err=%v out=%s", serial, err, out)
	}
}
