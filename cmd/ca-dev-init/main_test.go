package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
)

func TestEnsureRuntimeGeneratesAndKeepsRuntimeMaterial(t *testing.T) {
	dir := t.TempDir()
	if err := ensureRuntime(dir); err != nil {
		t.Fatalf("first ensureRuntime: %v", err)
	}
	names := []string{
		"postgres-password", "token-hmac-secret", "openbao-token", "idp-token",
		"server-ca.pem", "tls.crt", "tls.key", "device-ca.crt", "device-ca.key",
	}
	first := make(map[string][]byte, len(names))
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("%s is empty", name)
		}
		first[name] = data
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		wantMode := os.FileMode(0o644)
		if name == "postgres-password" || name == "token-hmac-secret" || name == "openbao-token" ||
			name == "idp-token" || name == "tls.key" || name == "device-ca.key" {
			wantMode = 0o600
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s mode = %o, want %o", name, info.Mode().Perm(), wantMode)
		}
	}
	if len(first["postgres-password"]) < 40 {
		t.Fatalf("postgres-password is too short: %d bytes", len(first["postgres-password"]))
	}

	// Parse the generated certs to catch malformed dev trust material.
	for _, certName := range []string{"tls.crt", "device-ca.crt"} {
		block, _ := pem.Decode(first[certName])
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("%s is not a PEM certificate", certName)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			t.Fatalf("parse %s: %v", certName, err)
		}
	}
	if _, err := deviceca.Load(filepath.Join(dir, "device-ca.crt"), filepath.Join(dir, "device-ca.key")); err != nil {
		t.Fatalf("deviceca.Load generated files: %v", err)
	}

	// A second run must not regenerate secrets/certs while the local volume
	// exists; otherwise restarts would break Postgres credentials and the CA.
	if err := ensureRuntime(dir); err != nil {
		t.Fatalf("second ensureRuntime: %v", err)
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, first[name]) {
			t.Fatalf("%s changed on idempotent second run", name)
		}
	}
}
