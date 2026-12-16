package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
)

func testLayout(t *testing.T) runtimeLayout {
	t.Helper()
	root := t.TempDir()
	return runtimeLayout{
		caDir:       filepath.Join(root, "ca"),
		postgresDir: filepath.Join(root, "postgres"),
		openbaoDir:  filepath.Join(root, "openbao"),
		idpDir:      filepath.Join(root, "idp"),
	}
}

func TestEnsureRuntimeGeneratesAndKeepsRuntimeMaterial(t *testing.T) {
	layout := testLayout(t)
	if err := ensureRuntime(layout); err != nil {
		t.Fatalf("first ensureRuntime: %v", err)
	}
	paths := map[string]string{
		"postgres-password": filepath.Join(layout.postgresDir, "postgres-password"),
		"token-hmac-secret": filepath.Join(layout.caDir, "token-hmac-secret"),
		"openbao-token":     filepath.Join(layout.openbaoDir, "openbao-token"),
		"idp-token":         filepath.Join(layout.idpDir, "idp-token"),
		"server-ca.pem":     filepath.Join(layout.caDir, "server-ca.pem"),
		"tls.crt":           filepath.Join(layout.caDir, "tls.crt"),
		"tls.key":           filepath.Join(layout.caDir, "tls.key"),
		"device-ca.crt":     filepath.Join(layout.caDir, "device-ca.crt"),
		"device-ca.key":     filepath.Join(layout.caDir, "device-ca.key"),
	}
	first := make(map[string][]byte, len(paths))
	for name, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("%s is empty", name)
		}
		first[name] = data
		info, err := os.Lstat(path)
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
	for _, dir := range []string{layout.caDir, layout.postgresDir, layout.openbaoDir, layout.idpDir} {
		info, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("runtime dir %s mode = %v, want directory 0700", dir, info.Mode())
		}
	}

	// Parse the generated certs to catch malformed dev trust material.
	for _, certName := range []string{"server-ca.pem", "tls.crt", "device-ca.crt"} {
		block, _ := pem.Decode(first[certName])
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("%s is not a PEM certificate", certName)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			t.Fatalf("parse %s: %v", certName, err)
		}
	}
	if _, err := deviceca.Load(paths["device-ca.crt"], paths["device-ca.key"]); err != nil {
		t.Fatalf("deviceca.Load generated files: %v", err)
	}

	// A second run must not regenerate secrets/certs while the local volume
	// exists; otherwise restarts would break Postgres credentials and the CA.
	if err := ensureRuntime(layout); err != nil {
		t.Fatalf("second ensureRuntime: %v", err)
	}
	for name, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, first[name]) {
			t.Fatalf("%s changed on idempotent second run", name)
		}
	}
}

func TestEnsureRuntimeRejectsUnsafeExistingSecretFiles(t *testing.T) {
	secretNames := map[string]string{
		"postgres-password": "postgres-password",
		"openbao-token":     "openbao-token",
		"idp-token":         "idp-token",
		"token-hmac-secret": "token-hmac-secret",
	}
	for name, filename := range secretNames {
		name, filename := name, filename
		t.Run(name+"/symlink", func(t *testing.T) {
			layout := testLayout(t)
			dir := layoutDirForSecret(layout, filename)
			mustMkdir700(t, dir)
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, []byte("original\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, filename)); err != nil {
				t.Fatal(err)
			}
			err := ensureRuntime(layout)
			if err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("ensureRuntime error = %v, want symlink rejection", err)
			}
			data, readErr := os.ReadFile(target)
			if readErr != nil || string(data) != "original\n" {
				t.Fatalf("symlink target changed: %q %v", data, readErr)
			}
		})
		t.Run(name+"/directory", func(t *testing.T) {
			layout := testLayout(t)
			dir := layoutDirForSecret(layout, filename)
			mustMkdir700(t, dir)
			if err := os.Mkdir(filepath.Join(dir, filename), 0o700); err != nil {
				t.Fatal(err)
			}
			err := ensureRuntime(layout)
			if err == nil || !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("ensureRuntime error = %v, want regular-file rejection", err)
			}
		})
		t.Run(name+"/wrong-mode", func(t *testing.T) {
			layout := testLayout(t)
			dir := layoutDirForSecret(layout, filename)
			mustMkdir700(t, dir)
			path := filepath.Join(dir, filename)
			if err := os.WriteFile(path, []byte("existing-secret\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			err := ensureRuntime(layout)
			if err == nil || !strings.Contains(err.Error(), "mode") {
				t.Fatalf("ensureRuntime error = %v, want mode rejection", err)
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil || string(data) != "existing-secret\n" {
				t.Fatalf("wrong-mode file changed: %q %v", data, readErr)
			}
		})
		t.Run(name+"/empty", func(t *testing.T) {
			layout := testLayout(t)
			dir := layoutDirForSecret(layout, filename)
			mustMkdir700(t, dir)
			if err := os.WriteFile(filepath.Join(dir, filename), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			err := ensureRuntime(layout)
			if err == nil || !strings.Contains(err.Error(), "empty") {
				t.Fatalf("ensureRuntime error = %v, want empty-file rejection", err)
			}
		})
	}
}

func layoutDirForSecret(layout runtimeLayout, filename string) string {
	switch filename {
	case "postgres-password":
		return layout.postgresDir
	case "openbao-token":
		return layout.openbaoDir
	case "idp-token":
		return layout.idpDir
	default:
		return layout.caDir
	}
}

func mustMkdir700(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureRuntimeRejectsPartialAndMalformedMaterial(t *testing.T) {
	t.Run("partial server TLS", func(t *testing.T) {
		layout := testLayout(t)
		mustMkdir700(t, layout.caDir)
		if err := os.WriteFile(filepath.Join(layout.caDir, "tls.crt"), []byte("not-a-cert\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := ensureRuntime(layout)
		if err == nil || !strings.Contains(err.Error(), "partial runtime material") {
			t.Fatalf("ensureRuntime error = %v, want partial runtime material rejection", err)
		}
	})

	t.Run("malformed server TLS", func(t *testing.T) {
		layout := testLayout(t)
		mustMkdir700(t, layout.caDir)
		files := map[string]struct {
			data string
			mode os.FileMode
		}{
			"server-ca.pem": {data: "not-a-cert\n", mode: 0o644},
			"tls.crt":       {data: "not-a-cert\n", mode: 0o644},
			"tls.key":       {data: "not-a-key\n", mode: 0o600},
		}
		for name, file := range files {
			if err := os.WriteFile(filepath.Join(layout.caDir, name), []byte(file.data), file.mode); err != nil {
				t.Fatal(err)
			}
		}
		err := ensureRuntime(layout)
		if err == nil || !strings.Contains(err.Error(), "PEM certificate") {
			t.Fatalf("ensureRuntime error = %v, want malformed certificate rejection", err)
		}
	})

	t.Run("partial device CA", func(t *testing.T) {
		layout := testLayout(t)
		mustMkdir700(t, layout.caDir)
		if err := os.WriteFile(filepath.Join(layout.caDir, "device-ca.crt"), []byte("not-a-cert\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := ensureRuntime(layout)
		if err == nil || !strings.Contains(err.Error(), "partial runtime material") {
			t.Fatalf("ensureRuntime error = %v, want partial device CA rejection", err)
		}
	})

	t.Run("malformed device CA", func(t *testing.T) {
		layout := testLayout(t)
		mustMkdir700(t, layout.caDir)
		if err := os.WriteFile(filepath.Join(layout.caDir, "device-ca.crt"), []byte("not-a-cert\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(layout.caDir, "device-ca.key"), []byte("not-a-key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := ensureRuntime(layout)
		if err == nil || !strings.Contains(err.Error(), "device CA") {
			t.Fatalf("ensureRuntime error = %v, want malformed device CA rejection", err)
		}
	})

	t.Run("TLS symlink and wrong mode", func(t *testing.T) {
		layout := testLayout(t)
		if err := ensureRuntime(layout); err != nil {
			t.Fatal(err)
		}
		certPath := filepath.Join(layout.caDir, "tls.crt")
		backup, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(certPath); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "tls.crt.copy")
		if err := os.WriteFile(target, backup, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, certPath); err != nil {
			t.Fatal(err)
		}
		if err := ensureRuntime(layout); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("ensureRuntime error = %v, want symlink rejection", err)
		}
		if err := os.Remove(certPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certPath, backup, 0o644); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(layout.caDir, "tls.key")
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ensureRuntime(layout); err == nil || !strings.Contains(err.Error(), "mode") {
			t.Fatalf("ensureRuntime error = %v, want wrong-mode rejection", err)
		}
	})
}

func TestLayoutFromEnv(t *testing.T) {
	t.Setenv("SSHCA_COMPOSE_RUNTIME_DIR", "/tmp/ca-secrets")
	t.Setenv("SSHCA_COMPOSE_POSTGRES_DIR", "/tmp/pg-secret")
	t.Setenv("SSHCA_COMPOSE_OPENBAO_DIR", "/tmp/openbao-secret")
	t.Setenv("SSHCA_COMPOSE_IDP_DIR", "/tmp/idp-secret")
	layout := layoutFromEnv()
	if layout.caDir != "/tmp/ca-secrets" || layout.postgresDir != "/tmp/pg-secret" ||
		layout.openbaoDir != "/tmp/openbao-secret" || layout.idpDir != "/tmp/idp-secret" {
		t.Fatalf("layoutFromEnv() = %+v", layout)
	}
}
