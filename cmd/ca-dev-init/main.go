// Command ca-dev-init generates the runtime-only credentials and local dev
// certificates for the compose integration stack.
//
// Nothing it generates is committed: files are written into least-privilege
// local Docker volumes (CA secrets/certs in one volume, and one small volume
// per consumer token/password) and are recreated by a clean `down -v` deploy.
// The certs/keys are development material only and must never be used in
// production.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
)

type runtimeLayout struct {
	caDir       string
	postgresDir string
	openbaoDir  string
	idpDir      string
}

func main() {
	layout := layoutFromEnv()
	if err := ensureRuntime(layout); err != nil {
		fmt.Fprintln(os.Stderr, "ca-dev-init:", err)
		os.Exit(1)
	}
}

func layoutFromEnv() runtimeLayout {
	return runtimeLayout{
		caDir:       envOrDefault("SSHCA_COMPOSE_RUNTIME_DIR", "/run/sshca"),
		postgresDir: envOrDefault("SSHCA_COMPOSE_POSTGRES_DIR", "/run/sshca-postgres"),
		openbaoDir:  envOrDefault("SSHCA_COMPOSE_OPENBAO_DIR", "/run/sshca-openbao"),
		idpDir:      envOrDefault("SSHCA_COMPOSE_IDP_DIR", "/run/sshca-idp"),
	}
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func ensureRuntime(layout runtimeLayout) error {
	for _, dir := range []string{layout.caDir, layout.postgresDir, layout.openbaoDir, layout.idpDir} {
		if err := ensureRuntimeDir(dir); err != nil {
			return err
		}
	}
	for _, secret := range []struct {
		path string
		gen  func() (string, error)
	}{
		{path: filepath.Join(layout.postgresDir, "postgres-password"), gen: func() (string, error) { return randomBase64URL(32) }},
		{path: filepath.Join(layout.caDir, "token-hmac-secret"), gen: func() (string, error) { return randomHex(32) }},
		{path: filepath.Join(layout.openbaoDir, "openbao-token"), gen: func() (string, error) { return randomHex(32) }},
		{path: filepath.Join(layout.idpDir, "idp-token"), gen: func() (string, error) { return randomHex(32) }},
	} {
		if err := ensureSecret(secret.path, secret.gen); err != nil {
			return err
		}
	}
	if err := ensureServerTLS(layout.caDir); err != nil {
		return err
	}
	if err := ensureDeviceCA(layout.caDir); err != nil {
		return err
	}
	return nil
}

func ensureRuntimeDir(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create runtime dir %s: %w", dir, err)
		}
	case err != nil:
		return fmt.Errorf("stat runtime dir %s: %w", dir, err)
	case info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("runtime dir %s must not be a symlink", dir)
	case !info.IsDir():
		return fmt.Errorf("runtime path %s must be a directory", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure runtime dir %s: %w", dir, err)
	}
	return nil
}

type runtimeFile struct {
	path string
	mode os.FileMode
}

// validateExistingGroup fails closed on symlinks, non-regular files, empty
// files, wrong permissions or partially populated material. It returns false
// only when none of the files exist yet.
func validateExistingGroup(files []runtimeFile) (bool, error) {
	present := 0
	for _, file := range files {
		info, err := os.Lstat(file.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("stat %s: %w", filepath.Base(file.path), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("%s must be a regular file, not a symlink", filepath.Base(file.path))
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("%s must be a regular file", filepath.Base(file.path))
		}
		if info.Size() == 0 {
			return false, fmt.Errorf("%s is empty; remove the compose volume and retry", filepath.Base(file.path))
		}
		if info.Mode().Perm() != file.mode {
			return false, fmt.Errorf("%s mode is %04o, want %04o", filepath.Base(file.path), info.Mode().Perm(), file.mode)
		}
		present++
	}
	if present == 0 {
		return false, nil
	}
	if present != len(files) {
		return false, fmt.Errorf("partial runtime material in %s; remove the compose volume and retry",
			filepath.Base(filepath.Dir(files[0].path)))
	}
	return true, nil
}

func ensureSecret(path string, gen func() (string, error)) error {
	exists, err := validateExistingGroup([]runtimeFile{{path: path, mode: 0o600}})
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	value, err := gen()
	if err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(value+"\n"), 0o600)
}

func ensureServerTLS(dir string) error {
	caPath := filepath.Join(dir, "server-ca.pem")
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	exists, err := validateExistingGroup([]runtimeFile{
		{path: caPath, mode: 0o644},
		{path: certPath, mode: 0o644},
		{path: keyPath, mode: 0o600},
	})
	if err != nil {
		return err
	}
	if exists {
		return validateServerTLS(caPath, certPath, keyPath)
	}
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate dev TLS CA key: %w", err)
	}
	caSerial, err := randomSerial()
	if err != nil {
		return err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "SSH CA Compose Dev Server CA", Organization: []string{"SSH CA Compose Dev"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create dev TLS CA: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate dev TLS server key: %w", err)
	}
	serverSerial, err := randomSerial()
	if err != nil {
		return err
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: serverSerial,
		Subject:      pkix.Name{CommonName: "ca", Organization: []string{"SSH CA Compose Dev"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"ca", "ca-service", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create dev TLS server cert: %w", err)
	}
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), 0o644); err != nil {
		return err
	}
	return writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER}), 0o600)
}

func validateServerTLS(caPath, certPath, keyPath string) error {
	caCert, err := parseCertificateFile(caPath)
	if err != nil {
		return err
	}
	if !caCert.IsCA {
		return fmt.Errorf("%s is not a CA certificate", filepath.Base(caPath))
	}
	cert, err := parseCertificateFile(certPath)
	if err != nil {
		return err
	}
	if err := cert.CheckSignatureFrom(caCert); err != nil {
		return fmt.Errorf("%s is not signed by %s: %w", filepath.Base(certPath), filepath.Base(caPath), err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", filepath.Base(keyPath), err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "PRIVATE KEY" {
		return fmt.Errorf("%s is not a PKCS#8 private key PEM", filepath.Base(keyPath))
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse %s: %w", filepath.Base(keyPath), err)
	}
	signer, ok := keyAny.(crypto.Signer)
	if !ok {
		return fmt.Errorf("%s does not implement crypto.Signer", filepath.Base(keyPath))
	}
	certPub, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return err
	}
	keyPub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return err
	}
	if !bytes.Equal(certPub, keyPub) {
		return fmt.Errorf("%s does not match %s", filepath.Base(certPath), filepath.Base(keyPath))
	}
	return nil
}

func parseCertificateFile(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", filepath.Base(path))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	return cert, nil
}

func ensureDeviceCA(dir string) error {
	certPath := filepath.Join(dir, "device-ca.crt")
	keyPath := filepath.Join(dir, "device-ca.key")
	exists, err := validateExistingGroup([]runtimeFile{
		{path: certPath, mode: 0o644},
		{path: keyPath, mode: 0o600},
	})
	if err != nil {
		return err
	}
	if exists {
		if _, err := deviceca.Load(certPath, keyPath); err != nil {
			return fmt.Errorf("validate existing device CA material: %w", err)
		}
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate dev device CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SSH CA Compose Dev Device CA", Organization: []string{"SSH CA Compose Dev"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		return fmt.Errorf("create dev device CA: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func randomBase64URL(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate runtime secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func randomHex(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate runtime secret: %w", err)
	}
	return hex.EncodeToString(data), nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	if serial.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return serial, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", filepath.Base(path), err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install %s: %w", filepath.Base(path), err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	return nil
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory for fsync: %w", err)
	}
	defer func() { _ = handle.Close() }()
	if err := handle.Sync(); err != nil {
		return fmt.Errorf("fsync directory: %w", err)
	}
	return nil
}
