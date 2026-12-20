package loadtest

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
)

// Deterministic validity window for generated device mTLS certificates so
// identities are reproducible across seed and load processes.
var (
	deviceCertNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	deviceCertNotAfter  = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	caCertNotBefore     = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	caCertNotAfter      = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
)

// DeviceDescriptor is the cheap (no key/cert material) view of one dataset
// device used for SQL seeding and request construction.
type DeviceDescriptor struct {
	Index           int
	UUID            string
	Hostname        string
	SubjectUUID     string
	SubjectAccount  string
	Platform        string
	ClientType      string
	ApprovalCapable bool
	IsTarget        bool
	IsApprover      bool
}

// DeviceIdentity is one runtime identity with its deterministic Ed25519 key,
// mTLS certificate and registered signing public key.
type DeviceIdentity struct {
	DeviceDescriptor
	PrivateKey          ed25519.PrivateKey
	CertPEM             []byte
	Fingerprint         string
	SigningPublicKeyPEM string
}

// Dataset deterministically maps indices to Subjects/Targets/devices for a
// benchmark profile. It owns the parsed device CA used to derive mTLS
// certificates and fingerprints.
type Dataset struct {
	Profile  BenchmarkProfile
	caCert   *x509.Certificate
	caKey    crypto.Signer
	certPool *x509.CertPool
}

// NewDataset parses the device CA PEM material for profile.
func NewDataset(profile BenchmarkProfile, caCertPEM, caKeyPEM []byte) (*Dataset, error) {
	if profile.Devices <= 0 || profile.Subjects <= 0 || profile.Targets <= 0 {
		return nil, errors.New("dataset profile has non-positive counts")
	}
	if profile.Subjects > profile.Devices-profile.Targets {
		return nil, fmt.Errorf("dataset requires at least %d headless devices besides %d approvers (have %d devices, %d targets)",
			profile.Targets, profile.Subjects, profile.Devices, profile.Targets)
	}
	cert, err := parseCertPEM(caCertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse device CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("device CA certificate is not a CA")
	}
	key, err := parsePrivateKeyPEM(caKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse device CA key: %w", err)
	}
	type equaler interface{ Equal(crypto.PublicKey) bool }
	pubEqual, ok := cert.PublicKey.(equaler)
	if !ok || !pubEqual.Equal(key.Public()) {
		return nil, errors.New("device CA certificate does not match private key")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &Dataset{Profile: profile, caCert: cert, caKey: key, certPool: pool}, nil
}

func (d *Dataset) caPool() *x509.CertPool { return d.certPool }

// DeviceCount returns the total registered device count.
func (d *Dataset) DeviceCount() int { return d.Profile.Devices }

// SubjectCount returns the registered Subject count.
func (d *Dataset) SubjectCount() int { return d.Profile.Subjects }

// TargetCount returns the target-device count (a subset of the devices).
func (d *Dataset) TargetCount() int { return d.Profile.Targets }

// ApproverWorkers returns the bounded number of GUI approver identities used
// by the active workload.
func (d *Dataset) ApproverWorkers() int {
	n := d.Profile.Subjects / 2
	if n < 1 {
		n = 1
	}
	if n > 64 {
		n = 64
	}
	return n
}

// SubjectUUID returns the deterministic Subject UUID for index.
func (d *Dataset) SubjectUUID(index int) string {
	return deterministicUUID("subject", uint64(index))
}

// SubjectAccount returns the Subject account for index.
func (d *Dataset) SubjectAccount(index int) string {
	return fmt.Sprintf("load-user-%05d@load.example.com", index)
}

// DeviceUUID returns the deterministic device UUID for index.
func (d *Dataset) DeviceUUID(index int) string {
	return deterministicUUID("device", uint64(index))
}

// HeadlessDeviceIndex maps (subject, slot) to a headless device index.
func (d *Dataset) HeadlessDeviceIndex(subject, slot int) int {
	headlessPerSubject := (d.Profile.Devices - d.Profile.Subjects) / d.Profile.Subjects
	if headlessPerSubject < 1 {
		headlessPerSubject = 1
	}
	if slot < 0 || slot >= headlessPerSubject {
		slot = ((slot % headlessPerSubject) + headlessPerSubject) % headlessPerSubject
	}
	if subject < 0 || subject >= d.Profile.Subjects {
		subject = ((subject % d.Profile.Subjects) + d.Profile.Subjects) % d.Profile.Subjects
	}
	return d.Profile.Subjects + subject + slot*d.Profile.Subjects
}

// TargetDeviceIndex returns a target device index for seq.
func (d *Dataset) TargetDeviceIndex(seq uint64) int {
	start := d.Profile.Devices - d.Profile.Targets
	return start + int(seq%uint64(d.Profile.Targets))
}

// Device returns the descriptor for device index.
func (d *Dataset) Device(index int) DeviceDescriptor {
	subjects := d.Profile.Subjects
	if index < 0 || index >= d.Profile.Devices {
		return DeviceDescriptor{}
	}
	if index < subjects {
		subject := index
		return DeviceDescriptor{
			Index:           index,
			UUID:            d.DeviceUUID(index),
			Hostname:        fmt.Sprintf("load-appr-%06d", index),
			SubjectUUID:     d.SubjectUUID(subject),
			SubjectAccount:  d.SubjectAccount(subject),
			Platform:        "LINUX",
			ClientType:      "LINUX_GUI",
			ApprovalCapable: true,
			IsTarget:        false,
			IsApprover:      true,
		}
	}
	headless := index - subjects
	subject := headless % subjects
	return DeviceDescriptor{
		Index:           index,
		UUID:            d.DeviceUUID(index),
		Hostname:        fmt.Sprintf("load-node-%06d", index),
		SubjectUUID:     d.SubjectUUID(subject),
		SubjectAccount:  d.SubjectAccount(subject),
		Platform:        "LINUX",
		ClientType:      "LINUX_HEADLESS",
		ApprovalCapable: false,
		IsTarget:        index >= d.Profile.Devices-d.Profile.Targets,
		IsApprover:      false,
	}
}

// DeviceIdentity derives the deterministic key, mTLS cert and signing public
// key for device index.
func (d *Dataset) DeviceIdentity(index int) (*DeviceIdentity, error) {
	desc := d.Device(index)
	if desc.UUID == "" && index < 0 || index >= d.Profile.Devices {
		return nil, fmt.Errorf("device index %d out of range", index)
	}
	seed := sha256.Sum256([]byte(fmt.Sprintf("sshca-loadtest-device-key-v1:%s", desc.UUID)))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	serial := big.NewInt(int64(index) + 1)
	subjectKeyID := sha1.Sum(mustMarshalPKIX(pub))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: desc.UUID, Organization: []string{"SSH CA Loadtest Device"}},
		NotBefore:             deviceCertNotBefore,
		NotAfter:              deviceCertNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        d.caCert.SubjectKeyId,
		SubjectKeyId:          subjectKeyID[:],
		DNSNames:              []string{desc.Hostname},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, d.caCert, pub, d.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign device certificate %d: %w", index, err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	digest := sha256.Sum256(der)
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &DeviceIdentity{
		DeviceDescriptor:    desc,
		PrivateKey:          priv,
		CertPEM:             certPEM,
		Fingerprint:         hex.EncodeToString(digest[:]),
		SigningPublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}, nil
}

func mustMarshalPKIX(pub any) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return der
}

// DeviceToken issues a device bearer token bound to this identity's mTLS
// certificate fingerprint.
func (id *DeviceIdentity) DeviceToken(manager *devicetoken.Manager) (string, time.Time, error) {
	return manager.IssueDeviceToken(id.UUID, id.Fingerprint)
}

// ApproverToken issues an approver bearer token bound to this GUI identity's
// mTLS certificate fingerprint.
func (id *DeviceIdentity) ApproverToken(manager *devicetoken.Manager) (string, time.Time, error) {
	return manager.IssueApproverToken(id.SubjectAccount, id.UUID, "FIDO2", id.Fingerprint)
}

func deterministicUUID(namespace string, n uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], n)
	sum := sha256.Sum256(append([]byte(namespace+"\x00"), buf[:]...))
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return formatUUID(u)
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("unsupported PKCS#8 key type")
		}
		return signer, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key format")
}

// GenerateDeviceCA creates a development Ed25519 device CA at certPath/keyPath
// if neither exists. Existing complete material is verified and left untouched.
func GenerateDeviceCA(certPath, keyPath string) error {
	certInfo, certErr := os.Stat(certPath)
	keyInfo, keyErr := os.Stat(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		if certInfo.IsDir() || keyInfo.IsDir() {
			return errors.New("device CA paths must be regular files")
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return err
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return err
		}
		if _, err := NewDataset(BenchmarkProfile{Devices: 3, Subjects: 1, Targets: 1}, certPEM, keyPEM); err != nil {
			return fmt.Errorf("validate existing device CA: %w", err)
		}
		return nil
	case certErr != nil && !errors.Is(certErr, os.ErrNotExist), keyErr != nil && !errors.Is(keyErr, os.ErrNotExist):
		return errors.New("stat device CA files")
	case certErr == nil || keyErr == nil:
		return errors.New("partial device CA material exists; remove both files and retry")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	subjectKeyID := sha1.Sum(mustMarshalPKIX(pub))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SSH CA Loadtest Device CA", Organization: []string{"SSH CA Loadtest"}},
		NotBefore:             caCertNotBefore,
		NotAfter:              caCertNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          subjectKeyID[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	if err := atomicWrite(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return atomicWrite(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return serial, nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return nil
}
