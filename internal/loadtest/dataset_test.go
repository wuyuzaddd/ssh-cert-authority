package loadtest

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
)

func newTestDataset(t *testing.T, profileName string) *Dataset {
	t.Helper()
	profile, err := ProfileSpec(profileName)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "device-ca.crt")
	keyPath := filepath.Join(dir, "device-ca.key")
	if err := GenerateDeviceCA(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := NewDataset(profile, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

func TestDatasetLayoutSmokeAndFull(t *testing.T) {
	for _, name := range []string{"smoke", "ci", "full"} {
		t.Run(name, func(t *testing.T) {
			ds := newTestDataset(t, name)
			p := ds.Profile
			if ds.DeviceCount() != p.Devices || ds.SubjectCount() != p.Subjects || ds.TargetCount() != p.Targets {
				t.Fatalf("counts = %d/%d/%d, want %d/%d/%d", ds.DeviceCount(), ds.SubjectCount(), ds.TargetCount(), p.Devices, p.Subjects, p.Targets)
			}
			approver := ds.Device(0)
			if !approver.IsApprover || !approver.ApprovalCapable || approver.ClientType != "LINUX_GUI" || approver.SubjectUUID != ds.SubjectUUID(0) {
				t.Fatalf("approver descriptor = %+v", approver)
			}
			headless := ds.Device(p.Subjects)
			if headless.IsApprover || headless.ClientType != "LINUX_HEADLESS" || headless.SubjectUUID != ds.SubjectUUID(0) {
				t.Fatalf("headless descriptor = %+v", headless)
			}
			target := ds.Device(p.Devices - p.Targets)
			if !target.IsTarget || target.IsApprover {
				t.Fatalf("target descriptor = %+v", target)
			}
			if ds.Device(p.Devices - p.Targets - 1).IsTarget {
				t.Fatal("device before target range marked target")
			}
			targets := 0
			approvers := 0
			for i := 0; i < ds.DeviceCount(); i++ {
				d := ds.Device(i)
				if d.IsTarget {
					targets++
				}
				if d.IsApprover {
					approvers++
				}
				if d.IsApprover && !d.ApprovalCapable {
					t.Fatalf("approver %d not approval capable", i)
				}
				if !d.IsApprover && d.ApprovalCapable {
					t.Fatalf("headless %d approval capable", i)
				}
			}
			if targets != p.Targets || approvers != p.Subjects {
				t.Fatalf("targets/approvers = %d/%d, want %d/%d", targets, approvers, p.Targets, p.Subjects)
			}
			// Headless helper for a subject must be a headless non-approver in that subject.
			h := ds.Device(ds.HeadlessDeviceIndex(7, 1))
			if h.IsApprover || h.SubjectUUID != ds.SubjectUUID(7) {
				t.Fatalf("headless helper = %+v", h)
			}
		})
	}
}

func TestDatasetUUIDsAreValidUniqueAndDeterministic(t *testing.T) {
	ds := newTestDataset(t, "smoke")
	seen := make(map[string]struct{}, ds.DeviceCount()+ds.SubjectCount())
	uuidRE := func(s string) bool {
		if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return false
		}
		if s[14] != '4' || (s[19] != '8' && s[19] != '9' && s[19] != 'a' && s[19] != 'b') {
			return false
		}
		for i, c := range s {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		return true
	}
	for i := 0; i < ds.SubjectCount(); i++ {
		u := ds.SubjectUUID(i)
		if !uuidRE(u) {
			t.Fatalf("invalid subject uuid %q", u)
		}
		if _, dup := seen[u]; dup {
			t.Fatalf("duplicate subject uuid %q", u)
		}
		seen[u] = struct{}{}
	}
	for i := 0; i < ds.DeviceCount(); i++ {
		d := ds.Device(i)
		if !uuidRE(d.UUID) || !uuidRE(d.SubjectUUID) {
			t.Fatalf("invalid device/subject uuid %+v", d)
		}
		if _, dup := seen[d.UUID]; dup {
			t.Fatalf("duplicate device uuid %q", d.UUID)
		}
		seen[d.UUID] = struct{}{}
	}
	other := newTestDataset(t, "smoke")
	if ds.Device(42) != other.Device(42) || ds.SubjectUUID(7) != other.SubjectUUID(7) {
		t.Fatal("dataset descriptors not deterministic")
	}
}

func TestDeviceIdentityCertificateIsDeterministicAndValid(t *testing.T) {
	ds := newTestDataset(t, "smoke")
	for _, idx := range []int{0, ds.Profile.Subjects, ds.DeviceCount() - 1} {
		id1, err := ds.DeviceIdentity(idx)
		if err != nil {
			t.Fatal(err)
		}
		id2, err := ds.DeviceIdentity(idx)
		if err != nil {
			t.Fatal(err)
		}
		if id1.Fingerprint != id2.Fingerprint || string(id1.CertPEM) != string(id2.CertPEM) || id1.SigningPublicKeyPEM != id2.SigningPublicKeyPEM {
			t.Fatalf("device %d identity not deterministic", idx)
		}
		block, _ := pem.Decode(id1.CertPEM)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("device %d cert PEM invalid", idx)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if cert.Subject.CommonName != id1.UUID {
			t.Fatalf("CN = %q, want %q", cert.Subject.CommonName, id1.UUID)
		}
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:     ds.caPool(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Fatalf("device cert does not verify against CA: %v", err)
		}
		sum := sha256.Sum256(cert.Raw)
		if got := hex.EncodeToString(sum[:]); got != id1.Fingerprint {
			t.Fatalf("fingerprint = %s, want %s", id1.Fingerprint, got)
		}
		if id1.SigningPublicKeyPEM == "" {
			t.Fatal("missing signing public key PEM")
		}

		manager, err := devicetoken.NewManager([]byte("0123456789abcdef0123456789abcdef"), devicetoken.TTLs{Device: time.Hour, Approver: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := id1.DeviceToken(manager)
		if err != nil {
			t.Fatal(err)
		}
		gotUUID, err := manager.VerifyDeviceToken(token, id1.Fingerprint)
		if err != nil || gotUUID != id1.UUID {
			t.Fatalf("token verify = %q, %v", gotUUID, err)
		}
		if _, err := manager.VerifyDeviceToken(token, "deadbeef"); err == nil {
			t.Fatal("token verified with wrong mTLS fingerprint")
		}
	}
}

func TestGenerateDeviceCAIsIdempotentAndValid(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := GenerateDeviceCA(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	cert1, _ := os.ReadFile(certPath)
	key1, _ := os.ReadFile(keyPath)
	if err := GenerateDeviceCA(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	cert2, _ := os.ReadFile(certPath)
	key2, _ := os.ReadFile(keyPath)
	if string(cert1) != string(cert2) || string(key1) != string(key2) {
		t.Fatal("GenerateDeviceCA overwrote existing material")
	}
	block, _ := pem.Decode(cert1)
	if block == nil {
		t.Fatal("no cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		t.Fatalf("generated cert not a CA: %v", err)
	}
}
