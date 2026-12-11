package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	testRequestID = "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123"
	testCAKeyID   = "ca-2026-01"
)

var testNow = time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)

func testAuthority(t *testing.T, key crypto.Signer) (*Issuer, Signer) {
	t.Helper()
	sshKey, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := newSSHSigner(testCAKeyID, sshKey, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewIssuer(ca, IssuerConfig{
		Now:       func() time.Time { return testNow },
		ClockSkew: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return issuer, ca
}

func ed25519Authority(t *testing.T) (*Issuer, Signer) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testAuthority(t, key)
}

func ecdsaAuthority(t *testing.T) (*Issuer, Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testAuthority(t, key)
}

func userPublicKey(t *testing.T, algorithm string) string {
	t.Helper()
	var key crypto.Signer
	switch algorithm {
	case ssh.KeyAlgoED25519:
		_, edKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = edKey
	case ssh.KeyAlgoECDSA256:
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = ecKey
	default:
		t.Fatalf("unsupported test algorithm %q", algorithm)
	}
	sshKey, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshKey.PublicKey())))
}

func baseIssueRequest() IssueRequest {
	return IssueRequest{
		RequestID:  testRequestID,
		Serial:     42,
		PublicKey:  "", // filled by caller
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Purpose:    domain.PurposeStandard,
	}
}

func parseCertificate(t *testing.T, line string) *ssh.Certificate {
	t.Helper()
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("issued certificate has trailing data")
	}
	cert, ok := key.(*ssh.Certificate)
	if !ok {
		t.Fatalf("issued key is %T, want *ssh.Certificate", key)
	}
	return cert
}

func TestIssueEd25519CertificateAssembly(t *testing.T) {
	issuer, ca := ed25519Authority(t)
	req := baseIssueRequest()
	req.PublicKey = userPublicKey(t, ssh.KeyAlgoED25519)

	issued, err := issuer.Issue(context.Background(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if issued.KeyID != "sshca:"+testRequestID {
		t.Fatalf("key_id = %q", issued.KeyID)
	}
	if issued.CAKeyID != testCAKeyID {
		t.Fatalf("ca_key_id = %q", issued.CAKeyID)
	}
	if issued.Serial != "42" {
		t.Fatalf("serial = %q", issued.Serial)
	}
	if issued.TTLSeconds != 300 {
		t.Fatalf("effective ttl = %d", issued.TTLSeconds)
	}
	if !issued.ValidAfter.Equal(testNow.Add(-30 * time.Second)) {
		t.Fatalf("valid_after = %s", issued.ValidAfter)
	}
	if !issued.ValidBefore.Equal(testNow.Add(300 * time.Second)) {
		t.Fatalf("valid_before = %s", issued.ValidBefore)
	}
	if issued.CertificateType != "user" || issued.CertificatePurpose != domain.PurposeStandard {
		t.Fatalf("unexpected type/purpose: %s/%s", issued.CertificateType, issued.CertificatePurpose)
	}
	if !strings.HasPrefix(issued.Certificate, ssh.CertAlgoED25519v01+" ") {
		t.Fatalf("certificate algorithm = %q", issued.Certificate)
	}

	t.Logf("certificate: %s", issued.Certificate)
	cert := parseCertificate(t, issued.Certificate)
	if cert.KeyId != "sshca:"+testRequestID {
		t.Fatalf("cert key id = %q", cert.KeyId)
	}
	if cert.Serial != 42 || cert.CertType != ssh.UserCert {
		t.Fatalf("cert serial/type = %d/%d", cert.Serial, cert.CertType)
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "alice" {
		t.Fatalf("principals = %v", cert.ValidPrincipals)
	}
	if cert.Extensions["permit-pty"] != "" {
		t.Fatalf("permit-pty extension missing: %v", cert.Extensions)
	}
	if _, ok := cert.Extensions["permit-port-forwarding"]; ok {
		t.Fatalf("port forwarding unexpectedly enabled: %v", cert.Extensions)
	}
	caPub, err := ca.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	caSSH, err := toSSHPublicKey(caPub)
	if err != nil {
		t.Fatal(err)
	}
	if string(cert.SignatureKey.Marshal()) != string(caSSH.Marshal()) {
		t.Fatalf("certificate signature key does not match CA public key")
	}
	if issued.FingerprintSHA256 != ssh.FingerprintSHA256(cert) {
		t.Fatalf("fingerprint = %q", issued.FingerprintSHA256)
	}
	assertSSHKeygenParses(t, issued)
}

func TestIssueECDSAP256CertificateAssembly(t *testing.T) {
	issuer, _ := ecdsaAuthority(t)
	req := baseIssueRequest()
	req.PublicKey = userPublicKey(t, ssh.KeyAlgoECDSA256)

	issued, err := issuer.Issue(context.Background(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if !strings.HasPrefix(issued.Certificate, ssh.CertAlgoECDSA256v01+" ") {
		t.Fatalf("certificate algorithm = %q", issued.Certificate)
	}
	cert := parseCertificate(t, issued.Certificate)
	if cert.Key.Type() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("user key algorithm = %q", cert.Key.Type())
	}
	if cert.SignatureKey.Type() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("CA key algorithm = %q", cert.SignatureKey.Type())
	}
	assertSSHKeygenParses(t, issued)
}

func TestTTLClampingAndMinimums(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	userKey := userPublicKey(t, ssh.KeyAlgoED25519)

	cases := []struct {
		name     string
		purpose  domain.CertificatePurpose
		ttl      int
		wantTTL  int
		wantCode ErrorCode
	}{
		{name: "standard at one hour maximum", purpose: domain.PurposeStandard, ttl: 3600, wantTTL: 3600},
		{name: "standard below minimum", purpose: domain.PurposeStandard, ttl: 30, wantCode: CodeTTLOutOfPolicy},
		{name: "breakglass clamped to 7d", purpose: domain.PurposeBreakGlassCache, ttl: 30 * 24 * 3600, wantTTL: 604800},
		{name: "breakglass below minimum", purpose: domain.PurposeBreakGlassCache, ttl: 60, wantCode: CodeTTLOutOfPolicy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := baseIssueRequest()
			req.PublicKey = userKey
			req.Purpose = tc.purpose
			req.TTLSeconds = tc.ttl
			issued, err := issuer.Issue(context.Background(), req)
			if tc.wantCode != "" {
				if CodeOf(err) != tc.wantCode {
					t.Fatalf("code = %s (err %v), want %s", CodeOf(err), err, tc.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if issued.TTLSeconds != tc.wantTTL {
				t.Fatalf("ttl = %d, want %d", issued.TTLSeconds, tc.wantTTL)
			}
		})
	}

	// A configured policy cap below the hard maximum wins.
	sshKey, _ := ssh.NewSignerFromKey(mustEd25519(t))
	ca, _ := newSSHSigner(testCAKeyID, sshKey, false, nil)
	narrow, err := NewIssuer(ca, IssuerConfig{
		MaxStandardTTL: 10 * time.Minute,
		Now:            func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	req := baseIssueRequest()
	req.PublicKey = userKey
	req.TTLSeconds = 3600
	issued, err := narrow.Issue(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if issued.TTLSeconds != 600 {
		t.Fatalf("ttl = %d, want 600", issued.TTLSeconds)
	}
}

func mustEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestBreakGlassForbidsForwardingAndExtraPrincipals(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	req := baseIssueRequest()
	req.PublicKey = userPublicKey(t, ssh.KeyAlgoED25519)
	req.Purpose = domain.PurposeBreakGlassCache
	req.TTLSeconds = 24 * 3600

	// Defaults must never enable forwarding for a cache certificate.
	issued, err := issuer.Issue(context.Background(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if issued.Extensions.PermitPortForwarding || issued.Extensions.PermitAgentForwarding || issued.Extensions.PermitX11Forwarding {
		t.Fatalf("break-glass forwarding flags are enabled: %+v", issued.Extensions)
	}
	cert := parseCertificate(t, issued.Certificate)
	if _, ok := cert.Extensions["permit-port-forwarding"]; ok {
		t.Fatalf("break-glass cert contains permit-port-forwarding")
	}

	// Explicitly requesting forwarding is a validation error, not a silent
	// downgrade; S5 rejects the same request through the same function.
	yes := true
	req.Options.PermitPortForwarding = &yes
	if _, err := issuer.Issue(context.Background(), req); CodeOf(err) != CodeValidationFailed {
		t.Fatalf("code = %s (err %v), want VALIDATION_FAILED", CodeOf(err), err)
	}

	req.Options = domain.CertificateOptions{}
	req.Principals = []string{"alice", "deploy"}
	if _, err := issuer.Issue(context.Background(), req); CodeOf(err) != CodePrincipalInvalid {
		t.Fatalf("code = %s (err %v), want PRINCIPAL_INVALID", CodeOf(err), err)
	}
}

func TestCriticalOptionsAndPrincipalValidation(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	req := baseIssueRequest()
	req.PublicKey = userPublicKey(t, ssh.KeyAlgoED25519)
	req.Options.ForceCommand = "/usr/bin/true"
	req.Options.SourceAddress = []string{"10.0.0.0/8", "2001:db8::/32"}

	issued, err := issuer.Issue(context.Background(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	cert := parseCertificate(t, issued.Certificate)
	if cert.CriticalOptions["force-command"] != "/usr/bin/true" {
		t.Fatalf("force-command = %q", cert.CriticalOptions["force-command"])
	}
	if cert.CriticalOptions["source-address"] != "10.0.0.0/8,2001:db8::/32" {
		t.Fatalf("source-address = %q", cert.CriticalOptions["source-address"])
	}

	req.Principals = []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}
	if _, err := issuer.Issue(context.Background(), req); CodeOf(err) != CodePrincipalInvalid {
		t.Fatalf("device UUID principal was not rejected: %v", err)
	}

	req.Principals = []string{"alice"}
	req.PublicKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
	if _, err := issuer.Issue(context.Background(), req); CodeOf(err) != CodePublicKeyInvalid {
		t.Fatalf("private key was not rejected: %v", err)
	}
}

func TestIssueRejectsInvalidRequestIDAndBadOptions(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	req := baseIssueRequest()
	req.PublicKey = userPublicKey(t, ssh.KeyAlgoED25519)
	req.RequestID = "not-a-uuid"
	if _, err := issuer.Issue(context.Background(), req); CodeOf(err) != CodeValidationFailed {
		t.Fatalf("invalid request id code = %s", CodeOf(err))
	}

	req.RequestID = testRequestID
	req.Options.SourceAddress = []string{"not-a-cidr"}
	if _, err := issuer.Issue(context.Background(), req); CodeOf(err) != CodeValidationFailed {
		t.Fatalf("invalid CIDR code = %s", CodeOf(err))
	}
}

func TestSignerFailureIsPropagatedWithStableCode(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	sshKey, _ := ssh.NewSignerFromKey(key)
	failing := &failingSigner{
		algorithm: ssh.KeyAlgoED25519,
		publicKey: sshKey.PublicKey(),
	}
	issuer, err := NewIssuer(failing, IssuerConfig{Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	req := baseIssueRequest()
	req.PublicKey = userPublicKey(t, ssh.KeyAlgoED25519)
	_, issueErr := issuer.Issue(context.Background(), req)
	if CodeOf(issueErr) != CodeSigningTimeout {
		t.Fatalf("code = %s (err %v), want SIGNING_TIMEOUT", CodeOf(issueErr), issueErr)
	}
	var coded *Error
	if !errors.As(issueErr, &coded) || !coded.Retryable {
		t.Fatalf("expected retryable signer error, got %v", issueErr)
	}
}

type failingSigner struct {
	algorithm string
	publicKey ssh.PublicKey
}

func (f *failingSigner) KeyID() string                                       { return testCAKeyID }
func (f *failingSigner) Algorithm() string                                   { return f.algorithm }
func (f *failingSigner) PublicKey(context.Context) (crypto.PublicKey, error) { return f.publicKey, nil }
func (f *failingSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, &Error{Code: CodeSigningTimeout, Retryable: true, Err: context.DeadlineExceeded}
}

func TestCertificateInvariants(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	userKey := userPublicKey(t, ssh.KeyAlgoED25519)

	cases := []struct {
		name    string
		purpose domain.CertificatePurpose
		ttl     int
		maxTTL  time.Duration
		wantTTL int
	}{
		{name: "standard", purpose: domain.PurposeStandard, ttl: 3600, maxTTL: 60 * time.Minute, wantTTL: 3600},
		{name: "break-glass", purpose: domain.PurposeBreakGlassCache, ttl: 30 * 24 * 3600, maxTTL: 7 * 24 * time.Hour, wantTTL: 604800},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := baseIssueRequest()
			req.PublicKey = userKey
			req.Purpose = tc.purpose
			req.TTLSeconds = tc.ttl
			issued, err := issuer.Issue(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if issued.KeyID != "sshca:"+testRequestID {
				t.Fatalf("key id = %q", issued.KeyID)
			}
			for _, principal := range issued.Principals {
				if domain.IsUUID(principal) {
					t.Fatalf("principal %q is a device UUID", principal)
				}
			}
			if issued.TTLSeconds != tc.wantTTL {
				t.Fatalf("ttl = %d, want %d", issued.TTLSeconds, tc.wantTTL)
			}
			if issued.TTLSeconds > int(tc.maxTTL/time.Second) {
				t.Fatalf("ttl %d exceeds hard maximum %s", issued.TTLSeconds, tc.maxTTL)
			}
			if !issued.ValidAfter.Equal(testNow.Add(-30 * time.Second)) {
				t.Fatalf("valid_after = %s, want %s", issued.ValidAfter, testNow.Add(-30*time.Second))
			}
			cert := parseCertificate(t, issued.Certificate)
			if cert.KeyId != "sshca:"+testRequestID {
				t.Fatalf("parsed key id = %q", cert.KeyId)
			}
		})
	}
}

func TestValidateCertificateOptionsSingleSource(t *testing.T) {
	yes := true
	cases := []struct {
		name       string
		purpose    domain.CertificatePurpose
		principals []string
		options    domain.CertificateOptions
		wantCode   ErrorCode
	}{
		{
			name: "force command newline", purpose: domain.PurposeStandard, principals: []string{"alice"},
			options: domain.CertificateOptions{ForceCommand: "a\nb"}, wantCode: CodeValidationFailed,
		},
		{
			name: "invalid cidr", purpose: domain.PurposeStandard, principals: []string{"alice"},
			options: domain.CertificateOptions{SourceAddress: []string{"not-a-cidr"}}, wantCode: CodeValidationFailed,
		},
		{
			name: "break-glass forwarding", purpose: domain.PurposeBreakGlassCache, principals: []string{"alice"},
			options: domain.CertificateOptions{PermitPortForwarding: &yes}, wantCode: CodeValidationFailed,
		},
		{
			name: "break-glass two principals", purpose: domain.PurposeBreakGlassCache, principals: []string{"alice", "deploy"},
			wantCode: CodePrincipalInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCertificateOptions(tc.purpose, tc.principals, tc.options)
			if CodeOf(err) != tc.wantCode {
				t.Fatalf("code = %s (err %v), want %s", CodeOf(err), err, tc.wantCode)
			}
		})
	}
}

func TestSerialIsAllocatedByCAWhenOmitted(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	userKey := userPublicKey(t, ssh.KeyAlgoED25519)

	issue := func() *IssuedCertificate {
		req := baseIssueRequest()
		req.PublicKey = userKey
		req.Serial = 0
		issued, err := issuer.Issue(context.Background(), req)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		return issued
	}

	first := issue()
	second := issue()
	if first.Serial == "0" || second.Serial == "0" {
		t.Fatalf("serial was not allocated: %q / %q", first.Serial, second.Serial)
	}
	if first.Serial == second.Serial {
		t.Fatalf("two certificates share serial %q", first.Serial)
	}
	cert := parseCertificate(t, first.Certificate)
	if strconv.FormatUint(cert.Serial, 10) != first.Serial {
		t.Fatalf("certificate serial %d does not match metadata %q", cert.Serial, first.Serial)
	}
}

func assertSSHKeygenParses(t *testing.T, issued *IssuedCertificate) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	path := filepath.Join(t.TempDir(), "id-cert.pub")
	if err := os.WriteFile(path, []byte(issued.Certificate+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("ssh-keygen", "-L", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -L: %v\n%s", err, out)
	}
	text := string(out)
	t.Logf("ssh-keygen -L:\n%s", text)
	if !strings.Contains(text, issued.KeyID) {
		t.Fatalf("ssh-keygen output missing key id %q:\n%s", issued.KeyID, text)
	}
	if !strings.Contains(text, "Serial: "+issued.Serial) {
		t.Fatalf("ssh-keygen output missing serial %q:\n%s", issued.Serial, text)
	}
	for _, principal := range issued.Principals {
		if !strings.Contains(text, principal) {
			t.Fatalf("ssh-keygen output missing principal %q:\n%s", principal, text)
		}
	}
	if !strings.Contains(text, "Valid: from") {
		t.Fatalf("ssh-keygen output missing validity:\n%s", text)
	}
	if !strings.Contains(text, "user certificate") {
		t.Fatalf("ssh-keygen output missing user certificate type:\n%s", text)
	}
}
