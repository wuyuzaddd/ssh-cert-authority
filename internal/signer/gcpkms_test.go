package signer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/crypto/ssh"
	kmspb "google.golang.org/genproto/googleapis/cloud/kms/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const testGCPKeyName = "projects/p/locations/global/keyRings/r/cryptoKeys/c/cryptoKeyVersions/1"

// fakeGCPKMSClient is the test seam for Cloud KMS. It returns synthetic gRPC
// status errors, so error classification is exercised without live credentials
// or network access.
type fakeGCPKMSClient struct {
	publicKeyResp *kmspb.PublicKey
	getErr        error

	signResp  *kmspb.AsymmetricSignResponse
	signErr   error
	gotDigest []byte
	signCalls int
}

func (f *fakeGCPKMSClient) GetPublicKey(context.Context, *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
	return f.publicKeyResp, f.getErr
}

func (f *fakeGCPKMSClient) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	f.signCalls++
	if d, ok := req.Digest.GetDigest().(*kmspb.Digest_Sha256); ok {
		f.gotDigest = append([]byte(nil), d.Sha256...)
	}
	return f.signResp, f.signErr
}

func fakeGCPAuthority(t *testing.T) (*fakeGCPKMSClient, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return &fakeGCPKMSClient{
		publicKeyResp: &kmspb.PublicKey{
			Pem:       string(pemBytes),
			Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
		},
	}, key
}

func newFakeGCPKMS(t *testing.T, client *fakeGCPKMSClient) Signer {
	t.Helper()
	s, err := newGCPKMSSignerWithClient(context.Background(), Config{
		Backend:    BackendGCPKMS,
		KeyID:      testCAKeyID,
		GCPKeyName: testGCPKeyName,
	}, client)
	if err != nil {
		t.Fatalf("construct gcp kms signer: %v", err)
	}
	return s
}

func TestGCPKMSSignerSignsECDSA(t *testing.T) {
	client, key := fakeGCPAuthority(t)
	data := []byte("certificate to be signed by kms")
	digest := sha256.Sum256(data)
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	client.signResp = &kmspb.AsymmetricSignResponse{Signature: der}

	s := newFakeGCPKMS(t, client)
	if s.Algorithm() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("algorithm = %q", s.Algorithm())
	}
	blob, err := s.Sign(context.Background(), data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if string(client.gotDigest) != string(digest[:]) {
		t.Fatalf("kms received digest %x, want sha256(data) %x", client.gotDigest, digest)
	}
	sshPub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshPub.Verify(data, &ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: blob}); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestGCPKMSErrorClassification(t *testing.T) {
	cases := []struct {
		name          string
		signErr       error
		signResp      *kmspb.AsymmetricSignResponse
		wantCode      ErrorCode
		wantRetryable bool
	}{
		{
			name:          "policy denied",
			signErr:       status.Error(codes.PermissionDenied, "caller lacks permission"),
			wantCode:      CodeKMSPolicyDenied,
			wantRetryable: false,
		},
		{
			name:          "unauthenticated",
			signErr:       status.Error(codes.Unauthenticated, "credentials expired"),
			wantCode:      CodeKMSPolicyDenied,
			wantRetryable: false,
		},
		{
			name:          "deadline exceeded",
			signErr:       status.Error(codes.DeadlineExceeded, "kms timed out"),
			wantCode:      CodeSigningTimeout,
			wantRetryable: true,
		},
		{
			name:          "context deadline",
			signErr:       context.DeadlineExceeded,
			wantCode:      CodeSigningTimeout,
			wantRetryable: true,
		},
		{
			name:          "service unavailable",
			signErr:       status.Error(codes.Unavailable, "kms down"),
			wantCode:      CodeKMSUnavailable,
			wantRetryable: true,
		},
		{
			name:          "resource exhausted",
			signErr:       status.Error(codes.ResourceExhausted, "quota"),
			wantCode:      CodeKMSUnavailable,
			wantRetryable: true,
		},
		{
			name:          "invalid argument",
			signErr:       status.Error(codes.InvalidArgument, "wrong digest"),
			wantCode:      CodeInternal,
			wantRetryable: false,
		},
		{
			name:          "empty signature",
			signResp:      &kmspb.AsymmetricSignResponse{},
			wantCode:      CodeInternal,
			wantRetryable: false,
		},
		{
			name:          "malformed signature",
			signResp:      &kmspb.AsymmetricSignResponse{Signature: []byte("not-a-der-signature")},
			wantCode:      CodeInternal,
			wantRetryable: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := fakeGCPAuthority(t)
			client.signErr = tc.signErr
			client.signResp = tc.signResp
			s := newFakeGCPKMS(t, client)

			_, err := s.Sign(context.Background(), []byte("data"))
			if CodeOf(err) != tc.wantCode {
				t.Fatalf("code = %s (err %v), want %s", CodeOf(err), err, tc.wantCode)
			}
			if IsRetryable(err) != tc.wantRetryable {
				t.Fatalf("retryable = %v, want %v (err %v)", IsRetryable(err), tc.wantRetryable, err)
			}
		})
	}
}

func TestGCPKMSErrorPreservesCauseChain(t *testing.T) {
	client, _ := fakeGCPAuthority(t)
	sentinel := errors.New("rpc transport failed")
	client.signErr = fmt.Errorf("kms sign call: %w", sentinel)
	s := newFakeGCPKMS(t, client)

	_, err := s.Sign(context.Background(), []byte("data"))
	if !errors.Is(err, sentinel) {
		t.Fatalf("error chain lost the cause: %v", err)
	}
	if CodeOf(err) != CodeInternal {
		t.Fatalf("unknown transport error code = %s, want INTERNAL_ERROR", CodeOf(err))
	}

	// A gRPC status wrapped one level deeper must still classify as policy
	// denial rather than collapsing into INTERNAL_ERROR.
	client.signErr = fmt.Errorf("signing request: %w", status.Error(codes.PermissionDenied, "denied"))
	_, err = s.Sign(context.Background(), []byte("data"))
	if CodeOf(err) != CodeKMSPolicyDenied {
		t.Fatalf("wrapped policy denial code = %s, want KMS_POLICY_DENIED", CodeOf(err))
	}
}

func TestGCPKMSConstructorErrors(t *testing.T) {
	t.Run("permission denied", func(t *testing.T) {
		client, _ := fakeGCPAuthority(t)
		client.getErr = status.Error(codes.PermissionDenied, "denied")
		_, err := newGCPKMSSignerWithClient(context.Background(), Config{KeyID: testCAKeyID, GCPKeyName: testGCPKeyName}, client)
		if CodeOf(err) != CodeKMSPolicyDenied {
			t.Fatalf("code = %s (err %v), want KMS_POLICY_DENIED", CodeOf(err), err)
		}
	})

	t.Run("unsupported algorithm", func(t *testing.T) {
		client, _ := fakeGCPAuthority(t)
		client.publicKeyResp.Algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256
		_, err := newGCPKMSSignerWithClient(context.Background(), Config{KeyID: testCAKeyID, GCPKeyName: testGCPKeyName}, client)
		if CodeOf(err) != CodeInternal {
			t.Fatalf("code = %s (err %v), want INTERNAL_ERROR", CodeOf(err), err)
		}
	})

	t.Run("missing public key", func(t *testing.T) {
		client, _ := fakeGCPAuthority(t)
		client.publicKeyResp.Pem = ""
		_, err := newGCPKMSSignerWithClient(context.Background(), Config{KeyID: testCAKeyID, GCPKeyName: testGCPKeyName}, client)
		if CodeOf(err) != CodeInternal {
			t.Fatalf("code = %s (err %v), want INTERNAL_ERROR", CodeOf(err), err)
		}
	})
}

// Opt-in integration test. It needs a real Cloud KMS EC_SIGN_P256_SHA256 key and
// Application Default Credentials; CI never sets this variable.
func TestGCPKMSIntegration(t *testing.T) {
	keyName := os.Getenv("SSHCA_TEST_GCP_KMS_KEY_NAME")
	if keyName == "" {
		t.Skip("set SSHCA_TEST_GCP_KMS_KEY_NAME to run against a real Cloud KMS key")
	}
	s, err := Open(context.Background(), Config{
		Backend:    BackendGCPKMS,
		KeyID:      testCAKeyID,
		GCPKeyName: keyName,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSignerRoundTrip(t, s)
}
