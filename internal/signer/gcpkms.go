package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"cloud.google.com/go/kms/apiv1"
	"golang.org/x/crypto/ssh"
	kmspb "google.golang.org/genproto/googleapis/cloud/kms/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// gcpKMSClient is the narrow slice of Cloud KMS used by the CA signer. Keeping
// it an interface lets unit tests inject synthetic gRPC failures, so error
// classification is verified without cloud credentials or a live endpoint.
type gcpKMSClient interface {
	GetPublicKey(context.Context, *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error)
	AsymmetricSign(context.Context, *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error)
}

// gcpKMSClientAdapter removes the variadic call options from the generated KMS
// client so it satisfies gcpKMSClient.
type gcpKMSClientAdapter struct {
	client *kms.KeyManagementClient
}

func (a gcpKMSClientAdapter) GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
	return a.client.GetPublicKey(ctx, req)
}

func (a gcpKMSClientAdapter) AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	return a.client.AsymmetricSign(ctx, req)
}

// gcpKMSSigner signs through Cloud KMS. The CA private key never leaves the
// HSM-backed KMS; only the public key is fetched and cached at construction.
type gcpKMSSigner struct {
	keyID     string
	keyName   string
	algorithm string
	publicKey crypto.PublicKey
	client    gcpKMSClient
	timeout   time.Duration
}

func (s *gcpKMSSigner) KeyID() string     { return s.keyID }
func (s *gcpKMSSigner) Algorithm() string { return s.algorithm }

func (s *gcpKMSSigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	return s.publicKey, nil
}

func newGCPKMSSigner(ctx context.Context, cfg Config) (Signer, error) {
	client, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		return nil, wrap(CodeKMSUnavailable, true, fmt.Errorf("initialise gcp kms client: %w", err))
	}
	return newGCPKMSSignerWithClient(ctx, cfg, gcpKMSClientAdapter{client: client})
}

// newGCPKMSSignerWithClient builds the signer around an injectable KMS client.
// It is the seam used by unit tests; production always goes through
// newGCPKMSSigner.
func newGCPKMSSignerWithClient(ctx context.Context, cfg Config, client gcpKMSClient) (Signer, error) {
	keyName := strings.TrimPrefix(cfg.GCPKeyName, "/")
	timeout := gcpKMSTimeout(cfg)

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	publicKey, err := client.GetPublicKey(reqCtx, &kmspb.GetPublicKeyRequest{Name: keyName})
	if err != nil {
		return nil, mapGCPKMSError(fmt.Errorf("get gcp kms public key: %w", err))
	}
	if publicKey == nil || strings.TrimSpace(publicKey.Pem) == "" {
		return nil, wrap(CodeInternal, false, fmt.Errorf("gcp kms returned an empty public key"))
	}
	algorithm, err := gcpKMSAlgorithm(publicKey.Algorithm)
	if err != nil {
		return nil, wrap(CodeInternal, false, err)
	}
	parsed, err := parseGCPKMSPublicKey(publicKey.Pem)
	if err != nil {
		return nil, wrap(CodeInternal, false, err)
	}
	return &gcpKMSSigner{
		keyID:     cfg.KeyID,
		keyName:   keyName,
		algorithm: algorithm,
		publicKey: parsed,
		client:    client,
		timeout:   timeout,
	}, nil
}

func gcpKMSTimeout(cfg Config) time.Duration {
	if cfg.Timeout > 0 {
		return cfg.Timeout
	}
	return defaultSignerTimeout
}

// gcpKMSAlgorithm maps the KMS key algorithm to the OpenSSH signature
// algorithm used by the certificate wire format. The pinned KMS SDK predates
// Ed25519 key support, so only ECDSA P-256 is accepted; anything else fails
// closed instead of producing a certificate that sshd cannot use.
func gcpKMSAlgorithm(algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (string, error) {
	switch algorithm {
	case kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256:
		return ssh.KeyAlgoECDSA256, nil
	default:
		return "", fmt.Errorf("unsupported gcp kms key algorithm %q; want %s",
			algorithm, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256)
	}
}

func parseGCPKMSPublicKey(encoded string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil {
		return nil, fmt.Errorf("gcp kms public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse gcp kms public key: %w", err)
	}
	if _, ok := parsed.(*ecdsa.PublicKey); !ok {
		return nil, fmt.Errorf("gcp kms public key is %T, want *ecdsa.PublicKey", parsed)
	}
	return parsed, nil
}

func (s *gcpKMSSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	signCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	digest := sha256.Sum256(data)
	resp, err := s.client.AsymmetricSign(signCtx, &kmspb.AsymmetricSignRequest{
		Name:   s.keyName,
		Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest[:]}},
	})
	if err != nil {
		return nil, mapGCPKMSError(fmt.Errorf("sign with gcp kms: %w", err))
	}
	if resp == nil || len(resp.Signature) == 0 {
		// A malformed or empty KMS response is a CA-side fault, never a client
		// error and never retryable: retrying would produce the same answer.
		return nil, wrap(CodeInternal, false, fmt.Errorf("gcp kms returned an empty signature"))
	}
	blob, err := toSSHSignatureBlob(s.algorithm, resp.Signature)
	if err != nil {
		return nil, wrap(CodeInternal, false, fmt.Errorf("encode gcp kms signature: %w", err))
	}
	return blob, nil
}

// mapGCPKMSError maps Cloud KMS gRPC failures onto the stable signer taxonomy:
// policy denial, timeout, outage or internal fault. The original error is kept
// in the chain so operators can inspect the gRPC status and details.
func mapGCPKMSError(err error) error {
	if err == nil {
		return nil
	}
	var existing *Error
	if errors.As(err, &existing) {
		return err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Code: CodeSigningTimeout, Retryable: true, Err: err}
	}
	switch gcpGRPCCode(err) {
	case codes.DeadlineExceeded:
		return &Error{Code: CodeSigningTimeout, Retryable: true, Err: err}
	case codes.Canceled:
		// The caller abandoned the request; retrying the same call is pointless.
		return &Error{Code: CodeSigningTimeout, Retryable: false, Err: err}
	case codes.PermissionDenied, codes.Unauthenticated:
		return &Error{Code: CodeKMSPolicyDenied, Retryable: false, Err: err}
	case codes.Unavailable, codes.ResourceExhausted, codes.Aborted:
		return &Error{Code: CodeKMSUnavailable, Retryable: true, Err: err}
	default:
		// InvalidArgument, FailedPrecondition, NotFound, Internal and non-gRPC
		// errors are CA-side faults: the request will not succeed on retry.
		return &Error{Code: CodeInternal, Retryable: false, Err: err}
	}
}

// gcpGRPCCode unwraps err to find a gRPC status. The pinned grpc-go version's
// status.FromError does not unwrap, and transport code here wraps with %w, so
// the chain is walked explicitly.
func gcpGRPCCode(err error) codes.Code {
	for current := err; current != nil; current = errors.Unwrap(current) {
		if se, ok := current.(interface{ GRPCStatus() *status.Status }); ok {
			return se.GRPCStatus().Code()
		}
	}
	return codes.Unknown
}
