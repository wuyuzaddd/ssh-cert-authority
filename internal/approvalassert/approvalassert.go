// Package approvalassert verifies the device-signed approval assertion carried
// in ApproverIdentity.assertion.
//
// v1 uses a detached device signature rather than a full WebAuthn assertion.
// The canonical payload is UTF-8:
//
//	request_id + "\n" + decimal(expected_revision) + "\n" + decision
//
// The signature is base64 (standard, padded) over those exact bytes and is
// verified with the signing public key registered for the authenticated
// device at enrolment. Supported keys are Ed25519, ECDSA P-256/384/521
// (ASN.1 DER signature over SHA-256) and RSA PKCS#1 v1.5 over SHA-256. A stolen
// approver token therefore cannot approve without the device private key, and a
// signature cannot be replayed for a different request, revision or decision.
package approvalassert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
)

var (
	// ErrMissing means no assertion was presented.
	ErrMissing = errors.New("approval assertion is required")
	// ErrInvalid means the assertion, signature or registered key is unusable
	// or does not match the canonical payload.
	ErrInvalid = errors.New("approval assertion is invalid")
)

// CanonicalPayload returns the exact bytes an approver device signs. The
// newline delimiter makes the concatenation unambiguous; none of the three
// fields may contain a newline (request_id and decision are UUID/enum values).
func CanonicalPayload(requestID string, revision int64, decision string) []byte {
	return []byte(requestID + "\n" + strconv.FormatInt(revision, 10) + "\n" + decision)
}

// Verify checks assertion against payload with the device signing key in PEM
// form. It returns ErrMissing for an empty assertion and ErrInvalid for every
// other failure so callers map both to a fail-closed decision.
func Verify(publicKeyPEM string, payload []byte, assertion string) error {
	if assertion == "" {
		return ErrMissing
	}
	key, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return fmt.Errorf("%w: registered device key is unusable", ErrInvalid)
	}
	signature, err := base64.StdEncoding.DecodeString(assertion)
	if err != nil || len(signature) == 0 {
		return fmt.Errorf("%w: assertion is not valid base64", ErrInvalid)
	}
	if !verifySignature(key, payload, signature) {
		return fmt.Errorf("%w: signature does not match request_id + revision + decision", ErrInvalid)
	}
	return nil
}

func parsePublicKey(raw string) (any, error) {
	if raw == "" {
		return nil, errors.New("empty device key")
	}
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("device key is not PEM")
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

func verifySignature(publicKey any, payload, signature []byte) bool {
	switch key := publicKey.(type) {
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(key, payload, signature)
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(payload)
		return ecdsa.VerifyASN1(key, digest[:], signature)
	case *rsa.PublicKey:
		digest := sha256.Sum256(payload)
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil
	default:
		return false
	}
}
