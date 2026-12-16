package loadtest

import (
	"encoding/json"
	"testing"

	contract "sshca.local/contract"
)

func TestValidateBundleAndKRLBodies(t *testing.T) {
	bundle := contract.CAPublicKeyBundle{
		SchemaVersion: "1.0",
		BundleVersion: 1,
		Keys: []contract.CAPublicKey{{
			KeyID: "ca-v1", Algorithm: "ssh-ed25519", PublicKey: "ssh-ed25519 AAAA",
			FingerprintSHA256: "SHA256:abc", Status: contract.CAKeyStatusActive,
		}},
	}
	raw, _ := json.Marshal(bundle)
	if version, err := ValidateBundleJSON(raw); err != nil || version != 1 {
		t.Fatalf("valid bundle rejected: version=%d err=%v", version, err)
	}
	if _, err := ValidateBundleJSON([]byte(`{"bundle_version":1,"keys":[]}`)); err == nil {
		t.Fatal("bundle with no ACTIVE keys accepted")
	}
	if _, err := ValidateBundleJSON([]byte(`not-json`)); err == nil {
		t.Fatal("invalid bundle JSON accepted")
	}
	if err := ValidateKRLBytes([]byte("SSHKRL\n\x00")); err != nil {
		t.Fatalf("valid KRL magic rejected: %v", err)
	}
	if err := ValidateKRLBytes([]byte("SSH")); err == nil {
		t.Fatal("invalid KRL accepted")
	}
}
