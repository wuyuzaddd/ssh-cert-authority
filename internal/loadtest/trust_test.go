package loadtest

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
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

func TestPerformControlledBundleChangeExternalAdminFailure(t *testing.T) {
	stageDir := filepath.Join(t.TempDir(), "stage")
	result := PerformControlledBundleChange(context.Background(), "/bin/false", "postgres://unused",
		stageDir, nil, "token", "https://127.0.0.1:1", `"bundle-1"`)
	if !result.Attempted || result.OldETag != `"bundle-1"` {
		t.Fatalf("result = %+v", result)
	}
	if result.Error == "" || !strings.Contains(result.Error, "ca-admin bundle generate failed") {
		t.Fatalf("admin failure error = %q", result.Error)
	}
	if result.First200OK || result.Next304OK {
		t.Fatalf("failed admin change marked probes successful: %+v", result)
	}
	profile, _ := ProfileSpec("full")
	m := basePassingMetrics()
	m.ETagChange = result
	findings := Evaluate(profile, m)
	found := false
	for _, finding := range findings {
		if finding.Code == "ETAG_CHANGE" {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings %+v missing ETAG_CHANGE", findings)
	}
}
