package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// TestT65RunRejectsLegacySignedBatch covers the CLI contract for the legacy
// verifier: an unsigned chain-only stream exits 0, while a stream carrying a
// legacy batch object exits non-zero with an explicit unverifiable reason even
// when its signature is valid and a matching device key is supplied.
func TestT65RunRejectsLegacySignedBatch(t *testing.T) {
	unsigned := t57CLIEnvelopes(t, 2)
	unsignedPath := t57WriteJSONL(t, unsigned, "unsigned.jsonl")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", unsignedPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("unsigned legacy verify exit=%d stderr=%s", code, stderr.String())
	}

	private, publicPEM := t62CLIKey(t)
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    "55555555-5555-4555-8555-555555555555",
		"device_uuid": "66666666-6666-4666-8666-666666666666",
		"sent_at":     "2026-12-12T09:32:00Z",
		"events": []any{map[string]any{
			"EventID":       "99999999-9999-4999-8999-999999999999",
			"EventType":     "APPROVAL_GRANTED",
			"EventTime":     "2026-12-12T09:31:00Z",
			"RecordedAt":    "2026-12-12T09:31:01Z",
			"SchemaVersion": "1.0",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := append([]audit.Envelope(nil), unsigned...)
	signed[0].Batch = &audit.BatchEnvelope{
		BatchID:        "55555555-5555-4555-8555-555555555555",
		DeviceUUID:     "66666666-6666-4666-8666-666666666666",
		CanonicalBytes: base64.StdEncoding.EncodeToString(canonical),
		Signature: audit.BatchSignature{
			Algorithm: "ED25519",
			KeyID:     "66666666-6666-4666-8666-666666666666",
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			BatchHash: audit.SHA256Hex(canonical),
		},
	}
	signedPath := t57WriteJSONL(t, signed, "signed.jsonl")
	keyPath := filepath.Join(t.TempDir(), "device.pem")
	if err := os.WriteFile(keyPath, []byte(publicPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-input", signedPath, "-device-public-key", keyPath}, &stdout, &stderr); code != 1 {
		t.Fatalf("legacy signed batch exit=%d, want 1 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "LEGACY_BATCH") {
		t.Fatalf("stderr = %q, want LEGACY_BATCH", stderr.String())
	}
	if !strings.Contains(stderr.String(), "re-export") {
		t.Fatalf("stderr = %q, want a re-export instruction", stderr.String())
	}
}
