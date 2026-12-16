package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// contractExampleCases maps every schema example to the schema that governs it.
// This must stay in sync with scripts/validate_contract.py in the contract repo.
var contractExampleCases = []struct {
	Schema  string
	Example string
}{
	{"certificate-request.schema.json", "certificate-request.transport-hop.json"},
	{"certificate-request.schema.json", "certificate-request.direct.json"},
	{"audit-event.schema.json", "audit-event.issued.json"},
	{"audit-event.schema.json", "audit-event.local-grant.json"},
	{"audit-event.schema.json", "audit-event.routing-denied.json"},
	{"ca-public-key.schema.json", "ca-public-key-bundle.json"},
	{"approval-decision.schema.json", "approval-decision.json"},
	{"certificate-status.schema.json", "certificate-status.issued.json"},
	{"certificate-status.schema.json", "certificate-status.pending.json"},
	{"pending-approval.schema.json", "pending-approval.list.json"},
	{"device-enrollment.schema.json", "device-enrollment.json"},
	{"device-lifecycle-event.schema.json", "device-lifecycle-event.json"},
	{"device-lifecycle-event.schema.json#/$defs/DeviceLifecycleEventList", "device-lifecycle-event.list.json"},
	{"device-status.schema.json", "device-status.json"},
	{"audit-batch.schema.json", "audit-batch.json"},
	{"local-grant.schema.json", "local-grant.json"},
	{"certificate-request.schema.json", "certificate-request.local-grant.json"},
	{"certificate-request.schema.json", "certificate-request.break-glass-cache.json"},
	{"certificate-status.schema.json", "certificate-status.break-glass.json"},
	{"audit-batch.schema.json", "audit-batch.break-glass.json"},
	{"audit-event.schema.json", "audit-event.break-glass-activation-succeeded.json"},
	{"audit-event.schema.json", "audit-event.break-glass-activation-failed.json"},
	{"break-glass-entitlement.schema.json", "break-glass-entitlement.create.json"},
	{"break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlement", "break-glass-entitlement.json"},
	{"break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlementRevokeRequest", "break-glass-entitlement.revoke.json"},
	{"break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlementRevocationResponse", "break-glass-entitlement.revocation-response.json"},
	// Schema-valid examples that the CA rejects semantically (expiry ordering,
	// target binding, entitlement window, activation timing). They still must
	// satisfy the frozen schema.
	{"local-grant.schema.json", "invalid/local-grant.expired.json"},
	{"certificate-request.schema.json", "invalid/certificate-request.local-grant-wrong-target.json"},
	{"break-glass-entitlement.schema.json", "invalid/break-glass-entitlement.window-too-long.json"},
	{"break-glass-entitlement.schema.json", "invalid/break-glass-entitlement.window-inverted.json"},
	{"break-glass-entitlement.schema.json", "invalid/break-glass-entitlement.window-non-strict-timestamp.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-event-time-after-recorded.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-non-strict-timestamp.json"},
	{"audit-batch.schema.json", "invalid/audit-batch.break-glass-recorded-after-sent.json"},
}

var contractInvalidExampleCases = []struct {
	Schema  string
	Example string
}{
	{"certificate-request.schema.json", "invalid/certificate-request.uuid-principal.json"},
	{"local-grant.schema.json", "invalid/local-grant.missing-target.json"},
	{"audit-event.schema.json", "invalid/audit-event.routing-denied-approved-at.json"},
	{"audit-event.schema.json", "invalid/audit-event.routing-denied-missing-attempt.json"},
	{"audit-event.schema.json", "invalid/audit-event.auto-sign-without-grant.json"},
	{"audit-event.schema.json", "invalid/audit-event.rejected-grant-approved.json"},
	{"audit-event.schema.json", "invalid/audit-event.rejected-grant-missing-grant-id.json"},
	{"break-glass-entitlement.schema.json", "invalid/break-glass-entitlement.too-many-targets.json"},
	{"break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlementRevocationResponse", "invalid/break-glass-entitlement.revoked-missing-reason.json"},
	{"break-glass-entitlement.schema.json#/$defs/BreakGlassEntitlementRevocationResponse", "invalid/break-glass-entitlement.revoked-missing-revocation-reason.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-certificate-serial.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-failed-reauth-without-method.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-failed-without-failure-reason.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-field-outside-activation.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-local-grant-reauth.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-origin-outside-activation.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-succeeded-not-reauthenticated.json"},
	{"audit-event.schema.json", "invalid/audit-event.break-glass-succeeded-with-failure-reason.json"},
	{"certificate-status.schema.json", "invalid/certificate-status.break-glass-missing-entitlement-id.json"},
	{"certificate-status.schema.json", "invalid/certificate-status.standard-with-entitlement-id.json"},
}

// TestContractSchemasLoadAndValidateExamples proves the contract test can load
// the real OpenAPI document plus every schema, and that the schema evaluator
// used by the response tests agrees with the contract's own valid and invalid
// examples. Without this anchor, a too-permissive validator could make the
// handler conformance tests pass by construction.
func TestContractSchemasLoadAndValidateExamples(t *testing.T) {
	docs := loadContractDocs(t)

	// Every schema file must parse and declare the 2020-12 dialect.
	schemaPaths, err := filepath.Glob(filepath.Join(docs.root, "schemas", "*.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(schemaPaths) < 10 {
		t.Fatalf("found only %d schema files under %s", len(schemaPaths), docs.root)
	}
	for _, path := range schemaPaths {
		doc := docs.schemaFile(t, path)
		if dialect, _ := doc["$schema"].(string); !strings.Contains(dialect, "2020-12") {
			t.Fatalf("%s dialect = %q, want JSON Schema 2020-12", filepath.Base(path), dialect)
		}
	}

	for _, tc := range contractExampleCases {
		t.Run(tc.Example, func(t *testing.T) {
			schemaFile, fragment, _ := strings.Cut(tc.Schema, "#")
			schemaPath := filepath.Join(docs.root, "schemas", schemaFile)
			examplePath := filepath.Join(docs.root, "schemas", "examples", tc.Example)
			raw, err := os.ReadFile(examplePath)
			if err != nil {
				t.Fatalf("read example: %v", err)
			}
			ref := schemaPath
			if fragment != "" {
				ref += "#" + fragment
			}
			failures := docs.validateRef(t, schemaPath, ref, decodeJSONValue(t, raw))
			if len(failures) > 0 {
				t.Fatalf("%s should satisfy %s:\n%s", tc.Example, tc.Schema, strings.Join(failures, "\n"))
			}
		})
	}

	for _, tc := range contractInvalidExampleCases {
		t.Run(tc.Example+" rejected", func(t *testing.T) {
			schemaPath := filepath.Join(docs.root, "schemas", tc.Schema)
			examplePath := filepath.Join(docs.root, "schemas", "examples", tc.Example)
			raw, err := os.ReadFile(examplePath)
			if err != nil {
				t.Fatalf("read example: %v", err)
			}
			failures := docs.validateRef(t, schemaPath, schemaPath, decodeJSONValue(t, raw))
			if len(failures) == 0 {
				t.Fatalf("%s must be rejected by %s but validated", tc.Example, tc.Schema)
			}
		})
	}

	// Every example must be covered above, so adding a new contract example
	// forces a matching conformance case instead of silently escaping.
	covered := make(map[string]bool)
	for _, tc := range contractExampleCases {
		covered[tc.Example] = true
	}
	for _, tc := range contractInvalidExampleCases {
		covered[tc.Example] = true
	}
	examplesRoot := filepath.Join(docs.root, "schemas", "examples")
	var uncovered []string
	err = filepath.Walk(examplesRoot, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() || !strings.HasSuffix(path, ".json") {
			return nil
		}
		relative, err := filepath.Rel(examplesRoot, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if !covered[relative] {
			uncovered = append(uncovered, relative)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(uncovered) > 0 {
		t.Fatalf("contract examples without a conformance case: %v", uncovered)
	}
}

// contractProblemCodes is populated from problem.schema.json before the
// handler conformance tests inspect error bodies.
var contractProblemCodes = map[string]bool{}
