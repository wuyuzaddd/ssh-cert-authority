package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T63: the runtime AuditEvent validator is a hand-maintained mirror of
// schemas/audit-event.schema.json because the CA binary ships without the
// contract checkout. This test is the contract: every mirrored rule (required
// list, enum, pattern, length, array bound, uniqueness, numeric range and the
// Attestation object) must equal the frozen schema, so drift fails CI.
func TestAuditEventSchemaMirrorMatchesContract(t *testing.T) {
	docs := loadContractDocs(t)
	eventPath := filepath.Join(docs.root, "schemas", "audit-event.schema.json")
	event := docs.schemaFile(t, eventPath)

	if got, want := audit.AuditEventRequiredKeys(), t63Strings(t, event["required"]); !t63EqualSets(got, want) {
		t.Fatalf("required list drifted:\n got: %v\nwant: %v", got, want)
	}

	properties, ok := event["properties"].(map[string]any)
	if !ok || len(properties) == 0 {
		t.Fatal("audit-event.schema.json has no properties")
	}
	rules := audit.AuditEventSchemaRules()
	if len(rules) != len(properties) {
		t.Fatalf("mirror covers %d properties, schema has %d", len(rules), len(properties))
	}
	for name, raw := range properties {
		rule, ok := rules[name]
		if !ok {
			t.Fatalf("mirror has no rule for schema property %s", name)
		}
		t63CompareRule(t, docs, name, raw, eventPath, rule)
	}
	for name := range rules {
		if _, ok := properties[name]; !ok {
			t.Fatalf("mirror has a rule for non-contract property %s", name)
		}
	}

	// common.schema.json#/$defs/Attestation is the only nested object AuditEvent
	// accepts; its rules must match too.
	attestationRef := t63Ref(t, properties["Attestation"])
	attestationNode, attestationBase := docs.resolveRef(t, eventPath, attestationRef)
	attestation, ok := attestationNode.(map[string]any)
	if !ok {
		t.Fatal("Attestation schema is not an object")
	}
	if additional, ok := attestation["additionalProperties"].(bool); !ok || additional {
		t.Fatal("Attestation schema must keep additionalProperties:false")
	}
	if got, want := audit.AttestationRequiredKeys(), t63Strings(t, attestation["required"]); !t63EqualSets(got, want) {
		t.Fatalf("Attestation required list drifted:\n got: %v\nwant: %v", got, want)
	}
	attestationRules := audit.AttestationSchemaRules()
	attestationProperties, _ := attestation["properties"].(map[string]any)
	if len(attestationRules) != len(attestationProperties) {
		t.Fatalf("mirror covers %d Attestation properties, schema has %d",
			len(attestationRules), len(attestationProperties))
	}
	for name, raw := range attestationProperties {
		rule, ok := attestationRules[name]
		if !ok {
			t.Fatalf("mirror has no Attestation rule for %s", name)
		}
		t63CompareRule(t, docs, "Attestation."+name, raw, attestationBase, rule)
	}
	for name := range attestationRules {
		if _, ok := attestationProperties[name]; !ok {
			t.Fatalf("mirror has a rule for non-contract Attestation property %s", name)
		}
	}
}

// t63CompareRule resolves one schema node and compares it with the mirrored
// rule keyword by keyword.
func t63CompareRule(t *testing.T, docs *contractDocs, name string, raw any, baseFile string, rule audit.EventSchemaRule) {
	t.Helper()
	ref := t63Ref(t, raw)
	node := any(raw)
	if ref != "" {
		node, _ = docs.resolveRef(t, baseFile, ref)
	}
	schema, ok := node.(map[string]any)
	if !ok {
		t.Fatalf("%s: schema node is not an object", name)
	}

	shape := t63SchemaShape(t, name, schema)
	if rawNode, ok := raw.(map[string]any); ok {
		if notNode, ok := rawNode["not"].(map[string]any); ok {
			shape.notConst = t63String(notNode["const"])
		}
	}
	kind := ""
	if ref != "" {
		kind = t63RefKind(t, name, ref, schema)
	} else {
		kind = t63InlineKind(t, name, schema, shape)
	}
	if rule.Kind != kind {
		t.Fatalf("%s: mirrored kind =%q, schema kind =%q", name, rule.Kind, kind)
	}
	if shape.constValue != rule.ConstValue {
		t.Fatalf("%s: mirrored const =%q, schema const =%q", name, rule.ConstValue, shape.constValue)
	}
	if shape.notConst != rule.NotConst {
		t.Fatalf("%s: mirrored not const =%q, schema not const =%q", name, rule.NotConst, shape.notConst)
	}
	if !t63EqualSets(rule.Enum, shape.enum) {
		t.Fatalf("%s: mirrored enum =%v, schema enum =%v", name, rule.Enum, shape.enum)
	}
	// The UUID and hex64 patterns are enforced by dedicated validators and
	// pinned by the audit unit tests instead of being duplicated in every rule.
	if kind != "uuid" && kind != "hex64" && rule.Pattern != shape.pattern {
		t.Fatalf("%s: mirrored pattern =%q, schema pattern =%q", name, rule.Pattern, shape.pattern)
	}
	if rule.MinLen != shape.minLen {
		t.Fatalf("%s: mirrored minLength =%d, schema =%d", name, rule.MinLen, shape.minLen)
	}
	if rule.MaxLen != shape.maxLen {
		t.Fatalf("%s: mirrored maxLength =%d, schema =%d", name, rule.MaxLen, shape.maxLen)
	}
	if rule.MinItems != shape.minItems {
		t.Fatalf("%s: mirrored minItems =%d, schema =%d", name, rule.MinItems, shape.minItems)
	}
	if rule.MaxItems != shape.maxItems {
		t.Fatalf("%s: mirrored maxItems =%d, schema =%d", name, rule.MaxItems, shape.maxItems)
	}
	if rule.Unique != shape.uniqueItems {
		t.Fatalf("%s: mirrored uniqueItems =%v, schema =%v", name, rule.Unique, shape.uniqueItems)
	}
	if rule.ItemMaxLen != shape.itemMaxLen {
		t.Fatalf("%s: mirrored item maxLength =%d, schema =%d", name, rule.ItemMaxLen, shape.itemMaxLen)
	}
	if rule.MinValue != shape.minValue {
		t.Fatalf("%s: mirrored minimum =%d, schema =%d", name, rule.MinValue, shape.minValue)
	}
	if rule.MaxValue != shape.maxValue {
		t.Fatalf("%s: mirrored maximum =%d, schema =%d", name, rule.MaxValue, shape.maxValue)
	}
}

type t63Shape struct {
	constValue  string
	notConst    string
	enum        []string
	pattern     string
	minLen      int
	maxLen      int
	minItems    int
	maxItems    int
	uniqueItems bool
	itemMaxLen  int
	minValue    int64
	maxValue    int64
}

func t63SchemaShape(t *testing.T, name string, schema map[string]any) t63Shape {
	t.Helper()
	return t63Shape{
		constValue:  t63String(schema["const"]),
		enum:        t63Strings(t, schema["enum"]),
		pattern:     t63String(schema["pattern"]),
		minLen:      t63Int(schema["minLength"]),
		maxLen:      t63Int(schema["maxLength"]),
		minItems:    t63Int(schema["minItems"]),
		maxItems:    t63Int(schema["maxItems"]),
		uniqueItems: t63Bool(schema["uniqueItems"]),
		itemMaxLen:  t63ItemMaxLen(schema),
		minValue:    int64(t63Int(schema["minimum"])),
		maxValue:    int64(t63Int(schema["maximum"])),
	}
}

// t63InlineKind classifies a schema node that has no $ref. Every keyword shape
// the mirror understands is mapped here; anything else fails so a contract
// change cannot be silently ignored.
func t63InlineKind(t *testing.T, name string, schema map[string]any, shape t63Shape) string {
	t.Helper()
	if shape.constValue != "" {
		return "const"
	}
	if len(shape.enum) > 0 {
		return "enum"
	}
	switch schema["type"] {
	case "boolean":
		return "boolean"
	case "integer":
		return "integer"
	case "object":
		return "attestation"
	case "array":
		items, _ := schema["items"].(map[string]any)
		if ref, _ := items["$ref"].(string); strings.HasSuffix(ref, "/Principal") {
			return "principals"
		}
		return "string_array"
	case "string":
		if encoding, _ := schema["contentEncoding"].(string); encoding == "base64" {
			return "base64"
		}
		if shape.pattern == `^[0-9a-f]{64}$` {
			return "hex64"
		}
		return "string"
	}
	t.Fatalf("%s: unsupported schema shape %v", name, schema)
	return ""
}

func t63Ref(t *testing.T, raw any) string {
	t.Helper()
	node, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("schema node %v is not an object", raw)
	}
	ref, _ := node["$ref"].(string)
	return ref
}

// t63RefKind maps a $ref to the mirror kind. Named primitive defs are matched by
// suffix; every other def is an enum or a patterned string, decided from the
// resolved schema itself.
func t63RefKind(t *testing.T, name, ref string, resolved map[string]any) string {
	t.Helper()
	switch {
	case strings.HasSuffix(ref, "/Uuid"):
		return "uuid"
	case strings.HasSuffix(ref, "/Timestamp"):
		return "timestamp"
	case strings.HasSuffix(ref, "/Hostname"):
		return "hostname"
	case strings.HasSuffix(ref, "/IpAddress"):
		return "ip"
	case strings.HasSuffix(ref, "/Attestation"):
		return "attestation"
	}
	if _, ok := resolved["enum"].([]any); ok {
		return "enum"
	}
	if resolved["type"] == "string" {
		return "string"
	}
	t.Fatalf("%s: unsupported $ref %q -> %v", name, ref, resolved)
	return ""
}

func t63ItemMaxLen(schema map[string]any) int {
	items, ok := schema["items"].(map[string]any)
	if !ok {
		return 0
	}
	return t63Int(items["maxLength"])
}

func t63Strings(t *testing.T, raw any) []string {
	t.Helper()
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("enum/required item %v is not a string", item)
		}
		out = append(out, text)
	}
	sort.Strings(out)
	return out
}

func t63String(raw any) string {
	text, _ := raw.(string)
	return text
}

func t63Bool(raw any) bool {
	value, _ := raw.(bool)
	return value
}

func t63Int(raw any) int {
	switch value := raw.(type) {
	case int:
		return value
	case float64:
		return int(value)
	case int64:
		return int(value)
	default:
		return 0
	}
}

func t63EqualSets(left, right []string) bool {
	a := append([]string(nil), left...)
	b := append([]string(nil), right...)
	sort.Strings(a)
	sort.Strings(b)
	return reflect.DeepEqual(a, b)
}

// T63: a maximal AuditEvent must be valid for both the frozen schema and the
// runtime validator. This ties endpoint acceptance to the contract for the full
// property set, including the conditional allOf clauses.
func TestAuditEventsFullyPopulatedEventMatchesContract(t *testing.T) {
	docs := loadContractDocs(t)
	eventPath := filepath.Join(docs.root, "schemas", "audit-event.schema.json")
	event := t63FullyPopulatedEvent()
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if failures := docs.validateRef(t, eventPath, eventPath, decodeJSONValue(t, raw)); len(failures) > 0 {
		t.Fatalf("fixture is not schema-valid:\n%s\n%s", strings.Join(failures, "\n"), raw)
	}

	signer := newT58Signer(t, t58Device1)
	h := newT58Harness(t, signer)
	rec := h.post(t, signer, signer.batch(t, t58Batch1, []map[string]any{event}), "t63-audit-full-0001")
	assertContractResponse(t, docs, http.MethodPost, "/v1/audit/events",
		rec.Result(), rec.Body.Bytes(), http.StatusAccepted)

	var receipt auditReceiptBody
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Accepted != 1 {
		t.Fatalf("receipt = %+v, want accepted=1", receipt)
	}
	if len(h.store.Events()) != 1 {
		t.Fatalf("fully populated event stored %d rows", len(h.store.Events()))
	}
}

// T135: the runtime mirror must agree with the frozen v1.5.0 activation schema
// examples. Valid activation events parse; every schema-invalid activation
// example fails at ParseBatch with a batch-level 400 error, while timing-only
// invalid examples stay parseable so IngestBatch can reject them per event.
func TestT135AuditEventActivationExamplesMatchRuntimeMirror(t *testing.T) {
	docs := loadContractDocs(t)
	examples := filepath.Join(docs.root, "schemas", "examples")

	parseExampleEvent := func(relative string) error {
		rawEvent, err := os.ReadFile(filepath.Join(examples, relative))
		if err != nil {
			t.Fatal(err)
		}
		var event map[string]any
		if err := json.Unmarshal(rawEvent, &event); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{
			"batch_id":    "e2f3a4b5-c6d7-4e8f-9a0b-1c2d3e4f5a6b",
			"device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
			"sent_at":     "2026-12-15T06:31:00Z",
			"events":      []any{event},
			"signature": map[string]any{
				"algorithm":  "ED25519",
				"key_id":     "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
				"signature":  "YWJjZGVmZ2hpamtsbW5vcA==",
				"signed_at":  "2026-12-15T06:31:00Z",
				"batch_hash": strings.Repeat("b", 64),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = audit.ParseBatch(body)
		return err
	}

	for _, relative := range []string{
		"audit-event.break-glass-activation-succeeded.json",
		"audit-event.break-glass-activation-failed.json",
		"invalid/audit-event.break-glass-event-time-after-recorded.json",
	} {
		if err := parseExampleEvent(relative); err != nil {
			t.Fatalf("%s should be schema-valid for ParseBatch: %v", relative, err)
		}
	}
	if err := parseExampleEvent("invalid/audit-event.break-glass-non-strict-timestamp.json"); err == nil {
		t.Fatal("non-strict activation timestamp example was accepted by ParseBatch")
	}
	for _, relative := range []string{
		"invalid/audit-event.break-glass-certificate-serial.json",
		"invalid/audit-event.break-glass-failed-reauth-without-method.json",
		"invalid/audit-event.break-glass-failed-without-failure-reason.json",
		"invalid/audit-event.break-glass-field-outside-activation.json",
		"invalid/audit-event.break-glass-local-grant-reauth.json",
		"invalid/audit-event.break-glass-origin-outside-activation.json",
		"invalid/audit-event.break-glass-succeeded-not-reauthenticated.json",
		"invalid/audit-event.break-glass-succeeded-with-failure-reason.json",
	} {
		err := parseExampleEvent(relative)
		if err == nil {
			t.Fatalf("%s should be rejected by ParseBatch", relative)
		}
		var validation *audit.BatchValidationError
		if !errors.As(err, &validation) {
			t.Fatalf("%s error = %v, want BatchValidationError", relative, err)
		}
	}

	// The batch example parses with all activation fields preserved in the
	// canonical bytes the device signature covers.
	rawBatch, err := os.ReadFile(filepath.Join(examples, "audit-batch.break-glass.json"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := audit.ParseBatch(rawBatch)
	if err != nil {
		t.Fatalf("audit-batch.break-glass.json: %v", err)
	}
	for _, key := range []string{
		"Activation_Mode", "Activation_Reason", "Activation_Result",
		"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial",
		"Explicit_Confirmed", "Reauth_Method", "Reauthenticated",
	} {
		if !strings.Contains(string(parsed.CanonicalBytes), `"`+key+`"`) {
			t.Fatalf("canonical batch bytes dropped %s", key)
		}
	}
}

func t63FullyPopulatedEvent() map[string]any {
	at := "2026-12-12T12:00:00Z"
	return map[string]any{
		"SchemaVersion":                "1.0",
		"EventID":                      "e1000000-0000-4000-8000-000000000001",
		"RequestID":                    "71000000-0000-4000-8000-000000000001",
		"EventType":                    "CERTIFICATE_ISSUED",
		"EventTime":                    at,
		"RecordedAt":                   at,
		"ConnectionMode":               "VIA_TRANSPORT_HOP",
		"Subject_UUID":                 "a1000000-0000-4000-8000-000000000001",
		"Subject_Account":              "alice@example.com",
		"Subject_Type":                 "HUMAN",
		"Initiator_UUID":               "c1000000-0000-4000-8000-000000000001",
		"Initiator_Hostname":           "win-alice.corp.example.com",
		"Initiator_IP":                 "10.0.0.10",
		"Initiator_Platform":           "WINDOWS",
		"Initiator_Account":            "alice",
		"Target_UUID":                  "81000000-0000-4000-8000-000000000001",
		"Target_Hostname":              "prod-db",
		"Target_IP":                    "10.0.0.20",
		"App_Context":                  "vscode",
		"App_Context_Source":           "PROCESS_TREE",
		"TransportHop_UUID":            "91000000-0000-4000-8000-000000000001",
		"TransportHop_Hostname":        "jump-01",
		"TransportHop_IP":              "10.0.0.30",
		"TransportHop_Session_ID":      "session-0001",
		"Observed_Source_IP":           "203.0.113.7",
		"Declared_Initiator_IP":        "10.0.0.10",
		"Declared_TransportHop_IP":     "10.0.0.30",
		"Effective_Public_IP":          "203.0.113.7",
		"IP_Resolution":                "MATCH",
		"Declared_IP_Class":            "PRIVATE",
		"Observed_IP_Class":            "PUBLIC",
		"Principals":                   []any{"alice", "deploy"},
		"Certificate_Purpose":          "STANDARD",
		"TTL_Seconds":                  300,
		"PublicKey_Algorithm":          "ssh-ed25519",
		"PublicKey_Fingerprint_SHA256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		"Certificate_Serial":           "123456789",
		"Certificate_Key_ID":           "sshca:71000000-0000-4000-8000-000000000001",
		"CA_Key_ID":                    "ca-2026-01",
		"Certificate_Valid_After":      at,
		"Certificate_Valid_Before":     at,
		"Approver_UUID":                "a2000000-0000-4000-8000-000000000001",
		"Approver_Device_UUID":         "d1000000-0000-4000-8000-000000000001",
		"Approver_Account":             "alice@example.com",
		"Approval_Method":              "WINDOWS_HELLO",
		"ApprovedAt":                   at,
		"Decision_Reason":              "ticket INC-42",
		"Remembered_Authorization":     true,
		"Policy_ID":                    "default",
		"Policy_Decision":              "ALLOW",
		"Policy_Reasons":               []any{"TTL_WITHIN_POLICY", "TARGET_ALLOWED"},
		"Request_Origin":               "CLI",
		"Attestation_Verified":         true,
		"Attestation": map[string]any{
			"signer":         "WINDOWS_AGENT",
			"key_id":         "attestation-key-01",
			"signature":      "c2lnbmF0dXJlLXNpZ25hdHVyZQ==",
			"signed_at":      at,
			"nonce":          "bm9uY2UtMDAwMQ==",
			"payload_sha256": strings.Repeat("a", 64),
		},
		"Prev_Record_Hash": strings.Repeat("0", 64),
		"Record_Hash":      strings.Repeat("f", 64),
	}
}
