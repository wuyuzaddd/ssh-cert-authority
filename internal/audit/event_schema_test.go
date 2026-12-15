package audit

import (
	"errors"
	"strings"
	"testing"
)

// T63: ParseBatch must validate every AuditEvent against the full frozen
// schemas/audit-event.schema.json, not just the required-key list. Each case
// below mutates one schema rule and expects the matching field path to fail.
func TestParseBatchValidatesEventSchemaFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		field  string
	}{
		// Required fields (schema.required).
		{name: "missing SchemaVersion", mutate: deleteField("SchemaVersion"), field: "SchemaVersion"},
		{name: "missing EventID", mutate: deleteField("EventID"), field: "EventID"},
		{name: "missing RequestID", mutate: deleteField("RequestID"), field: "RequestID"},
		{name: "missing EventType", mutate: deleteField("EventType"), field: "EventType"},
		{name: "missing Subject_UUID", mutate: deleteField("Subject_UUID"), field: "Subject_UUID"},
		{name: "missing Subject_Account", mutate: deleteField("Subject_Account"), field: "Subject_Account"},
		{name: "missing Subject_Type", mutate: deleteField("Subject_Type"), field: "Subject_Type"},
		{name: "missing EventTime", mutate: deleteField("EventTime"), field: "EventTime"},
		{name: "missing RecordedAt", mutate: deleteField("RecordedAt"), field: "RecordedAt"},
		{name: "missing ConnectionMode", mutate: deleteField("ConnectionMode"), field: "ConnectionMode"},
		{name: "missing Initiator_UUID", mutate: deleteField("Initiator_UUID"), field: "Initiator_UUID"},
		{name: "missing Initiator_Hostname", mutate: deleteField("Initiator_Hostname"), field: "Initiator_Hostname"},
		{name: "missing Initiator_IP", mutate: deleteField("Initiator_IP"), field: "Initiator_IP"},
		{name: "missing Target_UUID", mutate: deleteField("Target_UUID"), field: "Target_UUID"},
		{name: "missing Target_Hostname", mutate: deleteField("Target_Hostname"), field: "Target_Hostname"},
		{name: "missing Target_IP", mutate: deleteField("Target_IP"), field: "Target_IP"},
		{name: "missing App_Context", mutate: deleteField("App_Context"), field: "App_Context"},
		{name: "missing App_Context_Source", mutate: deleteField("App_Context_Source"), field: "App_Context_Source"},
		{name: "missing Principals", mutate: deleteField("Principals"), field: "Principals"},
		{name: "missing TTL_Seconds", mutate: deleteField("TTL_Seconds"), field: "TTL_Seconds"},
		{name: "missing Request_Origin", mutate: deleteField("Request_Origin"), field: "Request_Origin"},

		// Const, enums and booleans.
		{name: "SchemaVersion is not 1.0", mutate: set("SchemaVersion", "1.1"), field: "SchemaVersion"},
		{name: "EventType outside enum", mutate: set("EventType", "REQUEST_DONE"), field: "EventType"},
		{name: "ConnectionMode outside enum", mutate: set("ConnectionMode", "TUNNEL"), field: "ConnectionMode"},
		{name: "Subject_Type outside enum", mutate: set("Subject_Type", "ROBOT"), field: "Subject_Type"},
		{name: "App_Context_Source outside enum", mutate: set("App_Context_Source", "GUESSED"), field: "App_Context_Source"},
		{name: "Request_Origin outside enum", mutate: set("Request_Origin", "BROWSER"), field: "Request_Origin"},
		{name: "Initiator_Platform outside enum", mutate: set("Initiator_Platform", "SOLARIS"), field: "Initiator_Platform"},
		{name: "IP_Resolution outside enum", mutate: set("IP_Resolution", "CLOSE_ENOUGH"), field: "IP_Resolution"},
		{name: "Declared_IP_Class outside enum", mutate: set("Declared_IP_Class", "MARTIAN"), field: "Declared_IP_Class"},
		{name: "Observed_IP_Class outside enum", mutate: set("Observed_IP_Class", "MARTIAN"), field: "Observed_IP_Class"},
		{name: "Remembered_Authorization is not boolean", mutate: set("Remembered_Authorization", "true"), field: "Remembered_Authorization"},
		{name: "Attestation_Verified is not boolean", mutate: set("Attestation_Verified", 1), field: "Attestation_Verified"},

		// UUID version/variant per common.schema.json#/$defs/Uuid.
		{name: "EventID is not a UUID", mutate: set("EventID", "not-a-uuid"), field: "EventID"},
		{name: "EventID version 0", mutate: set("EventID", "10000000-0000-0000-8000-000000000001"), field: "EventID"},
		{name: "RequestID variant 0", mutate: set("RequestID", "10000000-0000-4000-0000-000000000001"), field: "RequestID"},
		{name: "Subject_UUID is empty", mutate: set("Subject_UUID", ""), field: "Subject_UUID"},
		{name: "Initiator_UUID is a number", mutate: set("Initiator_UUID", 4), field: "Initiator_UUID"},
		{name: "Target_UUID version 9", mutate: set("Target_UUID", "50000000-0000-9000-8000-000000000001"), field: "Target_UUID"},

		// Hostnames, IP addresses and patterns.
		{name: "Initiator_Hostname is empty", mutate: set("Initiator_Hostname", ""), field: "Initiator_Hostname"},
		{name: "Initiator_Hostname has a leading dash", mutate: set("Initiator_Hostname", "-win-alice"), field: "Initiator_Hostname"},
		{name: "Initiator_Hostname exceeds 253 characters", mutate: set("Initiator_Hostname", strings.Repeat("a", 254)), field: "Initiator_Hostname"},
		{name: "Target_Hostname has a space", mutate: set("Target_Hostname", "prod db"), field: "Target_Hostname"},
		{name: "Initiator_IP is empty", mutate: set("Initiator_IP", ""), field: "Initiator_IP"},
		{name: "Initiator_IP is not an address", mutate: set("Initiator_IP", "10.0.0.300"), field: "Initiator_IP"},
		{name: "Target_IP is not an address", mutate: set("Target_IP", "prod-db"), field: "Target_IP"},
		{name: "Observed_Source_IP is malformed", mutate: set("Observed_Source_IP", "2001:db8::zz"), field: "Observed_Source_IP"},
		{name: "Declared_Initiator_IP is empty", mutate: set("Declared_Initiator_IP", ""), field: "Declared_Initiator_IP"},
		{name: "Effective_Public_IP is malformed", mutate: set("Effective_Public_IP", "203.0.113"), field: "Effective_Public_IP"},
		{name: "App_Context starts with a dot", mutate: set("App_Context", ".ssh"), field: "App_Context"},
		{name: "App_Context exceeds 64 characters", mutate: set("App_Context", strings.Repeat("a", 65)), field: "App_Context"},
		{name: "Subject_Account exceeds 256 characters", mutate: set("Subject_Account", strings.Repeat("a", 257)), field: "Subject_Account"},
		{name: "Initiator_Account exceeds 256 characters", mutate: set("Initiator_Account", strings.Repeat("a", 257)), field: "Initiator_Account"},
		{name: "Approver_Account exceeds 256 characters", mutate: set("Approver_Account", strings.Repeat("a", 257)), field: "Approver_Account"},
		{name: "Policy_ID exceeds 128 characters", mutate: set("Policy_ID", strings.Repeat("a", 129)), field: "Policy_ID"},
		{name: "Certificate_Key_ID exceeds 128 characters", mutate: set("Certificate_Key_ID", strings.Repeat("a", 129)), field: "Certificate_Key_ID"},
		{name: "CA_Key_ID exceeds 128 characters", mutate: set("CA_Key_ID", strings.Repeat("a", 129)), field: "CA_Key_ID"},
		{name: "Decision_Reason exceeds 1024 characters", mutate: set("Decision_Reason", strings.Repeat("a", 1025)), field: "Decision_Reason"},
		{name: "TransportHop_Session_ID is too short", mutate: set("TransportHop_Session_ID", "abc"), field: "TransportHop_Session_ID"},
		{name: "TransportHop_Session_ID has a slash", mutate: set("TransportHop_Session_ID", "session/id-0001"), field: "TransportHop_Session_ID"},
		{name: "Routing_Denial_Reason is prose", mutate: set("Routing_Denial_Reason", "approver not routed"), field: "Routing_Denial_Reason"},
		{name: "Routing_Denial_Reason is too long", mutate: set("Routing_Denial_Reason", "A"+strings.Repeat("B", 64)), field: "Routing_Denial_Reason"},
		{name: "Certificate_Serial has a letter", mutate: set("Certificate_Serial", "12ab"), field: "Certificate_Serial"},
		{name: "Certificate_Serial exceeds 40 digits", mutate: set("Certificate_Serial", strings.Repeat("1", 41)), field: "Certificate_Serial"},
		{name: "PublicKey_Fingerprint_SHA256 is truncated", mutate: set("PublicKey_Fingerprint_SHA256", "SHA256:abc"), field: "PublicKey_Fingerprint_SHA256"},
		{name: "Prev_Record_Hash is not hex", mutate: set("Prev_Record_Hash", strings.Repeat("g", 64)), field: "Prev_Record_Hash"},
		{name: "Record_Hash is too short", mutate: set("Record_Hash", "abc"), field: "Record_Hash"},

		// Numeric and array bounds.
		{name: "TTL_Seconds is a string", mutate: set("TTL_Seconds", "300"), field: "TTL_Seconds"},
		{name: "TTL_Seconds is below 60", mutate: set("TTL_Seconds", 59), field: "TTL_Seconds"},
		{name: "TTL_Seconds is above 604800", mutate: set("TTL_Seconds", 604801), field: "TTL_Seconds"},
		{name: "TTL_Seconds is fractional", mutate: set("TTL_Seconds", 300.5), field: "TTL_Seconds"},
		{name: "Principals is not an array", mutate: set("Principals", "alice"), field: "Principals"},
		{name: "Principals is empty", mutate: set("Principals", []any{}), field: "Principals"},
		{name: "Principals has 17 entries", mutate: set("Principals", principalRange(17)), field: "Principals"},
		{name: "Principals repeats a value", mutate: set("Principals", []any{"alice", "alice"}), field: "Principals[1]"},
		{name: "Principal is empty", mutate: set("Principals", []any{""}), field: "Principals[0]"},
		{name: "Principal has a comma", mutate: set("Principals", []any{"ali,ce"}), field: "Principals[0]"},
		{name: "Principal starts with a digit", mutate: set("Principals", []any{"1alice"}), field: "Principals[0]"},
		{name: "Principal exceeds 64 characters", mutate: set("Principals", []any{"a" + strings.Repeat("b", 64)}), field: "Principals[0]"},
		{name: "Principal is a device UUID", mutate: set("Principals", []any{"60000000-0000-4000-8000-000000000001"}), field: "Principals[0]"},
		{name: "Principal is not a string", mutate: set("Principals", []any{1}), field: "Principals[0]"},
		{name: "Policy_Reasons is not an array", mutate: set("Policy_Reasons", "deny"), field: "Policy_Reasons"},
		{name: "Policy_Reasons has 33 entries", mutate: set("Policy_Reasons", principalRange(33)), field: "Policy_Reasons"},
		{name: "Policy_Reasons item exceeds 256 characters", mutate: set("Policy_Reasons", []any{strings.Repeat("a", 257)}), field: "Policy_Reasons[0]"},
		{name: "Policy_Reasons item is not a string", mutate: set("Policy_Reasons", []any{1}), field: "Policy_Reasons[0]"},

		// Attestation object.
		{name: "Attestation is not an object", mutate: set("Attestation", "attested"), field: "Attestation"},
		{name: "Attestation missing signer", mutate: deleteAttestationField("signer"), field: "Attestation.signer"},
		{name: "Attestation missing signature", mutate: deleteAttestationField("signature"), field: "Attestation.signature"},
		{name: "Attestation missing signed_at", mutate: deleteAttestationField("signed_at"), field: "Attestation.signed_at"},
		{name: "Attestation missing nonce", mutate: deleteAttestationField("nonce"), field: "Attestation.nonce"},
		{name: "Attestation missing payload_sha256", mutate: deleteAttestationField("payload_sha256"), field: "Attestation.payload_sha256"},
		{name: "Attestation signer outside enum", mutate: setAttestationField("signer", "FORWARDER"), field: "Attestation.signer"},
		{name: "Attestation key_id exceeds 128 characters", mutate: setAttestationField("key_id", strings.Repeat("a", 129)), field: "Attestation.key_id"},
		{name: "Attestation signature is not base64", mutate: setAttestationField("signature", "not base64!"), field: "Attestation.signature"},
		{name: "Attestation signature is too short", mutate: setAttestationField("signature", "c2hvcnQ="), field: "Attestation.signature"},
		{name: "Attestation signed_at is not a timestamp", mutate: setAttestationField("signed_at", "yesterday"), field: "Attestation.signed_at"},
		{name: "Attestation nonce is too short", mutate: setAttestationField("nonce", "YWJj"), field: "Attestation.nonce"},
		{name: "Attestation nonce is not base64", mutate: setAttestationField("nonce", "not base64!"), field: "Attestation.nonce"},
		{name: "Attestation payload_sha256 is not hex", mutate: setAttestationField("payload_sha256", "abc"), field: "Attestation.payload_sha256"},
		{name: "Attestation has an extra property", mutate: setAttestationField("signature_version", "2"), field: "Attestation.signature_version"},

		// Timestamps.
		{name: "EventTime is not RFC3339", mutate: set("EventTime", "2026-12-12 12:00:00"), field: "EventTime"},
		{name: "RecordedAt is not a string", mutate: set("RecordedAt", 1765540800), field: "RecordedAt"},
		{name: "Certificate_Valid_After is not a timestamp", mutate: set("Certificate_Valid_After", "2026-12-12"), field: "Certificate_Valid_After"},
		{name: "ApprovedAt is not a timestamp", mutate: set("ApprovedAt", "noon"), field: "ApprovedAt"},
		{name: "AttemptedAt is not a timestamp", mutate: set("AttemptedAt", "soon"), field: "AttemptedAt"},
		{name: "Approval_Authenticated_At is not a timestamp", mutate: set("Approval_Authenticated_At", "earlier"), field: "Approval_Authenticated_At"},

		// v1.4.0 LocalGrant and approval trust fields.
		{name: "Approval_Assertion_Verified is not boolean", mutate: set("Approval_Assertion_Verified", "true"), field: "Approval_Assertion_Verified"},
		{name: "Auto_Sign is not boolean", mutate: set("Auto_Sign", "true"), field: "Auto_Sign"},
		{name: "Grant_ID is not a UUID", mutate: set("Grant_ID", "grant-1"), field: "Grant_ID"},
		{name: "Grant_Type outside enum", mutate: set("Grant_Type", "AUTO_SIGN"), field: "Grant_Type"},
		{name: "Local_Grant_Status is not VERIFIED or REJECTED", mutate: set("Local_Grant_Status", "PENDING"), field: "Local_Grant_Status"},
		{name: "Local_Grant_Status has prose after REJECTED", mutate: set("Local_Grant_Status", "REJECTED:bad reason"), field: "Local_Grant_Status"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := fullyPopulatedEvent()
			tc.mutate(event)
			requireEventFieldError(t, event, tc.field)
		})
	}
}

// T63: the conditional allOf/not rules must reject every illegal combination.
func TestParseBatchValidatesEventSchemaConditionals(t *testing.T) {
	cases := []struct {
		name  string
		event func() map[string]any
		field string
	}{
		{
			name: "SERVICE subject without owner",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["Subject_Type"] = "SERVICE"
				return event
			},
			field: "Subject_Owner_UUID",
		},
		{
			name: "HUMAN subject with owner",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["Subject_Owner_UUID"] = "30000000-0000-4000-8000-000000000002"
				return event
			},
			field: "Subject_Owner_UUID",
		},
		{
			name: "VIA_TRANSPORT_HOP without TransportHop_IP",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				delete(event, "TransportHop_IP")
				return event
			},
			field: "TransportHop_IP",
		},
		{
			name: "DIRECT with transport hop fields",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["ConnectionMode"] = "DIRECT"
				return event
			},
			field: "TransportHop_UUID",
		},
		{
			name: "UNAVAILABLE app context must be unknown",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["App_Context_Source"] = "UNAVAILABLE"
				return event
			},
			field: "App_Context",
		},
		{
			name: "CERTIFICATE_ISSUED without serial",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				delete(event, "Certificate_Serial")
				return event
			},
			field: "Certificate_Serial",
		},
		{
			name: "CERTIFICATE_ISSUED without fingerprint",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				delete(event, "PublicKey_Fingerprint_SHA256")
				return event
			},
			field: "PublicKey_Fingerprint_SHA256",
		},
		{
			name: "APPROVAL_GRANTED without Approver_UUID",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["EventType"] = "APPROVAL_GRANTED"
				delete(event, "Approver_UUID")
				return event
			},
			field: "Approver_UUID",
		},
		{
			name: "APPROVAL_DENIED without ApprovedAt",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["EventType"] = "APPROVAL_DENIED"
				delete(event, "ApprovedAt")
				return event
			},
			field: "ApprovedAt",
		},
		{
			name: "APPROVAL_ROUTING_DENIED without Approver_Device_UUID",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["EventType"] = "APPROVAL_ROUTING_DENIED"
				event["Routing_Denial_Reason"] = "APPROVER_ROUTING_DENIED"
				event["AttemptedAt"] = validEvent(0)["EventTime"]
				delete(event, "ApprovedAt")
				delete(event, "Approver_Device_UUID")
				return event
			},
			field: "Approver_Device_UUID",
		},
		{
			name: "APPROVAL_ROUTING_DENIED without Routing_Denial_Reason",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["EventType"] = "APPROVAL_ROUTING_DENIED"
				event["AttemptedAt"] = validEvent(0)["EventTime"]
				delete(event, "ApprovedAt")
				return event
			},
			field: "Routing_Denial_Reason",
		},
		{
			name: "APPROVAL_ROUTING_DENIED with ApprovedAt",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["EventType"] = "APPROVAL_ROUTING_DENIED"
				event["Routing_Denial_Reason"] = "APPROVER_ROUTING_DENIED"
				event["AttemptedAt"] = validEvent(0)["EventTime"]
				return event
			},
			field: "ApprovedAt",
		},
		{
			name: "APPROVAL_ROUTING_DENIED with Decision_Reason",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["EventType"] = "APPROVAL_ROUTING_DENIED"
				event["Routing_Denial_Reason"] = "APPROVER_ROUTING_DENIED"
				event["AttemptedAt"] = validEvent(0)["EventTime"]
				delete(event, "ApprovedAt")
				return event
			},
			field: "Decision_Reason",
		},
		{
			name: "Grant_ID without Grant_Type",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				delete(event, "Grant_Type")
				return event
			},
			field: "Grant_Type",
		},
		{
			name: "Grant_ID without Local_Grant_Status",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				delete(event, "Local_Grant_Status")
				return event
			},
			field: "Local_Grant_Status",
		},
		{
			name: "Auto_Sign true without Grant_ID",
			event: func() map[string]any {
				event := localGrantApprovalEvent()
				event["Auto_Sign"] = true
				delete(event, "Grant_ID")
				delete(event, "Grant_Type")
				delete(event, "Local_Grant_Status")
				return event
			},
			field: "Grant_ID",
		},
		{
			name: "Auto_Sign true on CERTIFICATE_ISSUED",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["Grant_ID"] = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
				event["Grant_Type"] = "LOCAL_GRANT"
				event["Local_Grant_Status"] = "VERIFIED"
				event["Approval_Method"] = "LOCAL_GRANT"
				event["Auto_Sign"] = true
				return event
			},
			field: "EventType",
		},
		{
			name: "Auto_Sign true with human approval method",
			event: func() map[string]any {
				event := localGrantApprovalEvent()
				event["Auto_Sign"] = true
				event["Approval_Method"] = "WINDOWS_HELLO"
				return event
			},
			field: "Approval_Method",
		},
		{
			name: "Auto_Sign true with rejected status",
			event: func() map[string]any {
				event := localGrantApprovalEvent()
				event["Auto_Sign"] = true
				event["Local_Grant_Status"] = "REJECTED:SIGNATURE_INVALID"
				return event
			},
			field: "Local_Grant_Status",
		},
		{
			name: "rejected grant status on APPROVAL_GRANTED",
			event: func() map[string]any {
				event := localGrantApprovalEvent()
				event["Local_Grant_Status"] = "REJECTED:SIGNATURE_INVALID"
				return event
			},
			field: "EventType",
		},
		{
			name: "rejected grant status without Grant_ID",
			event: func() map[string]any {
				event := validEvent(0)
				event["EventType"] = "ISSUANCE_FAILED"
				event["Grant_Type"] = "LOCAL_GRANT"
				event["Local_Grant_Status"] = "REJECTED:SIGNATURE_INVALID"
				return event
			},
			field: "Grant_ID",
		},
		{
			name: "rejected grant status without Grant_Type",
			event: func() map[string]any {
				event := validEvent(0)
				event["EventType"] = "ISSUANCE_FAILED"
				event["Grant_ID"] = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
				event["Local_Grant_Status"] = "REJECTED:SIGNATURE_INVALID"
				return event
			},
			field: "Grant_Type",
		},
		{
			name: "rejected grant with Auto_Sign true",
			event: func() map[string]any {
				event := fullyPopulatedEvent()
				event["EventType"] = "ISSUANCE_FAILED"
				event["Grant_ID"] = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
				event["Grant_Type"] = "LOCAL_GRANT"
				event["Local_Grant_Status"] = "REJECTED:SIGNATURE_INVALID"
				event["Auto_Sign"] = true
				return event
			},
			field: "EventType",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireEventFieldError(t, tc.event(), tc.field)
		})
	}
}

// T63: a fully populated event for every event type must stay valid.
func TestParseBatchAcceptsSchemaValidEvents(t *testing.T) {
	cases := map[string]map[string]any{
		"minimal request": validEvent(0),
		"fully populated": fullyPopulatedEvent(),
		"service subject": func() map[string]any {
			event := validEvent(1)
			event["Subject_Type"] = "SERVICE"
			event["Subject_Owner_UUID"] = "30000000-0000-4000-8000-000000000002"
			return event
		}(),
		"transport hop": func() map[string]any {
			event := validEvent(2)
			event["ConnectionMode"] = "VIA_TRANSPORT_HOP"
			event["TransportHop_UUID"] = "90000000-0000-4000-8000-000000000001"
			event["TransportHop_Hostname"] = "jump-01"
			event["TransportHop_IP"] = "10.0.0.30"
			event["App_Context"] = "unknown"
			event["App_Context_Source"] = "UNAVAILABLE"
			return event
		}(),
		"routing denied": func() map[string]any {
			event := validEvent(3)
			event["EventType"] = "APPROVAL_ROUTING_DENIED"
			event["Approver_UUID"] = "70000000-0000-4000-8000-000000000001"
			event["Approver_Account"] = "alice@example.com"
			event["Approver_Device_UUID"] = "60000000-0000-4000-8000-000000000001"
			event["Approval_Method"] = "WINDOWS_HELLO"
			event["AttemptedAt"] = event["EventTime"]
			event["Routing_Denial_Reason"] = "APPROVER_ROUTING_DENIED"
			return event
		}(),
		"legacy v1.3.0 LOCAL_GRANT without Auto_Sign": func() map[string]any {
			event := localGrantApprovalEvent()
			return event
		}(),
		"auto sign LocalGrant approval": func() map[string]any {
			event := localGrantApprovalEvent()
			event["Auto_Sign"] = true
			return event
		}(),
		"rejected LocalGrant issuance failed": func() map[string]any {
			event := validEvent(4)
			event["EventType"] = "ISSUANCE_FAILED"
			event["Grant_ID"] = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
			event["Grant_Type"] = "LOCAL_GRANT"
			event["Local_Grant_Status"] = "REJECTED:SIGNATURE_INVALID"
			return event
		}(),
	}

	for name, event := range cases {
		t.Run(name, func(t *testing.T) {
			if err := parseEventBatch(t, event); err != nil {
				t.Fatalf("valid event rejected: %v", err)
			}
		})
	}
}

// T63: the mirror must cover every contract property, so a newly added schema
// field cannot silently skip validation.
func TestEventSchemaMirrorCoversContractKeys(t *testing.T) {
	for _, key := range ContractPayloadKeys() {
		if _, ok := eventSchema[key]; !ok {
			t.Fatalf("event schema mirror has no rule for %s", key)
		}
	}
	for key := range eventSchema {
		if _, ok := contractPayloadKeySet[key]; !ok {
			t.Fatalf("event schema mirror has a rule for non-contract key %s", key)
		}
	}
}

func fullyPopulatedEvent() map[string]any {
	event := validEvent(0)
	event["ConnectionMode"] = "VIA_TRANSPORT_HOP"
	event["TransportHop_UUID"] = "90000000-0000-4000-8000-000000000001"
	event["TransportHop_Hostname"] = "jump-01.corp.example.com"
	event["TransportHop_IP"] = "10.0.0.30"
	event["TransportHop_Session_ID"] = "session-0001"
	event["Observed_Source_IP"] = "203.0.113.7"
	event["Declared_Initiator_IP"] = "10.0.0.10"
	event["Declared_TransportHop_IP"] = "10.0.0.30"
	event["Effective_Public_IP"] = "203.0.113.7"
	event["IP_Resolution"] = "MATCH"
	event["Declared_IP_Class"] = "PRIVATE"
	event["Observed_IP_Class"] = "PUBLIC"
	event["Initiator_Platform"] = "WINDOWS"
	event["Initiator_Account"] = "alice"
	event["App_Context"] = "vscode"
	event["App_Context_Source"] = "PROCESS_TREE"
	event["Principals"] = []any{"alice", "deploy"}
	event["EventType"] = "CERTIFICATE_ISSUED"
	event["Certificate_Purpose"] = "STANDARD"
	event["Certificate_Serial"] = "123456789"
	event["Certificate_Key_ID"] = "sshca:20000000-0000-4000-8000-000000000001"
	event["CA_Key_ID"] = "ca-2026-01"
	event["Certificate_Valid_After"] = event["EventTime"]
	event["Certificate_Valid_Before"] = event["EventTime"]
	event["PublicKey_Algorithm"] = "ssh-ed25519"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Approver_UUID"] = "70000000-0000-4000-8000-000000000001"
	event["Approver_Device_UUID"] = "60000000-0000-4000-8000-000000000001"
	event["Approver_Account"] = "alice@example.com"
	event["Approval_Method"] = "WINDOWS_HELLO"
	event["ApprovedAt"] = event["EventTime"]
	event["Decision_Reason"] = "ticket INC-42"
	event["Approval_Assertion_Verified"] = true
	event["Approval_Authenticated_At"] = event["EventTime"]
	event["Grant_ID"] = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
	event["Grant_Type"] = "LOCAL_GRANT"
	event["Local_Grant_Status"] = "VERIFIED"
	event["Remembered_Authorization"] = true
	event["Policy_ID"] = "default"
	event["Policy_Decision"] = "ALLOW"
	event["Policy_Reasons"] = []any{"TTL_WITHIN_POLICY", "TARGET_ALLOWED"}
	event["Attestation_Verified"] = true
	event["Attestation"] = map[string]any{
		"signer":         "WINDOWS_AGENT",
		"key_id":         "attestation-key-01",
		"signature":      "c2lnbmF0dXJlLXNpZ25hdHVyZQ==",
		"signed_at":      event["EventTime"],
		"nonce":          "bm9uY2UtMDAwMQ==",
		"payload_sha256": strings.Repeat("a", 64),
	}
	event["Prev_Record_Hash"] = strings.Repeat("0", 64)
	event["Record_Hash"] = strings.Repeat("f", 64)
	return event
}

func localGrantApprovalEvent() map[string]any {
	event := validEvent(5)
	event["EventType"] = "APPROVAL_GRANTED"
	event["Approver_UUID"] = "70000000-0000-4000-8000-000000000001"
	event["Approver_Account"] = "alice@example.com"
	event["Approver_Device_UUID"] = "60000000-0000-4000-8000-000000000001"
	event["Approval_Method"] = "LOCAL_GRANT"
	event["ApprovedAt"] = event["EventTime"]
	event["Grant_ID"] = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
	event["Grant_Type"] = "LOCAL_GRANT"
	event["Local_Grant_Status"] = "VERIFIED"
	return event
}

func parseEventBatch(t *testing.T, event map[string]any) error {
	t.Helper()
	raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:00Z", 0)
	_, err := ParseBatch(raw)
	return err
}

func requireEventFieldError(t *testing.T, event map[string]any, field string) {
	t.Helper()
	err := parseEventBatch(t, event)
	if err == nil {
		t.Fatalf("ParseBatch accepted an event that violates %s", field)
	}
	var validation *BatchValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("error = %v (%T), want BatchValidationError", err, err)
	}
	want := "events[0]." + field
	if validation.Field != want {
		t.Fatalf("error field = %q, want %q (%v)", validation.Field, want, err)
	}
}

func deleteField(field string) func(map[string]any) {
	return func(event map[string]any) { delete(event, field) }
}

func set(field string, value any) func(map[string]any) {
	return func(event map[string]any) { event[field] = value }
}

func deleteAttestationField(field string) func(map[string]any) {
	return func(event map[string]any) {
		attestation, _ := event["Attestation"].(map[string]any)
		delete(attestation, field)
	}
}

func setAttestationField(field string, value any) func(map[string]any) {
	return func(event map[string]any) {
		attestation, ok := event["Attestation"].(map[string]any)
		if !ok {
			attestation = map[string]any{}
			event["Attestation"] = attestation
		}
		attestation[field] = value
	}
}

func principalRange(count int) []any {
	items := make([]any, 0, count)
	for i := 0; i < count; i++ {
		items = append(items, "p"+strings.Repeat("a", i+1))
	}
	return items
}
