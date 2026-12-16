package audit

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// T135: the v1.5.0 AuditEvent mirror must validate every BreakGlass activation
// field and the full conditional rule set from schemas/audit-event.schema.json.
func TestT135ParseBatchValidatesBreakGlassActivationFields(t *testing.T) {
	cases := []struct {
		name   string
		event  func() map[string]any
		field  string
		reason string
	}{
		{
			name: "Activation_Mode outside enum",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Activation_Mode"] = "ONLINE"
				return event
			},
			field: "Activation_Mode",
		},
		{
			name: "Activation_Result outside enum",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Activation_Result"] = "PARTIAL"
				return event
			},
			field: "Activation_Result",
		},
		{
			name: "Activation_Reason empty",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Activation_Reason"] = ""
				return event
			},
			field: "Activation_Reason",
		},
		{
			name: "Activation_Reason too long",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Activation_Reason"] = strings.Repeat("a", 1025)
				return event
			},
			field: "Activation_Reason",
		},
		{
			name: "Activation_Reason contains newline",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Activation_Reason"] = "outage\nline"
				return event
			},
			field: "Activation_Reason",
		},
		{
			name: "Failure_Reason empty",
			event: func() map[string]any {
				event := activationEvent(0, "FAILED")
				event["Failure_Reason"] = ""
				return event
			},
			field: "Failure_Reason",
		},
		{
			name: "Failure_Reason too long",
			event: func() map[string]any {
				event := activationEvent(0, "FAILED")
				event["Failure_Reason"] = strings.Repeat("a", 1025)
				return event
			},
			field: "Failure_Reason",
		},
		{
			name: "Failure_Reason contains carriage return",
			event: func() map[string]any {
				event := activationEvent(0, "FAILED")
				event["Failure_Reason"] = "failed\rline"
				return event
			},
			field: "Failure_Reason",
		},
		{
			name: "Break_Glass_Entitlement_ID empty",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Break_Glass_Entitlement_ID"] = ""
				return event
			},
			field: "Break_Glass_Entitlement_ID",
		},
		{
			name: "Break_Glass_Entitlement_ID has a space",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Break_Glass_Entitlement_ID"] = "bge 001"
				return event
			},
			field: "Break_Glass_Entitlement_ID",
		},
		{
			name: "Break_Glass_Entitlement_ID too long",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Break_Glass_Entitlement_ID"] = strings.Repeat("a", 129)
				return event
			},
			field: "Break_Glass_Entitlement_ID",
		},
		{
			name: "Cached_Certificate_Serial has a letter",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Cached_Certificate_Serial"] = "18ab"
				return event
			},
			field: "Cached_Certificate_Serial",
		},
		{
			name: "Cached_Certificate_Serial too long",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Cached_Certificate_Serial"] = strings.Repeat("1", 41)
				return event
			},
			field: "Cached_Certificate_Serial",
		},
		{
			name: "Reauthenticated is not boolean",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Reauthenticated"] = "true"
				return event
			},
			field: "Reauthenticated",
		},
		{
			name: "Explicit_Confirmed is not boolean",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Explicit_Confirmed"] = 1
				return event
			},
			field: "Explicit_Confirmed",
		},
		{
			name: "Reauth_Method outside enum",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Reauth_Method"] = "SMS"
				return event
			},
			field: "Reauth_Method",
		},
		{
			name: "Reauth_Method LOCAL_GRANT",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Reauth_Method"] = "LOCAL_GRANT"
				return event
			},
			field: "Reauth_Method",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireEventFieldError(t, tc.event(), tc.field)
		})
	}
}

func TestT135ParseBatchValidatesBreakGlassActivationConditionals(t *testing.T) {
	required := []string{
		"Certificate_Purpose", "Request_Origin", "Activation_Mode",
		"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial",
		"PublicKey_Fingerprint_SHA256", "Activation_Result",
		"Activation_Reason", "Reauthenticated", "Explicit_Confirmed",
	}
	for _, field := range required {
		field := field
		t.Run("missing "+field, func(t *testing.T) {
			event := activationEvent(0, "SUCCEEDED")
			delete(event, field)
			requireEventFieldError(t, event, field)
		})
	}
	cases := []struct {
		name  string
		event func() map[string]any
		field string
	}{
		{
			name: "wrong Certificate_Purpose",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Certificate_Purpose"] = "STANDARD"
				return event
			},
			field: "Certificate_Purpose",
		},
		{
			name: "wrong Request_Origin",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Request_Origin"] = "CLI"
				return event
			},
			field: "Request_Origin",
		},
		{
			name: "wrong Activation_Mode",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Activation_Mode"] = "ONLINE"
				return event
			},
			field: "Activation_Mode",
		},
		{
			name: "activation with Certificate_Serial",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Certificate_Serial"] = "1844674407370955161"
				return event
			},
			field: "Certificate_Serial",
		},
		{
			name:  "non-activation with Request_Origin BREAK_GLASS",
			event: func() map[string]any { event := validEvent(0); event["Request_Origin"] = "BREAK_GLASS"; return event },
			field: "Request_Origin",
		},
		{
			name: "SUCCEEDED without Reauth_Method",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				delete(event, "Reauth_Method")
				return event
			},
			field: "Reauth_Method",
		},
		{
			name: "SUCCEEDED with Reauthenticated false",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Reauthenticated"] = false
				return event
			},
			field: "Reauthenticated",
		},
		{
			name: "SUCCEEDED with Explicit_Confirmed false",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Explicit_Confirmed"] = false
				return event
			},
			field: "Explicit_Confirmed",
		},
		{
			name: "SUCCEEDED with Failure_Reason",
			event: func() map[string]any {
				event := activationEvent(0, "SUCCEEDED")
				event["Failure_Reason"] = "unexpected failure"
				return event
			},
			field: "Failure_Reason",
		},
		{
			name: "FAILED without Failure_Reason",
			event: func() map[string]any {
				event := activationEvent(0, "FAILED")
				delete(event, "Failure_Reason")
				return event
			},
			field: "Failure_Reason",
		},
		{
			name: "FAILED with Reauthenticated true without Reauth_Method",
			event: func() map[string]any {
				event := activationEvent(0, "FAILED")
				event["Reauthenticated"] = true
				delete(event, "Reauth_Method")
				return event
			},
			field: "Reauth_Method",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireEventFieldError(t, tc.event(), tc.field)
		})
	}

	activationFields := []string{
		"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial", "Activation_Result",
		"Activation_Mode", "Activation_Reason", "Failure_Reason", "Reauthenticated",
		"Explicit_Confirmed", "Reauth_Method",
	}
	samples := map[string]any{
		"Break_Glass_Entitlement_ID": "bge-2026-12-15-001",
		"Cached_Certificate_Serial":  "1844674407370955162",
		"Activation_Result":          "SUCCEEDED",
		"Activation_Mode":            "OFFLINE",
		"Activation_Reason":          "Primary CA outage",
		"Failure_Reason":             "failed",
		"Reauthenticated":            true,
		"Explicit_Confirmed":         true,
		"Reauth_Method":              "WINDOWS_HELLO",
	}
	for _, field := range activationFields {
		field := field
		t.Run("non-activation forbids "+field, func(t *testing.T) {
			event := validEvent(0)
			event[field] = samples[field]
			requireEventFieldError(t, event, field)
		})
	}
}

func TestT135ParseBatchAcceptsValidBreakGlassActivationEvents(t *testing.T) {
	cases := map[string]map[string]any{
		"succeeded":                activationEvent(0, "SUCCEEDED"),
		"failed with reauth false": activationEvent(1, "FAILED"),
		"failed with reauth true and method": func() map[string]any {
			event := activationEvent(2, "FAILED")
			event["Reauthenticated"] = true
			event["Reauth_Method"] = "FIDO2"
			return event
		}(),
		"historical EventTime": func() map[string]any {
			event := activationEvent(3, "SUCCEEDED")
			event["EventTime"] = "2025-01-01T00:00:00Z"
			return event
		}(),
	}
	for name, event := range cases {
		t.Run(name, func(t *testing.T) {
			if err := parseEventBatch(t, event); err != nil {
				t.Fatalf("valid activation event rejected: %v", err)
			}
		})
	}
}

func TestT135ActivationTimestampWireOffsetsNormalizeToCanonicalUTC(t *testing.T) {
	t.Run("EventTime offset accepted and canonicalized", func(t *testing.T) {
		event := activationEvent(0, "SUCCEEDED")
		event["EventTime"] = "2026-12-12T20:00:00+08:00"
		event["RecordedAt"] = "2026-12-12T12:00:05Z"
		raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:01:00Z", 0)
		batch, err := ParseBatch(raw)
		if err != nil {
			t.Fatalf("offset activation timestamp rejected: %v", err)
		}
		if !bytes.Contains(batch.CanonicalBytes, []byte(`"EventTime":"2026-12-12T12:00:00Z"`)) ||
			bytes.Contains(batch.CanonicalBytes, []byte("+08:00")) {
			t.Fatalf("canonical activation timestamp not normalized to UTC: %s", batch.CanonicalBytes)
		}
		if !batch.Events[0].EventTime.Equal(batch.Events[0].RecordedAt.Add(-5 * time.Second)) {
			t.Fatalf("parsed EventTime/RecordedAt do not preserve instants: %+v", batch.Events[0])
		}
	})

	t.Run("sent_at offset accepted and canonicalized", func(t *testing.T) {
		event := activationEvent(0, "SUCCEEDED")
		raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T20:00:00+08:00", 0)
		batch, err := ParseBatch(raw)
		if err != nil {
			t.Fatalf("offset sent_at rejected: %v", err)
		}
		if !bytes.Contains(batch.CanonicalBytes, []byte(`"sent_at":"2026-12-12T12:00:00Z"`)) ||
			bytes.Contains(batch.CanonicalBytes, []byte("+08:00")) {
			t.Fatalf("canonical sent_at not normalized to UTC: %s", batch.CanonicalBytes)
		}
		if !batch.SentAt.Equal(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)) {
			t.Fatalf("SentAt = %s", batch.SentAt)
		}
	})

	cases := []struct {
		name   string
		mutate func(map[string]any)
		field  string
	}{
		{
			name:   "RecordedAt has too many fractional digits",
			mutate: func(event map[string]any) { event["RecordedAt"] = "2026-12-12T12:00:00.1234567890Z" },
			field:  "events[0].RecordedAt",
		},
		{
			name:   "EventTime malformed",
			mutate: func(event map[string]any) { event["EventTime"] = "2026-12-12 12:00:00" },
			field:  "events[0].EventTime",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := activationEvent(0, "SUCCEEDED")
			tc.mutate(event)
			err := parseEventBatch(t, event)
			var validation *BatchValidationError
			if !errors.As(err, &validation) {
				t.Fatalf("error = %v (%T), want BatchValidationError", err, err)
			}
			if validation.Field != tc.field {
				t.Fatalf("error field = %q, want %q (%v)", validation.Field, tc.field, err)
			}
		})
	}

	t.Run("sent_at with too many fractional digits rejected", func(t *testing.T) {
		event := activationEvent(0, "SUCCEEDED")
		raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:00.1234567890Z", 0)
		_, err := ParseBatch(raw)
		var validation *BatchValidationError
		if !errors.As(err, &validation) {
			t.Fatalf("error = %v (%T), want BatchValidationError", err, err)
		}
		if validation.Field != "sent_at" {
			t.Fatalf("error field = %q, want sent_at (%v)", validation.Field, err)
		}
	})
}
func activationEvent(index int, result string) map[string]any {
	event := validEvent(index)
	event["EventType"] = "BREAK_GLASS_ACTIVATION"
	event["Certificate_Purpose"] = "BREAK_GLASS_CACHE"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
	event["Cached_Certificate_Serial"] = "1844674407370955162"
	event["Activation_Result"] = result
	event["Activation_Mode"] = "OFFLINE"
	event["Activation_Reason"] = "Primary CA outage; emergency maintenance access"
	event["Request_Origin"] = "BREAK_GLASS"
	switch result {
	case "SUCCEEDED":
		event["Reauthenticated"] = true
		event["Explicit_Confirmed"] = true
		event["Reauth_Method"] = "WINDOWS_HELLO"
	case "FAILED":
		event["Failure_Reason"] = "Local re-authentication failed"
		event["Reauthenticated"] = false
		event["Explicit_Confirmed"] = false
	}
	return event
}
