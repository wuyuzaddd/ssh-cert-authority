package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func t165CompareParsedBatches(t *testing.T, fast, slow *ParsedBatch) {
	t.Helper()
	if fast.BatchID != slow.BatchID || fast.DeviceUUID != slow.DeviceUUID ||
		!fast.SentAt.Equal(slow.SentAt) || fast.BatchHash != slow.BatchHash {
		t.Fatalf("batch metadata differs:\nfast=%+v\nslow=%+v", fast, slow)
	}
	if fast.Signature != slow.Signature {
		t.Fatalf("signature differs: fast=%+v slow=%+v", fast.Signature, slow.Signature)
	}
	if !bytes.Equal(fast.CanonicalBytes, slow.CanonicalBytes) {
		t.Fatalf("canonical bytes differ:\nfast=%s\nslow=%s", fast.CanonicalBytes, slow.CanonicalBytes)
	}
	if len(fast.Events) != len(slow.Events) {
		t.Fatalf("event count differs: fast=%d slow=%d", len(fast.Events), len(slow.Events))
	}
	for i := range fast.Events {
		fe, se := fast.Events[i], slow.Events[i]
		if fe.EventID != se.EventID || fe.RequestID != se.RequestID ||
			fe.EventType != se.EventType || !fe.EventTime.Equal(se.EventTime) ||
			!fe.RecordedAt.Equal(se.RecordedAt) || !bytes.Equal(fe.Payload, se.Payload) {
			t.Fatalf("event %d differs:\nfast=%+v\nslow=%+v", i, fe, se)
		}
		if fe.Prepared == nil || se.Prepared == nil {
			t.Fatalf("event %d prepared nil: fast=%v slow=%v", i, fe.Prepared, se.Prepared)
		}
		fj, err := fe.Prepared.JSON()
		if err != nil {
			t.Fatalf("fast event %d JSON: %v", i, err)
		}
		sj, err := se.Prepared.JSON()
		if err != nil {
			t.Fatalf("slow event %d JSON: %v", i, err)
		}
		if !bytes.Equal(fj, sj) {
			t.Fatalf("event %d prepared JSON differs:\nfast=%s\nslow=%s", i, fj, sj)
		}
		fh, err := fe.Prepared.RecordHash(GenesisHash)
		if err != nil {
			t.Fatalf("fast event %d RecordHash: %v", i, err)
		}
		sh, err := se.Prepared.RecordHash(GenesisHash)
		if err != nil {
			t.Fatalf("slow event %d RecordHash: %v", i, err)
		}
		if fh != sh {
			t.Fatalf("event %d RecordHash differs: fast=%s slow=%s", i, fh, sh)
		}
	}
}

func TestT165FastBatchExact22KeyShapeAndBreakGlassRejection(t *testing.T) {
	event := validEvent(0)
	if len(event) != 22 {
		t.Fatalf("fast fixture has %d keys, want exact 22-key compact shape", len(event))
	}
	if _, ok := event["Initiator_Platform"]; !ok {
		t.Fatal("fast fixture is missing Initiator_Platform")
	}
	raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:00Z", 0)
	fast, ok := parseBatchFast(raw)
	if !ok {
		t.Fatal("exact 22-key canonical compact fixture did not use parseBatchFast")
	}
	slow, err := parseBatchSlow(raw)
	if err != nil {
		t.Fatalf("parseBatchSlow: %v", err)
	}
	t165CompareParsedBatches(t, fast, slow)

	// Every key in the emitted event object must be the exact canonical order.
	payload := string(fast.Events[0].Payload)
	token := `"App_Context":`
	if !strings.HasPrefix(payload, `{`+token) ||
		!strings.Contains(payload, `,"Initiator_Platform":"WINDOWS",`) ||
		!strings.HasSuffix(payload, `,"Target_UUID":"50000000-0000-4000-8000-000000000001"}`) {
		t.Fatalf("event payload is not the expected compact canonical shape: %s", payload)
	}

	// A non-activation REQUEST_RECEIVED with Request_Origin=BREAK_GLASS is
	// schema-illegal and export/offline verification rejects it. The fast parser
	// must not accept it.
	badEvent := validEvent(0)
	badEvent["Request_Origin"] = "BREAK_GLASS"
	badRaw := batchJSON(t, []map[string]any{badEvent}, testDeviceUUID, "2026-12-12T12:00:00Z", 0)
	if parsed, ok := parseBatchFast(badRaw); ok {
		t.Fatalf("parseBatchFast accepted non-activation Request_Origin=BREAK_GLASS: %+v", parsed.Events[0])
	}
	_, err = ParseBatch(badRaw)
	var validation *BatchValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("ParseBatch BREAK_GLASS origin error = %v, want BatchValidationError", err)
	}
	if validation.Field != "events[0].Request_Origin" {
		t.Fatalf("BREAK_GLASS origin field = %q, want events[0].Request_Origin", validation.Field)
	}
}

func TestT165FastEnumAllowedChecksNotConstBeforeCache(t *testing.T) {
	fastEnumSets.Delete("Reauth_Method")
	for i := 0; i < 2; i++ {
		if fastEnumAllowed("Reauth_Method", "LOCAL_GRANT") {
			t.Fatalf("fastEnumAllowed accepted notConstV LOCAL_GRANT on call %d", i+1)
		}
	}
	if !fastEnumAllowed("Reauth_Method", "FIDO2") {
		t.Fatal("fastEnumAllowed rejected a legal Reauth_Method enum value")
	}
}

func TestT165FastAndSlowBatchParsersDifferential(t *testing.T) {
	baseAt := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		build    func() []byte
		wantFast bool
	}{
		{
			name: "valid fast shape",
			build: func() []byte {
				return batchJSON(t, []map[string]any{validEvent(0)}, testDeviceUUID, "2026-12-12T12:00:00Z", 0)
			},
			wantFast: true,
		},
		{
			name: "microsecond timestamps",
			build: func() []byte {
				event := validEvent(0)
				event["EventTime"] = "2026-12-12T12:00:00.123456Z"
				event["RecordedAt"] = "2026-12-12T12:00:00.123456Z"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:00.123456Z", 0)
			},
			wantFast: true,
		},
		{
			name: "nanosecond timestamps",
			build: func() []byte {
				event := validEvent(0)
				event["EventTime"] = "2026-12-12T12:00:00.123456789Z"
				event["RecordedAt"] = "2026-12-12T12:00:01.987654321Z"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:02.000000001Z", 0)
			},
			wantFast: true,
		},
		{
			name: "enum App_Context_Source DECLARED",
			build: func() []byte {
				event := validEvent(0)
				event["App_Context_Source"] = "DECLARED"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: true,
		},
		{
			name: "enum App_Context_Source PROCESS_TREE",
			build: func() []byte {
				event := validEvent(0)
				event["App_Context_Source"] = "PROCESS_TREE"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: true,
		},
		{
			name: "enum App_Context_Source UNAVAILABLE",
			build: func() []byte {
				event := validEvent(0)
				event["App_Context_Source"] = "UNAVAILABLE"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: true,
		},
		{
			name: "enum Request_Origin SYSTEM",
			build: func() []byte {
				event := validEvent(0)
				event["Request_Origin"] = "SYSTEM"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: true,
		},
		{
			name: "enum Request_Origin WINDOWS_APPROVAL",
			build: func() []byte {
				event := validEvent(0)
				event["Request_Origin"] = "WINDOWS_APPROVAL"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: true,
		},
		{
			name: "enum Initiator_Platform OTHER",
			build: func() []byte {
				event := validEvent(0)
				event["Initiator_Platform"] = "OTHER"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: true,
		},
		{
			name: "invalid Request_Origin BREAK_GLASS",
			build: func() []byte {
				event := validEvent(0)
				event["Request_Origin"] = "BREAK_GLASS"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid Initiator_Platform enum",
			build: func() []byte {
				event := validEvent(0)
				event["Initiator_Platform"] = "SOLARIS"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid Request_Origin enum",
			build: func() []byte {
				event := validEvent(0)
				event["Request_Origin"] = "UNKNOWN"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid App_Context_Source enum",
			build: func() []byte {
				event := validEvent(0)
				event["App_Context_Source"] = "DECLARED_BUT_NOT_REAL"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid conditional Subject_Type SERVICE without owner",
			build: func() []byte {
				event := validEvent(0)
				event["Subject_Type"] = "SERVICE"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid TTL below minimum",
			build: func() []byte {
				event := validEvent(0)
				event["TTL_Seconds"] = 59
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid TTL above maximum",
			build: func() []byte {
				event := validEvent(0)
				event["TTL_Seconds"] = 604801
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid malformed timestamp",
			build: func() []byte {
				event := validEvent(0)
				event["EventTime"] = "2026-12-12 12:00:00"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid empty principals",
			build: func() []byte {
				event := validEvent(0)
				event["Principals"] = []any{}
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid duplicate principals",
			build: func() []byte {
				event := validEvent(0)
				event["Principals"] = []any{"alice", "alice"}
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "invalid malformed JSON",
			build: func() []byte {
				return []byte(`{"batch_id":"00000000-0000-4000-8000-000000000001"`)
			},
			wantFast: false,
		},
		{
			name: "fallback offset timestamp accepted and canonicalized",
			build: func() []byte {
				event := validEvent(0)
				event["EventTime"] = "2026-12-12T20:00:00+08:00"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:00Z", 0)
			},
			wantFast: false,
		},
		{
			name: "fallback non-ASCII text accepted by slow validator",
			build: func() []byte {
				event := validEvent(0)
				event["Subject_Account"] = "alice-é@example.com"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
		{
			name: "fallback extra field accepted by slow validator",
			build: func() []byte {
				event := validEvent(0)
				event["Initiator_Account"] = "alice"
				return batchJSON(t, []map[string]any{event}, testDeviceUUID, baseAt.Format(time.RFC3339Nano), 0)
			},
			wantFast: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.build()
			fast, fastOK := parseBatchFast(raw)
			if fastOK != tc.wantFast {
				t.Fatalf("parseBatchFast ok = %v, want %v; raw=%s", fastOK, tc.wantFast, raw)
			}
			slow, slowErr := parseBatchSlow(raw)
			if fastOK {
				if slowErr != nil {
					t.Fatalf("fast parser accepted a batch the slow validator rejects: %v", slowErr)
				}
				t165CompareParsedBatches(t, fast, slow)
			}
			parsed, parseErr := ParseBatch(raw)
			if slowErr != nil {
				if parseErr == nil {
					t.Fatalf("ParseBatch accepted a batch slow parser rejected; parsed=%+v", parsed)
				}
				var gotValidation, wantValidation *BatchValidationError
				if errors.As(parseErr, &gotValidation) != errors.As(slowErr, &wantValidation) {
					t.Fatalf("ParseBatch error type = %T, slow = %T", parseErr, slowErr)
				}
				if parseErr.Error() != slowErr.Error() {
					t.Fatalf("ParseBatch error = %q, slow error = %q", parseErr, slowErr)
				}
				return
			}
			if parseErr != nil {
				t.Fatalf("ParseBatch rejected a batch slow parser accepted: %v", parseErr)
			}
			t165CompareParsedBatches(t, parsed, slow)
		})
	}
}

func TestT165FastBatchMatchesSlowForCompactRoundTrip(t *testing.T) {
	// The exact fast shape emitted by CanonicalizeValue must be byte-identical
	// in the event payload and produce the same canonical batch bytes/hashes.
	event := validEvent(7)
	raw := batchJSON(t, []map[string]any{event}, testDeviceUUID, "2026-12-12T12:00:07Z", 0)
	fast, ok := parseBatchFast(raw)
	if !ok {
		t.Fatal("canonical compact batch did not take fast path")
	}
	slow, err := parseBatchSlow(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(fast.CanonicalBytes) {
		t.Fatalf("fast canonical bytes are not valid JSON: %s", fast.CanonicalBytes)
	}
	t165CompareParsedBatches(t, fast, slow)
}
