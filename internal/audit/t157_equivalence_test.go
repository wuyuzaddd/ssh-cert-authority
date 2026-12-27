package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestT157PreparedEventMatchesProjectEventAndRecordHash(t *testing.T) {
	base := time.Date(2026, 12, 18, 1, 2, 3, 456789123, time.UTC)
	for _, version := range []int{ProjectionVersionLegacy, ProjectionVersionV14, ProjectionVersionCurrent} {
		event := Event{
			EventID:           "e1570000-0000-4000-8000-000000000001",
			SchemaVersion:     SchemaVersion,
			RequestID:         "71570000-0000-4000-8000-000000000001",
			EventType:         EventTypeRequestReceived,
			EventTime:         base,
			RecordedAt:        base.Add(time.Millisecond),
			ProjectionVersion: version,
			Payload: []byte(`{
				"SchemaVersion":"1.0",
				"EventID":"e1570000-0000-4000-8000-000000000001",
				"RequestID":"71570000-0000-4000-8000-000000000001",
				"EventType":"REQUEST_RECEIVED",
				"EventTime":"2026-12-18T01:02:03.456789123Z",
				"RecordedAt":"2026-12-18T01:02:03.457789123Z",
				"ConnectionMode":"DIRECT",
				"Subject_UUID":"a1570000-0000-4000-8000-000000000001",
				"Subject_Account":"alice@example.com",
				"Subject_Type":"HUMAN",
				"Initiator_UUID":"c1570000-0000-4000-8000-000000000001",
				"Initiator_Hostname":"cli-alice",
				"Initiator_IP":"10.0.0.10",
				"Target_UUID":"81570000-0000-4000-8000-000000000001",
				"Target_Hostname":"prod-db",
				"Target_IP":"10.0.0.20",
				"App_Context":"ssh",
				"App_Context_Source":"DECLARED",
				"Principals":["alice","<ops&>"],
				"TTL_Seconds":300,
				"Request_Origin":"CLI",
				"Internal_Field":"dropped",
				"Record_Hash":"stale",
				"Prev_Record_Hash":"stale-prev"
			}`),
		}
		projected, err := ProjectEvent(event)
		if err != nil {
			t.Fatalf("ProjectEvent v%d: %v", version, err)
		}
		prepared, err := PrepareEvent(event)
		if err != nil {
			t.Fatalf("PrepareEvent v%d: %v", version, err)
		}
		encoded, err := prepared.JSON()
		if err != nil {
			t.Fatalf("PreparedEvent.JSON v%d: %v", version, err)
		}
		if !bytes.Equal(encoded, projected) {
			t.Fatalf("v%d prepared JSON != ProjectEvent:\n%s\n%s", version, encoded, projected)
		}
		const prev = "1111111111111111111111111111111111111111111111111111111111111111"
		wantHash, err := RecordHash(projected, prev)
		if err != nil {
			t.Fatalf("RecordHash v%d: %v", version, err)
		}
		gotHash, err := prepared.RecordHash(prev)
		if err != nil {
			t.Fatalf("PreparedEvent.RecordHash v%d: %v", version, err)
		}
		if gotHash != wantHash {
			t.Fatalf("v%d prepared hash = %s, want %s", version, gotHash, wantHash)
		}
		directHash, err := ProjectEventHash(event, prev)
		if err != nil || directHash != wantHash {
			t.Fatalf("v%d ProjectEventHash = %s, %v; want %s", version, directHash, err, wantHash)
		}
	}
}

func TestT157CanonicalizationMatchesIndependentReference(t *testing.T) {
	// UTF-16 code-unit order differs from UTF-8 byte order for these keys:
	// U+1F600 encodes as D83D DE00, which precedes U+E000.
	value := map[string]any{
		"\uE000":     "private-use",
		"\U0001F600": "emoji",
		"a":          "quote\"slash\\control\u0001\n\t<&>",
		"b":          []any{true, false, nil, json.Number("1.0"), json.Number("1e21")},
	}
	got, err := CanonicalizeValue(value)
	if err != nil {
		t.Fatalf("CanonicalizeValue: %v", err)
	}
	want := `{"a":"quote\"slash\\control\u0001\n\t<&>","b":[true,false,null,1,1e+21],"\u{1F600}":"emoji","\uE000":"private-use"}`
	// Replace the Go escape above with the literal UTF-8 characters the JCS
	// writer must emit (it does not \u-escape non-control characters).
	want = strings.ReplaceAll(want, `\u{1F600}`, "\U0001F600")
	want = strings.ReplaceAll(want, `\uE000`, "\uE000")
	if string(got) != want {
		t.Fatalf("CanonicalizeValue = %s, want %s", got, want)
	}
}

func TestT157ParseBatchCanonicalBytesMatchIndependentReference(t *testing.T) {
	raw := batchJSON(t, []map[string]any{
		validEvent(0),
		validEvent(1),
	}, testDeviceUUID, "2026-12-12T12:00:00+02:00", 0)
	parsed, err := ParseBatch(raw)
	if err != nil {
		t.Fatalf("ParseBatch: %v", err)
	}
	events := make([]any, len(parsed.Events))
	for i := range parsed.Events {
		value, err := decodeCanonicalValue(parsed.Events[i].Payload)
		if err != nil {
			t.Fatalf("decode event %d: %v", i, err)
		}
		events[i] = value
	}
	reference, err := CanonicalizeValue(map[string]any{
		"batch_id":    parsed.BatchID,
		"device_uuid": parsed.DeviceUUID,
		"sent_at":     parsed.SentAt.UTC().Format(time.RFC3339Nano),
		"events":      events,
	})
	if err != nil {
		t.Fatalf("reference canonicalization: %v", err)
	}
	if !bytes.Equal(parsed.CanonicalBytes, reference) {
		t.Fatalf("ParseBatch canonical bytes differ:\nparse=%s\nref=%s", parsed.CanonicalBytes, reference)
	}
}

func TestT157CanonicalParserStrictInput(t *testing.T) {
	for _, raw := range []string{
		`{"a":1,"a":2}`,
		`{"a":1}{"b":2}`,
		`{"a":01}`,
		`{"a":1.}`,
		`{"a":1e}`,
		`{"a":"\x"}`,
		`{"a":"` + "\x01" + `"}`,
		`{"a" 1}`,
		`{"a":1`,
		`[1,2`,
		`tru`,
	} {
		if _, err := CanonicalJSON([]byte(raw)); err == nil {
			t.Fatalf("CanonicalJSON accepted invalid input %q", raw)
		}
	}
	// Escapes, surrogate pairs and leading/trailing whitespace remain accepted.
	got, err := CanonicalJSON([]byte(" \n {\"emoji\":\"\\ud83d\\ude00\",\"slash\":\"\\/\"} \t"))
	if err != nil {
		t.Fatalf("CanonicalJSON valid escaped input: %v", err)
	}
	if string(got) != `{"emoji":"😀","slash":"/"}` {
		t.Fatalf("canonical escaped output = %s", got)
	}
}
