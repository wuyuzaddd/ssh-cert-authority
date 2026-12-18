package audit

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func t157BenchRaw(b *testing.B, count int) []byte {
	b.Helper()
	events := make([]map[string]any, count)
	for i := 0; i < count; i++ {
		events[i] = validEvent(i)
	}
	body := map[string]any{
		"batch_id":    "00000000-0000-4000-8000-000000000001",
		"device_uuid": "60000000-0000-4000-8000-000000000001",
		"sent_at":     "2026-12-18T00:00:00Z",
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     "60000000-0000-4000-8000-000000000001",
			"signature":  base64.StdEncoding.EncodeToString(make([]byte, 64)),
			"signed_at":  "2026-12-18T00:00:00Z",
			"batch_hash": SHA256Hex([]byte("placeholder")),
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		b.Fatal(err)
	}
	return raw
}

func BenchmarkT157ParseBatch250(b *testing.B) {
	raw := t157BenchRaw(b, 250)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseBatch(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkT157ParseBatch500(b *testing.B) {
	raw := t157BenchRaw(b, 500)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseBatch(raw); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkT157PreparedEventHash measures the append hot path: payload
// projection plus chain hashing without a JSON decode round trip.
func BenchmarkT157PreparedEventHash500(b *testing.B) {
	raw := t157BenchRaw(b, 500)
	batch, err := ParseBatch(raw)
	if err != nil {
		b.Fatal(err)
	}
	events := make([]Event, len(batch.Events))
	for i, parsed := range batch.Events {
		events[i] = Event{
			EventID:       parsed.EventID,
			SchemaVersion: SchemaVersion,
			RequestID:     parsed.RequestID,
			EventType:     parsed.EventType,
			EventTime:     parsed.EventTime,
			RecordedAt:    parsed.RecordedAt,
			Payload:       parsed.Payload,
			BatchID:       batch.BatchID,
			Source:        "DEVICE",
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		prev := GenesisHash
		for i := range events {
			prepared, err := PrepareEvent(events[i])
			if err != nil {
				b.Fatal(err)
			}
			hash, err := prepared.RecordHash(prev)
			if err != nil {
				b.Fatal(err)
			}
			prev = hash
		}
	}
}

// BenchmarkT157ProjectAndRecordHash500 measures the verifier/backfill path.
func BenchmarkT157ProjectAndRecordHash500(b *testing.B) {
	raw := t157BenchRaw(b, 500)
	batch, err := ParseBatch(raw)
	if err != nil {
		b.Fatal(err)
	}
	events := make([]Event, len(batch.Events))
	for i, parsed := range batch.Events {
		events[i] = Event{
			EventID:       parsed.EventID,
			SchemaVersion: SchemaVersion,
			RequestID:     parsed.RequestID,
			EventType:     parsed.EventType,
			EventTime:     parsed.EventTime,
			RecordedAt:    parsed.RecordedAt,
			Payload:       parsed.Payload,
			BatchID:       batch.BatchID,
			Source:        "DEVICE",
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		prev := GenesisHash
		for i := range events {
			projected, err := ProjectEvent(events[i])
			if err != nil {
				b.Fatal(err)
			}
			hash, err := RecordHash(projected, prev)
			if err != nil {
				b.Fatal(err)
			}
			prev = hash
		}
	}
}
