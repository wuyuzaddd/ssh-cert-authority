package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestT166PrepareEventPreferredMatchesGeneric(t *testing.T) {
	raw, err := json.Marshal(validEvent(0))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	row := Event{
		EventID:       "10000000-0000-4000-8000-000000000001",
		SchemaVersion: SchemaVersion,
		RequestID:     "20000000-0000-4000-8000-000000000001",
		EventType:     EventTypeRequestReceived,
		EventTime:     at,
		RecordedAt:    at,
		Payload:       raw,
	}
	generic, err := PrepareEvent(row)
	if err != nil {
		t.Fatal(err)
	}
	fast, err := PrepareEventPreferred(row)
	if err != nil {
		t.Fatal(err)
	}
	genJSON, _ := generic.JSON()
	fastJSON, _ := fast.JSON()
	if !bytes.Equal(genJSON, fastJSON) {
		t.Fatalf("preferred projected JSON differs:\n%s\n%s", genJSON, fastJSON)
	}
	prev := GenesisHash
	genHash, _ := generic.RecordHash(prev)
	fastHash, _ := fast.RecordHash(prev)
	if genHash != fastHash {
		t.Fatalf("preferred hash %s != generic %s", fastHash, genHash)
	}
	// Non-current projection and non-fast payloads fall back to generic with
	// identical results.
	legacy := row
	legacy.ProjectionVersion = ProjectionVersionLegacy
	if _, err := PrepareEventPreferred(legacy); err != nil {
		t.Fatal(err)
	}
	whitespace := row
	whitespace.Payload = []byte(strings.Replace(string(raw), `",`, `", `, 1))
	g, err := PrepareEvent(whitespace)
	if err != nil {
		t.Fatal(err)
	}
	f, err := PrepareEventPreferred(whitespace)
	if err != nil {
		t.Fatal(err)
	}
	gh, _ := g.RecordHash(prev)
	fh, _ := f.RecordHash(prev)
	if gh != fh {
		t.Fatalf("fallback hash %s != generic %s", fh, gh)
	}
}
