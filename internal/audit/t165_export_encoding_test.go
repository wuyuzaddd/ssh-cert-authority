package audit

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestT165AppendJSONQuotedMatchesJSONMarshalUTF8(t *testing.T) {
	cases := []string{
		"",
		"plain-ascii-0123456789",
		`quote"backslash\`,
		"controls:\b\f\n\r\t\x00\x01\x1f\x7f",
		"html:<>&",
		"unicode:café-日本語-😀",
		"line separators:\u2028\u2029",
		"invalid utf8:" + string([]byte{0xff, 'a', 0xc3}),
		"mixed:é-<>&-\b-\u2028-" + string([]byte{0x80}),
	}
	for _, value := range cases {
		want, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("json.Marshal(%q): %v", value, err)
		}
		got := appendJSONQuoted(nil, value)
		if !bytes.Equal(got, want) {
			t.Fatalf("appendJSONQuoted(%q) = %s, want %s", value, got, want)
		}
	}
}

func TestT165AppendExportRecordQuotesFieldsLikeJSONMarshal(t *testing.T) {
	record := ExportRecord{
		RecordType:     ExportRecordTypeEvent,
		Event:          json.RawMessage(`{"EventID":"e"}`),
		ChainSeq:       1,
		PrevRecordHash: "café-\b-\u2028",
		RecordHash:     "hash-\x01-<>&-" + string([]byte{0xff}),
		BatchID:        "id-\t-\u2029-😀",
	}
	got, err := AppendExportRecord(nil, record)
	if err != nil {
		t.Fatalf("AppendExportRecord: %v", err)
	}
	type orderedRecord struct {
		RecordType     string          `json:"record_type"`
		Event          json.RawMessage `json:"event"`
		ChainSeq       int64           `json:"chain_seq"`
		PrevRecordHash string          `json:"prev_record_hash"`
		RecordHash     string          `json:"record_hash"`
		BatchID        string          `json:"batch_id,omitempty"`
	}
	want, err := json.Marshal(orderedRecord{
		RecordType:     record.RecordType,
		Event:          record.Event,
		ChainSeq:       record.ChainSeq,
		PrevRecordHash: record.PrevRecordHash,
		RecordHash:     record.RecordHash,
		BatchID:        record.BatchID,
	})
	if err != nil {
		t.Fatalf("json.Marshal ordered record: %v", err)
	}
	want = append(want, '\n')
	if !bytes.Equal(got, want) {
		t.Fatalf("AppendExportRecord quote mismatch:\n got=%s\nwant=%s", got, want)
	}
}
