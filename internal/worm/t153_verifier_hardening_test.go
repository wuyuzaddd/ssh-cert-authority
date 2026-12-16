package worm

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T153: the offline verifier is the last fail-closed boundary for the WORM
// export. It must not accept a file merely because the hash chain is internally
// consistent: header/event schema, server-owned chain fields on the event
// object, canonical timestamp normalization, strict JSON and manifest/files
// agreement are all part of the T146 verifier contract.

func t153ReadExportLines(t *testing.T, path string) (map[string]any, []map[string]any) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) < 2 {
		t.Fatalf("export file has %d lines, want header plus record", len(lines))
	}
	var header map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		t.Fatal(err)
	}
	records := make([]map[string]any, 0, len(lines)-1)
	for _, line := range lines[1:] {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return header, records
}

func t153WriteExportLines(t *testing.T, path string, header map[string]any, records []map[string]any) {
	t.Helper()
	var builder strings.Builder
	raw, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	builder.Write(raw)
	builder.WriteByte('\n')
	for _, record := range records {
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		builder.Write(raw)
		builder.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(builder.String()), 0o640); err != nil {
		t.Fatal(err)
	}
	checksum, err := fileChecksum(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sha256", []byte(checksum+"  "+filepath.Base(path)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
}

// t153SealExport recomputes every chain hash from the event objects so a test
// mutation cannot be caught by the checksum or record-hash check alone.
func t153SealExport(t *testing.T, path string) {
	t.Helper()
	header, records := t153ReadExportLines(t, path)
	prev, _ := header["prev_record_hash"].(string)
	seq := int64(header["start_seq"].(float64))
	for _, record := range records {
		event, ok := record["event"].(map[string]any)
		if !ok {
			t.Fatalf("record event is not an object: %v", record)
		}
		event["Prev_Record_Hash"] = prev
		rawEvent, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := audit.RecordHash(rawEvent, prev)
		if err != nil {
			t.Fatal(err)
		}
		event["Record_Hash"] = hash
		record["event"] = event
		record["chain_seq"] = seq
		record["prev_record_hash"] = prev
		record["record_hash"] = hash
		prev = hash
		seq++
	}
	header["end_seq"] = seq - 1
	header["head_hash"] = prev
	header["event_count"] = len(records)
	t153WriteExportLines(t, path, header, records)
}

func t153CAFilePath(t *testing.T) (string, string) {
	t.Helper()
	dir, _ := t61ExportFixture(t)
	return dir, filepath.Join(dir, "audit-v1-ca-000000000003.jsonl")
}

func TestT153VerifyFileRejectsEventChainFieldMismatch(t *testing.T) {
	_, path := t153CAFilePath(t)
	header, records := t153ReadExportLines(t, path)
	event := records[0]["event"].(map[string]any)
	recordHash := event["Record_Hash"].(string)
	if recordHash == strings.Repeat("a", 64) {
		t.Fatal("fixture already has the tampered hash")
	}
	event["Record_Hash"] = strings.Repeat("a", 64)
	t153WriteExportLines(t, path, header, records)

	if _, err := VerifyFile(path, ""); err == nil {
		t.Fatal("VerifyFile accepted an exported event whose Record_Hash differs from the record chain column")
	} else if !strings.Contains(err.Error(), "Record_Hash") && !strings.Contains(err.Error(), "record_hash") {
		t.Fatalf("VerifyFile error = %v, want an event chain-field mismatch", err)
	}
}

func TestT153VerifyFileRejectsSchemaInvalidOrUnknownEventFields(t *testing.T) {
	_, path := t153CAFilePath(t)
	header, records := t153ReadExportLines(t, path)
	event := records[0]["event"].(map[string]any)
	event["Unknown_Field"] = "not-part-of-the-contract"
	t153WriteExportLines(t, path, header, records)
	t153SealExport(t, path)

	if _, err := VerifyFile(path, ""); err == nil {
		t.Fatal("VerifyFile accepted an exported event with an unknown contract field and recomputed chain")
	} else if !strings.Contains(err.Error(), "Unknown_Field") && !strings.Contains(err.Error(), "additional property") {
		t.Fatalf("VerifyFile error = %v, want a schema rejection", err)
	}
}

func TestT153VerifyFileRejectsNonCanonicalProjectedTimestamps(t *testing.T) {
	_, path := t153CAFilePath(t)
	header, records := t153ReadExportLines(t, path)
	event := records[0]["event"].(map[string]any)
	event["EventTime"] = "2026-12-12T12:00:00.123456789Z"
	t153WriteExportLines(t, path, header, records)
	t153SealExport(t, path)

	if _, err := VerifyFile(path, ""); err == nil {
		t.Fatal("VerifyFile accepted an exported event timestamp that is not UTC microsecond-normalized")
	} else if !strings.Contains(err.Error(), "EventTime") {
		t.Fatalf("VerifyFile error = %v, want an EventTime canonicalization failure", err)
	}
}

func TestT153VerifyFileRejectsDuplicateAndUnknownJSONFields(t *testing.T) {
	t.Run("unknown header field", func(t *testing.T) {
		_, path := t153CAFilePath(t)
		header, records := t153ReadExportLines(t, path)
		header["untrusted_extra"] = true
		t153WriteExportLines(t, path, header, records)
		if _, err := VerifyFile(path, ""); err == nil {
			t.Fatal("VerifyFile accepted an unknown header field")
		} else if !strings.Contains(err.Error(), "untrusted_extra") && !strings.Contains(err.Error(), "unknown") {
			t.Fatalf("VerifyFile error = %v, want an unknown header field rejection", err)
		}
	})

	t.Run("duplicate header key", func(t *testing.T) {
		_, path := t153CAFilePath(t)
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitN(string(body), "\n", 2)
		lines[0] = strings.Replace(lines[0], `"format_version":1`, `"format_version":1,"format_version":1`, 1)
		duplicated := lines[0] + "\n" + lines[1]
		if err := os.WriteFile(path, []byte(duplicated), 0o640); err != nil {
			t.Fatal(err)
		}
		checksum, err := fileChecksum(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".sha256", []byte(checksum+"  "+filepath.Base(path)+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyFile(path, ""); err == nil {
			t.Fatal("VerifyFile accepted a duplicate JSON key in the header")
		}
	})

	t.Run("unknown record field", func(t *testing.T) {
		_, path := t153CAFilePath(t)
		header, records := t153ReadExportLines(t, path)
		records[0]["untrusted_extra"] = true
		t153WriteExportLines(t, path, header, records)
		if _, err := VerifyFile(path, ""); err == nil {
			t.Fatal("VerifyFile accepted an unknown record-line field")
		}
	})
}

func TestT153VerifierRejectsReorderedAcceptedBatchMembers(t *testing.T) {
	private, publicPEM := t62Key(t)
	signed := t62Batch(t, private, t62Device1, "b0000000-0000-4000-8000-000000000153", []map[string]any{
		t62Event(0, 300), t62Event(1, 301),
	})
	lookup := NewDeviceKeyring(map[string][]string{t62Device1: {publicPEM}}).LookupFunc()

	// The signed batch order is [event0, event1]; export them in the opposite
	// order with a valid recomputed chain. Both events are members, but the
	// member order no longer matches the signed wire order.
	_, path := t62WriteBatchFile(t, t.TempDir(), "audit-v1-batch-"+signed.BatchID+".jsonl",
		signed, []map[string]any{t62Event(1, 301), t62Event(0, 300)}, 1, audit.GenesisHash)
	err := t62Verify(t, path, lookup)
	if err == nil {
		t.Fatal("verifier accepted a batch whose exported member order differs from the signed order")
	}
	if !strings.Contains(err.Error(), "order") {
		t.Fatalf("verifier error = %v, want a member-order rejection", err)
	}
}

func TestT153VerifyFileRejectsNonNormalizedSignedCanonicalTimestamps(t *testing.T) {
	private, publicPEM := t62Key(t)
	event := t62EventAt(0, 300, "2026-12-12T20:00:00+08:00")
	batchID := "b0000000-0000-4000-8000-000000000154"
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": t62Device1,
		"sent_at":     "2026-12-12T20:00:00+08:00",
		"events":      []any{event},
	})
	if err != nil {
		t.Fatal(err)
	}
	header := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		RecordType:     audit.ExportRecordTypeBatchHeader,
		Source:         audit.ExportSourceDevice,
		BatchID:        batchID,
		DeviceUUID:     t62Device1,
		BatchHash:      audit.SHA256Hex(canonical),
		CanonicalBytes: base64.StdEncoding.EncodeToString(canonical),
		Signature: &audit.BatchSignature{
			Algorithm: "ED25519",
			KeyID:     t62Device1,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			SignedAt:  "2026-12-12T20:00:00+08:00",
			BatchHash: audit.SHA256Hex(canonical),
		},
		ReceivedAt:     "2026-12-12T12:00:00Z",
		StartSeq:       1,
		EndSeq:         1,
		PrevRecordHash: audit.GenesisHash,
		EventCount:     1,
	}
	normalized := cloneEvent(t, event)
	normalized["EventTime"] = "2026-12-12T12:00:00Z"
	normalized["RecordedAt"] = "2026-12-12T12:00:00Z"
	eventMap := cloneEvent(t, normalized)
	eventMap["Prev_Record_Hash"] = audit.GenesisHash
	projected, err := audit.CanonicalizeValue(eventMap)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := audit.RecordHash(projected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	eventMap["Record_Hash"] = hash
	projected, err = audit.CanonicalizeValue(eventMap)
	if err != nil {
		t.Fatal(err)
	}
	header.HeadHash = hash
	headerLine, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	recordLine, err := audit.EncodeExportRecord(audit.ExportRecord{
		RecordType:     audit.ExportRecordTypeEvent,
		Event:          projected,
		ChainSeq:       1,
		PrevRecordHash: audit.GenesisHash,
		RecordHash:     hash,
		BatchID:        batchID,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit-v1-batch-"+batchID+".jsonl")
	if err := os.WriteFile(path, append(headerLine, recordLine...), 0o640); err != nil {
		t.Fatal(err)
	}
	lookup := NewDeviceKeyring(map[string][]string{t62Device1: {publicPEM}}).LookupFunc()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyStreamWithKeys(strings.NewReader(string(data)), lookup); err == nil {
		t.Fatal("verifier accepted non-normalized signed canonical timestamps")
	}
}

func TestT153VerifyDirectoryRejectsManifestTampering(t *testing.T) {
	t.Run("unsorted manifest", func(t *testing.T) {
		dir, publicPEM := t61ExportFixture(t)
		manifestPath := filepath.Join(dir, ManifestFileName)
		body, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("fixture manifest lines = %d, want 2", len(lines))
		}
		unsorted := lines[1] + "\n" + lines[0] + "\n"
		if err := os.WriteFile(manifestPath, []byte(unsorted), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyDirectory(dir, publicPEM); err == nil {
			t.Fatal("VerifyDirectory accepted an unsorted manifest")
		}
	})

	t.Run("unknown manifest field", func(t *testing.T) {
		dir, publicPEM := t61ExportFixture(t)
		manifestPath := filepath.Join(dir, ManifestFileName)
		body, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
		var entry map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
			t.Fatal(err)
		}
		entry["unexpected"] = true
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		lines[0] = string(raw)
		if err := os.WriteFile(manifestPath, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyDirectory(dir, publicPEM); err == nil {
			t.Fatal("VerifyDirectory accepted an unknown manifest field")
		}
	})

	t.Run("unlisted export file", func(t *testing.T) {
		dir, publicPEM := t61ExportFixture(t)
		manifest, err := LoadManifest(dir)
		if err != nil {
			t.Fatal(err)
		}
		source := filepath.Join(dir, manifest.Entries[0].FileName)
		extra := filepath.Join(dir, "audit-v1-extra.jsonl")
		if err := os.Link(source, extra); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(source + ".sha256")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extra+".sha256", body, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyDirectory(dir, publicPEM); err == nil {
			t.Fatal("VerifyDirectory accepted an unlisted export file")
		}
	})
}

func cloneEvent(t *testing.T, event map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
