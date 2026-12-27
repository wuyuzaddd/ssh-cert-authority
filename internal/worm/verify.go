package worm

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// VerifiedFile is one export file that passed verification.
type VerifiedFile struct {
	Path     string
	Checksum string
	*audit.ExportFile
}

// VerifyStream verifies one JSONL export stream (header first) from the
// implicit {1, genesis} anchor. A stream that starts at a non-genesis purge
// anchor requires VerifyStreamFrom or VerifyStreamFromWithKeys with the
// independently persisted anchor; the header's own anchor is not trusted.
func VerifyStream(reader io.Reader, publicKeyPEM string) (*VerifiedFile, error) {
	return VerifyStreamFrom(reader, publicKeyPEM, audit.GenesisAnchor())
}

// VerifyStreamFrom verifies one JSONL export stream from an explicit anchor.
func VerifyStreamFrom(reader io.Reader, publicKeyPEM string, anchor audit.ChainAnchor) (*VerifiedFile, error) {
	return VerifyStreamFromWithKeys(reader, audit.SingleDeviceKey(publicKeyPEM), anchor)
}

// VerifyStreamWithKeys verifies one JSONL export stream from the implicit
// {1, genesis} anchor with per-device, per-rotation public-key lookup.
func VerifyStreamWithKeys(reader io.Reader, lookup audit.DeviceKeyLookup) (*VerifiedFile, error) {
	return VerifyStreamFromWithKeys(reader, lookup, audit.GenesisAnchor())
}

// VerifyStreamFromWithKeys verifies one JSONL export stream from an explicit
// anchor with per-device, per-rotation public-key lookup.
func VerifyStreamFromWithKeys(reader io.Reader, lookup audit.DeviceKeyLookup, anchor audit.ChainAnchor) (*VerifiedFile, error) {
	file, err := audit.ReadExportFileWithKeys(reader, lookup)
	if err != nil {
		return nil, err
	}
	if issue := audit.VerifyExportChain([]*audit.ExportFile{file}, anchor); issue != nil {
		return nil, issue
	}
	return &VerifiedFile{ExportFile: file}, nil
}

// VerifyFile checks one export file against its detached .sha256 sidecar,
// verifies every event, and requires the file to start at the implicit
// {1, genesis} anchor. A non-genesis file requires VerifyFileFrom or
// VerifyFileFromWithKeys with the independently persisted anchor; the header's
// own anchor is not trusted.
func VerifyFile(path, publicKeyPEM string) (*VerifiedFile, error) {
	return VerifyFileFrom(path, publicKeyPEM, audit.GenesisAnchor())
}

// VerifyFileFrom checks one export file from an explicit anchor.
func VerifyFileFrom(path, publicKeyPEM string, anchor audit.ChainAnchor) (*VerifiedFile, error) {
	return VerifyFileFromWithKeys(path, audit.SingleDeviceKey(publicKeyPEM), anchor)
}

// VerifyFileWithKeys is VerifyFile with per-device, per-rotation key lookup.
func VerifyFileWithKeys(path string, lookup audit.DeviceKeyLookup) (*VerifiedFile, error) {
	return VerifyFileFromWithKeys(path, lookup, audit.GenesisAnchor())
}

// VerifyFileFromWithKeys is VerifyFileFrom with per-device, per-rotation key
// lookup.
func VerifyFileFromWithKeys(path string, lookup audit.DeviceKeyLookup, anchor audit.ChainAnchor) (*VerifiedFile, error) {
	file, err := verifyFileWithKeys(path, lookup)
	if err != nil {
		return nil, err
	}
	if issue := audit.VerifyExportChain([]*audit.ExportFile{file.ExportFile}, anchor); issue != nil {
		return nil, fmt.Errorf("%s: %w", path, issue)
	}
	return file, nil
}

// verifyFileWithKeys reads and verifies one export file without applying a
// single-file anchor; directory verification applies the cross-file anchor to
// the ordered files instead.
func verifyFileWithKeys(path string, lookup audit.DeviceKeyLookup) (*VerifiedFile, error) {
	handle, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer handle.Close()

	hasher := sha256.New()
	file, err := audit.ReadExportFileWithKeys(io.TeeReader(handle, hasher), lookup)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	checksum := hex.EncodeToString(hasher.Sum(nil))

	sidecar, err := os.ReadFile(path + ".sha256")
	if err != nil {
		return nil, fmt.Errorf("read checksum for %s: %w", path, err)
	}
	fields := strings.Fields(string(sidecar))
	if len(fields) < 1 {
		return nil, fmt.Errorf("checksum for %s is empty", path)
	}
	if fields[0] != checksum || !validLowerHex64(fields[0]) {
		return nil, fmt.Errorf("checksum mismatch for %s", path)
	}
	return &VerifiedFile{Path: path, Checksum: checksum, ExportFile: file}, nil
}

// VerifyDirectory verifies every exported file of dir and the cross-file ordering
// recorded in manifest.jsonl, starting from genesis.
func VerifyDirectory(dir, publicKeyPEM string) ([]*VerifiedFile, error) {
	return VerifyDirectoryWithKeys(dir, audit.SingleDeviceKey(publicKeyPEM))
}

// VerifyDirectoryWithKeys verifies every exported file of dir with per-device
// key lookup, so one directory can contain batches from several devices.
func VerifyDirectoryWithKeys(dir string, lookup audit.DeviceKeyLookup) ([]*VerifiedFile, error) {
	return VerifyDirectoryFromWithKeys(dir, lookup, audit.GenesisAnchor())
}

// VerifyDirectoryFrom is VerifyDirectory with an explicit purge anchor: the first
// file must link to anchor.StartHash and start at anchor.StartSeq. Every later
// file must continue exactly where its predecessor ended.
func VerifyDirectoryFrom(dir, publicKeyPEM string, anchor audit.ChainAnchor) ([]*VerifiedFile, error) {
	return VerifyDirectoryFromWithKeys(dir, audit.SingleDeviceKey(publicKeyPEM), anchor)
}

// VerifyDirectoryFromWithKeys is VerifyDirectoryFrom with per-device key lookup.
func VerifyDirectoryFromWithKeys(dir string, lookup audit.DeviceKeyLookup, anchor audit.ChainAnchor) ([]*VerifiedFile, error) {
	manifest, err := loadOrDeriveManifest(dir)
	if err != nil {
		return nil, err
	}
	if len(manifest.Entries) == 0 {
		return nil, nil
	}
	if err := verifyManifestCoversDirectory(dir, manifest); err != nil {
		return nil, err
	}

	files := make([]*VerifiedFile, 0, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		path := filepath.Join(dir, entry.FileName)
		file, err := verifyFileWithKeys(path, lookup)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(entry.SHA256, file.Checksum) {
			return nil, fmt.Errorf("manifest checksum for %s is %s, file is %s",
				entry.FileName, entry.SHA256, file.Checksum)
		}
		if err := entry.MatchesHeader(file.Header); err != nil {
			return nil, err
		}
		files = append(files, file)
	}

	exportFiles := make([]*audit.ExportFile, 0, len(files))
	for _, file := range files {
		exportFiles = append(exportFiles, file.ExportFile)
	}
	if issue := audit.VerifyExportChain(exportFiles, anchor); issue != nil {
		return nil, issue
	}
	return files, nil
}

// verifyManifestCoversDirectory proves the derived index and the actual export
// files agree in both directions. A manifest that silently ignores an extra
// JSONL shard could otherwise hide an omitted or duplicated export unit.
func verifyManifestCoversDirectory(dir string, manifest *Manifest) error {
	paths, err := filepath.Glob(filepath.Join(dir, "audit-v1-*.jsonl"))
	if err != nil {
		return err
	}
	listed := make(map[string]struct{}, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		if _, duplicate := listed[entry.FileName]; duplicate {
			return fmt.Errorf("manifest lists file %s more than once", entry.FileName)
		}
		listed[entry.FileName] = struct{}{}
	}
	for _, path := range paths {
		name := filepath.Base(path)
		if _, ok := listed[name]; !ok {
			return fmt.Errorf("export file %s is not listed in manifest.jsonl", name)
		}
	}
	return nil
}

// loadOrDeriveManifest reads manifest.jsonl. When it is absent (a directory
// written before the manifest existed, or one rebuilt from files) the index is
// derived from the file headers, which carry every field the manifest needs.
func loadOrDeriveManifest(dir string) (*Manifest, error) {
	manifest, err := LoadManifest(dir)
	if err != nil {
		return nil, err
	}
	if len(manifest.Entries) > 0 {
		return manifest, nil
	}
	paths, err := filepath.Glob(filepath.Join(dir, "audit-v1-*.jsonl"))
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		header, err := readExportHeader(path)
		if err != nil {
			return nil, err
		}
		checksum, err := fileChecksum(path)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(path)
		manifest.Upsert(EntryFromHeader(name, checksum, header))
	}
	manifest.Sort()
	return manifest, nil
}

// VerifyDirectoryStreamFromWithKeys verifies every export file and the
// cross-file manifest/chain order exactly like VerifyDirectoryFromWithKeys, but
// streams one verified file to fn at a time instead of retaining every decoded
// event record in memory. Large full-profile directories (millions of events)
// can therefore be verified within a bounded RSS budget. fn must not retain
// file buffers after returning.
func VerifyDirectoryStreamFromWithKeys(dir string, lookup audit.DeviceKeyLookup, anchor audit.ChainAnchor, fn func(*VerifiedFile) error) (int, error) {
	manifest, err := loadOrDeriveManifest(dir)
	if err != nil {
		return 0, err
	}
	if len(manifest.Entries) == 0 {
		return 0, nil
	}
	if err := verifyManifestCoversDirectory(dir, manifest); err != nil {
		return 0, err
	}
	anchor = anchor.Normalize()
	seenBatch := make(map[string]int64, len(manifest.Entries))
	var prevHeader *audit.ExportHeader
	count := 0
	for index, entry := range manifest.Entries {
		path := filepath.Join(dir, entry.FileName)
		file, err := verifyFileWithKeys(path, lookup)
		if err != nil {
			return count, err
		}
		if !strings.EqualFold(entry.SHA256, file.Checksum) {
			return count, fmt.Errorf("manifest checksum for %s is %s, file is %s",
				entry.FileName, entry.SHA256, file.Checksum)
		}
		if err := entry.MatchesHeader(file.Header); err != nil {
			return count, err
		}
		header := file.Header
		if index == 0 {
			if header.PrevRecordHash != anchor.StartHash {
				return count, &audit.Issue{
					ChainSeq: header.StartSeq,
					EventID:  "export-anchor",
					Kind:     audit.BreakPrevHash,
					Reason: fmt.Sprintf("first export file links to %s, want the purge anchor %s",
						header.PrevRecordHash, anchor.StartHash),
				}
			}
			if header.StartSeq != anchor.StartSeq {
				return count, &audit.Issue{
					ChainSeq: header.StartSeq,
					EventID:  "export-anchor",
					Kind:     audit.BreakSequence,
					Reason: fmt.Sprintf("first export file starts at chain_seq %d, want the purge anchor %d",
						header.StartSeq, anchor.StartSeq),
				}
			}
		} else {
			if header.StartSeq != prevHeader.EndSeq+1 {
				return count, &audit.Issue{
					Index:    index,
					ChainSeq: header.StartSeq,
					EventID:  "export-order",
					Kind:     audit.BreakSequence,
					Reason: fmt.Sprintf("file starts at chain_seq %d, want %d after the previous file",
						header.StartSeq, prevHeader.EndSeq+1),
				}
			}
			if header.PrevRecordHash != prevHeader.HeadHash {
				return count, &audit.Issue{
					Index:    index,
					ChainSeq: header.StartSeq,
					EventID:  "export-order",
					Kind:     audit.BreakPrevHash,
					Reason: fmt.Sprintf("file links to %s, want the previous head %s",
						header.PrevRecordHash, prevHeader.HeadHash),
				}
			}
		}
		if header.BatchID != "" {
			batchKey := audit.UUIDValueKey(header.BatchID)
			if first, ok := seenBatch[batchKey]; ok {
				return count, &audit.Issue{
					Index:    index,
					ChainSeq: header.StartSeq,
					EventID:  header.BatchID,
					Kind:     audit.BreakBatchCanonical,
					Reason: fmt.Sprintf("batch %s is exported twice (chain_seq %d and %d)",
						header.BatchID, first, header.StartSeq),
				}
			}
			seenBatch[batchKey] = header.StartSeq
		}
		if fn != nil {
			if err := fn(file); err != nil {
				return count, err
			}
		}
		headerCopy := header
		prevHeader = &headerCopy
		count++
	}
	return count, nil
}

// PurgeFiles removes WORM JSONL files older than retention. Deletion is only
// allowed after the WORM retention window; the caller must pass the configured
// seven-year cutoff. Removing a file also drops its manifest entry, so the
// remaining index still verifies. Returns the number of files removed.
//
// The whole glob/delete/manifest-rewrite path holds the shared export directory
// lock, the same flock the exporter uses. Without it a purge could load the
// manifest, an exporter could add a new file entry, and the purge would save
// its stale copy and drop that entry (a lost update). The Postgres advisory lock
// does not cover this pure filesystem path.
func PurgeFiles(dir string, before time.Time) (int, error) {
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	removed := 0
	err := withExportDirLock(dir, func() error {
		paths, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
		if err != nil {
			return err
		}
		manifest, err := LoadManifest(dir)
		if err != nil {
			return err
		}
		manifestChanged := false
		for _, path := range paths {
			name := filepath.Base(path)
			if name == ManifestFileName {
				continue
			}
			info, err := os.Stat(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return err
			}
			if !info.ModTime().Before(before) {
				continue
			}
			if err := os.Remove(path); err != nil {
				return err
			}
			_ = os.Remove(path + ".sha256")
			manifestChanged = manifest.Remove(name) || manifestChanged
			removed++
		}
		if removed > 0 {
			if err := syncDir(dir); err != nil {
				return err
			}
		}
		if manifestChanged {
			if err := manifest.Save(dir); err != nil {
				return err
			}
		}
		return nil
	})
	return removed, err
}

// FirstLine returns the first line of reader plus a reader that replays it
// followed by the rest of the stream. The offline verifier uses it to choose the
// file format without buffering the whole input.
func FirstLine(reader io.Reader) ([]byte, io.Reader, error) {
	buffered := bufio.NewReaderSize(reader, 64*1024)
	var first bytes.Buffer
	for {
		chunk, err := buffered.ReadSlice('\n')
		first.Write(chunk)
		if first.Len() > audit.MaxExportLineBytes {
			return nil, nil, errors.New("audit export line exceeds the maximum export line size")
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err != nil && !errors.Is(err, io.EOF):
			return nil, nil, err
		}
		break
	}
	line := first.Bytes()
	return line, io.MultiReader(bytes.NewReader(line), buffered), nil
}

// IsExportFileStream reports whether the first line is a T61 export header
// rather than a legacy single-record envelope.
func IsExportFileStream(firstLine []byte) bool {
	trimmed := bytes.TrimSpace(firstLine)
	if len(trimmed) == 0 {
		return false
	}
	var probe struct {
		RecordType string `json:"record_type"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return false
	}
	return probe.RecordType == audit.ExportRecordTypeBatchHeader ||
		probe.RecordType == audit.ExportRecordTypeAnchorHeader
}
