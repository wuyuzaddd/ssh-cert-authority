package worm

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// ManifestFileName is the cross-file export index. One line per exported file,
// ordered by chain position, so an offline verifier can prove that the files
// form one continuous chain and that no batch was exported twice. It is a
// derived index, not the integrity evidence: every file and its .sha256 sidecar
// is immutable and self-describing (the header carries its own anchor), so the
// manifest can be rebuilt or reordered from the files themselves.
const ManifestFileName = "manifest.jsonl"

// ManifestEntry is one exported file in chain order.
type ManifestEntry struct {
	FileName       string `json:"file_name"`
	SHA256         string `json:"sha256"`
	FormatVersion  int    `json:"format_version"`
	Source         string `json:"source"`
	BatchID        string `json:"batch_id,omitempty"`
	DeviceUUID     string `json:"device_uuid,omitempty"`
	StartSeq       int64  `json:"start_seq"`
	EndSeq         int64  `json:"end_seq"`
	PrevRecordHash string `json:"prev_record_hash"`
	HeadHash       string `json:"head_hash"`
	EventCount     int    `json:"event_count"`
}

// Manifest is the ordered set of exported files.
type Manifest struct {
	Entries []ManifestEntry
}

// LoadManifest reads the manifest of dir. A directory with no manifest (a fresh
// export target, or a directory rebuilt from files) yields an empty manifest.
func LoadManifest(dir string) (*Manifest, error) {
	path := filepath.Join(dir, ManifestFileName)
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return &Manifest{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open export manifest: %w", err)
	}
	defer file.Close()

	manifest := &Manifest{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), audit.MaxExportLineBytes)
	line := 0
	for scanner.Scan() {
		line++
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var entry ManifestEntry
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			return nil, fmt.Errorf("decode export manifest line %d: %w", line, err)
		}
		if strings.TrimSpace(entry.FileName) == "" {
			return nil, fmt.Errorf("export manifest line %d has no file_name", line)
		}
		manifest.Entries = append(manifest.Entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read export manifest: %w", err)
	}
	manifest.Sort()
	return manifest, nil
}

// Sort orders entries by chain position, which is the only valid verification
// order.
func (m *Manifest) Sort() {
	sort.SliceStable(m.Entries, func(i, j int) bool {
		if m.Entries[i].StartSeq != m.Entries[j].StartSeq {
			return m.Entries[i].StartSeq < m.Entries[j].StartSeq
		}
		return m.Entries[i].EndSeq < m.Entries[j].EndSeq
	})
}

// Upsert adds or replaces the entry for one file. It reports whether the
// manifest changed, so a replay of an already recorded file is a no-op.
func (m *Manifest) Upsert(entry ManifestEntry) bool {
	for i := range m.Entries {
		if m.Entries[i].FileName != entry.FileName {
			continue
		}
		if m.Entries[i] == entry {
			return false
		}
		m.Entries[i] = entry
		m.Sort()
		return true
	}
	m.Entries = append(m.Entries, entry)
	m.Sort()
	return true
}

// Remove drops the entry for a file that WORM retention deleted.
func (m *Manifest) Remove(fileName string) bool {
	for i := range m.Entries {
		if m.Entries[i].FileName != fileName {
			continue
		}
		m.Entries = append(m.Entries[:i], m.Entries[i+1:]...)
		return true
	}
	return false
}

// Save writes the manifest atomically (temp file, fsync, rename, directory
// fsync). The manifest is rewritten rather than appended so a crash can never
// leave a half-written line in the index.
func (m *Manifest) Save(dir string) error {
	m.Sort()
	var builder strings.Builder
	for _, entry := range m.Entries {
		raw, err := json.Marshal(entry)
		if err != nil {
			return fmt.Errorf("encode export manifest entry: %w", err)
		}
		builder.Write(raw)
		builder.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(dir, ".audit-manifest-*.tmp")
	if err != nil {
		return fmt.Errorf("create export manifest temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.WriteString(builder.String()); err != nil {
		cleanup()
		return fmt.Errorf("write export manifest: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync export manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close export manifest: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, ManifestFileName)); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename export manifest: %w", err)
	}
	return syncDir(dir)
}

// recordExportEntry adds or updates one manifest entry under the shared export
// directory lock. It is the only write path used by the exporter, so a manifest
// rewrite never loses an entry recorded by a concurrent exporter or purge.
func recordExportEntry(dir string, entry ManifestEntry) error {
	return withExportDirLock(dir, func() error {
		manifest, err := LoadManifest(dir)
		if err != nil {
			return err
		}
		if !manifest.Upsert(entry) {
			return nil
		}
		return manifest.Save(dir)
	})
}

// EntryFromHeader projects a file header into its manifest entry.
func EntryFromHeader(fileName, checksum string, header audit.ExportHeader) ManifestEntry {
	return ManifestEntry{
		FileName:       fileName,
		SHA256:         checksum,
		FormatVersion:  header.FormatVersion,
		Source:         header.Source,
		BatchID:        header.BatchID,
		DeviceUUID:     header.DeviceUUID,
		StartSeq:       header.StartSeq,
		EndSeq:         header.EndSeq,
		PrevRecordHash: header.PrevRecordHash,
		HeadHash:       header.HeadHash,
		EventCount:     header.EventCount,
	}
}

// MatchesHeader reports whether a manifest entry still describes the file
// header it was written for. A mismatch means either the manifest or the file
// was changed after export.
func (e ManifestEntry) MatchesHeader(header audit.ExportHeader) error {
	want := EntryFromHeader(e.FileName, e.SHA256, header)
	if want == e {
		return nil
	}
	if want.StartSeq != e.StartSeq || want.EndSeq != e.EndSeq {
		return fmt.Errorf("manifest entry for %s covers chain_seq %d..%d, file covers %d..%d",
			e.FileName, e.StartSeq, e.EndSeq, header.StartSeq, header.EndSeq)
	}
	return fmt.Errorf("manifest entry for %s does not match the file header", e.FileName)
}
