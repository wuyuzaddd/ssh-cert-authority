package worm

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

var exportWriterPool = sync.Pool{
	New: func() any {
		return bufio.NewWriterSize(io.Discard, 256*1024)
	},
}

// ErrExportFileConflict is returned when the deterministic export file name is
// already taken by a file with different content. Export files are immutable:
// the exporter adopts a byte-identical file (a retry after a crash between the
// rename and the commit) and refuses to replace anything else.
var ErrExportFileConflict = errors.New("immutable WORM export file already exists with different content")

// writeExportFile streams one export file into a temporary file, fsyncs it, and
// links it to its deterministic name without ever overwriting an existing file.
// The SHA-256 is computed while writing, so the full file never has to exist in
// memory as one string. adopted reports that the final file already existed with
// identical content.
func writeExportFile(dir, name string, encode func(io.Writer) error) (path, checksum string, adopted bool, err error) {
	tmp, err := os.CreateTemp(dir, ".audit-export-*.tmp")
	if err != nil {
		return "", "", false, fmt.Errorf("create temporary WORM file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	hasher := sha256.New()
	writer := exportWriterPool.Get().(*bufio.Writer)
	writer.Reset(io.MultiWriter(tmp, hasher))
	defer func() {
		writer.Reset(io.Discard)
		exportWriterPool.Put(writer)
	}()
	if err := encode(writer); err != nil {
		cleanup()
		return "", "", false, err
	}
	if err := writer.Flush(); err != nil {
		cleanup()
		return "", "", false, fmt.Errorf("write WORM file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", "", false, fmt.Errorf("fsync WORM file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", "", false, fmt.Errorf("close WORM file: %w", err)
	}
	checksum = hex.EncodeToString(hasher.Sum(nil))

	finalPath := filepath.Join(dir, name)
	if err := os.Link(tmpName, finalPath); err != nil {
		if !errors.Is(err, os.ErrExist) {
			_ = os.Remove(tmpName)
			return "", "", false, fmt.Errorf("link WORM file: %w", err)
		}
		existing, sumErr := fileChecksum(finalPath)
		if sumErr != nil {
			_ = os.Remove(tmpName)
			return "", "", false, sumErr
		}
		if existing != checksum {
			_ = os.Remove(tmpName)
			return "", "", false, fmt.Errorf("%w: %s", ErrExportFileConflict, name)
		}
		adopted = true
	}
	if err := os.Remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", false, fmt.Errorf("remove temporary WORM file: %w", err)
	}
	// Persist the sidecar before one final directory fsync covers both the
	// immutable JSONL link/removal and the sidecar rename. A crash in between
	// leaves at worst an adopted file whose retry rewrites the sidecar.
	if err := writeChecksum(dir, name, checksum); err != nil {
		return "", "", false, err
	}
	if err := syncDir(dir); err != nil {
		return "", "", false, fmt.Errorf("fsync WORM directory: %w", err)
	}
	return finalPath, checksum, adopted, nil
}

// fileChecksum returns the SHA-256 of an existing file, streamed in chunks.
func fileChecksum(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open WORM file %s: %w", path, err)
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("hash WORM file %s: %w", path, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// writeChecksum writes the detached .sha256 sidecar atomically.
func writeChecksum(dir, fileName, checksum string) error {
	tmp, err := os.CreateTemp(dir, ".audit-*.sha256.tmp")
	if err != nil {
		return fmt.Errorf("create checksum temp file: %w", err)
	}
	tmpName := tmp.Name()
	body := fmt.Sprintf("%s  %s\n", checksum, fileName)
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write checksum: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("fsync checksum: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close checksum: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, fileName+".sha256")); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename checksum: %w", err)
	}
	return nil
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// readExportHeader reads only the first line of an export file.
func readExportHeader(path string) (audit.ExportHeader, error) {
	file, err := os.Open(path)
	if err != nil {
		return audit.ExportHeader{}, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), audit.MaxExportLineBytes)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		var header audit.ExportHeader
		if err := json.Unmarshal(raw, &header); err != nil {
			return audit.ExportHeader{}, fmt.Errorf("decode export header %s: %w", path, err)
		}
		return header, nil
	}
	if err := scanner.Err(); err != nil {
		return audit.ExportHeader{}, fmt.Errorf("read export header %s: %w", path, err)
	}
	return audit.ExportHeader{}, fmt.Errorf("export file %s is empty", path)
}
