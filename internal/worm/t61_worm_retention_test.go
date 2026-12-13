package worm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// TestPurgeFilesHonorsRetention proves WORM file retention removes only files
// older than the cutoff, together with their sidecar and manifest entry, so the
// remaining manifest still verifies.
func TestPurgeFilesHonorsRetention(t *testing.T) {
	dir, publicPEM := t61ExportFixture(t)
	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Entries) != 2 {
		t.Fatalf("fixture manifest entries = %d, want 2", len(manifest.Entries))
	}
	oldName := manifest.Entries[0].FileName
	newName := manifest.Entries[1].FileName
	now := time.Now().UTC()
	old := now.Add(-8 * 365 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, oldName), old, old); err != nil {
		t.Fatal(err)
	}

	removed, err := PurgeFiles(dir, now.Add(-7*365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := os.Stat(filepath.Join(dir, oldName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired WORM file still exists")
	}
	if _, err := os.Stat(filepath.Join(dir, oldName+".sha256")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired WORM sidecar still exists")
	}
	if _, err := os.Stat(filepath.Join(dir, newName)); err != nil {
		t.Fatalf("retained WORM file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ManifestFileName)); err != nil {
		t.Fatalf("manifest was removed: %v", err)
	}

	after, err := LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Entries) != 1 || after.Entries[0].FileName != newName {
		t.Fatalf("manifest after retention = %+v, want only %s", after.Entries, newName)
	}
	remaining := after.Entries[0]
	anchor := audit.ChainAnchor{StartSeq: remaining.StartSeq, StartHash: remaining.PrevRecordHash}
	if _, err := VerifyDirectoryFrom(dir, publicPEM, anchor); err != nil {
		t.Fatalf("retained directory with its purge anchor: %v", err)
	}
}
