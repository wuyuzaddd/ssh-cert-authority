package worm

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ExportLockFileName is the advisory lock file that serializes every
// manifest.jsonl load-modify-save cycle in one export directory.
//
// The manifest is derived state, but it is rewritten as a whole. Two writers
// that both load it, change one entry and save would silently drop the other
// writer's change (a lost update), so the exporter and PurgeFiles share this
// file across goroutines and processes. The Postgres advisory lock cannot cover
// this path because PurgeFiles and the verifier are pure filesystem helpers.
const ExportLockFileName = ".audit-export.lock"

// withExportDirLock runs fn while holding the export directory lock.
func withExportDirLock(dir string, fn func() error) error {
	lock, err := lockExportDir(dir)
	if err != nil {
		return err
	}
	defer unlockExportDir(lock)
	return fn()
}

// lockExportDir takes an exclusive flock on the export directory lock file. The
// lock is released when the file is closed. flock locks conflict per open file
// description, so separate goroutines and separate processes serialize even
// though the lock file already exists.
func lockExportDir(dir string) (*os.File, error) {
	path := filepath.Join(dir, ExportLockFileName)
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open audit export lock %s: %w", path, err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock audit export directory %s: %w", dir, err)
	}
	return lock, nil
}

// unlockExportDir releases the flock and closes the lock file.
func unlockExportDir(lock *os.File) {
	if lock == nil {
		return
	}
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	_ = lock.Close()
}
