// Command ca-audit-export runs the S7 WORM export worker or verifies/purges an
// existing export directory.
//
// The long-running ca-service also runs this worker when SSHCA_AUDIT_EXPORT_DIR
// is configured. This command exists for one-shot operations, incident
// response and cron-style deployments.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ca-audit-export", flag.ContinueOnError)
	flags.SetOutput(stderr)
	action := flags.String("action", "export", "export | purge | verify")
	dsn := flags.String("db", os.Getenv("SSHCA_DATABASE_URL"), "Postgres DSN (default SSHCA_DATABASE_URL)")
	dir := flags.String("dir", envString("SSHCA_AUDIT_EXPORT_DIR", "audit-worm"), "append-only WORM export directory")
	limit := flags.Int("limit", envInt("SSHCA_AUDIT_EXPORT_LIMIT", 1000), "maximum events per anchored CA export file (a device batch is never split)")
	backoff := flags.Duration("backoff", envDuration("SSHCA_AUDIT_EXPORT_BACKOFF_SECONDS", 30*time.Second), "retry backoff for a failed export")
	hotRetention := flags.Duration("hot-retention", envDuration("SSHCA_AUDIT_HOT_RETENTION_SECONDS", 365*24*time.Hour), "published-row hot retention")
	wormRetention := flags.Duration("worm-retention", envDuration("SSHCA_AUDIT_WORM_RETENTION_SECONDS", 7*365*24*time.Hour), "immutable WORM file retention (0 disables purge)")
	nowText := flags.String("now", "", "override now (RFC3339) for deterministic retry/purge tests")
	publicKeyPath := flags.String("device-public-key", "", "PEM device key used to verify batch signatures")
	keyDir := flags.String("device-key-dir", "", "directory of per-device PEM public keys (multiple keys per device support rotation)")
	startSeq := flags.Int64("start-seq", 1, "first chain_seq present in the export (audit_chain.start_seq)")
	startHash := flags.String("start-hash", audit.GenesisHash, "predecessor hash of -start-seq (audit_chain.start_hash)")
	expectHeadSeq := flags.Int64("expect-head-seq", -1, "expected final chain_seq (verify)")
	expectHeadHash := flags.String("expect-head-hash", "", "expected final record hash (verify)")
	if err := flags.Parse(args); err != nil {
		return 2
	}

	now := time.Now().UTC()
	if strings.TrimSpace(*nowText) != "" {
		parsed, err := time.Parse(time.RFC3339Nano, *nowText)
		if err != nil {
			fmt.Fprintf(stderr, "ca-audit-export: -now: %v\n", err)
			return 2
		}
		now = parsed.UTC()
	}

	switch *action {
	case "verify":
		return verify(*dir, *publicKeyPath, *keyDir, audit.ChainAnchor{StartSeq: *startSeq, StartHash: *startHash},
			*expectHeadSeq, *expectHeadHash, stdout, stderr)
	case "export", "purge":
	default:
		fmt.Fprintf(stderr, "ca-audit-export: unknown -action %q\n", *action)
		return 2
	}

	if strings.TrimSpace(*dsn) == "" {
		fmt.Fprintln(stderr, "ca-audit-export: -db or SSHCA_DATABASE_URL is required")
		return 2
	}
	ctx := context.Background()
	store, err := postgres.Open(ctx, *dsn)
	if err != nil {
		fmt.Fprintf(stderr, "ca-audit-export: %v\n", err)
		return 1
	}
	defer store.Close()

	exporter := worm.NewExporter(store, worm.Config{
		Directory: *dir,
		Limit:     *limit,
		Backoff:   *backoff,
	}).WithClock(func() time.Time { return now })

	if *action == "export" {
		result, err := exporter.ExportPending(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "ca-audit-export: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "exported=%d failed=%d path=%s checksum=%s\n",
			result.Exported, result.Failed, result.Path, result.Checksum)
		if result.Err != "" {
			fmt.Fprintf(stderr, "ca-audit-export: export failure recorded for retry: %s\n", result.Err)
			return 1
		}
		return 0
	}

	removedRows, err := exporter.PurgeHot(ctx, *hotRetention, *limit)
	if err != nil {
		fmt.Fprintf(stderr, "ca-audit-export: purge hot rows: %v\n", err)
		return 1
	}
	removedFiles, err := purgeWORM(*dir, now, *wormRetention, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "ca-audit-export: purge WORM files: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "purged_hot_rows=%d purged_worm_files=%d\n", removedRows, removedFiles)
	return 0
}

// purgeWORM applies the same retention guard as ca-service: only a positive
// retention deletes immutable files. Zero (or a negative override) disables
// WORM purge; computing now.Add(-0) would otherwise delete every file.
func purgeWORM(dir string, now time.Time, retention time.Duration, stdout io.Writer) (int, error) {
	if retention <= 0 {
		fmt.Fprintln(stdout, "WORM purge disabled: -worm-retention must be > 0; no WORM files were removed")
		return 0, nil
	}
	return worm.PurgeFiles(dir, now.Add(-retention))
}

func verify(dir, publicKeyPath, keyDir string, anchor audit.ChainAnchor, expectSeq int64, expectHash string, stdout, stderr io.Writer) int {
	var publicKeyPEM string
	if strings.TrimSpace(publicKeyPath) != "" {
		keyBytes, err := os.ReadFile(publicKeyPath)
		if err != nil {
			fmt.Fprintf(stderr, "ca-audit-export: read device public key: %v\n", err)
			return 2
		}
		publicKeyPEM = string(keyBytes)
	}
	var keyring *worm.DeviceKeyring
	if strings.TrimSpace(keyDir) != "" {
		loaded, err := worm.LoadDeviceKeyDirectory(keyDir)
		if err != nil {
			fmt.Fprintf(stderr, "ca-audit-export: load device key directory: %v\n", err)
			return 2
		}
		keyring = loaded
	}
	lookup := keyLookup(keyring, publicKeyPEM)
	files, err := worm.VerifyDirectoryFromWithKeys(dir, lookup, anchor)
	if err != nil {
		fmt.Fprintf(stderr, "ca-audit-export: %v\n", err)
		return 1
	}
	head := anchor.Head()
	records := 0
	if len(files) > 0 {
		last := files[len(files)-1]
		head = last.Head()
		for _, file := range files {
			records += len(file.Records)
		}
	}
	if expectSeq >= 0 || strings.TrimSpace(expectHash) != "" {
		if expectSeq < 0 || strings.TrimSpace(expectHash) == "" {
			fmt.Fprintln(stderr, "ca-audit-export: -expect-head-seq and -expect-head-hash must be supplied together")
			return 2
		}
		if head.LastSeq != expectSeq || head.LastHash != expectHash {
			fmt.Fprintf(stderr, "ca-audit-export: chain head is seq=%d hash=%s, want seq=%d hash=%s\n",
				head.LastSeq, head.LastHash, expectSeq, expectHash)
			return 1
		}
	}
	fmt.Fprintf(stdout, "verified %d audit records in %d files; head_seq=%d head_hash=%s\n",
		records, len(files), head.LastSeq, head.LastHash)
	return 0
}

// keyLookup resolves a device UUID through the key directory, falling back to
// the legacy single -device-public-key when it cannot find that device.
func keyLookup(keyring *worm.DeviceKeyring, publicKeyPEM string) audit.DeviceKeyLookup {
	if keyring == nil {
		return audit.SingleDeviceKey(publicKeyPEM)
	}
	return func(deviceUUID string) ([]string, error) {
		keys, err := keyring.Lookup(deviceUUID)
		if err == nil {
			return keys, nil
		}
		if strings.TrimSpace(publicKeyPEM) != "" {
			return []string{publicKeyPEM}, nil
		}
		return nil, err
	}
}

func envString(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return time.Duration(parsed) * time.Second
}
