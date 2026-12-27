// Command ca-loadtest is the repeatable S13/T154 CA load harness.
//
// It drives the real CA service over HTTPS+mTLS, prepares the deterministic
// dataset for the selected fixed profile (smoke, stage0-5k, stage1-20k,
// stage2-50k, stage3-100k, ci 50k or legacy full 200k stretch), applies the
// fixed mixed workload and audit throughput, verifies the exported audit hash
// chain/batch signatures for the measurement window and writes a
// machine-readable pass/fail report with diagnostics. Reports pin
// contract-v1.5.3 as BaselineContract; T164 official staged acceptance
// passed on 2026-12-27 (S3 remains conditional/pending user confirmation). It is
// normally invoked through scripts/loadtest.sh, which starts the local
// Postgres/mock/CA services.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/cloudtools/ssh-cert-authority/internal/loadtest"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func main() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(400)
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ca-loadtest run [flags] | ca-loadtest finalize [flags]")
		return 2
	}
	switch args[0] {
	case "run":
		return runLoad(args[1:])
	case "finalize":
		return runFinalize(args[1:])
	case "help", "-h", "--help":
		fmt.Fprintln(os.Stderr, "usage: ca-loadtest run [flags] | ca-loadtest finalize [flags]")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "ca-loadtest: unknown command %q\n", args[0])
		return 2
	}
}

func runLoad(args []string) int {
	fs := flag.NewFlagSet("ca-loadtest run", flag.ContinueOnError)
	profile := fs.String("profile", "smoke", "fixed profile: smoke | stage0-5k | stage1-20k | stage2-50k | stage3-100k | ci | full")
	rounds := fs.Int("rounds", 0, "override profile round count (local short run only; not release evidence)")
	databaseURL := fs.String("database-url", os.Getenv("SSHCA_DATABASE_URL"), "Postgres DSN")
	caURL := fs.String("ca-url", "", "CA base URL (https://127.0.0.1:port)")
	serverCA := fs.String("server-ca", "", "PEM file of the CA server TLS root")
	deviceCACert := fs.String("device-ca-cert", "", "PEM file of the internal device mTLS CA cert")
	deviceCAKey := fs.String("device-ca-key", "", "PEM file of the internal device mTLS CA key")
	tokenSecretFile := fs.String("token-hmac-secret-file", "", "file holding the CA device-token HMAC secret")
	evidenceDir := fs.String("evidence-dir", "", "directory for report.json, summary.txt and per-round WORM/log archives")
	workDir := fs.String("work-dir", "", "local temporary work directory for per-round staging (cleaned after each round)")
	adminBin := fs.String("admin-bin", "ca-admin", "external ca-admin CLI used for the controlled bundle/ETag change")
	gitCommit := fs.String("git-commit", "", "Git commit SHA for the report")
	contractTag := fs.String("contract-tag", "", "contract tag for the report")
	postgresDataDir := fs.String("postgres-data-dir", "", "local Postgres data+WAL directory for storage budget sampling (host-accessible fallback)")
	postgresDataContainer := fs.String("postgres-data-container", "", "running Postgres container whose /var/lib/postgresql/data is sampled for the storage budget")
	freeSpacePath := fs.String("free-space-path", "", "path whose filesystem free space is sampled")
	quiet := fs.Bool("quiet", false, "suppress progress logs on stderr")
	var components stringList
	var tempDirs stringList
	var logFiles stringList
	fs.Var(&components, "component", "resource component: name=pid:1,2 or name=self (repeatable)")
	fs.Var(&tempDirs, "temp-dir", "local temporary directory included in the storage budget (repeatable)")
	fs.Var(&logFiles, "log-file", "live component log file to archive per round (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	required := map[string]string{
		"--database-url": *databaseURL, "--ca-url": *caURL, "--server-ca": *serverCA,
		"--device-ca-cert": *deviceCACert, "--device-ca-key": *deviceCAKey,
		"--token-hmac-secret-file": *tokenSecretFile, "--evidence-dir": *evidenceDir,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			fmt.Fprintf(os.Stderr, "ca-loadtest: %s is required\n", name)
			return 2
		}
	}
	serverCAPEM, err := os.ReadFile(*serverCA)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ca-loadtest: read server CA: %v\n", err)
		return 1
	}
	deviceCertPEM, err := os.ReadFile(*deviceCACert)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ca-loadtest: read device CA cert: %v\n", err)
		return 1
	}
	deviceKeyPEM, err := os.ReadFile(*deviceCAKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ca-loadtest: read device CA key: %v\n", err)
		return 1
	}
	tokenSecret, err := os.ReadFile(*tokenSecretFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ca-loadtest: read token HMAC secret: %v\n", err)
		return 1
	}
	tokenSecret = bytes.TrimSpace(tokenSecret)
	if len(tokenSecret) == 0 {
		fmt.Fprintln(os.Stderr, "ca-loadtest: token HMAC secret is empty")
		return 1
	}
	var parsedComponents []loadtest.ComponentSpec
	for _, raw := range components {
		spec, err := loadtest.ParseComponentSpec(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ca-loadtest: %v\n", err)
			return 2
		}
		parsedComponents = append(parsedComponents, spec)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cfg := &loadtest.RunConfig{
		ProfileName: *profile, RoundsOverride: *rounds,
		DatabaseURL: *databaseURL, CAURL: strings.TrimRight(*caURL, "/"),
		ServerCAPEM: serverCAPEM, DeviceCACertPEM: deviceCertPEM, DeviceCAKeyPEM: deviceKeyPEM,
		TokenSecret: tokenSecret, EvidenceDir: *evidenceDir, WorkDir: *workDir,
		AdminBinary: *adminBin, LogFiles: logFiles,
		Components: parsedComponents,
		Storage: loadtest.StorageConfig{
			PostgresDataDir: *postgresDataDir, PostgresDataContainer: *postgresDataContainer,
			TempDirs: tempDirs, FreeSpacePath: *freeSpacePath,
		},
		GitCommit: *gitCommit, ContractTag: *contractTag,
	}
	if !*quiet {
		cfg.Progress = func(format string, args ...any) {
			log.Printf(format, args...)
		}
	}
	report, err := loadtest.Run(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ca-loadtest: run failed: %v\n", err)
		return 1
	}
	fmt.Print(loadtest.FormatSummary(report))
	fmt.Printf("\nreport: %s\n", *evidenceDir+"/report.json")
	if !report.Passed {
		fmt.Fprintln(os.Stderr, "ca-loadtest: FAILED thresholds/assertions (see report.json)")
		return 1
	}
	return 0
}

func runFinalize(args []string) int {
	fs := flag.NewFlagSet("ca-loadtest finalize", flag.ContinueOnError)
	evidenceDir := fs.String("evidence-dir", "", "directory containing report.json")
	postgresRemoved := fs.Bool("postgres-container-removed", false, "runner removed the Postgres container and local data")
	workdirRemoved := fs.Bool("workdir-removed", false, "runner removed the local work directory")
	leftover := fs.Int("leftover-processes", 0, "leftover CA/mock/harness processes")
	freeBytes := fs.Uint64("free-bytes", 0, "free bytes on the local work filesystem after cleanup")
	var runnerNotes stringList
	var cleanupErrors stringList
	fs.Var(&runnerNotes, "note", "runner note recorded in report notes (e.g. explicit off-reference local path; repeatable)")
	fs.Var(&cleanupErrors, "error", "runner cleanup error (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *evidenceDir == "" {
		fmt.Fprintln(os.Stderr, "ca-loadtest finalize: --evidence-dir is required")
		return 2
	}
	cleanup := loadtest.RunnerCleanup{
		PostgresContainerRemoved: *postgresRemoved,
		WorkdirRemoved:           *workdirRemoved,
		LeftoverProcesses:        *leftover,
		FreeBytesAtEnd:           *freeBytes,
		Notes:                    runnerNotes,
		Errors:                   cleanupErrors,
	}
	if err := loadtest.FinalizeReport(*evidenceDir, cleanup); err != nil {
		fmt.Fprintf(os.Stderr, "ca-loadtest finalize: %v\n", err)
		return 1
	}
	return 0
}
