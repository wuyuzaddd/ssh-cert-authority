// Command ca-admin performs S6 CA trust management: import and retire CA public
// keys, generate bundles and export OpenSSH KRLs. All invariants and trust
// events live in domain.TrustService; this command only provides flags, a
// read-only --dry-run plan and file export.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/admin"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

const usageText = `usage: ca-admin [global flags] <command> [subcommand] [flags]

commands:
  key add        import an OpenSSH CA public key (never a private key; exit 3 if key_id already exists)
  key deprecate  move an ACTIVE CA key to DEPRECATED with a grace period
  key revoke     move a CA key to REVOKED; a reason is required and a DEPRECATED key
                 cannot be revoked before grace_period_ends_at without --emergency
  bundle generate [--output FILE]
  krl generate    [--output FILE]
  krl export      --output FILE
  enrollment-token issue  provision a one-time enrollment token
  storage-legacy          rewrite compact audit/idempotency storage back to the
                          pre-0026 legacy columns (rollback/smoke fixture only;
                          normal rollback is backup/restore)

enrollment-token issue flags:
  --device-uuid UUID       device UUID bound to the token (required)
  --client-type TYPE       WINDOWS_GUI, LINUX_GUI, LINUX_HEADLESS, ANDROID_GUI
  --subject-uuid UUID      Subject UUID bound to the token (required)
  --subject-account NAME   Subject account bound to the token (required)
  --subject-type TYPE      HUMAN (default) or SERVICE
  --owner-subject-uuid UUID  required for SERVICE subjects, forbidden for HUMAN
  --ttl DURATION           token lifetime (default SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS or 24h)
  --actor NAME             operator recorded as created_by (default SSHCA_ADMIN_ACTOR, USER, LOGNAME)
  Prints the plaintext token exactly once on stdout; only its SHA-256 hash is stored.

global flags:
  --database-url DSN   Postgres DSN (default SSHCA_DATABASE_URL)
  --actor NAME         audit actor (default SSHCA_ADMIN_ACTOR, USER, LOGNAME)
  --dry-run            validate and print the plan; read only
`

type repositoryOpener func(ctx context.Context, dsn string) (domain.Repository, func(), error)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithOpener(args, stdout, stderr, openPostgres)
}

func openPostgres(ctx context.Context, dsn string) (domain.Repository, func(), error) {
	store, err := postgres.Open(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	return store, store.Close, nil
}

func runWithOpener(args []string, stdout, stderr io.Writer, opener repositoryOpener) int {
	root := flag.NewFlagSet("ca-admin", flag.ContinueOnError)
	root.SetOutput(stderr)
	root.Usage = func() { fmt.Fprint(stderr, usageText) }
	rootDatabase := root.String("database-url", "", "Postgres DSN")
	rootActor := root.String("actor", "", "audit actor")
	rootDryRun := root.Bool("dry-run", false, "validate and print the plan without writing")
	if err := root.Parse(args); err != nil {
		return 2
	}
	rest := root.Args()
	if len(rest) == 0 {
		root.Usage()
		return 2
	}

	common := commonFlags{
		databaseURL: *rootDatabase,
		actor:       *rootActor,
		dryRun:      *rootDryRun,
		opener:      opener,
	}

	var (
		change      *admin.Change
		output      string
		tokenResult *admin.EnrollmentTokenResult
		err         error
	)
	switch rest[0] {
	case "key":
		change, output, err = parseKey(rest[1:], common)
	case "bundle":
		change, output, err = parseBundle(rest[1:], common)
	case "krl":
		change, output, err = parseKRL(rest[1:], common)
	case "enrollment-token":
		tokenResult, err = parseEnrollmentToken(rest[1:], common)
	case "storage-legacy":
		err = runStorageLegacy(rest[1:], common)
	case "help", "-h", "--help":
		root.Usage()
		return 0
	default:
		fmt.Fprintf(stderr, "ca-admin: unknown command %q\n\n", rest[0])
		root.Usage()
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "ca-admin: %v\n", err)
		if errors.Is(err, domain.ErrCAKeyExists) {
			// Structured idempotency signal for scripts (e.g. compose bootstrap).
			return 3
		}
		return 1
	}

	if tokenResult != nil {
		printEnrollmentToken(stdout, tokenResult)
		return 0
	}
	if change == nil {
		return 0
	}
	if output != "" {
		if err := exportChange(change, output, stdout); err != nil {
			fmt.Fprintf(stderr, "ca-admin: %v\n", err)
			return 1
		}
		if output == "-" {
			return 0
		}
	}
	printChange(stdout, change, output)
	return 0
}

// commonFlags are accepted both before the command and on every subcommand.
type commonFlags struct {
	databaseURL string
	actor       string
	dryRun      bool
	opener      repositoryOpener
}

func (c commonFlags) register(fs *flag.FlagSet) (*string, *string, *bool) {
	dsn := fs.String("database-url", c.databaseURL, "Postgres DSN")
	actor := fs.String("actor", c.actor, "audit actor")
	dryRun := fs.Bool("dry-run", c.dryRun, "validate and print the plan without writing")
	return dsn, actor, dryRun
}

func (c commonFlags) withFlags(dsn, actor *string, dryRun *bool) commonFlags {
	out := c
	if *dsn != "" {
		out.databaseURL = *dsn
	}
	if *actor != "" {
		out.actor = *actor
	}
	out.dryRun = out.dryRun || *dryRun
	return out
}

func parseKey(args []string, common commonFlags) (*admin.Change, string, error) {
	if len(args) == 0 {
		return nil, "", errors.New("key requires a subcommand: add, deprecate or revoke")
	}
	switch args[0] {
	case "add":
		return parseKeyAdd(args[1:], common)
	case "deprecate":
		return parseKeyDeprecate(args[1:], common)
	case "revoke":
		return parseKeyRevoke(args[1:], common)
	default:
		return nil, "", fmt.Errorf("unknown key subcommand %q", args[0])
	}
}

func parseKeyAdd(args []string, common commonFlags) (*admin.Change, string, error) {
	fs := flag.NewFlagSet("ca-admin key add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyID := fs.String("key-id", "", "CA key identifier")
	publicKey := fs.String("public-key", "", "OpenSSH public key line")
	publicKeyFile := fs.String("public-key-file", "", "file containing one OpenSSH public key")
	algorithm := fs.String("algorithm", "", "expected OpenSSH algorithm")
	notBefore := fs.String("not-before", "", "not-before time (RFC3339 or YYYY-MM-DD)")
	notAfter := fs.String("not-after", "", "optional not-after time")
	reason := fs.String("reason", "", "audit reason")
	dsn, actor, dryRun := common.register(fs)
	if err := fs.Parse(args); err != nil {
		return nil, "", err
	}
	common = common.withFlags(dsn, actor, dryRun)
	if fs.NArg() == 1 && *publicKey == "" && *publicKeyFile == "" {
		*publicKeyFile = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return nil, "", fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(*keyID) == "" {
		return nil, "", errors.New("--key-id is required")
	}
	line, err := readPublicKey(*publicKey, *publicKeyFile)
	if err != nil {
		return nil, "", err
	}
	before, err := parseOptionalTime(*notBefore, "--not-before")
	if err != nil {
		return nil, "", err
	}
	after, err := parseOptionalTime(*notAfter, "--not-after")
	if err != nil {
		return nil, "", err
	}
	var afterPtr *time.Time
	if !after.IsZero() {
		afterPtr = &after
	}
	svc, closeStore, err := openAdmin(common)
	if err != nil {
		return nil, "", err
	}
	defer closeStore()
	change, err := svc.AddKey(context.Background(), admin.AddKeyRequest{
		KeyID:     *keyID,
		PublicKey: line,
		Algorithm: *algorithm,
		NotBefore: before,
		NotAfter:  afterPtr,
		Actor:     actorFor(common),
		Reason:    *reason,
		DryRun:    common.dryRun,
	})
	return change, "", err
}

func parseKeyDeprecate(args []string, common commonFlags) (*admin.Change, string, error) {
	fs := flag.NewFlagSet("ca-admin key deprecate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyID := fs.String("key-id", "", "CA key identifier")
	replacedBy := fs.String("replaced-by-key-id", "", "ACTIVE replacement key")
	deprecatedAt := fs.String("deprecated-at", "", "deprecation time (RFC3339)")
	grace := fs.String("grace-period-ends-at", "", "grace period end (RFC3339)")
	reason := fs.String("reason", "", "audit reason")
	dsn, actor, dryRun := common.register(fs)
	if err := fs.Parse(args); err != nil {
		return nil, "", err
	}
	common = common.withFlags(dsn, actor, dryRun)
	if fs.NArg() != 0 {
		return nil, "", fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(*keyID) == "" {
		return nil, "", errors.New("--key-id is required")
	}
	if strings.TrimSpace(*replacedBy) == "" {
		return nil, "", errors.New("--replaced-by-key-id is required")
	}
	deprecated, err := parseOptionalTime(*deprecatedAt, "--deprecated-at")
	if err != nil {
		return nil, "", err
	}
	graceAt, err := parseOptionalTime(*grace, "--grace-period-ends-at")
	if err != nil {
		return nil, "", err
	}
	svc, closeStore, err := openAdmin(common)
	if err != nil {
		return nil, "", err
	}
	defer closeStore()
	change, err := svc.DeprecateKey(context.Background(), admin.DeprecateKeyRequest{
		KeyID:             *keyID,
		ReplacedByKeyID:   *replacedBy,
		DeprecatedAt:      deprecated,
		GracePeriodEndsAt: graceAt,
		Actor:             actorFor(common),
		Reason:            *reason,
		DryRun:            common.dryRun,
	})
	return change, "", err
}

func parseKeyRevoke(args []string, common commonFlags) (*admin.Change, string, error) {
	fs := flag.NewFlagSet("ca-admin key revoke", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyID := fs.String("key-id", "", "CA key identifier")
	revokedAt := fs.String("revoked-at", "", "revocation time (RFC3339)")
	reason := fs.String("reason", "", "revocation reason (required)")
	emergency := fs.Bool("emergency", false, "explicit emergency override to revoke a DEPRECATED key before grace_period_ends_at")
	dsn, actor, dryRun := common.register(fs)
	if err := fs.Parse(args); err != nil {
		return nil, "", err
	}
	common = common.withFlags(dsn, actor, dryRun)
	if fs.NArg() != 0 {
		return nil, "", fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(*keyID) == "" {
		return nil, "", errors.New("--key-id is required")
	}
	if strings.TrimSpace(*reason) == "" {
		return nil, "", errors.New("--reason is required for a CA key revocation")
	}
	revoked, err := parseOptionalTime(*revokedAt, "--revoked-at")
	if err != nil {
		return nil, "", err
	}
	svc, closeStore, err := openAdmin(common)
	if err != nil {
		return nil, "", err
	}
	defer closeStore()
	change, err := svc.RevokeKey(context.Background(), admin.RevokeKeyRequest{
		KeyID:     *keyID,
		RevokedAt: revoked,
		Reason:    *reason,
		Actor:     actorFor(common),
		DryRun:    common.dryRun,
		Emergency: *emergency,
	})
	return change, "", err
}

func parseBundle(args []string, common commonFlags) (*admin.Change, string, error) {
	if len(args) == 0 || args[0] != "generate" {
		return nil, "", errors.New("bundle requires the generate subcommand")
	}
	fs := flag.NewFlagSet("ca-admin bundle generate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	output := fs.String("output", "", "bundle JSON output file, or - for stdout")
	reason := fs.String("reason", "bundle generated by ca-admin", "audit reason")
	dsn, actor, dryRun := common.register(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return nil, "", err
	}
	common = common.withFlags(dsn, actor, dryRun)
	if fs.NArg() == 1 && *output == "" {
		*output = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return nil, "", fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	svc, closeStore, err := openAdmin(common)
	if err != nil {
		return nil, "", err
	}
	defer closeStore()
	change, err := svc.GenerateBundle(context.Background(), admin.GenerateBundleRequest{
		Actor:  actorFor(common),
		Reason: *reason,
		DryRun: common.dryRun,
	})
	if err != nil {
		return nil, "", err
	}
	if common.dryRun {
		return change, "", nil
	}
	return change, *output, nil
}

func parseKRL(args []string, common commonFlags) (*admin.Change, string, error) {
	if len(args) == 0 {
		return nil, "", errors.New("krl requires a subcommand: generate or export")
	}
	sub := args[0]
	if sub != "generate" && sub != "export" {
		return nil, "", fmt.Errorf("unknown krl subcommand %q", sub)
	}
	fs := flag.NewFlagSet("ca-admin krl "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	output := fs.String("output", "", "KRL output file, or - for stdout")
	reason := fs.String("reason", "KRL generated by ca-admin", "audit reason")
	dsn, actor, dryRun := common.register(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return nil, "", err
	}
	common = common.withFlags(dsn, actor, dryRun)
	if fs.NArg() == 1 && *output == "" {
		*output = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return nil, "", fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if sub == "export" && strings.TrimSpace(*output) == "" {
		return nil, "", errors.New("krl export requires --output FILE (or -)")
	}
	svc, closeStore, err := openAdmin(common)
	if err != nil {
		return nil, "", err
	}
	defer closeStore()
	ctx := context.Background()
	var change *admin.Change
	if sub == "export" {
		if common.dryRun {
			change, err = svc.GenerateKRL(ctx, admin.GenerateKRLRequest{
				Actor:  actorFor(common),
				Reason: "KRL export dry-run",
				DryRun: true,
			})
			if err != nil {
				return nil, "", err
			}
			return change, "", nil
		}
		krl, err := svc.ExportKRL(ctx, "")
		if err != nil {
			return nil, "", err
		}
		change = &admin.Change{
			Action:     "krl export",
			Actor:      actorFor(common),
			KRL:        krl,
			KRLVersion: krl.Version,
			Checks: []admin.Check{
				{Name: "KRL loaded", Detail: krl.ETag},
			},
		}
	} else {
		change, err = svc.GenerateKRL(ctx, admin.GenerateKRLRequest{
			Actor:  actorFor(common),
			Reason: *reason,
			DryRun: common.dryRun,
		})
		if err != nil {
			return nil, "", err
		}
		if common.dryRun {
			return change, "", nil
		}
	}
	return change, *output, nil
}

func parseEnrollmentToken(args []string, common commonFlags) (*admin.EnrollmentTokenResult, error) {
	if len(args) == 0 || args[0] != "issue" {
		return nil, errors.New("enrollment-token requires the issue subcommand")
	}
	fs := flag.NewFlagSet("ca-admin enrollment-token issue", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	deviceUUID := fs.String("device-uuid", "", "device UUID bound to the token")
	clientType := fs.String("client-type", "", "client type bound to the token")
	subjectUUID := fs.String("subject-uuid", "", "subject UUID bound to the token")
	subjectAccount := fs.String("subject-account", "", "subject account bound to the token")
	subjectType := fs.String("subject-type", "HUMAN", "subject type: HUMAN or SERVICE")
	ownerSubjectUUID := fs.String("owner-subject-uuid", "", "owner subject UUID for SERVICE subjects")
	ttlRaw := fs.String("ttl", "", "token lifetime, for example 24h")
	dsn, actor, dryRun := common.register(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return nil, err
	}
	common = common.withFlags(dsn, actor, dryRun)
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	ttl, err := resolveEnrollmentTokenTTL(*ttlRaw)
	if err != nil {
		return nil, err
	}
	request := admin.IssueEnrollmentTokenRequest{
		DeviceUUID:       *deviceUUID,
		ClientType:       *clientType,
		SubjectUUID:      *subjectUUID,
		SubjectAccount:   *subjectAccount,
		SubjectType:      *subjectType,
		OwnerSubjectUUID: *ownerSubjectUUID,
		TTL:              ttl,
		Actor:            enrollmentTokenActor(common),
		DryRun:           common.dryRun,
	}
	if err := admin.ValidateIssueEnrollmentTokenRequest(request); err != nil {
		return nil, err
	}
	svc, closeStore, err := openAdmin(common)
	if err != nil {
		return nil, err
	}
	defer closeStore()
	return svc.IssueEnrollmentToken(context.Background(), request)
}

func resolveEnrollmentTokenTTL(raw string) (time.Duration, error) {
	if value := strings.TrimSpace(raw); value != "" {
		ttl, err := time.ParseDuration(value)
		if err != nil {
			return 0, fmt.Errorf("--ttl must be a duration such as 24h: %w", err)
		}
		if ttl <= 0 {
			return 0, errors.New("--ttl must be greater than zero")
		}
		return ttl, nil
	}
	if value := strings.TrimSpace(os.Getenv("SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS")); value != "" {
		seconds, err := strconv.Atoi(value)
		if err != nil || seconds < 1 {
			return 0, errors.New("SSHCA_ENROLLMENT_TOKEN_TTL_SECONDS must be a positive integer")
		}
		return time.Duration(seconds) * time.Second, nil
	}
	return domain.DefaultDeviceConfig().EnrollmentTokenTTL, nil
}

func printEnrollmentToken(w io.Writer, result *admin.EnrollmentTokenResult) {
	if result.DryRun {
		fmt.Fprintln(w, "dry-run: no database writes")
	} else {
		fmt.Fprintln(w, "applied: enrollment-token issue")
	}
	fmt.Fprintln(w, "action: enrollment-token issue")
	fmt.Fprintf(w, "actor: %s\n", result.Actor)
	fmt.Fprintf(w, "device_uuid: %s\n", result.DeviceUUID)
	fmt.Fprintf(w, "client_type: %s\n", result.ClientType)
	fmt.Fprintf(w, "subject_uuid: %s\n", result.SubjectUUID)
	fmt.Fprintf(w, "subject_account: %s\n", result.SubjectAccount)
	fmt.Fprintf(w, "subject_type: %s\n", result.SubjectType)
	if result.OwnerSubjectUUID != "" {
		fmt.Fprintf(w, "owner_subject_uuid: %s\n", result.OwnerSubjectUUID)
	}
	fmt.Fprintf(w, "created_at: %s\n", result.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "expires_at: %s\n", result.ExpiresAt.UTC().Format(time.RFC3339))
	if !result.DryRun {
		// Plaintext token is emitted exactly once and never logged.
		fmt.Fprintf(w, "token: %s\n", result.Token)
	}
}

func openAdmin(common commonFlags) (*admin.Service, func(), error) {
	dsn := common.databaseURL
	if dsn == "" {
		dsn = os.Getenv("SSHCA_DATABASE_URL")
	}
	if dsn == "" {
		return nil, nil, errors.New("SSHCA_DATABASE_URL or --database-url is required")
	}
	ctx := context.Background()
	opener := common.opener
	if opener == nil {
		opener = openPostgres
	}
	repo, closeStore, err := opener(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	trust := domain.NewTrustService(repo, domain.DefaultTrustConfig())
	return admin.NewService(repo, trust), closeStore, nil
}

func actorFor(common commonFlags) string {
	if strings.TrimSpace(common.actor) != "" {
		return strings.TrimSpace(common.actor)
	}
	for _, key := range []string{"SSHCA_ADMIN_ACTOR", "USER", "LOGNAME"} {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return "ca-admin"
}

// enrollmentTokenActor preserves the raw operator value so admin validation
// can reject control characters before they are trimmed away.
func enrollmentTokenActor(common commonFlags) string {
	if common.actor != "" {
		return common.actor
	}
	for _, key := range []string{"SSHCA_ADMIN_ACTOR", "USER", "LOGNAME"} {
		if value := os.Getenv(key); value != "" {
			return value
		}
	}
	return "ca-admin"
}

func readPublicKey(inline, path string) (string, error) {
	switch {
	case strings.TrimSpace(inline) != "" && strings.TrimSpace(path) != "":
		return "", errors.New("--public-key and --public-key-file are mutually exclusive")
	case strings.TrimSpace(inline) != "":
		return inline, nil
	case strings.TrimSpace(path) == "":
		return "", errors.New("--public-key-file or --public-key is required")
	case path == "-":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("read standard input: %w", err)
		}
		return string(data), nil
	default:
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read public key %s: %w", path, err)
		}
		return string(data), nil
	}
}

func parseOptionalTime(value, flagName string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%s must be RFC3339 (2026-12-12T08:00:00Z) or YYYY-MM-DD", flagName)
}

func exportChange(change *admin.Change, output string, stdout io.Writer) error {
	switch {
	case change.KRL != nil:
		if output == "-" {
			_, err := stdout.Write(change.KRL.KRL)
			return err
		}
		return admin.WriteFileAtomic(output, change.KRL.KRL, 0o600)
	case change.Bundle != nil:
		if output == "-" {
			_, err := stdout.Write(change.Bundle.Payload)
			return err
		}
		return admin.WriteFileAtomic(output, change.Bundle.Payload, 0o644)
	default:
		return errors.New("no bundle or KRL to export")
	}
}

func printChange(w io.Writer, change *admin.Change, output string) {
	if change.DryRun {
		fmt.Fprintln(w, "dry-run: no database writes")
	} else {
		fmt.Fprintf(w, "applied: %s\n", change.Action)
	}
	fmt.Fprintf(w, "action: %s\n", change.Action)
	if change.Actor != "" {
		fmt.Fprintf(w, "actor: %s\n", change.Actor)
	}
	if change.Reason != "" {
		fmt.Fprintf(w, "reason: %s\n", change.Reason)
	}
	if key := change.Key; key != nil {
		fmt.Fprintf(w, "key_id: %s\n", key.KeyID)
		if change.FromStatus != "" && change.FromStatus != change.ToStatus {
			fmt.Fprintf(w, "status: %s -> %s\n", change.FromStatus, change.ToStatus)
		} else {
			fmt.Fprintf(w, "status: %s\n", key.Status)
		}
		fmt.Fprintf(w, "algorithm: %s\n", key.Algorithm)
		fmt.Fprintf(w, "fingerprint_sha256: %s\n", key.FingerprintSHA256)
		fmt.Fprintf(w, "not_before: %s\n", key.NotBefore.UTC().Format(time.RFC3339))
		if key.NotAfter != nil {
			fmt.Fprintf(w, "not_after: %s\n", key.NotAfter.UTC().Format(time.RFC3339))
		}
		if key.DeprecatedAt != nil {
			fmt.Fprintf(w, "deprecated_at: %s\n", key.DeprecatedAt.UTC().Format(time.RFC3339))
		}
		if key.GracePeriodEndsAt != nil {
			fmt.Fprintf(w, "grace_period_ends_at: %s\n", key.GracePeriodEndsAt.UTC().Format(time.RFC3339))
		}
		if key.ReplacedByKeyID != "" {
			fmt.Fprintf(w, "replaced_by_key_id: %s\n", key.ReplacedByKeyID)
		}
		if key.RevokedAt != nil {
			fmt.Fprintf(w, "revoked_at: %s\n", key.RevokedAt.UTC().Format(time.RFC3339))
		}
		if key.RevocationReason != "" {
			fmt.Fprintf(w, "revocation_reason: %s\n", key.RevocationReason)
		}
	}
	if change.BundleVersion > 0 {
		fmt.Fprintf(w, "bundle_version: %d\n", change.BundleVersion)
	}
	if change.Bundle != nil && change.Bundle.ETag != "" {
		fmt.Fprintf(w, "bundle_etag: %s\n", change.Bundle.ETag)
	}
	if change.KRLVersion > 0 {
		fmt.Fprintf(w, "krl_version: %d\n", change.KRLVersion)
	}
	if change.KRL != nil && change.KRL.ETag != "" {
		fmt.Fprintf(w, "krl_etag: %s\n", change.KRL.ETag)
		fmt.Fprintf(w, "krl_bytes: %d\n", len(change.KRL.KRL))
	}
	if change.PendingRevocations > 0 {
		fmt.Fprintf(w, "pending_revocations: %d\n", change.PendingRevocations)
	}
	if output != "" && output != "-" {
		fmt.Fprintf(w, "output: %s\n", output)
	}
	if len(change.Checks) > 0 {
		fmt.Fprintln(w, "checks:")
		for _, check := range change.Checks {
			fmt.Fprintf(w, "  [ok] %s: %s\n", check.Name, check.Detail)
		}
	}
}

func runStorageLegacy(args []string, common commonFlags) error {
	fs := flag.NewFlagSet("storage-legacy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dsn := fs.String("database-url", common.databaseURL, "Postgres DSN")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("storage-legacy accepts no positional arguments")
	}
	dsnValue := *dsn
	if dsnValue == "" {
		dsnValue = os.Getenv("SSHCA_DATABASE_URL")
	}
	if dsnValue == "" {
		return errors.New("database URL is required (--database-url or SSHCA_DATABASE_URL)")
	}
	ctx := context.Background()
	// Conversion-only plain pool: do not call postgres.Open, which starts the
	// background audit-chain linker (a dry-run must be side-effect free and
	// conversion must not race linker writes).
	pool, err := pgxpool.New(ctx, dsnValue)
	if err != nil {
		return fmt.Errorf("connect postgres for storage-legacy: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping postgres for storage-legacy: %w", err)
	}
	if common.dryRun {
		fmt.Fprintln(os.Stdout, "storage-legacy dry-run: no rows modified")
		return nil
	}
	var unlinked int64
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE chain_seq = 0`).Scan(&unlinked); err != nil {
		return fmt.Errorf("check unlinked audit rows before storage-legacy: %w", err)
	}
	if unlinked > 0 {
		return fmt.Errorf("storage-legacy refuses conversion: %d unlinked audit row(s) present; run Migrate and let the linker drain first", unlinked)
	}
	if err := postgres.ConvertAuditStorageToLegacy(ctx, pool); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "storage-legacy complete")
	return nil
}
