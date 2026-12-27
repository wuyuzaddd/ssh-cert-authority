package compose_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

type composeService struct {
	Environment map[string]any `yaml:"environment"`
	Volumes     []string       `yaml:"volumes"`
	Ports       []string       `yaml:"ports"`
}

type composeDoc struct {
	Services map[string]composeService `yaml:"services"`
	Volumes  map[string]any            `yaml:"volumes"`
}

func loadComposeDoc(t *testing.T) (composeDoc, []byte) {
	t.Helper()
	data, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc composeDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse compose.yaml: %v", err)
	}
	return doc, data
}

func TestComposeAssetsDefineRequiredServicesAndMockBoundaries(t *testing.T) {
	doc, data := loadComposeDoc(t)
	for _, service := range []string{
		"ca-init", "postgres", "mock-openbao", "mock-idp",
		"ca-bootstrap", "ca", "target-sshd",
	} {
		if _, ok := doc.Services[service]; !ok {
			t.Errorf("compose.yaml missing required service %q", service)
		}
	}
	for _, volume := range []string{
		"ca-secrets", "ca-trust", "postgres-secret", "openbao-token", "idp-token",
		"postgres-data", "openbao-data",
	} {
		if _, ok := doc.Volumes[volume]; !ok {
			t.Errorf("compose.yaml missing required volume %q", volume)
		}
	}
	if _, ok := doc.Volumes["ca-runtime"]; ok {
		t.Error("compose.yaml must not define a wholesale ca-runtime secret volume")
	}
	if !strings.Contains(string(data), "POSTGRES_PASSWORD_FILE") {
		t.Error("postgres service must inject its password from a runtime file")
	}
	if strings.Contains(string(data), "POSTGRES_PASSWORD:") {
		t.Error("compose.yaml must not contain a literal Postgres password")
	}
}

func volumeMountModes(volumes []string) map[string]string {
	out := make(map[string]string, len(volumes))
	for _, spec := range volumes {
		parts := strings.Split(spec, ":")
		if len(parts) < 2 {
			out[spec] = "invalid"
			continue
		}
		mode := "rw"
		if len(parts) >= 3 {
			mode = parts[2]
		}
		out[parts[0]] = mode
	}
	return out
}

func TestComposeVolumesUseLeastPrivilegePerConsumer(t *testing.T) {
	doc, _ := loadComposeDoc(t)
	want := map[string]map[string]string{
		"ca-init": {
			"ca-secrets": "rw", "postgres-secret": "rw",
			"openbao-token": "rw", "idp-token": "rw",
		},
		"postgres": {
			"postgres-data": "rw", "postgres-secret": "ro",
		},
		"mock-openbao": {
			"openbao-data": "rw", "openbao-token": "ro",
		},
		"mock-idp": {
			"idp-token": "ro",
		},
		"ca-bootstrap": {
			"postgres-secret": "ro", "ca-trust": "rw",
		},
		"ca": {
			"ca-secrets": "ro", "postgres-secret": "ro",
			"openbao-token": "ro", "idp-token": "ro",
		},
		"target-sshd": {
			"ca-trust": "ro",
		},
	}
	for service, wantMounts := range want {
		svc, ok := doc.Services[service]
		if !ok {
			t.Errorf("missing service %q", service)
			continue
		}
		got := volumeMountModes(svc.Volumes)
		for volume, wantMode := range wantMounts {
			if gotMode, ok := got[volume]; !ok {
				t.Errorf("%s does not mount required volume %s", service, volume)
			} else if gotMode != wantMode {
				t.Errorf("%s volume %s mode = %q, want %q", service, volume, gotMode, wantMode)
			}
		}
		for volume, gotMode := range got {
			if _, ok := wantMounts[volume]; !ok {
				t.Errorf("%s has unexpected volume mount %s (%s); secret scope must be least privilege", service, volume, gotMode)
			}
		}
	}

	envChecks := []struct {
		service string
		key     string
		want    string
	}{
		{"postgres", "POSTGRES_PASSWORD_FILE", "/run/sshca-postgres/postgres-password"},
		{"mock-openbao", "MOCK_OPENBAO_TOKEN_FILE", "/run/sshca-openbao/openbao-token"},
		{"mock-idp", "MOCK_IDP_TOKEN_FILE", "/run/sshca-idp/idp-token"},
	}
	for _, check := range envChecks {
		value, ok := doc.Services[check.service].Environment[check.key].(string)
		if !ok || value != check.want {
			t.Errorf("%s environment %s = %v, want %q", check.service, check.key, value, check.want)
		}
	}
}

func TestComposeConfigSampleHasNoSecretsAndValidPolicy(t *testing.T) {
	envData, err := os.ReadFile("ca.env")
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]string)
	for i, line := range strings.Split(string(envData), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			t.Fatalf("ca.env line %d is not KEY=VALUE: %q", i+1, line)
		}
		if strings.HasSuffix(key, "_SECRET") || strings.HasSuffix(key, "_TOKEN") || strings.HasSuffix(key, "_PASSWORD") {
			t.Errorf("ca.env must not contain secret setting %s", key)
		}
		if strings.Contains(value, "PRIVATE KEY") || strings.Contains(value, "Bearer ") {
			t.Errorf("ca.env %s contains secret-looking material", key)
		}
		values[key] = value
	}
	for _, required := range []string{
		"SSHCA_LISTEN_ADDR", "SSHCA_TLS_CERT_FILE", "SSHCA_TLS_KEY_FILE",
		"SSHCA_SIGNER_BACKEND", "SSHCA_SIGNER_KEY_ID", "SSHCA_POLICY_FILE",
		"SSHCA_POLICY_ATTRIBUTE_URL",
	} {
		if values[required] == "" {
			t.Errorf("ca.env missing required non-secret setting %s", required)
		}
	}

	policyData, err := os.ReadFile("policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.ParseYAML(policyData, nil); err != nil {
		t.Fatalf("compose policy.yaml does not parse: %v", err)
	}
}

func TestComposeAssetsAndMockSourcesContainNoCommittedSecrets(t *testing.T) {
	root := filepath.Clean("../..")
	privateKeyPattern := regexp.MustCompile("-----BEGIN " + `(?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)
	secretAssignPattern := regexp.MustCompile(`(?i)(?:password|passwd|secret|token|hmac|private[_-]?key)[A-Za-z0-9_-]*\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{24,})`)

	scanned := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "__pycache__", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !shouldScanComposeAsset(rel) || strings.HasSuffix(rel, ".pyc") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		if privateKeyPattern.Match(data) {
			t.Errorf("%s contains a committed private key", rel)
		}
		for _, match := range secretAssignPattern.FindAllStringSubmatch(string(data), -1) {
			value := match[1]
			// File paths and shell variable references are not literal secrets.
			if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "$") {
				continue
			}
			t.Errorf("%s contains secret-looking literal assignment %q", rel, match[0])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("secret scan did not inspect any compose/script/mock files")
	}
}

func shouldScanComposeAsset(rel string) bool {
	switch rel {
	case "compose.yaml", ".dockerignore", ".github/workflows/compose-smoke.yml":
		return true
	}
	for _, prefix := range []string{
		"deploy/compose/",
		"deploy/production/",
		"scripts/",
		"cmd/ca-dev-init/",
		"cmd/ca-mock-openbao/",
		"cmd/ca-mock-idp/",
	} {
		if strings.HasPrefix(rel, prefix) {
			return true
		}
	}
	return false
}

// T152: every published development port binds to loopback only and the CA
// publishes no anonymous metrics or operations port. /healthz and /readyz are
// internal container probes served on the same HTTPS listener and are absent
// from the client OpenAPI contract (covered by the CA API security test).
func TestT152ComposePublishedPortsAreInternalOnly(t *testing.T) {
	doc, data := loadComposeDoc(t)
	published := 0
	for name, svc := range doc.Services {
		for _, port := range svc.Ports {
			published++
			if !strings.HasPrefix(port, "127.0.0.1:") {
				t.Errorf("%s publishes port %q without a 127.0.0.1 loopback binding", name, port)
			}
		}
	}
	if published == 0 {
		t.Fatal("compose.yaml publishes no ports; exposure scan would be vacuous")
	}
	ca, ok := doc.Services["ca"]
	if !ok {
		t.Fatal("compose.yaml missing ca service")
	}
	if len(ca.Ports) != 1 {
		t.Fatalf("ca publishes %d ports, want only the single HTTPS client port: %v", len(ca.Ports), ca.Ports)
	}
	if !strings.Contains(ca.Ports[0], ":8443") {
		t.Fatalf("ca published port = %q, want 8443", ca.Ports[0])
	}
	lower := strings.ToLower(string(data))
	if strings.Contains(lower, "metrics") {
		t.Fatal("compose.yaml must not expose a metrics listener/port")
	}
}

func TestT155ReleaseDeploymentDocsSamplesAndUpgradeSmoke(t *testing.T) {
	docs, err := os.ReadFile("../../docs/deployment.md")
	if err != nil {
		t.Fatalf("missing CA deployment/upgrade/rollback doc: %v", err)
	}
	docText := string(docs)
	for _, want := range []string{
		"Prerequisites",
		"Secrets, tokens, KMS and IdP boundaries",
		"Postgres data and WAL",
		"NAS",
		"Zero-to-deploy",
		"Upgrade",
		"Rollback",
		"no automatic rollback",
		"forward-only",
		"pg_dump",
		"scripts/compose-smoke.sh",
		"scripts/upgrade-rollback-smoke.sh",
		"scripts/compose-e2e.sh",
		"ca-admin enrollment-token issue",
		"down -v",
		"isolated fresh",
		"does not validate",
		"deterministic previous-schema fixture",
		"0018_s13_enrollment_token_created_by.sql",
		"0023_s13_lock_and_get_issuance.sql",
		"0024_s13_shared_trust_lock.sql",
		"0026_s13_audit_storage_compaction.sql",
		"secondary-route backfill",
		"background audit-chain linker runs asynchronously",
		"chain_seq = 0",
		"Performance baseline: NOT met",
		"staged plan",
		"T164",
		"真实目标机 sshd",
		"BreakGlass",
		"not executed",
		"mock",
		"development-only",
		"export PROJECT=sshca-demo",
		`docker compose -p "$PROJECT" -f compose.yaml`,
	} {
		if !strings.Contains(docText, want) {
			t.Errorf("docs/deployment.md is missing %q", want)
		}
	}
	if strings.Contains(docText, "<project>") {
		t.Error("docs/deployment.md contains literal <project> placeholder in manual commands")
	}
	composeDocs, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	composeText := string(composeDocs)
	for _, want := range []string{
		"../../docs/deployment.md",
		"scripts/upgrade-rollback-smoke.sh",
		"no automatic rollback",
		"previous-schema fixture",
		"0019–0026",
		"secondary-route backfill",
		"background audit linker",
		"chain_seq = 0",
		"export PROJECT=sshca-demo",
		`docker compose -p "$PROJECT" -f compose.yaml`,
	} {
		if !strings.Contains(composeText, want) {
			t.Errorf("deploy/compose/README.md is missing %q", want)
		}
	}
	if strings.Contains(composeText, "<project>") {
		t.Error("deploy/compose/README.md contains literal <project> placeholder in manual commands")
	}

	prod, err := os.ReadFile("../../deploy/production/ca.env.example")
	if err != nil {
		t.Fatalf("missing production non-secret config sample: %v", err)
	}
	prodText := string(prod)
	for _, want := range []string{
		"# Production non-secret configuration sample",
		"SSHCA_LISTEN_ADDR=127.0.0.1:8443",
		"SSHCA_SIGNER_BACKEND=openbao-transit",
		"SSHCA_SIGNER_DEV_MODE=false",
		"SSHCA_TLS_CERT_FILE=",
		"SSHCA_TLS_KEY_FILE=",
		"SSHCA_DEVICE_CA_CERT_FILE=",
		"SSHCA_DEVICE_CA_KEY_FILE=",
		"SSHCA_POLICY_FILE=",
		"SSHCA_POLICY_ATTRIBUTE_URL=",
		"# Secret values",
	} {
		if !strings.Contains(prodText, want) {
			t.Errorf("deploy/production/ca.env.example is missing %q", want)
		}
	}
	for _, forbidden := range []string{"mock-openbao", "mock-idp", "compose-dev-ca", "BEGIN PRIVATE KEY"} {
		if strings.Contains(prodText, forbidden) {
			t.Errorf("production sample must not reference %q", forbidden)
		}
	}

	script := filepath.Join("..", "..", "scripts", "upgrade-rollback-smoke.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("missing upgrade/rollback smoke script: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatal("scripts/upgrade-rollback-smoke.sh is not executable")
	}
	scriptData, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"check_contract_pin.py",
		"ca-admin enrollment-token issue",
		"pg_dump",
		"ca-audit-export",
		"ca-audit-verify",
		"down -v",
		"previous-schema fixture",
		"0018_s13_enrollment_token_created_by.sql",
		"0019_s13_perf_indexes.sql",
		"certificate_requests_pending_owner_idx",
		"certificate_requests_pending_approver_idx",
		"0020_s13_request_secondary_routes.sql",
		"0021_s13_drop_hot_insert_indexes.sql",
		"0022_s13_lock_and_get_functions.sql",
		"0023_s13_lock_and_get_issuance.sql",
		"0024_s13_shared_trust_lock.sql",
		"0026_s13_audit_storage_compaction.sql",
		"audit_export_ranges",
		"storage-legacy",
		"append_seq",
		"certificate_request_secondary_routes",
		"sshca_lock_trust_and_get_ca_key",
		"sshca_lock_device_and_get_request",
		"schema_migrations",
		"compose.images.yaml",
		"IMAGE_PREFIX",
		"/run/sshca-audit-dsn",
		"dropdb -U sshca --if-exists --force sshca_restore",
		"wait_audit_chain_settled",
		"SELECT count(*) FROM audit_events WHERE chain_seq = 0",
		`wait_audit_chain_settled "$idem"`,
		"deadline=$((SECONDS + 30))",
		"timed out after 30s waiting for background audit linker to settle",
	} {
		if !strings.Contains(string(scriptData), want) {
			t.Errorf("upgrade-rollback-smoke.sh is missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"sshca-compose-ca:previous",
		"docker tag sshca-compose-ca:local",
		"-e \"SSHCA_DATABASE_URL=$dsn\"",
	} {
		if strings.Contains(string(scriptData), forbidden) {
			t.Errorf("upgrade-rollback-smoke.sh must not contain %q", forbidden)
		}
	}
	workflow, err := os.ReadFile("../../.github/workflows/compose-smoke.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(workflow), "scripts/upgrade-rollback-smoke.sh") {
		t.Error("compose smoke CI workflow is missing scripts/upgrade-rollback-smoke.sh")
	}
	if strings.Contains(string(workflow), "image swap") {
		t.Error("compose smoke CI workflow still describes the upgrade smoke as an image swap")
	}
}
