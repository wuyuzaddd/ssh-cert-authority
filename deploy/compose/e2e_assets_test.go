package compose_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

const (
	e2eTwoPersonTarget  = "30000000-0000-4000-8000-000000000007"
	e2eApproverAlice    = "30000000-0000-4000-8000-000000000003"
	e2eApproverAliceAlt = "30000000-0000-4000-8000-000000000008"
	e2eApproverBob      = "30000000-0000-4000-8000-000000000004"
)

func parseComposePolicy(t *testing.T, name string) policy.Document {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.ParseYAML(data, nil); err != nil {
		t.Fatalf("%s does not parse: %v", name, err)
	}
	var doc policy.Document
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decoding %s: %v", name, err)
	}
	return doc
}

func TestComposeCoreE2EFilesAndPolicyRoutes(t *testing.T) {
	script := filepath.Join("..", "..", "scripts", "compose-e2e.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("missing compose core E2E entrypoint: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("%s is not executable", script)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "scripts", "compose_e2e.py")); err != nil {
		t.Fatalf("missing compose E2E implementation: %v", err)
	}

	doc, _ := loadComposeDoc(t)
	hop, ok := doc.Services["hop-sshd"]
	if !ok {
		t.Fatal("compose.yaml missing hop-sshd E2E service")
	}
	if len(hop.Volumes) != 1 || hop.Volumes[0] != "ca-trust:/trust:ro" {
		t.Fatalf("hop-sshd volumes = %v, want only ca-trust:/trust:ro", hop.Volumes)
	}
	rawCompose, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCompose), "SSHCA_COMPOSE_POLICY_FILE") {
		t.Fatal("compose.yaml must allow selecting the E2E policy file without mutating the image")
	}

	mainPolicy := parseComposePolicy(t, "policy.yaml")
	if mainPolicy.SingleDeviceMode {
		t.Fatal("default compose policy must not enable single_device_mode")
	}
	var twoPersonGroup *policy.TargetGroup
	for i := range mainPolicy.TargetGroups {
		if mainPolicy.TargetGroups[i].Name == "compose-two-person-targets" {
			twoPersonGroup = &mainPolicy.TargetGroups[i]
		}
	}
	if twoPersonGroup == nil || !slices.Contains(twoPersonGroup.TargetUUIDs, e2eTwoPersonTarget) {
		t.Fatalf("main policy missing two-person target group for %s", e2eTwoPersonTarget)
	}
	if twoPersonGroup.RequiredApprovals == nil || *twoPersonGroup.RequiredApprovals != 2 {
		t.Fatalf("two-person group required_approvals = %v, want 2", twoPersonGroup.RequiredApprovals)
	}
	var primaryFound bool
	for _, rule := range mainPolicy.ApproverRouting.Rules {
		if rule.Name == "compose-two-person-primary" {
			primaryFound = true
			if rule.DeviceUUID != e2eApproverAlice || !slices.Contains(rule.Match.TargetGroups, "compose-two-person-targets") {
				t.Fatalf("two-person primary rule = %+v", rule)
			}
		}
	}
	if !primaryFound {
		t.Fatal("main policy missing compose-two-person-primary routing rule")
	}
	for _, want := range []string{e2eApproverAliceAlt, e2eApproverBob} {
		if !slices.Contains(mainPolicy.ApproverRouting.SecondaryDeviceUUIDs, want) {
			t.Fatalf("main policy secondary_device_uuids = %v, missing %s", mainPolicy.ApproverRouting.SecondaryDeviceUUIDs, want)
		}
	}

	singlePolicy := parseComposePolicy(t, "policy-single-device.yaml")
	if !singlePolicy.SingleDeviceMode {
		t.Fatal("policy-single-device.yaml must explicitly enable single_device_mode")
	}
	if singlePolicy.RequiredApprovals == nil || *singlePolicy.RequiredApprovals != 1 {
		t.Fatalf("single-device policy required_approvals = %v, want 1", singlePolicy.RequiredApprovals)
	}

	workflow, err := os.ReadFile("../../.github/workflows/compose-smoke.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"scripts/compose-e2e.sh", "scripts/compose_e2e.py",
		"scripts/trust-lifecycle-e2e.sh", "scripts/trust_lifecycle_e2e.py",
	} {
		if !strings.Contains(string(workflow), want) {
			t.Fatalf("compose CI workflow must reference %s", want)
		}
	}
	if strings.Count(string(workflow), "scripts/trust-lifecycle-e2e.sh") < 3 {
		// One path filter plus the normal and repeatability steps.
		t.Fatal("compose CI workflow must run scripts/trust-lifecycle-e2e.sh twice")
	}
}

func TestComposeT151TrustLifecycleAssets(t *testing.T) {
	for _, name := range []string{"trust-lifecycle-e2e.sh", "trust_lifecycle_e2e.py"} {
		path := filepath.Join("..", "..", "scripts", name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("missing T151 trust lifecycle E2E asset %s: %v", name, err)
		}
		if strings.HasSuffix(name, ".sh") && info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("%s is not executable", path)
		}
	}
	policyDoc := parseComposePolicy(t, "policy-trust-lifecycle.yaml")
	if policyDoc.BreakGlassAllowed == nil || !*policyDoc.BreakGlassAllowed {
		t.Fatal("policy-trust-lifecycle.yaml must enable break_glass_allowed for cache-clear E2E")
	}
	sshdConfig, err := os.ReadFile("target-sshd/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sshdConfig), "RevokedKeys /etc/ssh/revoked_keys") {
		t.Fatal("target sshd_config must configure RevokedKeys for the KRL rejection E2E")
	}
	entrypoint, err := os.ReadFile("target-sshd/entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(entrypoint), "ssh-keygen -q -k -f /etc/ssh/revoked_keys") {
		t.Fatal("target sshd entrypoint must initialize a valid empty KRL when none was synced")
	}
	dockerfile, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dockerfile), "policy-trust-lifecycle.yaml /etc/sshca/policy-trust-lifecycle.yaml") {
		t.Fatal("compose CA image must include policy-trust-lifecycle.yaml")
	}
	composeRaw, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SSHCA_SIGNER_KEY_ID: ${SSHCA_COMPOSE_SIGNER_KEY_ID:-compose-dev-ca}",
		"SSHCA_OPENBAO_KEY_NAME: ${SSHCA_COMPOSE_OPENBAO_KEY_NAME:-ca}",
		"SSHCA_EXPIRY_INTERVAL_SECONDS: ${SSHCA_COMPOSE_EXPIRY_INTERVAL_SECONDS:-15}",
		"SSHCA_CLEANUP_INTERVAL_SECONDS: ${SSHCA_COMPOSE_CLEANUP_INTERVAL_SECONDS:-3600}",
		"SSHCA_REQUEST_RETENTION_SECONDS: ${SSHCA_COMPOSE_REQUEST_RETENTION_SECONDS:-86400}",
	} {
		if !strings.Contains(string(composeRaw), want) {
			t.Fatalf("compose.yaml CA service must allow signer-switch override %q", want)
		}
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "trust_lifecycle_e2e.py"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SSHCA_COMPOSE_SIGNER_KEY_ID",
		"SSHCA_COMPOSE_OPENBAO_KEY_NAME",
		"assert_target_revoked_log",
		"revoked by file /etc/ssh/revoked_keys",
		"REVOKED -> REVOKED",
		"grace_period_ends_at",
		"--emergency",
		"scenario_cleanup_retention_purge_race",
		"REQUEST_EXPIRED",
	} {
		if !strings.Contains(string(script), want) {
			t.Fatalf("trust_lifecycle_e2e.py missing %q", want)
		}
	}
}

func TestComposeTargetSshdUnlocksSmokeForCertificateLogin(t *testing.T) {
	data, err := os.ReadFile("target-sshd.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "passwd -d smoke") {
		t.Fatal("target-sshd.Dockerfile must unlock smoke; locked accounts are rejected by sshd before certificate auth")
	}
}

func TestComposePostgresHealthcheckWaitsForTcpReady(t *testing.T) {
	data, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "pg_isready -h 127.0.0.1 -U sshca -d sshca") {
		t.Fatal("postgres healthcheck must check TCP, not the initdb temporary Unix socket, so ca-bootstrap cannot race startup")
	}
}

func TestComposeE2ECoverageEvidenceIsAccurate(t *testing.T) {
	data, err := os.ReadFile("E2E-COVERAGE.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{
		"mock CA and fake `ssh`/`sshd`/`systemctl` binaries",
		"TestS113RealSSHAgentAndCertificateFilePaths",
		"8e989ca60db2462510ee07055e2513bea8e462f5",
		"ec033da1ca2d7e0d1f515e1b4d0682b28d4330f9",
		"actions/runs/49794430381",
		"actions/runs/49794277452",
		"macOS is deferred/manual and is **not** claimed green",
		"Observed_Source_IP",
		"Declared_TransportHop_IP",
		"SKIP_DIAGNOSTIC_LOGS=1",
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("E2E-COVERAGE.md missing %q", want)
		}
	}
	if strings.Contains(doc, "fake bindings and real") {
		t.Fatal("E2E-COVERAGE.md must not claim internal/e2e runs real ssh/sshd")
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "compose_e2e.py"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SKIP_DIAGNOSTIC_LOGS",
		"class LeakScanError",
		"assert_no_sensitive_material",
		"ALL_DEVICE_UUIDS",
		"assert_event_ip_reconciliation",
	} {
		if !strings.Contains(string(script), want) {
			t.Fatalf("compose_e2e.py missing %q", want)
		}
	}
}
