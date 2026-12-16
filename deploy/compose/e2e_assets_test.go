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
	if !strings.Contains(string(workflow), "scripts/compose-e2e.sh") {
		t.Fatal("compose CI workflow must run scripts/compose-e2e.sh without a skip gate")
	}
	if !strings.Contains(string(workflow), "scripts/compose_e2e.py") {
		t.Fatal("compose CI workflow path filters must include scripts/compose_e2e.py")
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
