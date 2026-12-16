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
