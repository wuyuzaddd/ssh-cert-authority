package compose_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

func TestComposeAssetsDefineRequiredServicesAndMockBoundaries(t *testing.T) {
	data, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
		Volumes  map[string]any            `yaml:"volumes"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse compose.yaml: %v", err)
	}
	for _, service := range []string{
		"ca-init", "postgres", "mock-openbao", "mock-idp",
		"ca-bootstrap", "ca", "target-sshd",
	} {
		if _, ok := doc.Services[service]; !ok {
			t.Errorf("compose.yaml missing required service %q", service)
		}
	}
	for _, volume := range []string{"postgres-data", "openbao-data", "ca-runtime", "ca-trust"} {
		if _, ok := doc.Volumes[volume]; !ok {
			t.Errorf("compose.yaml missing required volume %q", volume)
		}
	}
	if !strings.Contains(string(data), "POSTGRES_PASSWORD_FILE") {
		t.Error("postgres service must inject its password from a runtime file")
	}
	if strings.Contains(string(data), "POSTGRES_PASSWORD:") {
		t.Error("compose.yaml must not contain a literal Postgres password")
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

	privateMarker := "-----BEGIN " + "PRIVATE KEY-----"
	err = filepath.Walk(".", func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), privateMarker) {
			t.Errorf("%s contains a committed private key", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
