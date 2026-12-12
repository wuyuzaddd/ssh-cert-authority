package policy

import "testing"

func requireApprovalAssertionYAML(value string) string {
	return `version: "1"
policy_id: assertion-gate
require_approval_assertion: ` + value + `
target_groups:
  - name: prod
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
`
}

// TestRequireApprovalAssertionDefaultsTrue pins the secure default: a policy
// that says nothing about the assertion gate still requires a device-signed
// approval assertion.
func TestRequireApprovalAssertionDefaultsTrue(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	if !provider.RequireApprovalAssertion() {
		t.Fatalf("default policy must require approval assertions")
	}
}

func TestRequireApprovalAssertionCanBeDisabled(t *testing.T) {
	provider, err := ParseYAML([]byte(requireApprovalAssertionYAML("false")), nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if provider.RequireApprovalAssertion() {
		t.Fatalf("require_approval_assertion=false was ignored")
	}
}

func TestGuardedProviderPropagatesRequireApprovalAssertion(t *testing.T) {
	primary, err := ParseYAML([]byte(requireApprovalAssertionYAML("false")), nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	guarded := NewGuardedProvider(primary)
	if guarded.RequireApprovalAssertion() {
		t.Fatalf("guarded provider dropped the primary assertion gate")
	}
}
