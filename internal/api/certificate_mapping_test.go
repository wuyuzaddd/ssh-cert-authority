package api

import (
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func hasRiskFlag(flags []contract.RiskFlag, want contract.RiskFlag) bool {
	for _, flag := range flags {
		if flag == want {
			return true
		}
	}
	return false
}

// TestPendingFlagsAmbiguousIPAsHighRisk pins data dictionary §3.5: when the
// declared and observed public addresses cannot be reconciled, the pending
// approval shows both SOURCE_IP_MISMATCH and IP_AMBIGUOUS and raises the risk
// level. HIGH (not CRITICAL) is deliberate: the device and approver chain are
// still authenticated, but the network origin is unverifiable.
func TestPendingFlagsAmbiguousIPAsHighRisk(t *testing.T) {
	req := &domain.Request{
		ID:        "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
		Status:    domain.StatusPending,
		CreatedAt: time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
		Audit: domain.AuditContext{
			SubjectUUID:      "11111111-1111-4111-8111-111111111111",
			InitiatorUUID:    "22222222-2222-4222-8222-222222222222",
			TargetUUID:       "33333333-3333-4333-8333-333333333333",
			ConnectionMode:   domain.ConnectionModeDirect,
			AppContext:       "ssh",
			AppContextSource: domain.AppContextSourceDeclared,
			IPResolution:     domain.IPResolutionAmbiguous,
		},
		RequestedTTLSeconds: 300,
		EffectiveTTLSeconds: 300,
		Principals:          []string{"alice"},
	}

	item := pendingFromDomain(req, 15*time.Second)
	if !hasRiskFlag(item.Risk.Flags, contract.RiskFlagSourceIPMismatch) {
		t.Fatalf("flags = %v, want %s", item.Risk.Flags, contract.RiskFlagSourceIPMismatch)
	}
	if !hasRiskFlag(item.Risk.Flags, contract.RiskFlagIPAmbiguous) {
		t.Fatalf("flags = %v, want %s", item.Risk.Flags, contract.RiskFlagIPAmbiguous)
	}
	if item.Risk.Level != contract.RiskLevelHigh {
		t.Fatalf("risk level = %s, want HIGH", item.Risk.Level)
	}
}

func TestPendingDoesNotFlagResolvedIP(t *testing.T) {
	req := &domain.Request{
		ID:        "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
		Status:    domain.StatusPending,
		CreatedAt: time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
		Audit: domain.AuditContext{
			SubjectUUID:      "11111111-1111-4111-8111-111111111111",
			InitiatorUUID:    "22222222-2222-4222-8222-222222222222",
			TargetUUID:       "33333333-3333-4333-8333-333333333333",
			ConnectionMode:   domain.ConnectionModeDirect,
			AppContext:       "ssh",
			AppContextSource: domain.AppContextSourceDeclared,
			IPResolution:     domain.IPResolutionMatch,
		},
		RequestedTTLSeconds: 300,
		EffectiveTTLSeconds: 300,
		Principals:          []string{"alice"},
	}

	item := pendingFromDomain(req, 15*time.Second)
	if hasRiskFlag(item.Risk.Flags, contract.RiskFlagSourceIPMismatch) || hasRiskFlag(item.Risk.Flags, contract.RiskFlagIPAmbiguous) {
		t.Fatalf("flags = %v, resolved IP must not raise IP risk flags", item.Risk.Flags)
	}
	if item.Risk.Level != contract.RiskLevelLow {
		t.Fatalf("risk level = %s, want LOW", item.Risk.Level)
	}
}
