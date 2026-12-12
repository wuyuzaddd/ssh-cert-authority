package policy

import (
	"context"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T24: the persisted routing reason is parsed once into a typed route and the
// pre-T24 strings keep their meaning. Runtime eligibility must not re-run a
// string prefix check.
func TestApproverRouteParsesPersistedReason(t *testing.T) {
	tests := []struct {
		raw        string
		kind       domain.ApproverRouteKind
		ruleName   string
		authorized bool
	}{
		{raw: "APPROVER_RULE:prod-windows", kind: domain.ApproverRouteRule, ruleName: "prod-windows", authorized: true},
		{raw: ApproverRoutingRule, kind: domain.ApproverRouteRule, authorized: true},
		{raw: ApproverRoutingDesignated, kind: domain.ApproverRouteDesignated, authorized: true},
		{raw: ApproverRoutingExplicit, kind: domain.ApproverRouteExplicit},
		{raw: ApproverRoutingSelf, kind: domain.ApproverRouteSelf},
		{raw: ApproverRoutingGuard, kind: domain.ApproverRouteGuard},
		{raw: "", kind: domain.ApproverRouteUnspecified},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			route := domain.ParseApproverRoute(tc.raw, true)
			if route.Kind != tc.kind || route.RuleName != tc.ruleName {
				t.Fatalf("route = %+v, want kind %q rule %q", route, tc.kind, tc.ruleName)
			}
			if !route.AllowCrossSubject {
				t.Fatal("parse dropped the persisted allow_cross_subject snapshot")
			}
			if route.PolicyAuthorized() != tc.authorized {
				t.Fatalf("policy authorized = %t, want %t", route.PolicyAuthorized(), tc.authorized)
			}
			// Persisting the parsed route must reproduce the raw persisted
			// string so the database round trip stays backward compatible.
			if got := route.Reason(); got != tc.raw {
				t.Fatalf("reason round trip = %q, want %q", got, tc.raw)
			}
		})
	}
}

// T24: Evaluate carries the typed primary route instead of parallel
// reason/switch fields, and the appended reason string is unchanged.
func TestEvaluateCarriesTypedPrimaryRoute(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	route := decision.PrimaryApproverRoute
	if route.Kind != domain.ApproverRouteRule || route.RuleName != "prod-windows" {
		t.Fatalf("primary route = %+v, want rule prod-windows", route)
	}
	if route.AllowCrossSubject {
		t.Fatal("allow_cross_subject must default to false")
	}
	if !route.PolicyAuthorized() {
		t.Fatal("policy rule route must authorize a cross-Subject primary device")
	}
	if !contains(decision.Reasons, "APPROVER_RULE:prod-windows") {
		t.Fatalf("reasons = %v, want the persisted APPROVER_RULE:prod-windows", decision.Reasons)
	}
}

// T24: fallbackEnabled/approverFallback must tolerate a nil provider and an
// empty document, matching allowCrossSubject. An empty document keeps the
// secure/default behaviour rather than panicking.
func TestFallbackAccessorsTolerateNilDocument(t *testing.T) {
	var typedNil *YAMLProvider
	if !typedNil.fallbackEnabled() {
		t.Fatal("nil provider disabled the fallback window")
	}
	if got := typedNil.approverFallback(); got != 15*time.Second {
		t.Fatalf("nil provider fallback = %s, want 15s", got)
	}
	if typedNil.allowCrossSubject() {
		t.Fatal("nil provider enabled cross-Subject routing")
	}

	empty := &YAMLProvider{}
	if !empty.fallbackEnabled() {
		t.Fatal("empty document disabled the fallback window")
	}
	if got := empty.approverFallback(); got != 15*time.Second {
		t.Fatalf("empty document fallback = %s, want 15s", got)
	}
	if empty.allowCrossSubject() {
		t.Fatal("empty document enabled cross-Subject routing")
	}
}
