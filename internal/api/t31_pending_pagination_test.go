package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	t31OtherTarget  = "55555555-5555-4555-8555-555555555555"
	t31FilterTarget = "66666666-6666-4666-8666-666666666666"
	t31Now          = "2026-12-09T09:00:00Z"
)

type t31Seed struct {
	createdAt         time.Time
	requiredApprovals int
	routed            string
	fallbackEnabled   bool
	approvedBy        string
	target            string
	appContext        string
	connectionMode    domain.ConnectionMode
	appContextSource  domain.AppContextSource
}

// t31SeedOption adjusts the fixture for one scenario instead of spelling all
// nine request fields at every call site.
type t31SeedOption func(*t31Seed)

// t31SeedAt returns the common fixture: a one-approval request routed to the
// owner's approver device with the fallback window open by policy.
func t31SeedAt(at time.Time, opts ...t31SeedOption) t31Seed {
	seed := t31Seed{
		createdAt:         at,
		requiredApprovals: 1,
		routed:            s5Approver1,
		fallbackEnabled:   true,
	}
	for _, opt := range opts {
		opt(&seed)
	}
	return seed
}

// t31Unrouted marks a candidate the owner cannot act on: no route and the
// fallback closed by policy.
func t31Unrouted() t31SeedOption {
	return func(seed *t31Seed) {
		seed.routed = ""
		seed.fallbackEnabled = false
	}
}

// t31TwoPerson switches the fixture to a two-person request. The fallback stays
// closed so the routed device owns the first decision.
func t31TwoPerson() t31SeedOption {
	return func(seed *t31Seed) {
		seed.requiredApprovals = 2
		seed.fallbackEnabled = false
	}
}

// t31ApprovedBy records an existing APPROVE decision by the given Subject.
func t31ApprovedBy(subjectUUID string) t31SeedOption {
	return func(seed *t31Seed) { seed.approvedBy = subjectUUID }
}

// t31Target overrides the request's target device.
func t31Target(targetUUID string) t31SeedOption {
	return func(seed *t31Seed) { seed.target = targetUUID }
}

func t31ID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func t31ApprovalID(n int) string { return fmt.Sprintf("10000000-0000-4000-8000-%012d", n) }

func t31SeedRequest(t *testing.T, h *s5Harness, n int, seed t31Seed) *domain.Request {
	t.Helper()
	target := seed.target
	if target == "" {
		target = s5Target
	}
	appContext := seed.appContext
	if appContext == "" {
		appContext = "ssh"
	}
	connectionMode := seed.connectionMode
	if connectionMode == "" {
		connectionMode = domain.ConnectionModeDirect
	}
	source := seed.appContextSource
	if source == "" {
		source = domain.AppContextSourceDeclared
	}
	req := &domain.Request{
		ID:                      t31ID(n),
		Status:                  domain.StatusPending,
		CreatedAt:               seed.createdAt,
		UpdatedAt:               seed.createdAt,
		ExpiresAt:               seed.createdAt.Add(2 * time.Minute),
		RequestedTTLSeconds:     300,
		EffectiveTTLSeconds:     300,
		CertificatePurpose:      domain.PurposeStandard,
		Principals:              []string{"alice"},
		PublicKey:               s5PublicKey,
		RequiredApprovals:       seed.requiredApprovals,
		ApproverFallbackEnabled: seed.fallbackEnabled,
		ApproverFallbackSeconds: 3600,
		Audit: domain.AuditContext{
			ConnectionMode:    connectionMode,
			SubjectUUID:       s5Subject1,
			SubjectAccount:    s5Subject1Account,
			SubjectType:       domain.SubjectTypeHuman,
			InitiatorUUID:     s5Initiator,
			InitiatorHostname: "win-alice-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        target,
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        appContext,
			AppContextSource:  source,
		},
	}
	if seed.routed != "" {
		req.Audit.ApproverDeviceUUID = seed.routed
		req.ApproverDeviceUUIDs = []string{seed.routed}
	}
	if err := h.store.CreateRequest(t.Context(), req); err != nil {
		t.Fatalf("seed request %d: %v", n, err)
	}
	if seed.approvedBy != "" {
		approval := &domain.Approval{
			ID:                  t31ApprovalID(n),
			RequestID:           req.ID,
			ApproverSubjectUUID: seed.approvedBy,
			ApproverAccount:     s5Subject1Account,
			Decision:            domain.DecisionApprove,
			DecidedAt:           seed.createdAt,
		}
		if err := h.store.CreateApproval(t.Context(), approval); err != nil {
			t.Fatalf("seed approval %d: %v", n, err)
		}
	}
	return req
}

func t31PendingPage(t *testing.T, h *s5Harness, query string) contract.PendingApprovalList {
	t.Helper()
	resp, payload := h.request(http.MethodGet, "/v1/approvals/pending"+query, "appr:"+s5Approver1, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending status=%d body=%s", resp.StatusCode, payload)
	}
	var list contract.PendingApprovalList
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatal(err)
	}
	return list
}

func t31PendingIDs(list contract.PendingApprovalList) []string {
	out := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		out = append(out, string(item.RequestID))
	}
	return out
}

func t31EqualIDs(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func t31CreateAll(t *testing.T, h *s5Harness, seeds []t31Seed) []*domain.Request {
	t.Helper()
	requests := make([]*domain.Request, 0, len(seeds))
	for i, seed := range seeds {
		requests = append(requests, t31SeedRequest(t, h, i+1, seed))
	}
	return requests
}

// T31: an owner's inbox must not stop at older candidates that are ineligible
// or already approved by that owner. The handler must advance on the raw
// candidate cursor and keep scanning until it has limit eligible items or it
// truly exhausts the candidate set.
func TestPendingPaginationScansPastFilteredCandidates(t *testing.T) {
	h := newS5Harness(t, 1)
	h.now, _ = time.Parse(time.RFC3339, t31Now)
	base := h.now.Add(-time.Hour)

	seeds := []t31Seed{
		// Three older candidates the approver cannot act on: no route and the
		// fallback is closed by policy.
		t31SeedAt(base.Add(0*time.Second), t31Unrouted()),
		t31SeedAt(base.Add(1*time.Second), t31Unrouted()),
		t31SeedAt(base.Add(2*time.Second), t31Unrouted()),
		// An older two-person request this Subject already approved. It is
		// visible and eligible but must be filtered by alreadyApprovedBy.
		t31SeedAt(base.Add(3*time.Second), t31TwoPerson(), t31ApprovedBy(s5Subject1)),
		// The later requests the owner can actually act on.
		t31SeedAt(base.Add(10 * time.Second)),
		t31SeedAt(base.Add(11 * time.Second)),
		t31SeedAt(base.Add(12 * time.Second)),
	}
	requests := t31CreateAll(t, h, seeds)
	want := []string{requests[4].ID, requests[5].ID, requests[6].ID}

	first := t31PendingPage(t, h, "?limit=2")
	if got := t31PendingIDs(first); !t31EqualIDs(got, want[:2]) {
		t.Fatalf("first page = %v, want %v", got, want[:2])
	}
	if first.NextCursor == nil {
		t.Fatal("first page must return a next cursor while raw candidates remain")
	}

	second := t31PendingPage(t, h, "?limit=2&cursor="+url.QueryEscape(*first.NextCursor))
	if got := t31PendingIDs(second); !t31EqualIDs(got, want[2:]) {
		t.Fatalf("second page = %v, want %v", got, want[2:])
	}
	if second.NextCursor != nil {
		t.Fatalf("second page next cursor = %q, want nil after exhaustion", *second.NextCursor)
	}
}

// T31: a request filter that matches nothing is real exhaustion, so an empty
// page with next_cursor:null is correct even though visibility candidates exist.
func TestPendingPaginationFilterNoMatchExhausts(t *testing.T) {
	h := newS5Harness(t, 1)
	h.now, _ = time.Parse(time.RFC3339, t31Now)
	base := h.now.Add(-time.Hour)
	t31CreateAll(t, h, []t31Seed{
		t31SeedAt(base),
		t31SeedAt(base.Add(time.Second)),
		t31SeedAt(base.Add(2 * time.Second)),
	})

	cases := []struct {
		name  string
		query string
	}{
		{name: "target", query: "?limit=1&target_uuid=" + t31OtherTarget},
		{name: "app_context", query: "?limit=1&app_context=other"},
		{name: "connection_mode", query: "?limit=1&connection_mode=VIA_TRANSPORT_HOP"},
		{name: "risk_level", query: "?limit=1&risk_level=HIGH"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			page := t31PendingPage(t, h, tc.query)
			if len(page.Items) != 0 {
				t.Fatalf("items = %v, want empty", t31PendingIDs(page))
			}
			if page.NextCursor != nil {
				t.Fatalf("next cursor = %q, want nil at true exhaustion", *page.NextCursor)
			}
		})
	}
}

// T31: filtering and pagination together must neither skip an eligible request
// nor return duplicates when ineligible or request-filtered-out rows sit
// between eligible ones.
func TestPendingPaginationFiltersDoNotSkipEligibleCandidates(t *testing.T) {
	h := newS5Harness(t, 1)
	h.now, _ = time.Parse(time.RFC3339, t31Now)
	base := h.now.Add(-time.Hour)

	seeds := []t31Seed{
		t31SeedAt(base.Add(0*time.Second), t31Unrouted()),
		t31SeedAt(base.Add(1*time.Second), t31Target(s5Target)),
		t31SeedAt(base.Add(2*time.Second), t31Target(t31OtherTarget)),
		t31SeedAt(base.Add(3*time.Second), t31Target(t31FilterTarget)),
		t31SeedAt(base.Add(4*time.Second), t31Target(s5Target)),
		t31SeedAt(base.Add(5*time.Second), t31TwoPerson(), t31ApprovedBy(s5Subject1), t31Target(s5Target)),
		t31SeedAt(base.Add(6*time.Second), t31Target(s5Target)),
	}
	requests := t31CreateAll(t, h, seeds)
	want := []string{requests[1].ID, requests[4].ID, requests[6].ID}

	var got []string
	query := "?limit=1&target_uuid=" + s5Target
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber > len(seeds) {
			t.Fatal("pagination did not terminate")
		}
		page := t31PendingPage(t, h, query)
		got = append(got, t31PendingIDs(page)...)
		if page.NextCursor == nil {
			break
		}
		query = "?limit=1&target_uuid=" + s5Target + "&cursor=" + url.QueryEscape(*page.NextCursor)
	}
	if !t31EqualIDs(got, want) {
		t.Fatalf("filtered pages = %v, want %v", got, want)
	}
}

// T37: the inbox keeps the SERVICE-owner fallback arm: the owner's device sees
// the request only after the policy window, even though a routed field is
// empty. This is the owner scenario the pending page must not drop.
func TestPendingInboxIncludesServiceOwnerAfterFallback(t *testing.T) {
	h := newS5Harness(t, 1)
	h.now, _ = time.Parse(time.RFC3339, t31Now)
	req := &domain.Request{
		ID:                      t31ID(1),
		Status:                  domain.StatusPending,
		CreatedAt:               h.now,
		UpdatedAt:               h.now,
		ExpiresAt:               h.now.Add(2 * time.Minute),
		RequestedTTLSeconds:     300,
		EffectiveTTLSeconds:     300,
		CertificatePurpose:      domain.PurposeStandard,
		Principals:              []string{"alice"},
		PublicKey:               s5PublicKey,
		RequiredApprovals:       1,
		ApproverFallbackEnabled: true,
		Audit: domain.AuditContext{
			ConnectionMode:    domain.ConnectionModeDirect,
			SubjectUUID:       t20ServiceSubject,
			SubjectType:       domain.SubjectTypeService,
			SubjectOwnerUUID:  s5Subject1,
			InitiatorUUID:     s5Initiator,
			InitiatorHostname: "win-alice-01",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        s5Target,
			TargetHostname:    "prod-db-01",
			AppContext:        "ssh",
			AppContextSource:  domain.AppContextSourceDeclared,
		},
	}
	if err := h.store.CreateRequest(t.Context(), req); err != nil {
		t.Fatalf("seed service-owner request: %v", err)
	}

	closed := t31PendingPage(t, h, "")
	if len(closed.Items) != 0 {
		t.Fatalf("items before the fallback window = %v, want none", t31PendingIDs(closed))
	}

	h.advance(16 * time.Second)
	open := t31PendingPage(t, h, "")
	if got := t31PendingIDs(open); !t31EqualIDs(got, []string{req.ID}) {
		t.Fatalf("owner inbox = %v, want %v", got, []string{req.ID})
	}
}

// T37: the risk filter and the projected item consume one assessment per
// candidate. A HIGH-risk candidate must pass risk_level=HIGH and be projected
// as HIGH in the same response.
func TestPendingRiskFilterMatchesProjectedRisk(t *testing.T) {
	h := newS5Harness(t, 1)
	h.now, _ = time.Parse(time.RFC3339, t31Now)
	base := h.now.Add(-time.Hour)
	req := &domain.Request{
		ID:                      t31ID(1),
		Status:                  domain.StatusPending,
		CreatedAt:               base,
		UpdatedAt:               base,
		ExpiresAt:               base.Add(2 * time.Minute),
		RequestedTTLSeconds:     300,
		EffectiveTTLSeconds:     300,
		CertificatePurpose:      domain.PurposeStandard,
		Principals:              []string{"alice"},
		PublicKey:               s5PublicKey,
		RequiredApprovals:       1,
		ApproverFallbackEnabled: true,
		Audit: domain.AuditContext{
			ConnectionMode:     domain.ConnectionModeDirect,
			SubjectUUID:        s5Subject1,
			SubjectType:        domain.SubjectTypeHuman,
			ApproverDeviceUUID: s5Approver1,
			InitiatorUUID:      s5Initiator,
			InitiatorHostname:  "win-alice-01",
			InitiatorPlatform:  domain.PlatformWindows,
			TargetUUID:         s5Target,
			TargetHostname:     "prod-db-01",
			AppContext:         "ssh",
			AppContextSource:   domain.AppContextSourceDeclared,
			IPResolution:       domain.IPResolutionAmbiguous,
		},
	}
	req.ApproverDeviceUUIDs = []string{s5Approver1}
	if err := h.store.CreateRequest(t.Context(), req); err != nil {
		t.Fatalf("seed high-risk request: %v", err)
	}

	high := t31PendingPage(t, h, "?risk_level=HIGH")
	if got := t31PendingIDs(high); !t31EqualIDs(got, []string{req.ID}) {
		t.Fatalf("high-risk page = %v, want %v", got, []string{req.ID})
	}
	if high.Items[0].Risk.Level != contract.RiskLevelHigh {
		t.Fatalf("projected risk = %s, want HIGH", high.Items[0].Risk.Level)
	}

	low := t31PendingPage(t, h, "?risk_level=LOW")
	if len(low.Items) != 0 {
		t.Fatalf("LOW-risk page = %v, want empty", t31PendingIDs(low))
	}
}
