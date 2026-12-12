package postgres_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T31: the Postgres-backed HTTP handler must scan past older ineligible and
// already-approved SERVICE requests instead of returning an empty page with
// next_cursor:null while a later eligible request exists.
func TestIntegrationT31PendingPaginationScansPastFilteredCandidates(t *testing.T) {
	store, svc := integrationStore(t)
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	server := httptest.NewServer(api.NewHandlerWithServices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), api.DeviceOptions{}, api.CertificateOptions{
		Requests:     svc,
		Devices:      t30Devices{},
		Policy:       t30Policy{},
		Issuer:       t30Issuer{now: now},
		ApproverAuth: t30ApproverAuth,
		Clock:        fixedClock{now: now},
	}))
	t.Cleanup(server.Close)

	base := now.Add(-time.Hour)
	seeds := []struct {
		requiredApprovals int
		routed            string
		fallbackEnabled   bool
		approvedByOwner   bool
		offset            time.Duration
	}{
		// Older candidates the owner cannot act on: routed elsewhere and the
		// fallback is disabled by policy.
		{requiredApprovals: 1, routed: t30ServiceDevice, fallbackEnabled: false, offset: 0},
		{requiredApprovals: 1, routed: t30ServiceDevice, fallbackEnabled: false, offset: time.Second},
		{requiredApprovals: 1, routed: t30ServiceDevice, fallbackEnabled: false, offset: 2 * time.Second},
		// Visible and eligible, but already approved by this owner.
		{requiredApprovals: 2, routed: t30OwnerDevice, fallbackEnabled: false, approvedByOwner: true, offset: 3 * time.Second},
		// The later requests the owner can act on.
		{requiredApprovals: 1, routed: t30OwnerDevice, fallbackEnabled: true, offset: 10 * time.Second},
		{requiredApprovals: 1, routed: t30OwnerDevice, fallbackEnabled: true, offset: 11 * time.Second},
		{requiredApprovals: 1, routed: t30OwnerDevice, fallbackEnabled: true, offset: 12 * time.Second},
	}

	ctx := context.Background()
	ids := make([]string, 0, len(seeds))
	for i, seed := range seeds {
		req := t31IntegrationRequest(i+1, base.Add(seed.offset), seed.requiredApprovals, seed.routed, seed.fallbackEnabled)
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed request %d: %v", i+1, err)
		}
		if seed.approvedByOwner {
			approval := &domain.Approval{
				ID:                  fmt.Sprintf("10000000-0000-4000-8000-%012d", i+1),
				RequestID:           req.ID,
				ApproverSubjectUUID: t30OwnerSubject,
				ApproverAccount:     t30OwnerAccount,
				Decision:            domain.DecisionApprove,
				DecidedAt:           req.CreatedAt,
			}
			if err := store.CreateApproval(ctx, approval); err != nil {
				t.Fatalf("seed approval %d: %v", i+1, err)
			}
		}
		ids = append(ids, req.ID)
	}
	want := ids[4:]

	first := t31PendingPage(t, server.URL, "?limit=2")
	if got := t31PendingIDs(first); !t31EqualIDs(got, want[:2]) {
		t.Fatalf("first page = %v, want %v", got, want[:2])
	}
	if first.NextCursor == nil {
		t.Fatal("first page must return a next cursor while raw candidates remain")
	}

	second := t31PendingPage(t, server.URL, "?limit=2&cursor="+url.QueryEscape(*first.NextCursor))
	if got := t31PendingIDs(second); !t31EqualIDs(got, want[2:]) {
		t.Fatalf("second page = %v, want %v", got, want[2:])
	}
	if second.NextCursor != nil {
		t.Fatalf("second page next cursor = %q, want nil after exhaustion", *second.NextCursor)
	}
}

// T38: the Postgres-backed inbox must apply the target/app/mode/risk filters
// while paginating. This is the Postgres counterpart of the memory filter and
// pagination tests: matching rows are interleaved with non-matching rows so a
// filter that is applied after the page boundary would skip an eligible item.
func TestIntegrationT31PendingFilterPaginationMatrix(t *testing.T) {
	store, svc := integrationStore(t)
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	server := httptest.NewServer(api.NewHandlerWithServices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), api.DeviceOptions{}, api.CertificateOptions{
		Requests:     svc,
		Devices:      t30Devices{},
		Policy:       t30Policy{},
		Issuer:       t30Issuer{now: now},
		ApproverAuth: t30ApproverAuth,
		Clock:        fixedClock{now: now},
	}))
	t.Cleanup(server.Close)

	const (
		targetA      = t30Target
		targetB      = "55555555-5555-4555-8555-555555555555"
		nowhere      = "66666666-6666-4666-8666-666666666666"
		t31HopDevice = "77777777-7777-4777-8777-777777777777"
		appSSH       = "ssh"
		appOther     = "postgres"
		modeDirect   = domain.ConnectionModeDirect
		modeHop      = domain.ConnectionModeViaTransportHop
	)

	seeds := []struct {
		target string
		app    string
		mode   domain.ConnectionMode
		risk   domain.IPResolution
	}{
		{target: targetA, app: appSSH, mode: modeDirect, risk: domain.IPResolutionMatch},
		{target: targetB, app: appSSH, mode: modeDirect, risk: domain.IPResolutionMatch},
		{target: targetA, app: appOther, mode: modeDirect, risk: domain.IPResolutionMatch},
		{target: targetA, app: appSSH, mode: modeHop, risk: domain.IPResolutionMatch},
		{target: targetA, app: appSSH, mode: modeDirect, risk: domain.IPResolutionAmbiguous},
		{target: targetB, app: appOther, mode: modeHop, risk: domain.IPResolutionAmbiguous},
		{target: targetA, app: appSSH, mode: modeDirect, risk: domain.IPResolutionMatch},
		{target: targetA, app: appSSH, mode: modeDirect, risk: domain.IPResolutionAmbiguous},
	}

	ctx := context.Background()
	base := now.Add(-time.Hour)
	ids := make([]string, len(seeds))
	for i, seed := range seeds {
		req := t31IntegrationRequest(i+1, base.Add(time.Duration(i)*time.Second), 1, t30OwnerDevice, true)
		req.Audit.TargetUUID = seed.target
		req.Audit.AppContext = seed.app
		req.Audit.ConnectionMode = seed.mode
		req.Audit.IPResolution = seed.risk
		if seed.mode == modeHop {
			req.Audit.TransportHopUUID = t31HopDevice
			req.Audit.TransportHopHostname = "linux-01"
			req.Audit.TransportHopIP = "10.10.20.99"
		}
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed request %d: %v", i+1, err)
		}
		ids[i] = req.ID
	}

	cases := []struct {
		name  string
		query string
		want  []int
	}{
		{name: "target", query: "?target_uuid=" + targetA, want: []int{0, 2, 3, 4, 6, 7}},
		{name: "target no match", query: "?target_uuid=" + nowhere},
		{name: "app context", query: "?app_context=" + appSSH, want: []int{0, 1, 3, 4, 6, 7}},
		{name: "connection mode", query: "?connection_mode=" + string(modeHop), want: []int{3, 5}},
		{name: "risk level", query: "?risk_level=HIGH", want: []int{4, 5, 7}},
		{name: "combined filters", query: "?target_uuid=" + targetA + "&app_context=" + appSSH + "&connection_mode=" + string(modeDirect) + "&risk_level=LOW", want: []int{0, 6}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := make([]string, 0, len(tc.want))
			for _, i := range tc.want {
				want = append(want, ids[i])
			}
			var got []string
			query := tc.query + "&limit=1"
			for pageNumber := 0; ; pageNumber++ {
				if pageNumber > len(seeds) {
					t.Fatal("pagination did not terminate")
				}
				page := t31PendingPage(t, server.URL, query)
				got = append(got, t31PendingIDs(page)...)
				if page.NextCursor == nil {
					break
				}
				query = tc.query + "&limit=1&cursor=" + url.QueryEscape(*page.NextCursor)
			}
			if !t31EqualIDs(got, want) {
				t.Fatalf("filtered pages = %v, want %v", got, want)
			}
		})
	}
}

func t31IntegrationRequest(n int, created time.Time, requiredApprovals int, routed string, fallbackEnabled bool) *domain.Request {
	req := integrationRequest()
	req.ID = fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
	req.Status = domain.StatusPending
	req.Revision = 0
	req.CreatedAt = created
	req.UpdatedAt = created
	req.ExpiresAt = created.Add(2 * time.Minute)
	req.EffectiveTTLSeconds = req.RequestedTTLSeconds
	req.CertificatePurpose = domain.PurposeStandard
	req.RequiredApprovals = requiredApprovals
	req.ApproverFallbackSeconds = 3600
	req.ApproverFallbackEnabled = fallbackEnabled
	req.Audit.SubjectUUID = t30ServiceSubject
	req.Audit.SubjectAccount = t30ServiceAccount
	req.Audit.SubjectType = domain.SubjectTypeService
	req.Audit.SubjectOwnerUUID = t30OwnerSubject
	req.Audit.ApproverDeviceUUID = routed
	req.ApproverDeviceUUIDs = []string{routed}
	req.PolicyID = "t31-integration-policy"
	req.PolicyDecision = "ALLOW"
	return req
}

func t31PendingPage(t *testing.T, serverURL, query string) contract.PendingApprovalList {
	t.Helper()
	status, payload := t30Get(t, serverURL+"/v1/approvals/pending"+query, "owner-token")
	if status != http.StatusOK {
		t.Fatalf("pending status=%d body=%s", status, payload)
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
