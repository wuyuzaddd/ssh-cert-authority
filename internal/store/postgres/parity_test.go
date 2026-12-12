package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T30: the Postgres inbox SQL and the in-memory predicate must produce the same
// candidates for the same request set. SQL cannot call the shared Go helper, so
// this parity test is the executable link between the two implementations.
func TestIntegrationPendingInboxParityWithMemory(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	mem := memory.New()

	const (
		requester       = "11111111-1111-4111-8111-111111111111"
		owner           = "22222222-2222-4222-8222-222222222222"
		other           = "33333333-3333-4333-8333-333333333333"
		human2          = "44444444-4444-4444-8444-444444444444"
		service         = "99999999-9999-4999-8999-999999999999"
		service2        = "88888888-8888-4888-8888-888888888888"
		devicePrimary   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		deviceSecondary = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
		deviceOther     = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
		deviceOther2    = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
		deviceService   = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
		deviceUnrouted  = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	)

	requests := []*domain.Request{
		parityRequest("00000000-0000-4000-8000-000000000001", requester, "", domain.SubjectTypeHuman, devicePrimary, []string{devicePrimary, deviceSecondary}, 0),
		parityRequest("00000000-0000-4000-8000-000000000002", service, owner, domain.SubjectTypeService, deviceService, []string{deviceService}, 1),
		parityRequest("00000000-0000-4000-8000-000000000003", service2, "", domain.SubjectTypeService, deviceOther, []string{deviceOther}, 2),
		parityRequest("00000000-0000-4000-8000-000000000004", human2, owner, domain.SubjectTypeHuman, deviceOther2, []string{deviceOther2}, 3),
	}
	for _, req := range requests {
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed postgres %s: %v", req.ID, err)
		}
		if err := mem.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed memory %s: %v", req.ID, err)
		}
	}

	tests := []struct {
		name    string
		subject string
		device  string
		want    []string
	}{
		{name: "human requester with empty device", subject: requester, want: []string{requests[0].ID}},
		{name: "service owner with empty device", subject: owner, want: []string{requests[1].ID}},
		{name: "service requester with empty device", subject: service, want: []string{requests[1].ID}},
		{name: "service without owner is not visible to owner", subject: other},
		{name: "primary routed device", subject: other, device: devicePrimary, want: []string{requests[0].ID}},
		{name: "secondary routed device", subject: other, device: deviceSecondary, want: []string{requests[0].ID}},
		{name: "service routed device", subject: other, device: deviceService, want: []string{requests[1].ID}},
		{name: "human owner field is ignored", subject: owner, device: deviceUnrouted, want: []string{requests[1].ID}},
		{name: "unrouted device", subject: other, device: deviceUnrouted},
		{name: "empty subject still matches a routed device", subject: "", device: devicePrimary, want: []string{requests[0].ID}},
		{name: "empty subject without device matches nothing", subject: ""},
	}

	compare := func(t *testing.T, want []string, got []*domain.Request) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("visible requests = %v, want %v", idsOf(got), want)
		}
		for i := range want {
			if got[i].ID != want[i] {
				t.Fatalf("visible requests = %v, want %v", idsOf(got), want)
			}
		}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pgPage, err := store.ListPendingRequests(ctx, tc.subject, tc.device, nil, 50)
			if err != nil {
				t.Fatalf("postgres inbox: %v", err)
			}
			memPage, err := mem.ListPendingRequests(ctx, tc.subject, tc.device, nil, 50)
			if err != nil {
				t.Fatalf("memory inbox: %v", err)
			}
			compare(t, tc.want, pgPage)
			compare(t, tc.want, memPage)
			if ids := idsOf(pgPage); !equalIDs(ids, idsOf(memPage)) {
				t.Fatalf("postgres = %v, memory = %v", ids, idsOf(memPage))
			}
		})
	}
}

// T31: pagination cursors must advance identically in memory and Postgres,
// including the (created_at, request_id) tie-breaker. This is a pagination-only
// parity test; the inbox predicate itself is covered by T30 above.
func TestIntegrationPendingPaginationParityWithMemory(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	mem := memory.New()

	const subject = "11111111-1111-4111-8111-111111111111"
	requests := []*domain.Request{
		parityRequest("00000000-0000-4000-8000-000000000001", subject, "", domain.SubjectTypeHuman, "", nil, 0),
		parityRequest("00000000-0000-4000-8000-000000000002", subject, "", domain.SubjectTypeHuman, "", nil, 0),
		parityRequest("00000000-0000-4000-8000-000000000003", subject, "", domain.SubjectTypeHuman, "", nil, 1),
		parityRequest("00000000-0000-4000-8000-000000000004", subject, "", domain.SubjectTypeHuman, "", nil, 1),
		parityRequest("00000000-0000-4000-8000-000000000005", subject, "", domain.SubjectTypeHuman, "", nil, 2),
		parityRequest("00000000-0000-4000-8000-000000000006", subject, "", domain.SubjectTypeHuman, "", nil, 3),
		parityRequest("00000000-0000-4000-8000-000000000007", subject, "", domain.SubjectTypeHuman, "", nil, 3),
	}
	for _, req := range requests {
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed postgres %s: %v", req.ID, err)
		}
		if err := mem.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed memory %s: %v", req.ID, err)
		}
	}

	for _, limit := range []int{1, 2, 3, 10} {
		t.Run(fmt.Sprintf("limit-%d", limit), func(t *testing.T) {
			var after *domain.RequestCursor
			for pageNumber := 0; ; pageNumber++ {
				if pageNumber > len(requests) {
					t.Fatal("pagination did not terminate")
				}
				pgPage, err := store.ListPendingRequests(ctx, subject, "", after, limit)
				if err != nil {
					t.Fatalf("postgres page: %v", err)
				}
				memPage, err := mem.ListPendingRequests(ctx, subject, "", after, limit)
				if err != nil {
					t.Fatalf("memory page: %v", err)
				}
				if !equalIDs(idsOf(pgPage), idsOf(memPage)) {
					t.Fatalf("postgres = %v, memory = %v", idsOf(pgPage), idsOf(memPage))
				}
				if len(pgPage) == 0 {
					break
				}
				last := pgPage[len(pgPage)-1]
				after = &domain.RequestCursor{CreatedAt: last.CreatedAt, RequestID: last.ID}
			}
		})
	}
}

// T38: a non-UUID device UUID is rejected by the shared domain.IsUUID guard in
// both stores with the same error, instead of memory silently matching strings
// while Postgres fails on the ::uuid cast. An empty device keeps its "no device
// arm" meaning.
func TestIntegrationPendingInboxRejectsNonUUIDDeviceParity(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	mem := memory.New()

	const subject = "11111111-1111-4111-8111-111111111111"
	for _, req := range []*domain.Request{
		parityRequest("00000000-0000-4000-8000-000000000001", subject, "", domain.SubjectTypeHuman, "", nil, 0),
		parityRequest("00000000-0000-4000-8000-000000000002", subject, "", domain.SubjectTypeHuman, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}, 1),
	} {
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed postgres %s: %v", req.ID, err)
		}
		if err := mem.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed memory %s: %v", req.ID, err)
		}
	}

	for i, invalid := range []string{"not-a-uuid", "../../etc/passwd", "aaaaaaaa-aaaa-4aaa-8aaa"} {
		t.Run(fmt.Sprintf("invalid-%d", i), func(t *testing.T) {
			pgPage, pgErr := store.ListPendingRequests(ctx, subject, invalid, nil, 50)
			memPage, memErr := mem.ListPendingRequests(ctx, subject, invalid, nil, 50)
			for name, err := range map[string]error{"postgres": pgErr, "memory": memErr} {
				if !errors.Is(err, domain.ErrInvalidRequest) {
					t.Fatalf("%s error = %v, want ErrInvalidRequest", name, err)
				}
			}
			if pgPage != nil || memPage != nil {
				t.Fatalf("invalid device returned rows: postgres=%v memory=%v", idsOf(pgPage), idsOf(memPage))
			}
		})
	}

	pgPage, err := store.ListPendingRequests(ctx, subject, "", nil, 50)
	if err != nil {
		t.Fatalf("postgres empty device: %v", err)
	}
	memPage, err := mem.ListPendingRequests(ctx, subject, "", nil, 50)
	if err != nil {
		t.Fatalf("memory empty device: %v", err)
	}
	if !equalIDs(idsOf(pgPage), idsOf(memPage)) {
		t.Fatalf("empty-device parity: postgres=%v memory=%v", idsOf(pgPage), idsOf(memPage))
	}
}

func parityRequest(id, subject, owner string, subjectType domain.SubjectType, approverDevice string, routed []string, offsetSeconds int) *domain.Request {
	created := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC).Add(time.Duration(offsetSeconds) * time.Second)
	req := integrationRequest()
	req.ID = id
	req.Status = domain.StatusPending
	req.Revision = 0
	req.CreatedAt = created
	req.UpdatedAt = created
	req.ExpiresAt = created.Add(2 * time.Minute)
	req.EffectiveTTLSeconds = req.RequestedTTLSeconds
	req.CertificatePurpose = domain.PurposeStandard
	req.PolicyID = "parity-policy"
	req.PolicyDecision = "ALLOW"
	req.Audit.SubjectUUID = subject
	req.Audit.SubjectType = subjectType
	req.Audit.SubjectOwnerUUID = owner
	req.Audit.ApproverDeviceUUID = approverDevice
	req.ApproverDeviceUUIDs = routed
	return req
}

func idsOf(requests []*domain.Request) []string {
	if len(requests) == 0 {
		return nil
	}
	ids := make([]string, 0, len(requests))
	for _, req := range requests {
		ids = append(ids, req.ID)
	}
	return ids
}

func equalIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
