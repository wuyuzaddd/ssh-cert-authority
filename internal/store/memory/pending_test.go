package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T30: the in-memory inbox predicate must match the Postgres SQL predicate:
// Subject, SERVICE owner (only with a non-empty owner), primary/secondary routed
// devices, and an empty device UUID all behave the same way.
func TestListPendingRequestsSubjectOwnerAndRouting(t *testing.T) {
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
		pendingRequest("00000000-0000-4000-8000-000000000001", requester, "", domain.SubjectTypeHuman, devicePrimary, []string{devicePrimary, deviceSecondary}),
		pendingRequest("00000000-0000-4000-8000-000000000002", service, owner, domain.SubjectTypeService, deviceService, []string{deviceService}),
		pendingRequest("00000000-0000-4000-8000-000000000003", service2, "", domain.SubjectTypeService, deviceOther, []string{deviceOther}),
		pendingRequest("00000000-0000-4000-8000-000000000004", human2, owner, domain.SubjectTypeHuman, deviceOther2, []string{deviceOther2}),
	}

	store := memory.New()
	ctx := context.Background()
	for _, req := range requests {
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed %s: %v", req.ID, err)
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
		{name: "service without owner is not visible to owner", subject: other, want: nil},
		{name: "primary routed device", subject: other, device: devicePrimary, want: []string{requests[0].ID}},
		{name: "secondary routed device", subject: other, device: deviceSecondary, want: []string{requests[0].ID}},
		{name: "service routed device", subject: other, device: deviceService, want: []string{requests[1].ID}},
		{name: "human owner field is ignored", subject: owner, device: deviceUnrouted, want: []string{requests[1].ID}},
		{name: "unrouted device", subject: other, device: deviceUnrouted, want: nil},
		{name: "empty subject still matches a routed device", subject: "", device: devicePrimary, want: []string{requests[0].ID}},
		{name: "empty subject without device matches nothing", subject: "", want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			page, err := store.ListPendingRequests(ctx, tc.subject, tc.device, nil, 50)
			if err != nil {
				t.Fatal(err)
			}
			got := requestIDs(page)
			if !equalStrings(got, tc.want) {
				t.Fatalf("visible requests = %v, want %v", got, tc.want)
			}
		})
	}
}

// T38: a non-UUID device is an application error, not a silent non-match, so
// the memory store returns the same sentinel as Postgres before any SQL cast.
func TestListPendingRequestsRejectsNonUUIDDevice(t *testing.T) {
	store := memory.New()
	ctx := context.Background()
	const subject = "11111111-1111-4111-8111-111111111111"
	if err := store.CreateRequest(ctx, pendingRequest("00000000-0000-4000-8000-000000000001", subject, "", domain.SubjectTypeHuman, "", nil)); err != nil {
		t.Fatal(err)
	}

	for _, device := range []string{"not-a-uuid", "../../etc/passwd", "aaaaaaaa-aaaa-4aaa-8aaa"} {
		if _, err := store.ListPendingRequests(ctx, subject, device, nil, 50); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Fatalf("device %q error = %v, want ErrInvalidRequest", device, err)
		}
	}
	if page, err := store.ListPendingRequests(ctx, subject, "", nil, 50); err != nil || len(page) != 1 {
		t.Fatalf("empty device = %v, %v; want the one visible request", requestIDs(page), err)
	}
}

func pendingRequest(id, subject, owner string, subjectType domain.SubjectType, approverDevice string, routed []string) *domain.Request {
	created := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC).Add(time.Duration(len(id)) * time.Second)
	return &domain.Request{
		ID:        id,
		Status:    domain.StatusPending,
		CreatedAt: created,
		UpdatedAt: created,
		ExpiresAt: created.Add(2 * time.Minute),
		Audit: domain.AuditContext{
			SubjectUUID:        subject,
			SubjectType:        subjectType,
			SubjectOwnerUUID:   owner,
			ApproverDeviceUUID: approverDevice,
		},
		ApproverDeviceUUIDs: routed,
		RequiredApprovals:   1,
	}
}

func requestIDs(requests []*domain.Request) []string {
	if len(requests) == 0 {
		return nil
	}
	ids := make([]string, 0, len(requests))
	for _, req := range requests {
		ids = append(ids, req.ID)
	}
	return ids
}

func equalStrings(got, want []string) bool {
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
