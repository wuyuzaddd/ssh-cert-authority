package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestListDeviceEventsOrdersNewestFirstAndPaginates(t *testing.T) {
	store := New()
	ctx := context.Background()
	const device = "d0000000-0000-4000-8000-000000000201"
	const other = "d0000000-0000-4000-8000-000000000202"
	base := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)

	seed := []domain.DeviceEvent{
		{ID: "e0000000-0000-4000-8000-000000000001", DeviceUUID: device, EventType: domain.DeviceEventEnrolled, CreatedAt: base},
		{ID: "e0000000-0000-4000-8000-000000000002", DeviceUUID: device, EventType: domain.DeviceEventRevoked, CreatedAt: base.Add(time.Minute)},
		{ID: "e0000000-0000-4000-8000-000000000003", DeviceUUID: other, EventType: domain.DeviceEventEnrolled, CreatedAt: base.Add(2 * time.Minute)},
		// Same timestamp as event 2: event_id breaks the tie descending.
		{ID: "e0000000-0000-4000-8000-000000000004", DeviceUUID: device, EventType: domain.DeviceEventApprovalCapabilityRevoked, CreatedAt: base.Add(time.Minute)},
	}
	for i := range seed {
		if err := store.CreateDeviceEvent(ctx, &seed[i]); err != nil {
			t.Fatal(err)
		}
	}

	page1, err := store.ListDeviceEvents(ctx, device, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || page1[0].ID != seed[3].ID || page1[1].ID != seed[1].ID {
		t.Fatalf("page1 = %+v, want newest two events [%s %s]", page1, seed[3].ID, seed[1].ID)
	}

	after := &domain.DeviceEventCursor{CreatedAt: page1[1].CreatedAt, EventID: page1[1].ID}
	page2, err := store.ListDeviceEvents(ctx, device, after, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 1 || page2[0].ID != seed[0].ID {
		t.Fatalf("page2 = %+v, want [%s]", page2, seed[0].ID)
	}

	after = &domain.DeviceEventCursor{CreatedAt: page2[0].CreatedAt, EventID: page2[0].ID}
	page3, err := store.ListDeviceEvents(ctx, device, after, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page3) != 0 {
		t.Fatalf("page3 = %+v, want empty", page3)
	}
}

func TestListDeviceEventsRejectsInvalidDeviceUUID(t *testing.T) {
	store := New()
	if _, err := store.ListDeviceEvents(context.Background(), "not-a-uuid", nil, 10); err == nil {
		t.Fatal("expected an error for a malformed device UUID")
	}
}

func TestListDeviceEventsRejectsNonPositiveLimit(t *testing.T) {
	store := New()
	const device = "d0000000-0000-4000-8000-000000000201"
	for _, limit := range []int{0, -1} {
		if _, err := store.ListDeviceEvents(context.Background(), device, nil, limit); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Fatalf("limit=%d error=%v, want ErrInvalidRequest", limit, err)
		}
	}
}
