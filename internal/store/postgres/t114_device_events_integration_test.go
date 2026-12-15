package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T114: device lifecycle event pagination and tie-breaking must match between
// Postgres and the in-memory store, including newest-first ordering.
func TestIntegrationT114DeviceEventsParityWithMemory(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	mem := memory.New()

	const device = "d0000000-0000-4000-8000-000000000211"
	const other = "d0000000-0000-4000-8000-000000000212"
	base := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	events := []*domain.DeviceEvent{
		{ID: "e0000000-0000-4000-8000-000000000211", DeviceUUID: device, EventType: domain.DeviceEventEnrolled, Actor: "mdm", Reason: "enrolled", Details: map[string]any{"client_type": "WINDOWS_GUI"}, CreatedAt: base},
		{ID: "e0000000-0000-4000-8000-000000000212", DeviceUUID: device, EventType: domain.DeviceEventRevoked, Actor: "admin", Reason: "revoked", Details: map[string]any{"approval_capable": false}, CreatedAt: base.Add(time.Minute)},
		{ID: "e0000000-0000-4000-8000-000000000214", DeviceUUID: device, EventType: domain.DeviceEventApprovalCapabilityRevoked, Actor: "SYSTEM", Reason: "idle", Details: map[string]any{"last_seen_at": base}, CreatedAt: base.Add(time.Minute)},
		{ID: "e0000000-0000-4000-8000-000000000213", DeviceUUID: other, EventType: domain.DeviceEventEnrolled, Actor: "mdm", Reason: "enrolled", CreatedAt: base.Add(2 * time.Minute)},
	}
	for _, event := range events {
		if err := store.CreateDeviceEvent(ctx, event); err != nil {
			t.Fatalf("seed postgres %s: %v", event.ID, err)
		}
		if err := mem.CreateDeviceEvent(ctx, event); err != nil {
			t.Fatalf("seed memory %s: %v", event.ID, err)
		}
	}

	var after *domain.DeviceEventCursor
	for page := 0; page < 5; page++ {
		pgPage, err := store.ListDeviceEvents(ctx, device, after, 2)
		if err != nil {
			t.Fatalf("postgres page %d: %v", page, err)
		}
		memPage, err := mem.ListDeviceEvents(ctx, device, after, 2)
		if err != nil {
			t.Fatalf("memory page %d: %v", page, err)
		}
		if len(pgPage) != len(memPage) {
			t.Fatalf("page %d lengths postgres=%d memory=%d", page, len(pgPage), len(memPage))
		}
		if len(pgPage) == 0 {
			break
		}
		for i := range pgPage {
			if pgPage[i].ID != memPage[i].ID {
				t.Fatalf("page %d item %d postgres=%s memory=%s", page, i, pgPage[i].ID, memPage[i].ID)
			}
		}
		last := pgPage[len(pgPage)-1]
		after = &domain.DeviceEventCursor{CreatedAt: last.CreatedAt, EventID: last.ID}
	}

	for _, limit := range []int{0, -1} {
		if _, err := store.ListDeviceEvents(ctx, device, nil, limit); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Fatalf("postgres limit=%d error = %v, want ErrInvalidRequest", limit, err)
		}
		if _, err := mem.ListDeviceEvents(ctx, device, nil, limit); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Fatalf("memory limit=%d error = %v, want ErrInvalidRequest", limit, err)
		}
	}
}
