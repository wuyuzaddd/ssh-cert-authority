package loadtest

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestWorkloadLayoutUsesDistinctValidDevices(t *testing.T) {
	ds := newTestDataset(t, "smoke")
	layout := NewWorkloadLayout(ds)
	if layout.ApproverCount <= 0 || len(layout.CreateDevices) == 0 || len(layout.PollDevices) == 0 || len(layout.AuditDevices) == 0 || len(layout.TrustDevices) == 0 {
		t.Fatalf("empty layout: %+v", layout)
	}
	if layout.ApproverCount != ds.ApproverWorkers() {
		t.Fatalf("approver count = %d, want %d", layout.ApproverCount, ds.ApproverWorkers())
	}
	seen := map[int]string{}
	check := func(role string, indices []int, wantApprover bool) {
		for _, idx := range indices {
			if idx < 0 || idx >= ds.DeviceCount() {
				t.Fatalf("%s index %d out of range", role, idx)
			}
			if prev, dup := seen[idx]; dup {
				t.Fatalf("%s reuses device %d already used by %s", role, idx, prev)
			}
			seen[idx] = role
			d := ds.Device(idx)
			if wantApprover != d.IsApprover {
				t.Fatalf("%s device %d approver=%v, want %v", role, idx, d.IsApprover, wantApprover)
			}
			if role != "approver" && d.ApprovalCapable {
				t.Fatalf("%s device %d is approval capable", role, idx)
			}
		}
	}
	approvers := make([]int, layout.ApproverCount)
	for i := range approvers {
		approvers[i] = i
	}
	check("approver", approvers, true)
	check("create", layout.CreateDevices, false)
	check("poll", layout.PollDevices, false)
	check("audit", layout.AuditDevices, false)
	check("trust", layout.TrustDevices, false)
}

func TestPendingAndPollRequestSpecsAreValidAndUnique(t *testing.T) {
	ds := newTestDataset(t, "smoke")
	layout := NewWorkloadLayout(ds)
	nonce := []byte("workload-nonce-1")
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	seenIDs := map[string]bool{}
	for k := 0; k < 40; k++ {
		spec, err := PendingRequestSpec(ds, layout, nonce, k, now)
		if err != nil {
			t.Fatal(err)
		}
		if seenIDs[spec.RequestID] {
			t.Fatalf("duplicate pending request id %s", spec.RequestID)
		}
		seenIDs[spec.RequestID] = true
		if spec.ApproverIndex >= layout.ApproverCount || spec.ApproverIndex < 0 {
			t.Fatalf("approver index %d", spec.ApproverIndex)
		}
		approver := ds.Device(spec.ApproverIndex)
		initiator := ds.Device(spec.InitiatorIndex)
		target := ds.Device(spec.TargetIndex)
		if approver.UUID != spec.ApproverUUID || !approver.ApprovalCapable {
			t.Fatalf("approver mismatch: %+v", spec)
		}
		if initiator.UUID != spec.InitiatorUUID || initiator.SubjectUUID != spec.SubjectUUID {
			t.Fatalf("initiator mismatch: %+v %+v", spec, initiator)
		}
		if target.UUID != spec.TargetUUID || !target.IsTarget {
			t.Fatalf("target mismatch: %+v %+v", spec, target)
		}
		if spec.SubjectUUID != approver.SubjectUUID {
			t.Fatalf("request subject %s != approver subject %s", spec.SubjectUUID, approver.SubjectUUID)
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(spec.PublicKey))
		if err != nil {
			t.Fatalf("invalid public key: %v", err)
		}
		if ssh.FingerprintSHA256(pub) != spec.PublicKeyFingerprint {
			t.Fatalf("fingerprint mismatch")
		}
		if spec.ConnectionMode == "VIA_TRANSPORT_HOP" {
			if spec.TransportHopUUID == "" || spec.TransportHopHostname == "" || spec.TransportHopIP == "" || spec.TransportHopSessionID == "" {
				t.Fatalf("VIA request missing hop fields: %+v", spec)
			}
			if spec.TransportHopUUID == spec.InitiatorUUID || spec.TransportHopUUID == spec.TargetUUID {
				t.Fatalf("hop device collides: %+v", spec)
			}
		}
	}
	// Determinism.
	a, _ := PendingRequestSpec(ds, layout, nonce, 3, now)
	b, _ := PendingRequestSpec(ds, layout, nonce, 3, now)
	if a != b {
		t.Fatal("pending spec not deterministic")
	}
	for j := 0; j < 10; j++ {
		poll, err := PollRequestSpec(ds, layout, nonce, j, now)
		if err != nil {
			t.Fatal(err)
		}
		if seenIDs[poll.RequestID] {
			t.Fatalf("poll request id collides: %s", poll.RequestID)
		}
		seenIDs[poll.RequestID] = true
		owner := ds.Device(poll.InitiatorIndex)
		allowed := false
		for _, idx := range layout.PollDevices {
			if idx == poll.InitiatorIndex {
				allowed = true
			}
		}
		if !allowed || owner.UUID != poll.InitiatorUUID || owner.SubjectUUID != poll.SubjectUUID {
			t.Fatalf("poll owner mismatch: %+v %+v", poll, owner)
		}
		if !ds.Device(poll.TargetIndex).IsTarget {
			t.Fatalf("poll target not target: %+v", poll)
		}
	}
}

func TestDatasetSizesForProfilesDetermineSeedCounts(t *testing.T) {
	for _, name := range []string{"smoke", "stage0-5k", "stage1-20k", "stage2-50k", "stage3-100k", "ci", "full"} {
		p, _ := ProfileSpec(name)
		decisions := DecisionRequestsNeeded(p)
		polls := PollRequestsNeeded(p)
		if decisions <= 0 || polls <= 0 {
			t.Fatalf("%s counts = %d/%d", name, decisions, polls)
		}
		rates := p.EndpointRates()
		minDecisions := int(rates[EndpointDecision] * (p.Warmup + p.Duration).Seconds())
		if decisions <= minDecisions {
			t.Fatalf("%s decisions seeded %d, need > %d", name, decisions, minDecisions)
		}
	}
}
