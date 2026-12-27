package loadtest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"time"
)

// WorkloadLayout assigns distinct device identities to the load roles so that
// pending-inbox scans never see load-created requests and each endpoint pool
// reuses a small set of mTLS connections.
type WorkloadLayout struct {
	ApproverCount  int
	CreateDevices  []int
	CreateSubjects []int
	PollDevices    []int
	AuditDevices   []int
	TrustDevices   []int
}

// NewWorkloadLayout computes deterministic role assignments for dataset.
func NewWorkloadLayout(ds *Dataset) WorkloadLayout {
	approvers := ds.ApproverWorkers()
	remaining := ds.Profile.Subjects - approvers
	if remaining < 1 {
		remaining = 1
	}
	createCount := remaining
	if createCount > 32 {
		createCount = 32
	}
	if createCount >= remaining {
		createCount = remaining - 1
	}
	if createCount < 0 {
		createCount = 0
	}
	layout := WorkloadLayout{ApproverCount: approvers}
	for i := 0; i < createCount; i++ {
		subject := approvers + i
		layout.CreateDevices = append(layout.CreateDevices, ds.HeadlessDeviceIndex(subject, 0))
		layout.CreateSubjects = append(layout.CreateSubjects, subject)
	}
	pollAvailable := remaining - createCount
	pollCount := pollAvailable
	if pollCount > 8 {
		pollCount = 8
	}
	if pollCount < 1 {
		pollCount = 1
	}
	for i := 0; i < pollCount; i++ {
		subject := approvers + createCount + i
		if subject >= ds.Profile.Subjects {
			subject = subject % ds.Profile.Subjects
		}
		layout.PollDevices = append(layout.PollDevices, ds.HeadlessDeviceIndex(subject, 0))
	}
	for i := 0; i < 4 && i < ds.Profile.Subjects; i++ {
		layout.AuditDevices = append(layout.AuditDevices, ds.HeadlessDeviceIndex(i, 2))
		layout.TrustDevices = append(layout.TrustDevices, ds.HeadlessDeviceIndex(i, 3))
	}
	return layout
}

// PendingRequestSpec is the complete deterministic description of one
// pre-seeded PENDING certificate request. Decision raises the pool for
// POST /v1/approvals/{id}/decision; poll entries are the stable resources for
// GET /v1/certificates/{id}.
type RequestSpec struct {
	Index                 int
	RequestID             string
	SubjectIndex          int
	SubjectUUID           string
	SubjectAccount        string
	InitiatorIndex        int
	InitiatorUUID         string
	InitiatorHostname     string
	InitiatorIP           string
	TargetIndex           int
	TargetUUID            string
	TargetHostname        string
	TargetIP              string
	ApproverIndex         int
	ApproverUUID          string
	ApproverAccount       string
	ApproverHostname      string
	ApproverIP            string
	ConnectionMode        string
	TransportHopUUID      string
	TransportHopHostname  string
	TransportHopIP        string
	TransportHopSessionID string
	PublicKey             string
	PublicKeyFingerprint  string
	Principal             string
	TTLSeconds            int
	CreatedAt             time.Time
	ExpiresAt             time.Time
}

// PendingRequestSpec builds request k in the decision pool.
func PendingRequestSpec(ds *Dataset, layout WorkloadLayout, nonce []byte, k int, now time.Time) (RequestSpec, error) {
	if layout.ApproverCount <= 0 {
		return RequestSpec{}, fmt.Errorf("layout has no approver identities")
	}
	approverIdx := k % layout.ApproverCount
	approver := ds.Device(approverIdx)
	initiatorIdx := ds.HeadlessDeviceIndex(approverIdx, 0)
	initiator := ds.Device(initiatorIdx)
	targetIdx := ds.TargetDeviceIndex(uint64(k))
	target := ds.Device(targetIdx)
	spec := RequestSpec{
		Index:             k,
		RequestID:         scopedUUID(nonce, "pending-request", uint64(k), 0),
		SubjectIndex:      approverIdx,
		SubjectUUID:       approver.SubjectUUID,
		SubjectAccount:    approver.SubjectAccount,
		InitiatorIndex:    initiatorIdx,
		InitiatorUUID:     initiator.UUID,
		InitiatorHostname: initiator.Hostname,
		InitiatorIP:       loadIP(20, k),
		TargetIndex:       targetIdx,
		TargetUUID:        target.UUID,
		TargetHostname:    target.Hostname,
		TargetIP:          loadIP(30, k),
		ApproverIndex:     approverIdx,
		ApproverUUID:      approver.UUID,
		ApproverAccount:   approver.SubjectAccount,
		ApproverHostname:  approver.Hostname,
		ApproverIP:        loadIP(40, k),
		ConnectionMode:    "DIRECT",
		Principal:         "alice",
		TTLSeconds:        300,
		CreatedAt:         now.UTC(),
		ExpiresAt:         now.UTC().Add(24 * time.Hour),
	}
	if k%5 == 4 {
		hopIdx := ds.HeadlessDeviceIndex(approverIdx, 1)
		if hopIdx == targetIdx || hopIdx == initiatorIdx || hopIdx == approverIdx {
			hopIdx = ds.HeadlessDeviceIndex(approverIdx, 2)
		}
		hop := ds.Device(hopIdx)
		spec.ConnectionMode = "VIA_TRANSPORT_HOP"
		spec.TransportHopUUID = hop.UUID
		spec.TransportHopHostname = hop.Hostname
		spec.TransportHopIP = loadIP(50, k)
		spec.TransportHopSessionID = fmt.Sprintf("load-session-%08d", k)
		if hop.UUID == spec.TargetUUID || hop.UUID == spec.InitiatorUUID || hop.UUID == spec.ApproverUUID {
			return RequestSpec{}, fmt.Errorf("transport hop collides with request %d devices", k)
		}
	}
	pub, fingerprint, err := UniqueSSHPublicKey("pending", k)
	if err != nil {
		return RequestSpec{}, err
	}
	spec.PublicKey = pub
	spec.PublicKeyFingerprint = fingerprint
	return spec, nil
}

// PollRequestSpec builds poll-pool request j owned by a poll device so the
// status endpoint can alternately exercise unconditional and 304 responses.
func PollRequestSpec(ds *Dataset, layout WorkloadLayout, nonce []byte, j int, now time.Time) (RequestSpec, error) {
	if len(layout.PollDevices) == 0 {
		return RequestSpec{}, fmt.Errorf("layout has no poll devices")
	}
	ownerIdx := layout.PollDevices[j%len(layout.PollDevices)]
	owner := ds.Device(ownerIdx)
	targetIdx := ds.TargetDeviceIndex(uint64(j))
	target := ds.Device(targetIdx)
	approverIdx := 0
	for i, index := range layout.PollDevices {
		if index == ownerIdx {
			_ = i
			break
		}
	}
	// Paired GUI approver for the poll owner's Subject (first Subjects devices).
	for idx := 0; idx < ds.Profile.Subjects; idx++ {
		if ds.Device(idx).SubjectUUID == owner.SubjectUUID {
			approverIdx = idx
			break
		}
	}
	approver := ds.Device(approverIdx)
	pub, fingerprint, err := UniqueSSHPublicKey("poll", j)
	if err != nil {
		return RequestSpec{}, err
	}
	return RequestSpec{
		Index:                j,
		RequestID:            scopedUUID(nonce, "poll-request", uint64(j), 0),
		SubjectIndex:         approverIdx,
		SubjectUUID:          owner.SubjectUUID,
		SubjectAccount:       owner.SubjectAccount,
		InitiatorIndex:       ownerIdx,
		InitiatorUUID:        owner.UUID,
		InitiatorHostname:    owner.Hostname,
		InitiatorIP:          loadIP(21, j),
		TargetIndex:          targetIdx,
		TargetUUID:           target.UUID,
		TargetHostname:       target.Hostname,
		TargetIP:             loadIP(31, j),
		ApproverIndex:        approverIdx,
		ApproverUUID:         approver.UUID,
		ApproverAccount:      approver.SubjectAccount,
		ApproverHostname:     approver.Hostname,
		ApproverIP:           loadIP(41, j),
		ConnectionMode:       "DIRECT",
		PublicKey:            pub,
		PublicKeyFingerprint: fingerprint,
		Principal:            "alice",
		TTLSeconds:           300,
		CreatedAt:            now.UTC(),
		ExpiresAt:            now.UTC().Add(24 * time.Hour),
	}, nil
}

// UniqueSSHPublicKey derives a deterministic valid ssh-ed25519 authorized key
// and its SHA256 fingerprint for request index k.
func UniqueSSHPublicKey(namespace string, k int) (string, string, error) {
	blob := uniqueEd25519SSHBlob(namespace, k)
	sum := sha256.Sum256(blob)
	pub := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return pub, fingerprint, nil
}

// uniqueEd25519SSHAuthorized returns only the authorized_key line for the
// deterministic ed25519 key, skipping the fingerprint computation used by
// one-shot dataset seeding. The bytes are identical to UniqueSSHPublicKey.
func uniqueEd25519SSHAuthorized(namespace string, k int) string {
	blob := uniqueEd25519SSHBlob(namespace, k)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func uniqueEd25519SSHBlob(namespace string, k int) []byte {
	var keyBuf [96]byte
	buf := append(keyBuf[:0], "sshca-loadtest-user-key:"...)
	buf = append(buf, namespace...)
	buf = append(buf, ':')
	buf = strconv.AppendInt(buf, int64(k), 10)
	seed := sha256.Sum256(buf)
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	var blob [51]byte
	binary.BigEndian.PutUint32(blob[0:4], 11)
	copy(blob[4:15], "ssh-ed25519")
	binary.BigEndian.PutUint32(blob[15:19], 32)
	copy(blob[19:], pub)
	return blob[:]
}

func loadIP(netByte int, n int) string {
	a := 10
	b := netByte + (n/40000)%150
	if b > 250 {
		b = 250
	}
	c := (n / 250) % 250
	d := n%250 + 1
	if d > 254 {
		d = 254
	}
	return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
}

// DecisionRequestsNeeded returns the pre-seeded decision pool size covering
// warmup+measurement with a 5% + 100 request safety margin.
func DecisionRequestsNeeded(p BenchmarkProfile) int {
	rate := p.EndpointRates()[EndpointDecision]
	totalSeconds := (p.Warmup + p.Duration).Seconds()
	return int(math.Ceil(rate*totalSeconds*1.05)) + 100
}

// PollRequestsNeeded returns the stable status-poll resource pool size.
func PollRequestsNeeded(p BenchmarkProfile) int {
	rate := p.EndpointRates()[EndpointStatus]
	n := int(math.Ceil(rate * 2))
	if n < 64 {
		n = 64
	}
	return n
}
