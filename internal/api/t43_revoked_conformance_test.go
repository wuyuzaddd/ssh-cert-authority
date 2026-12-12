package api

import (
	"encoding/json"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T43: T42 only covered the DIRECT/HUMAN CERTIFICATE_REVOKED shape. These cases
// drive the real domain/store revocation path for the remaining contract request
// shapes, then project the emitted outbox row through audit.ProjectEvent and
// validate it against the frozen audit-event schema.

// VIA_TRANSPORT_HOP requests must carry the hop identity in the revoked event;
// the schema requires TransportHop_UUID/Hostname/IP and rejects them on DIRECT.
func TestProjectedCertificateRevokedViaTransportHopMatchesContract(t *testing.T) {
	const (
		deviceUUID  = "22222222-2222-4222-8222-222222222222"
		subjectUUID = "11111111-1111-4111-8111-111111111111"
		hopUUID     = "55555555-5555-4555-8555-555555555555"
	)
	req := revokedRequestFixture(deviceUUID, subjectUUID)
	req.Audit.ConnectionMode = domain.ConnectionModeViaTransportHop
	req.Audit.TransportHopUUID = hopUUID
	req.Audit.TransportHopHostname = "jump-01"
	req.Audit.TransportHopIP = "10.0.40.9"

	event := emitCertificateRevokedEventFor(t, revokedEventFixture{
		request:     req,
		deviceUUID:  deviceUUID,
		hostname:    "win-alice-01",
		subjectUUID: subjectUUID,
		serial:      "4301",
	})
	payload := revokedEventPayload(t, event)

	if payload["ConnectionMode"] != string(domain.ConnectionModeViaTransportHop) {
		t.Fatalf("ConnectionMode = %v, want %s", payload["ConnectionMode"], domain.ConnectionModeViaTransportHop)
	}
	for _, key := range []string{"TransportHop_UUID", "TransportHop_Hostname", "TransportHop_IP"} {
		if value, _ := payload[key].(string); value == "" {
			t.Fatalf("%s missing from VIA_TRANSPORT_HOP revoked event: %+v", key, payload)
		}
	}
	if payload["Initiator_UUID"] == payload["TransportHop_UUID"] {
		t.Fatalf("initiator must be distinct from the transport hop: %+v", payload)
	}

	assertProjectsToContract(t, event)
}

// SERVICE subjects must carry Subject_Owner_UUID in the revoked event; the
// schema requires an owner for SERVICE and forbids it for HUMAN.
func TestProjectedCertificateRevokedServiceSubjectMatchesContract(t *testing.T) {
	const (
		deviceUUID  = "22222222-2222-4222-8222-222222222222"
		serviceUUID = "66666666-6666-4666-8666-666666666666"
		ownerUUID   = "77777777-7777-4777-8777-777777777777"
	)
	req := revokedRequestFixture(deviceUUID, serviceUUID)
	req.Audit.SubjectAccount = "svc_deploy"
	req.Audit.SubjectType = domain.SubjectTypeService
	req.Audit.SubjectOwnerUUID = ownerUUID
	req.Principals = []string{"svc_deploy"}

	event := emitCertificateRevokedEventFor(t, revokedEventFixture{
		request:     req,
		deviceUUID:  deviceUUID,
		hostname:    "svc-deploy-01",
		subjectUUID: serviceUUID,
		serial:      "4302",
	})
	payload := revokedEventPayload(t, event)

	if payload["Subject_Type"] != string(domain.SubjectTypeService) {
		t.Fatalf("Subject_Type = %v, want %s", payload["Subject_Type"], domain.SubjectTypeService)
	}
	if payload["Subject_Owner_UUID"] != ownerUUID {
		t.Fatalf("Subject_Owner_UUID = %v, want %s", payload["Subject_Owner_UUID"], ownerUUID)
	}

	assertProjectsToContract(t, event)
}

// BREAK_GLASS_CACHE requests must keep their purpose and 300s TTL in the revoked
// event so the forwarder can distinguish cached offline credentials.
func TestProjectedCertificateRevokedBreakGlassCacheMatchesContract(t *testing.T) {
	const (
		deviceUUID  = "22222222-2222-4222-8222-222222222222"
		subjectUUID = "11111111-1111-4111-8111-111111111111"
	)
	req := revokedRequestFixture(deviceUUID, subjectUUID)
	req.CertificatePurpose = domain.PurposeBreakGlassCache
	req.BreakGlassEntitlementID = "BG-ENT-001"
	req.RequestedTTLSeconds = 300

	event := emitCertificateRevokedEventFor(t, revokedEventFixture{
		request:     req,
		deviceUUID:  deviceUUID,
		hostname:    "win-alice-01",
		subjectUUID: subjectUUID,
		serial:      "4303",
	})
	payload := revokedEventPayload(t, event)

	if payload["Certificate_Purpose"] != string(domain.PurposeBreakGlassCache) {
		t.Fatalf("Certificate_Purpose = %v, want %s", payload["Certificate_Purpose"], domain.PurposeBreakGlassCache)
	}
	if payload["TTL_Seconds"] != float64(300) {
		t.Fatalf("TTL_Seconds = %v, want 300", payload["TTL_Seconds"])
	}

	assertProjectsToContract(t, event)
}

func revokedEventPayload(t *testing.T, event audit.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatalf("decode %s payload: %v", event.EventType, err)
	}
	return payload
}
