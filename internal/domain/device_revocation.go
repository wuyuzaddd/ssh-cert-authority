package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/boolutil"
)

// RevokeInput is the internal form of POST /v1/devices/{device_uuid}/revoke.
type RevokeInput struct {
	Reason                   string
	RevokeCertificates       *bool
	RevokeApprovalCapability *bool
	ClearBreakGlassCache     *bool
	Actor                    string
}

// RevokeResult is the internal revocation response.
type RevokeResult struct {
	DeviceUUID          string    `json:"device_uuid"`
	RevokedAt           time.Time `json:"revoked_at"`
	ApprovalCapable     bool      `json:"approval_capable"`
	CertificatesRevoked int       `json:"certificates_revoked"`
	KRLVersionPending   bool      `json:"krl_version_pending"`
}

// Revoke marks a device revoked, drops approval capability, queues every
// unexpired certificate serial for the next KRL, clears the BreakGlass cache and
// records both certificate-revocation audit events and a device management
// event. It is idempotent per (device, Idempotency-Key).
func (s *DeviceService) Revoke(ctx context.Context, deviceUUID string, in RevokeInput, idempotencyKey, requestHash string) (*RevokeResult, bool, error) {
	if !IsUUID(deviceUUID) {
		return nil, false, ErrDeviceNotFound
	}
	if strings.TrimSpace(in.Reason) == "" {
		return nil, false, ErrInvalidRequest
	}
	now := s.clock().UTC()

	status, body, replayed, err := runIdempotent(ctx, s.repo, s.clock, s.cfg.IdempotencyTTL, "revokeDevice:"+deviceUUID, idempotencyKey, requestHash,
		func(repo Repository) (int, []byte, error) {
			if err := repo.LockBreakGlassDevice(ctx, strings.ToLower(deviceUUID)); err != nil {
				return 0, nil, err
			}
			device, err := repo.GetDevice(ctx, deviceUUID)
			if err != nil {
				return 0, nil, err
			}

			wasRevoked := device.Revoked()
			deviceChanged := false
			if !wasRevoked {
				device.RevokedAt = &now
				device.RevocationReason = in.Reason
				device.RevokedBy = in.Actor
				deviceChanged = true
			}
			// A revoked device must never remain approval-capable, regardless of
			// the optional flag.
			if device.ApprovalCapable {
				device.ApprovalCapable = false
				deviceChanged = true
			}
			if device.ApprovalRevokedAt == nil {
				device.ApprovalRevokedAt = &now
				deviceChanged = true
			}

			// Count each distinct certificate once even if it appears in both the
			// issued-certificate query and the BreakGlass cache. Only newly queued
			// serials count: retries must not report the same revocation as new
			// work.
			seen := make(map[string]struct{})
			affectedSerials := make([]string, 0, 2)
			certificatesRevoked := 0
			krlPending := false
			enqueue := func(ref IssuedCertificateRef) error {
				if !ref.ValidBefore.After(now) {
					return nil
				}
				key := ref.CAKeyID + "\x00" + ref.Serial
				if _, ok := seen[key]; ok {
					return nil
				}
				seen[key] = struct{}{}
				affectedSerials = append(affectedSerials, ref.Serial)
				inserted, err := s.enqueueRevocation(ctx, repo, ref, deviceUUID, in.Reason, now)
				if err != nil {
					return err
				}
				if inserted {
					certificatesRevoked++
					krlPending = true
				}
				return nil
			}

			if boolutil.Value(in.RevokeCertificates, true) {
				refs, err := repo.ListIssuedCertificatesForDevice(ctx, deviceUUID, now)
				if err != nil {
					return 0, nil, err
				}
				for _, ref := range refs {
					if err := enqueue(ref); err != nil {
						return 0, nil, err
					}
				}
			}

			if boolutil.Value(in.ClearBreakGlassCache, true) {
				cacheEntries, err := repo.ListBreakGlassCacheForDevice(ctx, deviceUUID, now)
				if err != nil {
					return 0, nil, err
				}
				for _, entry := range cacheEntries {
					if err := enqueue(IssuedCertificateRef{
						RequestID:   entry.RequestID,
						Serial:      entry.Serial,
						CAKeyID:     entry.CAKeyID,
						ValidBefore: entry.ExpiresAt,
						Purpose:     PurposeBreakGlassCache,
					}); err != nil {
						return 0, nil, err
					}
				}
				if _, err := repo.ClearBreakGlassCacheForDevice(ctx, deviceUUID, now, in.Reason); err != nil {
					return 0, nil, err
				}
			}

			if deviceChanged {
				device.UpdatedAt = now
				expected := device.Revision
				if err := repo.UpdateDevice(ctx, device, expected); err != nil {
					return 0, nil, err
				}
			}

			revokedAt := now
			if device.Revoked() {
				revokedAt = *device.RevokedAt
			}

			// Only the first revocation emits DEVICE_REVOKED. Retries with a new
			// Idempotency-Key may queue previously-missed serials, but they must
			// not duplicate the device-management audit event.
			if !wasRevoked {
				eventID, err := s.newID()
				if err != nil {
					return 0, nil, err
				}
				details := map[string]any{
					"subject_uuid":               device.SubjectUUID,
					"approval_capable":           false,
					"approver_token_ttl_seconds": int(s.cfg.ApproverTokenTTL / time.Second),
					"certificates_revoked":       certificatesRevoked,
					"certificate_serials":        affectedSerials,
					"krl_version_pending":        krlPending,
				}
				if subject, subjErr := repo.GetSubject(ctx, device.SubjectUUID); subjErr == nil {
					details["subject_account"] = subject.Account
					details["subject_type"] = subject.Type
					details["owner_subject_uuid"] = subject.OwnerSubjectUUID
				}
				if err := repo.CreateDeviceEvent(ctx, &DeviceEvent{
					ID:         eventID,
					DeviceUUID: device.UUID,
					EventType:  DeviceEventRevoked,
					Actor:      in.Actor,
					Reason:     in.Reason,
					Details:    details,
					CreatedAt:  now,
				}); err != nil {
					return 0, nil, err
				}
			}

			result := &RevokeResult{
				DeviceUUID:          device.UUID,
				RevokedAt:           revokedAt,
				ApprovalCapable:     false,
				CertificatesRevoked: certificatesRevoked,
				KRLVersionPending:   krlPending,
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return 0, nil, err
			}
			return 202, encoded, nil
		})
	if err != nil {
		return nil, false, err
	}
	var result RevokeResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, false, err
	}
	if status != 202 {
		return nil, false, fmt.Errorf("unexpected revoke status %d", status)
	}
	return &result, replayed, nil
}

func (s *DeviceService) enqueueRevocation(ctx context.Context, repo Repository, ref IssuedCertificateRef, deviceUUID, reason string, now time.Time) (bool, error) {
	return enqueueCertificateRevocation(ctx, repo, s.newID, s.clock, ref, deviceUUID, reason, now)
}

func enqueueCertificateRevocation(ctx context.Context, repo Repository, newID func() (string, error), clock func() time.Time, ref IssuedCertificateRef, deviceUUID, reason string, now time.Time) (bool, error) {
	id, err := newID()
	if err != nil {
		return false, err
	}
	inserted, err := repo.CreatePendingRevocation(ctx, &PendingRevocation{
		ID:         id,
		Serial:     ref.Serial,
		CAKeyID:    ref.CAKeyID,
		RequestID:  ref.RequestID,
		DeviceUUID: deviceUUID,
		Reason:     reason,
		CreatedAt:  now,
	})
	if err != nil {
		return false, err
	}
	if inserted && ref.RequestID != "" {
		if err := emitCertificateRevokedEvent(ctx, repo, newID, clock, ref, deviceUUID, reason, now); err != nil {
			return false, err
		}
	}
	return inserted, nil
}

func (s *DeviceService) emitCertificateRevoked(ctx context.Context, repo Repository, ref IssuedCertificateRef, deviceUUID, reason string, now time.Time) error {
	return emitCertificateRevokedEvent(ctx, repo, s.newID, s.clock, ref, deviceUUID, reason, now)
}

func emitCertificateRevokedEvent(ctx context.Context, repo Repository, newID func() (string, error), clock func() time.Time, ref IssuedCertificateRef, deviceUUID, reason string, now time.Time) error {
	// The contract AuditEvent requires the request's subject, initiator, target
	// and connection context for every event type. Load the aggregate so the
	// revoked event is forwardable by S7 without inventing fields.
	req, err := repo.GetRequest(ctx, ref.RequestID)
	if err != nil {
		return fmt.Errorf("load request %s for certificate revocation audit: %w", ref.RequestID, err)
	}
	eventID, err := newID()
	if err != nil {
		return err
	}
	payload := map[string]any{
		"RequestID":           ref.RequestID,
		"EventType":           audit.EventTypeCertificateRevoked,
		"Subject_UUID":        req.Audit.SubjectUUID,
		"Subject_Account":     req.Audit.SubjectAccount,
		"Subject_Type":        req.Audit.SubjectType,
		"Initiator_UUID":      req.Audit.InitiatorUUID,
		"Initiator_Hostname":  req.Audit.InitiatorHostname,
		"Initiator_IP":        req.Audit.InitiatorIP,
		"Target_UUID":         req.Audit.TargetUUID,
		"Target_Hostname":     req.Audit.TargetHostname,
		"Target_IP":           req.Audit.TargetIP,
		"ConnectionMode":      req.Audit.ConnectionMode,
		"App_Context":         req.Audit.AppContext,
		"App_Context_Source":  req.Audit.AppContextSource,
		"Principals":          req.Principals,
		"TTL_Seconds":         req.EffectiveTTLSeconds,
		"Certificate_Purpose": ref.Purpose,
		"Certificate_Serial":  ref.Serial,
		"Certificate_Key_ID":  "sshca:" + ref.RequestID,
		"CA_Key_ID":           ref.CAKeyID,
		"Request_Origin":      "SYSTEM",
		"EventTime":           now,
		// Internal outbox fields. audit.ProjectEvent drops them at the S7
		// boundary; they remain useful for local diagnosis.
		"Device_UUID": deviceUUID,
		"Reason":      reason,
	}
	if req.Audit.SubjectOwnerUUID != "" {
		payload["Subject_Owner_UUID"] = req.Audit.SubjectOwnerUUID
	}
	if req.Audit.InitiatorPlatform != "" {
		payload["Initiator_Platform"] = req.Audit.InitiatorPlatform
	}
	if req.Audit.InitiatorAccount != "" {
		payload["Initiator_Account"] = req.Audit.InitiatorAccount
	}
	if req.Audit.InitiatorIP != "" {
		payload["Declared_Initiator_IP"] = req.Audit.InitiatorIP
	}
	if req.Audit.TransportHopUUID != "" {
		payload["TransportHop_UUID"] = req.Audit.TransportHopUUID
	}
	if req.Audit.TransportHopHostname != "" {
		payload["TransportHop_Hostname"] = req.Audit.TransportHopHostname
	}
	if req.Audit.TransportHopIP != "" {
		payload["TransportHop_IP"] = req.Audit.TransportHopIP
		payload["Declared_TransportHop_IP"] = req.Audit.TransportHopIP
	}
	if req.Audit.TransportHopSessionID != "" {
		payload["TransportHop_Session_ID"] = req.Audit.TransportHopSessionID
	}
	if req.Audit.ObservedSourceIP != "" {
		payload["Observed_Source_IP"] = req.Audit.ObservedSourceIP
	}
	if req.Audit.EffectivePublicIP != "" {
		payload["Effective_Public_IP"] = req.Audit.EffectivePublicIP
	}
	if req.Audit.IPResolution != "" {
		payload["IP_Resolution"] = req.Audit.IPResolution
	}
	if req.Audit.DeclaredIPClass != "" {
		payload["Declared_IP_Class"] = req.Audit.DeclaredIPClass
	}
	if req.Audit.ObservedIPClass != "" {
		payload["Observed_IP_Class"] = req.Audit.ObservedIPClass
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return repo.AppendAudit(ctx, audit.Event{
		EventID:       eventID,
		SchemaVersion: audit.SchemaVersion,
		RequestID:     ref.RequestID,
		EventType:     audit.EventTypeCertificateRevoked,
		EventTime:     now,
		RecordedAt:    clock().UTC(),
		Payload:       encoded,
	})
}
