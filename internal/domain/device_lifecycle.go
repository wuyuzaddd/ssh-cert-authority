package domain

import (
	"context"
	"errors"
	"time"
)

// RevokeStaleApprovalCapability drops approval capability from GUI devices that
// have gone 60 days without an approval or 30 days without a heartbeat.
func (s *DeviceService) RevokeStaleApprovalCapability(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, nil
	}
	now := s.clock().UTC()
	approvalCutoff := now.Add(-s.cfg.ApprovalIdleRevoke)
	heartbeatCutoff := now.Add(-s.cfg.HeartbeatIdleRevoke)
	candidates, err := s.repo.ListStaleApprovalDevices(ctx, approvalCutoff, heartbeatCutoff, limit)
	if err != nil {
		return 0, err
	}
	revoked := 0
	for _, candidate := range candidates {
		didRevoke := false
		err := s.repo.WithTx(ctx, func(repo Repository) error {
			device, err := repo.GetDevice(ctx, candidate.UUID)
			if err != nil {
				return err
			}
			if !device.ApprovalCapable || device.Revoked() {
				return nil
			}
			device.ApprovalCapable = false
			device.ApprovalRevokedAt = &now
			device.UpdatedAt = now
			expected := device.Revision
			if err := repo.UpdateDevice(ctx, device, expected); err != nil {
				if errors.Is(err, ErrRevisionConflict) {
					return nil
				}
				return err
			}
			eventID, err := s.newID()
			if err != nil {
				return err
			}
			if err := repo.CreateDeviceEvent(ctx, &DeviceEvent{
				ID:         eventID,
				DeviceUUID: device.UUID,
				EventType:  DeviceEventApprovalCapabilityRevoked,
				Actor:      "SYSTEM",
				Reason:     "60d without approval or 30d without heartbeat",
				Details: map[string]any{
					"subject_uuid":               device.SubjectUUID,
					"approval_capable":           false,
					"approver_token_ttl_seconds": int(s.cfg.ApproverTokenTTL / time.Second),
					"last_approval_at":           device.LastApprovalAt,
					"last_seen_at":               device.LastSeenAt,
				},
				CreatedAt: now,
			}); err != nil {
				return err
			}
			didRevoke = true
			return nil
		})
		if err != nil {
			return revoked, err
		}
		if didRevoke {
			revoked++
		}
	}
	return revoked, nil
}

// evaluateApprovalCapability applies the security invariant and then asks
// policy for an optional restriction. A non-GUI client type is always false,
// even if policy returns allow. A policy error fails closed.
func (s *DeviceService) evaluateApprovalCapability(ctx context.Context, token *EnrollmentToken) (bool, string, []string) {
	if token == nil || !token.ClientType.IsGUI() {
		return false, "", []string{ReasonApprovalCapabilityClientTypeNotGUI}
	}
	if s.approvalPolicy == nil {
		return true, "", nil
	}
	decision, err := s.approvalPolicy.EvaluateApprovalCapability(ctx, ApprovalCapabilityInput{
		DeviceUUID:  token.DeviceUUID,
		SubjectUUID: token.SubjectUUID,
		SubjectType: token.SubjectType,
		ClientType:  token.ClientType,
	})
	if err != nil {
		return false, "", []string{ReasonApprovalCapabilityPolicyUnavailable}
	}
	if !decision.Allowed {
		reasons := append([]string(nil), decision.Reasons...)
		if len(reasons) == 0 {
			reasons = []string{"APPROVAL_CAPABILITY_DENIED_BY_POLICY"}
		}
		return false, decision.PolicyID, reasons
	}
	return true, decision.PolicyID, append([]string(nil), decision.Reasons...)
}
