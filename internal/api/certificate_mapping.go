package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

func requestFromContract(in contract.CertificateRequest) *domain.Request {
	purpose := domain.CertificatePurpose(in.CertificatePurpose)
	if purpose == "" {
		purpose = domain.PurposeStandard
	}
	return &domain.Request{
		RequestedTTLSeconds:        in.TTLSeconds,
		CertificatePurpose:         purpose,
		BreakGlassEntitlementID:    string(in.BreakGlassEntitlementID),
		Principals:                 append([]string(nil), in.Principals...),
		PublicKey:                  in.PublicKey,
		PublicKeyFingerprintSHA256: in.PublicKeyFingerprintSHA256,
		Audit:                      auditFromContract(in.Audit),
		CertificateOptions:         certificateOptionsFromContract(in.CertificateOptions),
	}
}

func auditFromContract(in contract.AuditContext) domain.AuditContext {
	out := domain.AuditContext{
		ConnectionMode:        domain.ConnectionMode(in.ConnectionMode),
		SubjectUUID:           string(in.SubjectUUID),
		SubjectAccount:        in.SubjectAccount,
		SubjectType:           domain.SubjectType(in.SubjectType),
		InitiatorUUID:         string(in.InitiatorUUID),
		InitiatorHostname:     in.InitiatorHostname,
		InitiatorIP:           in.InitiatorIP,
		InitiatorPlatform:     domain.Platform(in.InitiatorPlatform),
		InitiatorAccount:      in.InitiatorAccount,
		TargetUUID:            string(in.TargetUUID),
		TargetHostname:        in.TargetHostname,
		TargetIP:              in.TargetIP,
		AppContext:            in.AppContext,
		AppContextSource:      domain.AppContextSource(in.AppContextSource),
		TransportHopHostname:  in.TransportHopHostname,
		TransportHopIP:        in.TransportHopIP,
		TransportHopSessionID: in.TransportHopSessionID,
	}
	if in.SubjectOwnerUUID != nil {
		out.SubjectOwnerUUID = string(*in.SubjectOwnerUUID)
	}
	if in.ApproverDeviceUUID != nil {
		out.ApproverDeviceUUID = string(*in.ApproverDeviceUUID)
	}
	if in.TransportHopUUID != nil {
		out.TransportHopUUID = string(*in.TransportHopUUID)
	}
	return out
}

func certificateOptionsFromContract(in *contract.CertificateOptions) *domain.CertificateOptions {
	if in == nil {
		return nil
	}
	return &domain.CertificateOptions{
		ForceCommand:          in.ForceCommand,
		SourceAddress:         append([]string(nil), in.SourceAddress...),
		PermitPTY:             in.PermitPTY,
		PermitPortForwarding:  in.PermitPortForwarding,
		PermitAgentForwarding: in.PermitAgentForwarding,
		PermitX11Forwarding:   in.PermitX11Forwarding,
	}
}

func issueRequestFromDomain(req *domain.Request) signer.IssueRequest {
	return signer.IssueRequest{
		RequestID:  req.ID,
		PublicKey:  req.PublicKey,
		TTLSeconds: req.EffectiveTTLSeconds,
		Principals: append([]string(nil), req.Principals...),
		Purpose:    req.CertificatePurpose,
		Options:    certificateOptionsValue(req.CertificateOptions),
	}
}

// certificateOptionsValue dereferences the optional domain options. The signer
// uses domain.CertificateOptions directly, so there is no second option type to
// keep in sync.
func certificateOptionsValue(in *domain.CertificateOptions) domain.CertificateOptions {
	if in == nil {
		return domain.CertificateOptions{}
	}
	out := *in
	out.SourceAddress = append([]string(nil), in.SourceAddress...)
	return out
}

func issuedFromSigner(in *signer.IssuedCertificate) contract.IssuedCertificate {
	out := contract.IssuedCertificate{
		Certificate:        in.Certificate,
		CAKeyID:            in.CAKeyID,
		Serial:             in.Serial,
		KeyID:              in.KeyID,
		Principals:         append([]string(nil), in.Principals...),
		ValidAfter:         in.ValidAfter,
		ValidBefore:        in.ValidBefore,
		FingerprintSHA256:  in.FingerprintSHA256,
		CertificateType:    in.CertificateType,
		CertificatePurpose: contract.CertificatePurpose(in.CertificatePurpose),
		IssuedAt:           in.IssuedAt,
		Extensions: &contract.CertificateExtensions{
			PermitPTY:             &in.Extensions.PermitPTY,
			PermitPortForwarding:  &in.Extensions.PermitPortForwarding,
			PermitAgentForwarding: &in.Extensions.PermitAgentForwarding,
			PermitX11Forwarding:   &in.Extensions.PermitX11Forwarding,
			ForceCommand:          in.Extensions.ForceCommand,
			SourceAddress:         append([]string(nil), in.Extensions.SourceAddress...),
		},
	}
	return out
}

func statusFromDomain(req *domain.Request, pollAfter int) (contract.CertificateStatusResponse, error) {
	out := contract.CertificateStatusResponse{
		RequestID: contract.UUID(req.ID),
		Status:    contract.RequestStatus(req.Status),
		Revision:  int(req.Revision),
		CreatedAt: req.CreatedAt,
		UpdatedAt: req.UpdatedAt,
		ExpiresAt: req.ExpiresAt,
	}
	if req.Status == domain.StatusPending || req.Status == domain.StatusApproved {
		out.PollAfterSeconds = pollAfter
	}
	if req.Decision != nil {
		out.Decision = &contract.DecisionSummary{
			Decision:        contract.ApprovalDecision(req.Decision.Decision),
			DecidedAt:       req.Decision.DecidedAt,
			ApproverAccount: req.Decision.ApproverAccount,
			Reason:          req.Decision.Reason,
		}
	}
	if req.Failure != nil {
		out.Failure = &contract.IssuanceFailure{
			Code:      req.Failure.Code,
			Message:   req.Failure.Message,
			Retryable: req.Failure.Retryable,
		}
	}
	if len(req.Certificate) > 0 {
		cert, err := issuedCertificateFromStored(req)
		if err != nil {
			return contract.CertificateStatusResponse{}, err
		}
		out.Certificate = cert
	}
	return out, nil
}

// issuedCertificateFromStored maps the stored IssuedCertificate JSON and
// enforces the v1.5 conditional rules across both new and legacy rows:
// BREAK_GLASS_CACHE requires break_glass_entitlement_id (backfilled from the
// request row for legacy documents), STANDARD/absent forbids it, and a legacy
// row with neither source fails closed instead of emitting an invalid response.
func issuedCertificateFromStored(req *domain.Request) (*contract.IssuedCertificate, error) {
	var cert contract.IssuedCertificate
	if err := json.Unmarshal(req.Certificate, &cert); err != nil {
		return nil, fmt.Errorf("decode stored certificate: %w", err)
	}
	reqPurpose := domain.NormalizePurpose(req.CertificatePurpose)
	certPurpose := contract.CertificatePurpose("")
	if cert.CertificatePurpose != "" {
		certPurpose = cert.CertificatePurpose
	}
	if certPurpose != "" && certPurpose != contract.CertificatePurpose(reqPurpose) {
		return nil, fmt.Errorf("stored certificate purpose %q does not match request purpose %q", certPurpose, reqPurpose)
	}
	if reqPurpose == domain.PurposeBreakGlassCache || certPurpose == contract.CertificatePurposeBreakGlassCache {
		entitlementID := string(cert.BreakGlassEntitlementID)
		if entitlementID == "" {
			entitlementID = req.BreakGlassEntitlementID
			if entitlementID == "" {
				return nil, fmt.Errorf("stored break glass certificate for request %s is missing break_glass_entitlement_id", req.ID)
			}
			cert.BreakGlassEntitlementID = contract.EntitlementID(entitlementID)
		} else if req.BreakGlassEntitlementID != "" &&
			domain.NormalizeBreakGlassEntitlementID(entitlementID) != domain.NormalizeBreakGlassEntitlementID(req.BreakGlassEntitlementID) {
			return nil, fmt.Errorf("stored break glass certificate entitlement id does not match request")
		}
		if !domain.ValidBreakGlassEntitlementID(string(cert.BreakGlassEntitlementID)) {
			return nil, fmt.Errorf("stored break glass certificate has an invalid break_glass_entitlement_id")
		}
		if cert.CertificatePurpose == "" {
			cert.CertificatePurpose = contract.CertificatePurposeBreakGlassCache
		}
	} else if cert.BreakGlassEntitlementID != "" {
		return nil, fmt.Errorf("stored standard certificate must not carry break_glass_entitlement_id")
	}
	return &cert, nil
}

// pendingRiskAssessment computes the data-dictionary §3 risk flags and level
// for one pending candidate. Callers reuse the single assessment for both the
// risk filter and the projected item.
func pendingRiskAssessment(req *domain.Request) contract.RiskAssessment {
	flags := []contract.RiskFlag{}
	level := contract.RiskLevelLow
	if req.Audit.AppContextSource == domain.AppContextSourceUnavailable {
		flags = append(flags, contract.RiskFlagAppContextUnavailable)
		level = contract.RiskLevelMedium
	}
	if req.Audit.AppContext == "unknown" {
		flags = append(flags, contract.RiskFlagUnknownAppContext)
		level = contract.RiskLevelMedium
	}
	// Data dictionary §3.5: an unreconcilable declared/observed public IP pair
	// keeps both raw values and raises risk. HIGH is deliberate (not CRITICAL):
	// the device and approval chain are still authenticated, but the network
	// origin cannot be trusted, so an approver must look before approving.
	if req.Audit.IPResolution == domain.IPResolutionAmbiguous {
		flags = append(flags, contract.RiskFlagSourceIPMismatch, contract.RiskFlagIPAmbiguous)
		level = contract.RiskLevelHigh
	}
	// S1/S5 do not persist the attestation payload yet, so pending approvals
	// conservatively surface ATTESTATION_MISSING until S7 wires verification.
	flags = append(flags, contract.RiskFlagAttestationMissing)
	return contract.RiskAssessment{Level: level, Flags: flags}
}

func pendingFromDomain(req *domain.Request, fallback time.Duration) contract.PendingApproval {
	return pendingFromDomainWithRisk(req, fallback, pendingRiskAssessment(req))
}

// pendingFromDomainWithRisk projects one request using a risk assessment the
// caller already computed, so pagination does not duplicate the work.
func pendingFromDomainWithRisk(req *domain.Request, fallback time.Duration, risk contract.RiskAssessment) contract.PendingApproval {
	fallback = requestFallback(req, fallback)

	out := contract.PendingApproval{
		RequestID:           contract.UUID(req.ID),
		Revision:            int(req.Revision),
		Status:              "PENDING",
		CreatedAt:           req.CreatedAt,
		ExpiresAt:           req.ExpiresAt,
		RequestedTTLSeconds: req.RequestedTTLSeconds,
		CertificatePurpose:  contract.CertificatePurpose(req.CertificatePurpose),
		EffectiveTTLSeconds: req.EffectiveTTLSeconds,
		ConnectionMode:      contract.ConnectionMode(req.Audit.ConnectionMode),
		Subject: contract.SubjectRef{
			SubjectUUID:    contract.UUID(req.Audit.SubjectUUID),
			SubjectAccount: req.Audit.SubjectAccount,
			SubjectType:    contract.SubjectType(req.Audit.SubjectType),
		},
		Initiator: contract.DeviceRef{
			DeviceUUID: contract.UUID(req.Audit.InitiatorUUID),
			Hostname:   req.Audit.InitiatorHostname,
			IP:         req.Audit.InitiatorIP,
			Platform:   contract.Platform(req.Audit.InitiatorPlatform),
		},
		Target: contract.DeviceRef{
			DeviceUUID: contract.UUID(req.Audit.TargetUUID),
			Hostname:   req.Audit.TargetHostname,
			IP:         req.Audit.TargetIP,
		},
		InitiatorAccount:    req.Audit.InitiatorAccount,
		AppContext:          req.Audit.AppContext,
		AppContextSource:    contract.AppContextSource(req.Audit.AppContextSource),
		Principals:          append([]string(nil), req.Principals...),
		PublicKey:           contract.PublicKeySummary{Algorithm: contract.PublicKeyAlgorithm(publicKeyAlgorithm(req.PublicKey)), FingerprintSHA256: req.PublicKeyFingerprintSHA256},
		Risk:                risk,
		AttestationVerified: false,
		PolicyID:            req.PolicyID,
		PolicyReasons:       append([]string(nil), req.PolicyReasons...),
	}
	if req.Audit.SubjectOwnerUUID != "" {
		owner := contract.UUID(req.Audit.SubjectOwnerUUID)
		out.Subject.OwnerSubjectUUID = &owner
	}
	if req.Audit.ApproverDeviceUUID != "" {
		approver := contract.UUID(req.Audit.ApproverDeviceUUID)
		out.ApproverDeviceUUID = &approver
		fallbackAt := req.CreatedAt.Add(fallback)
		out.ApprovalFallbackAt = &fallbackAt
	}
	if req.Audit.TransportHopUUID != "" {
		out.TransportHop = &contract.DeviceRef{
			DeviceUUID: contract.UUID(req.Audit.TransportHopUUID),
			Hostname:   req.Audit.TransportHopHostname,
			IP:         req.Audit.TransportHopIP,
		}
	}
	if req.PublicKeyFingerprintSHA256 == "" {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey)); err == nil {
			out.PublicKey.FingerprintSHA256 = ssh.FingerprintSHA256(key)
		}
	}
	return out
}

func requestSubjectMatches(audit contract.AuditContext, subject *domain.Subject) bool {
	return subject != nil && string(audit.SubjectUUID) == subject.UUID && audit.SubjectAccount == subject.Account
}

// bindDeclaredTransportHop resolves a VIA_TRANSPORT_HOP declaration against the
// enrolled device registry. v1 always authenticates the Initiator; a hop is a
// declared forwarding peer and can never stand in for the Initiator. The
// declared hostname must match the registered hostname and is rewritten to the
// registry value before the request is stored or audited. TransportHop_IP stays
// a declaration: §3.5 reconciliation may legitimately observe a different
// source address behind NAT or VPN egress.
func bindDeclaredTransportHop(ctx context.Context, audit *contract.AuditContext, devices DeviceService) error {
	if audit.ConnectionMode != contract.ConnectionModeViaTransportHop {
		return nil
	}
	// Validate the declaration shape before identity resolution so an
	// incomplete hop remains 422 VALIDATION_FAILED instead of being conflated
	// with an unknown device (403 DEVICE_MISMATCH).
	if err := domain.ValidateAudit(auditFromContract(*audit)); err != nil {
		return err
	}
	hop, err := devices.GetDevice(ctx, string(*audit.TransportHopUUID))
	if err != nil {
		// Unknown or revoked hops are client declaration mismatches. Alternate
		// DeviceService implementations may report either not-found sentinel,
		// so both must land on DEVICE_MISMATCH rather than 404 REQUEST_NOT_FOUND.
		// Every other repository failure is an infrastructure error: let the
		// create path's certificate problem mapper turn it into 500
		// INTERNAL_ERROR instead of mislabelling an outage as a 403.
		switch {
		case errors.Is(err, domain.ErrDeviceNotFound), errors.Is(err, domain.ErrNotFound), errors.Is(err, domain.ErrDeviceRevoked):
			return domain.ErrDeviceMismatch
		default:
			return err
		}
	}
	if hop.Revoked() {
		// Rule 9 requires a valid registered hop; a revoked device is not one.
		return domain.ErrDeviceMismatch
	}
	if audit.TransportHopHostname != hop.Hostname {
		return domain.ErrDeviceMismatch
	}
	// Persist the registry's canonical hostname, never the caller-declared copy.
	audit.TransportHopHostname = hop.Hostname
	return nil
}

// bindAuthenticatedIdentity overwrites caller-declared identity fields with the
// authenticated Subject and device so the stored request and audit outbox
// cannot record a forged subject or initiator. TransportHop_* remains a
// declaration; domain.ValidateAudit still enforces the mode-specific fields.
func bindAuthenticatedIdentity(audit *contract.AuditContext, device *domain.Device, subject *domain.Subject) {
	audit.SubjectUUID = contract.UUID(subject.UUID)
	audit.SubjectAccount = subject.Account
	audit.SubjectType = contract.SubjectType(subject.Type)
	if subject.OwnerSubjectUUID != "" {
		owner := contract.UUID(subject.OwnerSubjectUUID)
		audit.SubjectOwnerUUID = &owner
	} else {
		audit.SubjectOwnerUUID = nil
	}

	audit.InitiatorUUID = contract.UUID(device.UUID)
	if device.Hostname != "" {
		audit.InitiatorHostname = device.Hostname
	}
	if device.Platform != "" {
		audit.InitiatorPlatform = contract.Platform(device.Platform)
	}
}

func publicKeyAlgorithm(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func failureFromSigner(err error) domain.Failure {
	// Failure details are returned to the client and stored on the request.
	// Never copy the backend error text: transport/KMS errors can contain
	// internal URLs, response bodies or credential material.
	code := signer.CodeOf(err)
	contractCode, message := "INTERNAL_ERROR", "signing failed"
	switch code {
	case signer.CodeKMSUnavailable:
		contractCode, message = "KMS_UNAVAILABLE", "signing service unavailable"
	case signer.CodeKMSPolicyDenied:
		contractCode, message = "KMS_POLICY_DENIED", "signing policy denied the request"
	case signer.CodeSigningTimeout:
		contractCode, message = "SIGNING_TIMEOUT", "signing timed out"
	case signer.CodeInvalidKey, signer.CodePublicKeyInvalid:
		contractCode, message = "INVALID_PUBLIC_KEY", "invalid signing key"
	}
	return domain.Failure{Code: contractCode, Message: message, Retryable: signer.IsRetryable(err)}
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

// localGrantFromContract maps the frozen wire object to the verifier's input.
// The signature stays opaque; only the LocalGrant verifier interprets it.
func localGrantFromContract(in contract.LocalGrant) localgrant.Grant {
	return localgrant.Grant{
		GrantID:                    string(in.GrantID),
		DeviceUUID:                 string(in.DeviceUUID),
		ProcessIdentity:            in.ProcessIdentity,
		TargetUUID:                 string(in.TargetUUID),
		Principal:                  in.Principal,
		PublicKeyFingerprintSHA256: in.PublicKeyFingerprintSHA256,
		IssuedAt:                   in.IssuedAt,
		ExpiresAt:                  in.ExpiresAt,
		Signature:                  in.Signature,
		SignatureKeyID:             in.SignatureKeyID,
	}
}
