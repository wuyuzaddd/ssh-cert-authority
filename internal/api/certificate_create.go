package api

import (
	"errors"
	"net/http"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

func handleCreateCertificate(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, ok := requireDevice(w, r, opts)
	if !ok {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var body contract.CertificateRequest
	raw, ok := decodeBody(w, r, &body)
	if !ok {
		return
	}
	requestHash := hashRequest(raw, []byte(device.UUID))
	// The authenticated device and its stored Subject are authoritative. A
	// TransportHop is only a declared hop; it can never stand in for the
	// Initiator or authenticate the caller.
	subject, err := opts.Devices.GetSubject(r.Context(), device.SubjectUUID)
	if err != nil {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "authenticated device has no stored Subject")
		return
	}
	if !requestSubjectMatches(body.Audit, subject) {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "Subject_UUID and Subject_Account must match the authenticated device's stored Subject")
		return
	}
	if string(body.Audit.InitiatorUUID) != device.UUID {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "Initiator_UUID must match the authenticated device")
		return
	}
	bindAuthenticatedIdentity(&body.Audit, device, subject)
	if err := bindDeclaredTransportHop(r.Context(), &body.Audit, opts.Devices); err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	requestKey, err := signer.ValidatePublicKey(body.PublicKey, body.PublicKeyFingerprintSHA256)
	if err != nil {
		writeProblem(w, r, http.StatusUnprocessableEntity, "PUBLIC_KEY_INVALID", err.Error())
		return
	}
	publicKeyFingerprint := ssh.FingerprintSHA256(requestKey)
	if err := validateCertificateRequestOptions(body.CertificatePurpose, body.Principals, body.CertificateOptions); err != nil {
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}

	// A presented LocalGrant is verified before policy runs: the provider only
	// decides whether a *valid* grant may take the auto-sign path. Any mismatch
	// is rejected below and persisted for audit.
	grantPresented := body.LocalGrant != nil
	grantValid := false
	grantFailure := ""
	grantID := ""
	if grantPresented {
		grant := localGrantFromContract(*body.LocalGrant)
		// Only a canonical UUID may reach the audit projection. The contract's
		// v1.4.0 conditional requires Grant_ID to be a UUID; copying a malformed
		// or empty value here would poison the outbox and fail export/schema
		// validation. The rejection reason is still carried in Policy_Reasons.
		if domain.IsUUID(grant.GrantID) {
			grantID = grant.GrantID
		}
		scope := localgrant.Scope{
			DeviceUUID:                 device.UUID,
			TargetUUID:                 string(body.Audit.TargetUUID),
			Principals:                 append([]string(nil), body.Principals...),
			PublicKeyFingerprintSHA256: publicKeyFingerprint,
		}
		if err := localgrant.Verify(grant, device.SigningPublicKeyPEM, scope, opts.now(), approvalAssertionClockSkew); err != nil {
			grantFailure = localgrant.Code(err)
		} else {
			grantValid = true
		}
	}

	req := requestFromContract(body)
	// The server-validated fingerprint is authoritative and always persisted:
	// S4 issuance audit needs the user key fingerprint even when the optional
	// client-supplied value is absent.
	req.PublicKeyFingerprintSHA256 = publicKeyFingerprint
	if grantPresented && !grantValid {
		// Keep the rejected grant id on the request so the denial audit can
		// correlate it. Valid grants are only attached when they actually
		// authorize auto-sign, so a human approval never inherits a grant id.
		req.LocalGrantID = grantID
		req.LocalGrantFailure = grantFailure
	}
	applyObservedIP(&req.Audit, opts.SourceIP.ObservedSourceIP(r), opts.SourceIP)
	decision, policyErr := opts.Policy.Evaluate(r.Context(), policy.Input{
		SubjectUUID:              req.Audit.SubjectUUID,
		SubjectType:              string(req.Audit.SubjectType),
		InitiatorUUID:            req.Audit.InitiatorUUID,
		InitiatorPlatform:        string(req.Audit.InitiatorPlatform),
		InitiatorClientType:      string(device.ClientType),
		InitiatorApprovalCapable: device.ApprovalCapable,
		TargetUUID:               req.Audit.TargetUUID,
		ConnectionMode:           string(req.Audit.ConnectionMode),
		AppContext:               req.Audit.AppContext,
		Principals:               req.Principals,
		CertificatePurpose:       string(req.CertificatePurpose),
		RequestedTTL:             time.Duration(req.RequestedTTLSeconds) * time.Second,
		ApproverDeviceUUID:       req.Audit.ApproverDeviceUUID,
		LocalGrantPresented:      grantPresented,
		LocalGrantValid:          grantValid,
	})
	// An invalid or mismatched LocalGrant is a denial, not something policy can
	// ignore. Merge the stable codes into any policy decision (including the
	// YAMLProvider's DENY/LOCAL_GRANT_INVALID) so the specific verifier failure
	// reaches both the HTTP detail and the persisted/audited Policy_Reasons.
	// Provider errors already fail closed and keep their 503 mapping.
	if grantPresented && !grantValid && policyErr == nil {
		reasons := make([]string, 0, len(decision.Reasons)+2)
		reasons = domain.AppendUnique(reasons, policy.ReasonLocalGrantInvalid)
		if grantFailure != "" {
			reasons = domain.AppendUnique(reasons, grantFailure)
		}
		for _, reason := range decision.Reasons {
			reasons = domain.AppendUnique(reasons, reason)
		}
		if decision.Allowed() {
			decision = policy.Denied(decision.PolicyID, reasons...)
			policyErr = errors.New("local grant rejected")
		} else {
			decision.Reasons = reasons
		}
	}
	// Policy fields are security inputs, not suggestions. Reject contradictory
	// approval semantics before any request state is derived from them. Only an
	// ALLOW can be contradictory; an existing DENY already fails closed.
	if decision.Allowed() {
		if reason, denied := approvalSemanticsDenial(decision, grantPresented, grantValid); denied {
			decision = policy.Denied(decision.PolicyID, append([]string{reason}, decision.Reasons...)...)
			policyErr = errors.New(reason)
		}
	}
	req.PolicyID = decision.PolicyID
	req.PolicyReasons = append([]string(nil), decision.Reasons...)
	if policyErr != nil || !decision.Allowed() {
		if policyErr == nil {
			policyErr = errors.New("policy denied issuance")
		}
		// Persist the denial so Policy_ID / Policy_Reasons reach the audit
		// outbox even though the HTTP caller receives an error.
		if !persistDenied(w, r, opts, req, idempotencyKey, requestHash) {
			return
		}
		writePolicyProblem(w, r, decision, policyErr)
		return
	}

	ttl := decision.EffectiveTTL(time.Duration(req.RequestedTTLSeconds) * time.Second)
	if ttl <= 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "TTL_OUT_OF_POLICY", "policy returned an invalid TTL cap")
		return
	}
	req.PolicyTTLCapSeconds = int(decision.TTLCap / time.Second)
	req.RequiredApprovals = decision.RequiredApprovals
	req.SingleDeviceMode = decision.SingleDeviceMode
	req.ApproverFallbackSeconds = int(decision.ApproverFallback / time.Second)
	req.ApproverFallbackEnabled = decision.ApproverFallbackEnabled
	req.PolicyDecision = string(decision.Effect)
	req.PrimaryApproverRoute = decision.PrimaryApproverRoute
	if req.RequiredApprovals == 0 {
		// approvalSemanticsDenial guarantees this zero-approval path has both
		// an explicit policy allowance and a verified LocalGrant. Without it the
		// domain refuses to issue (fail closed).
		req.AutoSignAuthorized = true
		req.LocalGrantID = grantID
		req.LocalGrantVerified = true
	}
	if req.RequiredApprovals > 0 {
		approverUUID := decision.ApproverDeviceUUID
		if approverUUID == "" {
			writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "policy did not resolve an approval-capable GUI device")
			return
		}
		approver, err := opts.Devices.AuthorizeApprover(r.Context(), approverUUID)
		if err != nil {
			writeDomainProblem(w, r, err, problemDevice)
			return
		}
		req.Audit.ApproverDeviceUUID = approverUUID
		req.ApproverDeviceUUIDs = normalizeApproverDeviceUUIDs(decision.ApproverDeviceUUIDs, approverUUID)
		// Rule 18b: the primary route must belong to the request Subject, the
		// SERVICE owner, or (with the policy switch on) a policy-resolved
		// device. A body-supplied Approver_Device_UUID is not authorization.
		// The routing function returns the audit reason to persist, or a
		// non-empty denial detail; create never re-derives eligibility.
		routeAudit := approverSubjectRoutingDenial(req, approver.SubjectUUID)
		if !routeAudit.Allowed() {
			// Persist the denial so the authenticated Subject, resolved
			// Approver_Device_UUID and reason reach the audit outbox.
			denied := policy.Denied(decision.PolicyID,
				append(append([]string(nil), req.PolicyReasons...), policy.ReasonApproverRoutingDenied, routeAudit.DenialReason)...)
			req.PolicyReasons = denied.Reasons
			if !persistDenied(w, r, opts, req, idempotencyKey, requestHash) {
				return
			}
			writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", routeAudit.DenialReason)
			return
		}
		if routeAudit.AuditReason != "" {
			req.PolicyReasons = domain.AppendUnique(req.PolicyReasons, routeAudit.AuditReason)
		}
	}

	created, replayed, err := opts.Requests.CreateRequest(r.Context(), req, idempotencyKey, requestHash)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	if created.Status == domain.StatusDenied {
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", reasonDetail(created.PolicyReasons))
		return
	}
	// An idempotent replay returns the stored PENDING/APPROVED receipt and must
	// never invoke the issuer again; the original call owns the signing step.
	if created.Status == domain.StatusApproved && !replayed {
		created = issueApproved(r.Context(), opts, created)
	}
	if opts.Logger != nil {
		opts.Logger.Debug("certificate request accepted", "request_id", created.ID, "status", created.Status, "replayed", replayed)
	}

	w.Header().Set("Location", "/v1/certificates/"+created.ID)
	w.Header().Set("ETag", etag(created.Revision))
	writeJSON(w, http.StatusAccepted, contract.RequestReceipt{
		RequestID:        contract.UUID(created.ID),
		Status:           "PENDING",
		Revision:         int(created.Revision),
		CreatedAt:        created.CreatedAt,
		ExpiresAt:        created.ExpiresAt,
		PollAfterSeconds: opts.pollAfter(),
		PollURL:          "/v1/certificates/" + created.ID,
	})
}

// persistDenied stores a denied request through the same CreateRequest path as
// an accepted one, so Policy_ID / Policy_Decision / Policy_Reasons reach the
// audit outbox even though the HTTP caller receives an error. It reports
// whether the denial was persisted; false means the problem response has
// already been written and the caller must stop.
func persistDenied(w http.ResponseWriter, r *http.Request, opts CertificateOptions, req *domain.Request, idempotencyKey, requestHash string) bool {
	// Every denial is persisted as a policy denial, whether it came from the
	// policy provider or from routing. Keeping the two fields here stops the
	// call sites from drifting apart.
	req.PolicyDecision = string(policy.EffectDeny)
	req.PolicyDenied = true
	if _, _, err := opts.Requests.CreateRequest(r.Context(), req, idempotencyKey, requestHash); err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return false
	}
	return true
}

// validateCertificateRequestOptions adapts the frozen contract DTO to the
// signer's single validation source. It must not re-implement option rules.
func validateCertificateRequestOptions(purpose contract.CertificatePurpose, principals []string, in *contract.CertificateOptions) error {
	return signer.ValidateCertificateOptions(
		domain.CertificatePurpose(purpose),
		principals,
		certificateOptionsValue(certificateOptionsFromContract(in)),
	)
}

// approvalSemanticsDenial rejects policy output that would bypass the
// single-device or zero-approval rules:
//
//   - single-device mode requires exactly one approver (0/2 are contradictions);
//   - zero approvals require an explicit auto-sign allowance AND a verified
//     LocalGrant assertion. Missing or invalid grants fail closed; T11 never
//     turns an unverified zero-approval request into an issuance.
func approvalSemanticsDenial(decision policy.Decision, grantPresented, grantValid bool) (string, bool) {
	switch {
	case decision.SingleDeviceMode && decision.RequiredApprovals != 1:
		return policy.ReasonSingleDeviceRequiresOne, true
	case decision.RequiredApprovals == 0 && !decision.AutoSignAllowed:
		return policy.ReasonZeroApprovalsRequiresAutoSign, true
	case decision.RequiredApprovals == 0 && !grantPresented:
		return policy.ReasonLocalGrantRequired, true
	case decision.RequiredApprovals == 0 && !grantValid:
		return policy.ReasonLocalGrantInvalid, true
	}
	return "", false
}
