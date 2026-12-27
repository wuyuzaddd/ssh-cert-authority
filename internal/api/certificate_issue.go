package api

import (
	"context"
	"encoding/json"
	"errors"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func issueApproved(ctx context.Context, opts CertificateOptions, req *domain.Request) *domain.Request {
	signed, err := opts.Issuer.Issue(ctx, issueRequestFromDomain(req))
	if err != nil {
		failure := failureFromSigner(err)
		if markErr := opts.Requests.MarkFailed(ctx, req.ID, req.Revision, failure); markErr != nil && opts.Logger != nil {
			opts.Logger.Error("mark request failed", "request_id", req.ID, "error", markErr)
		}
		latest, getErr := opts.Requests.GetRequest(ctx, req.ID)
		if getErr == nil {
			return latest
		}
		return req
	}
	dto := issuedFromSigner(signed)
	if req.CertificatePurpose == domain.PurposeBreakGlassCache {
		if !domain.ValidBreakGlassEntitlementID(req.BreakGlassEntitlementID) {
			failure := domain.Failure{Code: "INTERNAL_ERROR", Message: "break glass entitlement is missing", Retryable: false}
			_ = opts.Requests.MarkFailed(ctx, req.ID, req.Revision, failure)
			latest, getErr := opts.Requests.GetRequest(ctx, req.ID)
			if getErr == nil {
				return latest
			}
			return req
		}
		dto.CertificatePurpose = contract.CertificatePurposeBreakGlassCache
		dto.BreakGlassEntitlementID = contract.EntitlementID(req.BreakGlassEntitlementID)
	} else {
		dto.BreakGlassEntitlementID = ""
	}
	encoded, err := json.Marshal(dto)
	if err != nil {
		failure := domain.Failure{Code: "INTERNAL_ERROR", Message: "encode certificate", Retryable: false}
		_ = opts.Requests.MarkFailed(ctx, req.ID, req.Revision, failure)
		return req
	}
	var (
		latest   *domain.Request
		markErr  error
		fastPath bool
	)
	if marker, ok := opts.Requests.(IssuedRequestMarker); ok {
		latest, markErr = marker.MarkIssuedRequest(ctx, req.ID, req.Revision, encoded)
		fastPath = true
	} else {
		markErr = opts.Requests.MarkIssued(ctx, req.ID, req.Revision, encoded)
	}
	if markErr != nil {
		if opts.Logger != nil {
			opts.Logger.Error("mark request issued", "request_id", req.ID, "error", markErr)
		}
		if latest == nil {
			var getErr error
			latest, getErr = opts.Requests.GetRequest(ctx, req.ID)
			if getErr != nil {
				return req
			}
		}
		// MarkIssued normally commits terminal FAILED itself when break-glass
		// authorization changed before commit. If a service double returned the
		// sentinel without transitioning the request, finish the terminal
		// failure here so the request can never remain APPROVED with no issuer.
		if errors.Is(markErr, domain.ErrBreakGlassAuthorizationChanged) && latest.Status == domain.StatusApproved {
			failure := domain.Failure{
				Code:      "INTERNAL_ERROR",
				Message:   domain.ErrBreakGlassAuthorizationChanged.Error(),
				Retryable: false,
			}
			if markErr := opts.Requests.MarkFailed(ctx, latest.ID, latest.Revision, failure); markErr != nil && opts.Logger != nil {
				opts.Logger.Error("mark break glass request failed", "request_id", latest.ID, "error", markErr)
			}
			if reloaded, reloadErr := opts.Requests.GetRequest(ctx, req.ID); reloadErr == nil {
				return reloaded
			}
		}
		return latest
	}
	if fastPath && latest != nil {
		return latest
	}
	latest, err = opts.Requests.GetRequest(ctx, req.ID)
	if err != nil {
		return req
	}
	return latest
}
