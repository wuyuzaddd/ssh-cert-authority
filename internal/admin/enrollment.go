package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// IssueEnrollmentTokenRequest provisions a one-time enrolment token through the
// S2 DeviceService. It is the CLI/bootstrap path; the frozen contract has no
// HTTP endpoint for token issuance.
type IssueEnrollmentTokenRequest struct {
	DeviceUUID       string
	ClientType       string
	SubjectUUID      string
	SubjectAccount   string
	SubjectType      string
	OwnerSubjectUUID string
	TTL              time.Duration
	// Actor identifies the operator or automation that issued the token.
	Actor string
	// DryRun validates the binding and predicts expiry without generating or
	// storing a token.
	DryRun bool
}

// EnrollmentTokenResult is intentionally the only place the plaintext token is
// returned. Callers must print it once and never send it to logs, audits or
// error messages.
type EnrollmentTokenResult struct {
	DryRun           bool
	Actor            string
	Token            string
	DeviceUUID       string
	ClientType       domain.ClientType
	SubjectUUID      string
	SubjectAccount   string
	SubjectType      domain.SubjectType
	OwnerSubjectUUID string
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

type normalizedEnrollmentTokenRequest struct {
	deviceUUID       string
	clientType       domain.ClientType
	subjectUUID      string
	subjectAccount   string
	subjectType      domain.SubjectType
	ownerSubjectUUID string
	ttl              time.Duration
	actor            string
	spec             domain.EnrollmentTokenSpec
}

// ValidateIssueEnrollmentTokenRequest applies the same binding validation as
// issuance without touching the repository, so CLIs can fail fast on bad flags
// before opening a database connection.
func ValidateIssueEnrollmentTokenRequest(req IssueEnrollmentTokenRequest) error {
	_, err := normalizeEnrollmentTokenRequest(req)
	return err
}

func normalizeEnrollmentTokenRequest(req IssueEnrollmentTokenRequest) (normalizedEnrollmentTokenRequest, error) {
	var out normalizedEnrollmentTokenRequest
	out.deviceUUID = strings.TrimSpace(req.DeviceUUID)
	if !domain.IsUUID(out.deviceUUID) {
		return out, errors.New("device_uuid must be a canonical UUID")
	}
	out.clientType = domain.ClientType(strings.TrimSpace(req.ClientType))
	if !out.clientType.Valid() {
		return out, fmt.Errorf("client_type must be one of WINDOWS_GUI, LINUX_GUI, LINUX_HEADLESS, ANDROID_GUI")
	}
	out.subjectType = domain.SubjectType(strings.TrimSpace(req.SubjectType))
	if out.subjectType == "" {
		out.subjectType = domain.SubjectTypeHuman
	}
	out.subjectUUID = strings.TrimSpace(req.SubjectUUID)
	if !domain.IsUUID(out.subjectUUID) {
		return out, errors.New("subject_uuid must be a canonical UUID")
	}
	out.subjectAccount = strings.TrimSpace(req.SubjectAccount)
	if out.subjectAccount == "" {
		return out, errors.New("subject_account is required")
	}
	out.ownerSubjectUUID = strings.TrimSpace(req.OwnerSubjectUUID)
	if out.subjectType == domain.SubjectTypeHuman && out.ownerSubjectUUID != "" {
		return out, errors.New("owner_subject_uuid must not be set for HUMAN subjects")
	}
	if out.subjectType == domain.SubjectTypeService && out.ownerSubjectUUID == "" {
		return out, errors.New("owner_subject_uuid is required for SERVICE subjects")
	}
	out.actor = strings.TrimSpace(req.Actor)
	if out.actor == "" {
		return out, errors.New("actor is required")
	}
	out.ttl = req.TTL
	if out.ttl <= 0 {
		out.ttl = domain.DefaultDeviceConfig().EnrollmentTokenTTL
	}
	out.spec = domain.EnrollmentTokenSpec{
		DeviceUUID:       out.deviceUUID,
		ClientType:       out.clientType,
		SubjectUUID:      out.subjectUUID,
		SubjectAccount:   out.subjectAccount,
		SubjectType:      out.subjectType,
		OwnerSubjectUUID: out.ownerSubjectUUID,
		TTL:              out.ttl,
		CreatedBy:        out.actor,
	}
	if err := domain.ValidateEnrollmentTokenSpec(out.spec); err != nil {
		return out, fmt.Errorf("subject binding: %w", err)
	}
	return out, nil
}

// IssueEnrollmentToken validates the binding, then delegates one-time token
// generation and hash-only storage to domain.DeviceService. On success only
// the returned result carries the plaintext token.
func (s *Service) IssueEnrollmentToken(ctx context.Context, req IssueEnrollmentTokenRequest) (*EnrollmentTokenResult, error) {
	normalized, err := normalizeEnrollmentTokenRequest(req)
	if err != nil {
		return nil, err
	}
	if req.DryRun {
		now := s.clock().UTC()
		return &EnrollmentTokenResult{
			DryRun:           true,
			Actor:            normalized.actor,
			DeviceUUID:       normalized.deviceUUID,
			ClientType:       normalized.clientType,
			SubjectUUID:      normalized.subjectUUID,
			SubjectAccount:   normalized.subjectAccount,
			SubjectType:      normalized.subjectType,
			OwnerSubjectUUID: normalized.ownerSubjectUUID,
			CreatedAt:        now,
			ExpiresAt:        now.Add(normalized.ttl),
		}, nil
	}
	deviceSvc := domain.NewDeviceService(s.repo, domain.DeviceConfig{EnrollmentTokenTTL: normalized.ttl}, nil, nil).
		WithClock(s.clock)
	issued, err := deviceSvc.IssueEnrollmentTokenResult(ctx, normalized.spec)
	if err != nil {
		return nil, err
	}
	return &EnrollmentTokenResult{
		Actor:            normalized.actor,
		Token:            issued.Token,
		DeviceUUID:       issued.DeviceUUID,
		ClientType:       issued.ClientType,
		SubjectUUID:      issued.SubjectUUID,
		SubjectAccount:   issued.SubjectAccount,
		SubjectType:      issued.SubjectType,
		OwnerSubjectUUID: issued.OwnerSubjectUUID,
		CreatedAt:        issued.CreatedAt,
		ExpiresAt:        issued.ExpiresAt,
	}, nil
}
