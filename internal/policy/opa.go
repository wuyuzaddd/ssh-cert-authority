package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// OPAConfig configures the optional OPA/Rego HTTP provider. The provider sends
// {"input": {...}} and expects {"result": {...}} with the same decision fields
// as the built-in provider. Any transport, status, decoding or validation
// failure is fail-closed.
type OPAConfig struct {
	URL     string
	Timeout time.Duration
	Headers map[string]string
	Client  *http.Client
	// Attributes optionally enriches the OPA input with IdP/CMDB groups. The
	// YAML provider performs its own lookup; this keeps Rego rules able to see
	// the same group attributes.
	Attributes AttributeProvider
	// PolicyID is used in DENY decisions when OPA cannot be reached. Defaults
	// to "opa".
	PolicyID string
}

// OPAProvider evaluates policy through OPA's HTTP API.
type OPAProvider struct {
	url        string
	client     *http.Client
	headers    map[string]string
	policyID   string
	attributes AttributeProvider
}

const maxOPAResponseBytes = 1024 * 1024

// NewOPAProvider validates configuration and returns an evaluator.
func NewOPAProvider(cfg OPAConfig) (*OPAProvider, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("OPA URL is required")
	}
	client := cfg.Client
	if client == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = 2 * time.Second
		}
		client = &http.Client{Timeout: timeout}
	}
	policyID := strings.TrimSpace(cfg.PolicyID)
	if policyID == "" {
		policyID = "opa"
	}
	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		headers[k] = v
	}
	return &OPAProvider{url: cfg.URL, client: client, headers: headers, policyID: policyID, attributes: cfg.Attributes}, nil
}

// Evaluate implements Provider.
func (p *OPAProvider) Evaluate(ctx context.Context, in Input) (Decision, error) {
	if p == nil {
		return Denied("", ReasonProviderUnavailable), fmt.Errorf("%w: uninitialized OPA provider", ErrProviderError)
	}
	if err := validateInput(in); err != nil {
		return Denied(p.policyID, ReasonInvalidInput, truncateReason(err.Error())), fmt.Errorf("%w: %v", ErrProviderError, err)
	}
	if p.attributes != nil {
		attrs, err := p.attributes.Lookup(ctx, in)
		if err != nil {
			return p.fail(fmt.Errorf("OPA attributes: %w", err))
		}
		in.IDPGroups = dedupePreserveOrder(append(in.IDPGroups, attrs.IDPGroups...))
		in.CMDBGroups = dedupePreserveOrder(append(in.CMDBGroups, attrs.CMDBGroups...))
	}
	payload, err := json.Marshal(struct {
		Input opaInput `json:"input"`
	}{Input: opaInputFrom(in)})
	if err != nil {
		return p.fail(fmt.Errorf("encode OPA request: %w", err))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(payload))
	if err != nil {
		return p.fail(fmt.Errorf("build OPA request: %w", err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return p.fail(fmt.Errorf("OPA request: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return p.fail(fmt.Errorf("OPA returned HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOPAResponseBytes+1))
	if err != nil {
		return p.fail(fmt.Errorf("read OPA response: %w", err))
	}
	if len(body) > maxOPAResponseBytes {
		return p.fail(errors.New("OPA response exceeds size limit"))
	}
	var envelope struct {
		Result *opaResult `json:"result"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&envelope); err != nil {
		return p.fail(fmt.Errorf("decode OPA response: %w", err))
	}
	if envelope.Result == nil {
		return p.fail(errors.New("OPA response has no result"))
	}
	return p.toDecision(in, *envelope.Result)
}

func (p *OPAProvider) toDecision(in Input, result opaResult) (Decision, error) {
	policyID := strings.TrimSpace(result.PolicyID)
	if policyID == "" {
		return p.fail(errors.New("OPA result is missing policy_id"))
	}
	if len(policyID) > 128 {
		return p.fail(errors.New("OPA policy_id exceeds 128 characters"))
	}
	reasons := sanitizeReasons(result.Reasons)
	switch Effect(strings.ToUpper(strings.TrimSpace(result.Effect))) {
	case EffectDeny:
		if len(reasons) == 0 {
			return p.fail(errors.New("OPA DENY result is missing reasons"))
		}
		return Decision{Effect: EffectDeny, PolicyID: policyID, Reasons: reasons}, nil
	case EffectAllow:
	default:
		return p.fail(fmt.Errorf("OPA result has invalid effect %q", result.Effect))
	}
	if result.TTLCapSeconds == nil {
		return p.fail(errors.New("OPA ALLOW result is missing ttl_cap_seconds"))
	}
	if result.RequiredApprovals == nil {
		return p.fail(errors.New("OPA ALLOW result is missing required_approvals"))
	}
	if *result.RequiredApprovals < 0 || *result.RequiredApprovals > 2 {
		return p.fail(errors.New("OPA required_approvals must be 0, 1 or 2"))
	}
	minimum, maximum := minimumStandardTTL, standardHardMaxTTL
	if in.CertificatePurpose == "BREAK_GLASS_CACHE" {
		minimum, maximum = minimumBreakGlassTTL, breakGlassHardMaxTTL
	}
	ttlCap := *result.TTLCapSeconds
	if ttlCap < int64(minimum) || ttlCap > int64(maximum) {
		return p.fail(fmt.Errorf("OPA ttl_cap_seconds must be between %d and %d", minimum, maximum))
	}
	approver := strings.TrimSpace(result.ApproverDeviceUUID)
	if approver != "" && !domain.IsUUID(approver) {
		return p.fail(errors.New("OPA approver_device_uuid must be a canonical UUID"))
	}
	if *result.RequiredApprovals > 0 && approver == "" {
		return p.fail(errors.New("OPA ALLOW result needs approver_device_uuid when approvals are required"))
	}
	autoSign := false
	if result.AutoSignAllowed != nil {
		autoSign = *result.AutoSignAllowed
	}
	if result.SingleDeviceMode == nil {
		return p.fail(errors.New("OPA ALLOW result is missing single_device_mode"))
	}
	if result.ApproverFallbackAfterSeconds == nil {
		return p.fail(errors.New("OPA ALLOW result is missing approver_fallback_after_seconds"))
	}
	fallback := *result.ApproverFallbackAfterSeconds
	if fallback < 1 || fallback > 300 {
		return p.fail(errors.New("OPA approver_fallback_after_seconds must be between 1 and 300"))
	}
	return Decision{
		Effect:             EffectAllow,
		PolicyID:           policyID,
		Reasons:            reasons,
		TTLCap:             time.Duration(ttlCap) * time.Second,
		RequiredApprovals:  *result.RequiredApprovals,
		AutoSignAllowed:    autoSign,
		ApproverDeviceUUID: approver,
		ApproverFallback:   time.Duration(fallback) * time.Second,
		SingleDeviceMode:   *result.SingleDeviceMode,
	}, nil
}

func (p *OPAProvider) fail(err error) (Decision, error) {
	// Keep the returned reasons short and stable for audit storage; the full
	// error is still available to the caller through the error chain.
	return Denied(p.policyID, ReasonProviderUnavailable, truncateReason(err.Error())),
		fmt.Errorf("%w: %v", ErrProviderError, err)
}

type opaResult struct {
	Effect                       string   `json:"effect"`
	PolicyID                     string   `json:"policy_id"`
	Reasons                      []string `json:"reasons"`
	TTLCapSeconds                *int64   `json:"ttl_cap_seconds"`
	RequiredApprovals            *int     `json:"required_approvals"`
	AutoSignAllowed              *bool    `json:"auto_sign_allowed"`
	ApproverDeviceUUID           string   `json:"approver_device_uuid"`
	ApproverFallbackAfterSeconds *int     `json:"approver_fallback_after_seconds"`
	SingleDeviceMode             *bool    `json:"single_device_mode"`
}

type opaInput struct {
	SubjectUUID              string   `json:"subject_uuid"`
	SubjectType              string   `json:"subject_type"`
	IDPGroups                []string `json:"idp_groups,omitempty"`
	InitiatorUUID            string   `json:"initiator_uuid"`
	InitiatorPlatform        string   `json:"initiator_platform,omitempty"`
	InitiatorClientType      string   `json:"initiator_client_type,omitempty"`
	InitiatorApprovalCapable bool     `json:"initiator_approval_capable"`
	TargetUUID               string   `json:"target_uuid"`
	CMDBGroups               []string `json:"cmdb_groups,omitempty"`
	ConnectionMode           string   `json:"connection_mode"`
	AppContext               string   `json:"app_context"`
	Principals               []string `json:"principals"`
	CertificatePurpose       string   `json:"certificate_purpose"`
	RequestedTTLSeconds      int64    `json:"requested_ttl_seconds"`
	LocalGrantPresented      bool     `json:"local_grant_presented"`
	LocalGrantValid          bool     `json:"local_grant_valid"`
	ApproverDeviceUUID       string   `json:"approver_device_uuid,omitempty"`
}

func opaInputFrom(in Input) opaInput {
	return opaInput{
		SubjectUUID:              in.SubjectUUID,
		SubjectType:              in.SubjectType,
		IDPGroups:                append([]string(nil), in.IDPGroups...),
		InitiatorUUID:            in.InitiatorUUID,
		InitiatorPlatform:        in.InitiatorPlatform,
		InitiatorClientType:      in.InitiatorClientType,
		InitiatorApprovalCapable: in.InitiatorApprovalCapable,
		TargetUUID:               in.TargetUUID,
		CMDBGroups:               append([]string(nil), in.CMDBGroups...),
		ConnectionMode:           in.ConnectionMode,
		AppContext:               in.AppContext,
		Principals:               append([]string(nil), in.Principals...),
		CertificatePurpose:       in.CertificatePurpose,
		RequestedTTLSeconds:      int64(in.RequestedTTL / time.Second),
		LocalGrantPresented:      in.LocalGrantPresented,
		LocalGrantValid:          in.LocalGrantValid,
		ApproverDeviceUUID:       in.ApproverDeviceUUID,
	}
}

func sanitizeReasons(reasons []string) []string {
	out := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		reason = truncateReason(strings.TrimSpace(reason))
		if reason == "" {
			continue
		}
		out = append(out, reason)
		if len(out) == 32 {
			break
		}
	}
	return out
}

func truncateReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if len(reason) <= 240 {
		return reason
	}
	return reason[:240]
}
