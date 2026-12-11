package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/ttl"
)

// YAMLProvider evaluates a request against the built-in YAML policy document.
// The provider fails closed: invalid configuration is rejected at load time and
// any attribute lookup or evaluation error returns a DENY decision plus error.
type YAMLProvider struct {
	doc        *Document
	attributes AttributeProvider
}

// Document is the deployable YAML policy. Unknown YAML keys are rejected so a
// typo cannot silently weaken policy.
type Document struct {
	Version           string          `yaml:"version"`
	PolicyID          string          `yaml:"policy_id"`
	Principals        PrincipalPolicy `yaml:"principals"`
	Defaults          Defaults        `yaml:"defaults"`
	SingleDeviceMode  bool            `yaml:"single_device_mode"`
	RequiredApprovals *int            `yaml:"required_approvals"`
	AutoSignAllowed   *bool           `yaml:"auto_sign_allowed"`
	BreakGlassAllowed *bool           `yaml:"break_glass_allowed"`
	ApproverRouting   ApproverRouting `yaml:"approver_routing"`
	// ApprovalCapability can only restrict the GUI approval capability decided
	// at device enrolment. It never grants capability to a headless client.
	ApprovalCapability ApprovalCapability `yaml:"approval_capability"`
	TargetGroups       []TargetGroup      `yaml:"target_groups"`
}

// ApprovalCapability is the device-enrolment approval gate. The default is true
// for GUI clients; setting allow=false makes every new GUI device non-approver.
type ApprovalCapability struct {
	Allow *bool `yaml:"allow"`
}

// PrincipalPolicy is a global account-name allowlist. An empty allow list means
// "any valid Principal"; every configured pattern must be an exact name or a
// prefix ending in '*'.
type PrincipalPolicy struct {
	Allow []string `yaml:"allow"`
}

// Defaults are the base TTL limits; target groups may tighten them.
type Defaults struct {
	TTLCapSeconds           int `yaml:"ttl_cap_seconds"`
	BreakGlassTTLCapSeconds int `yaml:"break_glass_ttl_cap_seconds"`
}

// TargetGroup matches targets by device UUID and/or CMDB target group. An
// optional IDP group list additionally constrains which subject groups may use
// the target. At least one of target_uuids or cmdb_groups must be present; a
// group that matches every target is rejected at load time.
type TargetGroup struct {
	Name                    string   `yaml:"name"`
	TargetUUIDs             []string `yaml:"target_uuids"`
	CMDBGroups              []string `yaml:"cmdb_groups"`
	IDPGroups               []string `yaml:"idp_groups"`
	Principals              []string `yaml:"principals"`
	TTLCapSeconds           *int     `yaml:"ttl_cap_seconds"`
	BreakGlassTTLCapSeconds *int     `yaml:"break_glass_ttl_cap_seconds"`
	RequiredApprovals       *int     `yaml:"required_approvals"`
	AutoSignAllowed         *bool    `yaml:"auto_sign_allowed"`
	BreakGlassAllowed       *bool    `yaml:"break_glass_allowed"`
}

// ApproverRouting controls default approver resolution and policy-controlled
// fallback timing. GUI self-approval is the architecture default; headless
// initiators need an explicit rule/designated device or a caller-supplied
// Approver_Device_UUID.
type ApproverRouting struct {
	DefaultSelf          *bool          `yaml:"default_self"`
	Designated           string         `yaml:"designated"`
	DesignatedDeviceUUID string         `yaml:"designated_device_uuid"`
	FallbackAfterSeconds *int           `yaml:"fallback_after_seconds"`
	Rules                []ApproverRule `yaml:"rules"`
}

// ApproverRule routes matching requests to a specific GUI device. The first
// matching rule wins.
type ApproverRule struct {
	Name       string        `yaml:"name"`
	Match      ApproverMatch `yaml:"match"`
	DeviceUUID string        `yaml:"device_uuid"`
}

// ApproverMatch is an AND across configured fields; empty fields match all.
type ApproverMatch struct {
	TargetGroups        []string `yaml:"target_groups"`
	CMDBGroups          []string `yaml:"cmdb_groups"`
	IDPGroups           []string `yaml:"idp_groups"`
	SubjectType         string   `yaml:"subject_type"`
	InitiatorPlatform   string   `yaml:"initiator_platform"`
	InitiatorClientType string   `yaml:"initiator_client_type"`
	AppContext          string   `yaml:"app_context"`
	ConnectionMode      string   `yaml:"connection_mode"`
	Principals          []string `yaml:"principals"`
}

const (
	defaultStandardTTLCap   = 900 // stricter default policy cap; independent of the 3600s hard maximum
	defaultBreakGlassTTLCap = int(ttl.BreakGlassDefault / time.Second)
	standardHardMaxTTL      = int(ttl.StandardMax / time.Second)
	breakGlassHardMaxTTL    = int(ttl.BreakGlassMax / time.Second)
	minimumStandardTTL      = int(ttl.StandardMin / time.Second)
	minimumBreakGlassTTL    = int(ttl.BreakGlassMin / time.Second)
)

// NewYAMLProvider validates a policy document and returns an evaluator. A nil
// attribute provider is allowed; when present, its output only supplies
// matching attributes and can never grant access by itself.
func NewYAMLProvider(doc *Document, attributes AttributeProvider) (*YAMLProvider, error) {
	if doc == nil {
		return nil, errors.New("policy document is required")
	}
	if err := doc.normalizeAndValidate(); err != nil {
		return nil, err
	}
	return &YAMLProvider{doc: doc, attributes: attributes}, nil
}

// ParseYAML decodes and validates a policy document.
func ParseYAML(data []byte, attributes AttributeProvider) (*YAMLProvider, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy document is empty")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var doc Document
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode policy YAML: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decode trailing policy YAML: %w", err)
	} else if err == nil {
		return nil, errors.New("policy document must contain exactly one YAML document")
	}
	return NewYAMLProvider(&doc, attributes)
}

// LoadYAMLFile reads and validates a policy file.
func LoadYAMLFile(path string, attributes AttributeProvider) (*YAMLProvider, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}
	return ParseYAML(data, attributes)
}

// PolicyID returns the configured policy identifier.
func (p *YAMLProvider) PolicyID() string { return p.doc.PolicyID }

// Evaluate implements Provider.
func (p *YAMLProvider) Evaluate(ctx context.Context, in Input) (Decision, error) {
	if p == nil || p.doc == nil {
		return Denied("", ReasonProviderUnavailable), fmt.Errorf("%w: uninitialized provider", ErrProviderError)
	}
	if err := validateInput(in); err != nil {
		return Denied(p.doc.PolicyID, ReasonInvalidInput, err.Error()), fmt.Errorf("%w: %v", ErrProviderError, err)
	}

	if p.attributes != nil {
		attrs, err := p.attributes.Lookup(ctx, in)
		if err != nil {
			return Denied(p.doc.PolicyID, ReasonAttributesUnavailable), fmt.Errorf("%w: attributes: %v", ErrProviderError, err)
		}
		in.IDPGroups = uniqueSorted(append(in.IDPGroups, attrs.IDPGroups...))
		in.CMDBGroups = uniqueSorted(append(in.CMDBGroups, attrs.CMDBGroups...))
	}
	in.IDPGroups = uniqueSorted(in.IDPGroups)
	in.CMDBGroups = uniqueSorted(in.CMDBGroups)

	matched := p.matchingGroups(in)
	if len(matched) == 0 {
		return Denied(p.doc.PolicyID, ReasonTargetNotAllowed), nil
	}

	reasons := make([]string, 0, 8)
	groupNames := make([]string, 0, len(matched))
	for _, group := range matched {
		groupNames = append(groupNames, group.Name)
		reasons = appendReason(reasons, "TARGET_GROUP_MATCHED:"+group.Name)
	}

	if principal, ok := p.disallowedPrincipal(in.Principals, matched); !ok {
		return Denied(p.doc.PolicyID, ReasonPrincipalNotAllowed, principal), nil
	}

	limits := p.ttlLimits(in.CertificatePurpose, matched)
	if limits.DenyReason != "" {
		return Denied(p.doc.PolicyID, limits.DenyReason), nil
	}
	if in.RequestedTTL < limits.Minimum {
		return Denied(p.doc.PolicyID, ReasonTTLBelowMinimum), nil
	}
	if in.RequestedTTL > limits.Cap {
		reasons = appendReason(reasons, ReasonTTLCapped)
	}
	if limits.AllowReason != "" {
		reasons = appendReason(reasons, limits.AllowReason)
	}

	requiredApprovals := p.requiredApprovals(matched)
	singleDeviceMode := p.doc.SingleDeviceMode
	if requiredApprovals < 0 {
		requiredApprovals = 0
	}
	if requiredApprovals > 2 {
		requiredApprovals = 2
	}
	// Single-device mode must never silently cap or drop the configured count:
	// it requires exactly one approver, so any other value is a contradiction
	// that must fail closed instead of being reinterpreted by the caller.
	if singleDeviceMode && requiredApprovals != 1 {
		return Denied(p.doc.PolicyID, ReasonSingleDeviceRequiresOne), nil
	}

	autoSign := p.autoSignAllowed(matched)
	// Zero approvals are only meaningful as an explicit auto-sign candidate.
	// When the matched groups disable auto-sign the policy is contradictory;
	// deny rather than return an ALLOW that could be issued without approval.
	if requiredApprovals == 0 && !autoSign {
		return Denied(p.doc.PolicyID, ReasonZeroApprovalsRequiresAutoSign), nil
	}
	if in.LocalGrantPresented && !in.LocalGrantValid {
		return Denied(p.doc.PolicyID, ReasonLocalGrantInvalid), nil
	}
	// Zero approvals have no human fallback: without a LocalGrant assertion the
	// request can never be satisfied, so deny instead of returning an ALLOW
	// that a caller might issue or leave pending forever.
	if requiredApprovals == 0 && !in.LocalGrantPresented {
		return Denied(p.doc.PolicyID, ReasonLocalGrantRequired), nil
	}
	switch {
	case requiredApprovals > 1:
		autoSign = false
		reasons = appendReason(reasons, ReasonTwoPersonAutoSignDeny)
	case !autoSign:
		// Policy forbids the LocalGrant fast path.
	case !in.LocalGrantPresented:
		autoSign = false
		reasons = appendReason(reasons, ReasonLocalGrantRequired)
	default:
		reasons = appendReason(reasons, "AUTO_SIGN_ALLOWED")
	}

	approver := ""
	approverReason := ""
	if requiredApprovals > 0 {
		approver = in.ApproverDeviceUUID
		approverReason = "APPROVER_EXPLICIT"
		if approver == "" {
			approver, approverReason = p.resolveApprover(in, groupNames)
		}
		if approver == "" {
			return Denied(p.doc.PolicyID, ReasonApproverNotResolved), nil
		}
		reasons = appendReason(reasons, approverReason)
	}

	return Decision{
		Effect:             EffectAllow,
		PolicyID:           p.doc.PolicyID,
		Reasons:            reasons,
		TTLCap:             limits.Cap,
		RequiredApprovals:  requiredApprovals,
		AutoSignAllowed:    autoSign,
		ApproverDeviceUUID: approver,
		ApproverFallback:   p.approverFallback(),
		SingleDeviceMode:   singleDeviceMode,
	}, nil
}

func (p *YAMLProvider) approverFallback() time.Duration {
	if p.doc.ApproverRouting.FallbackAfterSeconds != nil {
		return time.Duration(*p.doc.ApproverRouting.FallbackAfterSeconds) * time.Second
	}
	return 15 * time.Second
}

func (p *YAMLProvider) matchingGroups(in Input) []TargetGroup {
	cmdbGroups := make(map[string]struct{}, len(in.CMDBGroups))
	for _, group := range in.CMDBGroups {
		cmdbGroups[group] = struct{}{}
	}
	idpGroups := make(map[string]struct{}, len(in.IDPGroups))
	for _, group := range in.IDPGroups {
		idpGroups[group] = struct{}{}
	}
	var matched []TargetGroup
	for _, group := range p.doc.TargetGroups {
		hit := false
		for _, uuid := range group.TargetUUIDs {
			if strings.EqualFold(uuid, in.TargetUUID) {
				hit = true
				break
			}
		}
		if !hit {
			for _, cmdbGroup := range group.CMDBGroups {
				if _, ok := cmdbGroups[cmdbGroup]; ok {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		if len(group.IDPGroups) > 0 {
			ok := false
			for _, idpGroup := range group.IDPGroups {
				if _, exists := idpGroups[idpGroup]; exists {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		matched = append(matched, group)
	}
	return matched
}

func (p *YAMLProvider) disallowedPrincipal(principals []string, groups []TargetGroup) (string, bool) {
	if len(p.doc.Principals.Allow) > 0 {
		for _, principal := range principals {
			if !matchesAny(principal, p.doc.Principals.Allow) {
				return "GLOBAL:" + principal, false
			}
		}
	}
	for _, group := range groups {
		if len(group.Principals) == 0 {
			continue
		}
		for _, principal := range principals {
			if !matchesAny(principal, group.Principals) {
				return "GROUP " + group.Name + ": " + principal, false
			}
		}
	}
	return "", true
}

type ttlLimitsResult struct {
	Cap         time.Duration
	Minimum     time.Duration
	DenyReason  string
	AllowReason string
}

func (p *YAMLProvider) ttlLimits(purpose string, groups []TargetGroup) ttlLimitsResult {
	switch purpose {
	case string(domain.PurposeBreakGlassCache):
		if !p.breakGlassAllowed(groups) {
			return ttlLimitsResult{DenyReason: ReasonBreakGlassNotAllowed}
		}
		seconds := p.doc.Defaults.BreakGlassTTLCapSeconds
		overridden := false
		for _, group := range groups {
			if group.BreakGlassTTLCapSeconds == nil {
				continue
			}
			if !overridden || *group.BreakGlassTTLCapSeconds < seconds {
				seconds = *group.BreakGlassTTLCapSeconds
			}
			overridden = true
		}
		if seconds > breakGlassHardMaxTTL {
			seconds = breakGlassHardMaxTTL
		}
		return ttlLimitsResult{
			Cap:         time.Duration(seconds) * time.Second,
			Minimum:     time.Duration(minimumBreakGlassTTL) * time.Second,
			AllowReason: "BREAK_GLASS_ALLOWED",
		}
	case string(domain.PurposeStandard):
		seconds := p.doc.Defaults.TTLCapSeconds
		for _, group := range groups {
			if group.TTLCapSeconds != nil && *group.TTLCapSeconds < seconds {
				seconds = *group.TTLCapSeconds
			}
		}
		if seconds > standardHardMaxTTL {
			seconds = standardHardMaxTTL
		}
		return ttlLimitsResult{
			Cap:     time.Duration(seconds) * time.Second,
			Minimum: time.Duration(minimumStandardTTL) * time.Second,
		}
	default:
		return ttlLimitsResult{DenyReason: ReasonInvalidInput}
	}
}

func (p *YAMLProvider) requiredApprovals(groups []TargetGroup) int {
	required := 1
	if p.doc.RequiredApprovals != nil {
		required = *p.doc.RequiredApprovals
	}
	for _, group := range groups {
		if group.RequiredApprovals != nil && *group.RequiredApprovals > required {
			required = *group.RequiredApprovals
		}
	}
	return required
}

func (p *YAMLProvider) autoSignAllowed(groups []TargetGroup) bool {
	allowed := p.doc.AutoSignAllowed != nil && *p.doc.AutoSignAllowed
	for _, group := range groups {
		if group.AutoSignAllowed == nil {
			continue
		}
		if !*group.AutoSignAllowed {
			return false
		}
		allowed = true
	}
	return allowed
}

func (p *YAMLProvider) breakGlassAllowed(groups []TargetGroup) bool {
	allowed := p.doc.BreakGlassAllowed != nil && *p.doc.BreakGlassAllowed
	for _, group := range groups {
		if group.BreakGlassAllowed == nil {
			continue
		}
		if !*group.BreakGlassAllowed {
			return false
		}
		allowed = true
	}
	return allowed
}

func (p *YAMLProvider) resolveApprover(in Input, matchedGroups []string) (string, string) {
	groupSet := make(map[string]struct{}, len(matchedGroups))
	for _, name := range matchedGroups {
		groupSet[name] = struct{}{}
	}
	for _, rule := range p.doc.ApproverRouting.Rules {
		if rule.matches(in, groupSet) {
			if rule.Name != "" {
				return rule.DeviceUUID, "APPROVER_RULE:" + rule.Name
			}
			return rule.DeviceUUID, "APPROVER_RULE"
		}
	}
	defaultSelf := p.doc.ApproverRouting.DefaultSelf == nil || *p.doc.ApproverRouting.DefaultSelf
	if defaultSelf && in.InitiatorApprovalCapable && domain.ClientType(in.InitiatorClientType).IsGUI() {
		return in.InitiatorUUID, "SELF_APPROVAL"
	}
	if designated := p.designatedApprover(); designated != "" {
		return designated, "APPROVER_DESIGNATED"
	}
	return "", ""
}

func (p *YAMLProvider) designatedApprover() string {
	routing := p.doc.ApproverRouting
	if routing.DesignatedDeviceUUID != "" {
		return routing.DesignatedDeviceUUID
	}
	return routing.Designated
}

func (r ApproverRule) matches(in Input, matchedGroups map[string]struct{}) bool {
	m := r.Match
	if len(m.TargetGroups) > 0 {
		hit := false
		for _, name := range m.TargetGroups {
			if _, ok := matchedGroups[name]; ok {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if len(m.CMDBGroups) > 0 && !containsAny(in.CMDBGroups, m.CMDBGroups) {
		return false
	}
	if len(m.IDPGroups) > 0 && !containsAny(in.IDPGroups, m.IDPGroups) {
		return false
	}
	if m.SubjectType != "" && m.SubjectType != in.SubjectType {
		return false
	}
	if m.InitiatorPlatform != "" && m.InitiatorPlatform != in.InitiatorPlatform {
		return false
	}
	if m.InitiatorClientType != "" && m.InitiatorClientType != in.InitiatorClientType {
		return false
	}
	if m.AppContext != "" && m.AppContext != in.AppContext {
		return false
	}
	if m.ConnectionMode != "" && m.ConnectionMode != in.ConnectionMode {
		return false
	}
	if len(m.Principals) > 0 {
		hit := false
		for _, principal := range in.Principals {
			if matchesAny(principal, m.Principals) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func matchesAny(value string, patterns []string) bool {
	for _, pattern := range patterns {
		if pattern == "*" || pattern == value {
			return true
		}
		if strings.HasSuffix(pattern, "*") && strings.HasPrefix(value, strings.TrimSuffix(pattern, "*")) {
			return true
		}
	}
	return false
}

func containsAny(values, candidates []string) bool {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	for _, candidate := range candidates {
		if _, ok := set[candidate]; ok {
			return true
		}
	}
	return false
}

func (d *Document) normalizeAndValidate() error {
	if d.Version != "1" {
		return fmt.Errorf("policy version must be \"1\"")
	}
	if strings.TrimSpace(d.PolicyID) == "" {
		return errors.New("policy_id is required")
	}
	if len(d.PolicyID) > 128 {
		return errors.New("policy_id must not exceed 128 characters")
	}
	if d.Defaults.TTLCapSeconds == 0 {
		d.Defaults.TTLCapSeconds = defaultStandardTTLCap
	}
	if d.Defaults.BreakGlassTTLCapSeconds == 0 {
		d.Defaults.BreakGlassTTLCapSeconds = defaultBreakGlassTTLCap
	}
	if d.RequiredApprovals == nil {
		one := 1
		d.RequiredApprovals = &one
	}
	if d.AutoSignAllowed == nil {
		falseValue := false
		d.AutoSignAllowed = &falseValue
	}
	if d.BreakGlassAllowed == nil {
		falseValue := false
		d.BreakGlassAllowed = &falseValue
	}
	if d.ApprovalCapability.Allow == nil {
		trueValue := true
		d.ApprovalCapability.Allow = &trueValue
	}
	if d.ApproverRouting.DefaultSelf == nil {
		trueValue := true
		d.ApproverRouting.DefaultSelf = &trueValue
	}
	if d.ApproverRouting.FallbackAfterSeconds == nil {
		fallback := 15
		d.ApproverRouting.FallbackAfterSeconds = &fallback
	}
	if d.ApproverRouting.Designated != "" && d.ApproverRouting.DesignatedDeviceUUID != "" &&
		d.ApproverRouting.Designated != d.ApproverRouting.DesignatedDeviceUUID {
		return errors.New("approver_routing.designated and designated_device_uuid disagree")
	}
	if d.ApproverRouting.Designated != "" {
		d.ApproverRouting.DesignatedDeviceUUID = d.ApproverRouting.Designated
	}
	if err := validateCap("defaults.ttl_cap_seconds", d.Defaults.TTLCapSeconds, minimumStandardTTL, standardHardMaxTTL); err != nil {
		return err
	}
	if err := validateCap("defaults.break_glass_ttl_cap_seconds", d.Defaults.BreakGlassTTLCapSeconds, minimumBreakGlassTTL, breakGlassHardMaxTTL); err != nil {
		return err
	}
	if err := validateApprovals("required_approvals", *d.RequiredApprovals); err != nil {
		return err
	}
	if d.SingleDeviceMode && *d.RequiredApprovals != 1 {
		return fmt.Errorf("single_device_mode requires required_approvals=1, got %d", *d.RequiredApprovals)
	}
	if *d.RequiredApprovals == 0 && !*d.AutoSignAllowed {
		return errors.New("required_approvals=0 requires auto_sign_allowed=true")
	}
	if *d.ApproverRouting.FallbackAfterSeconds < 1 || *d.ApproverRouting.FallbackAfterSeconds > 300 {
		return errors.New("approver_routing.fallback_after_seconds must be between 1 and 300")
	}
	if d.ApproverRouting.DesignatedDeviceUUID != "" && !validUUID(d.ApproverRouting.DesignatedDeviceUUID) {
		return errors.New("approver_routing.designated must be a canonical UUID")
	}
	if len(d.TargetGroups) == 0 {
		return errors.New("at least one target_groups entry is required")
	}
	names := make(map[string]struct{}, len(d.TargetGroups))
	for i := range d.TargetGroups {
		group := &d.TargetGroups[i]
		if strings.TrimSpace(group.Name) == "" {
			return fmt.Errorf("target_groups[%d].name is required", i)
		}
		if len(group.Name) > 128 {
			return fmt.Errorf("target_groups[%d].name exceeds 128 characters", i)
		}
		if _, ok := names[group.Name]; ok {
			return fmt.Errorf("target_groups contains duplicate name %q", group.Name)
		}
		names[group.Name] = struct{}{}
		if len(group.TargetUUIDs) == 0 && len(group.CMDBGroups) == 0 {
			return fmt.Errorf("target group %q must set target_uuids or cmdb_groups", group.Name)
		}
		for _, uuid := range group.TargetUUIDs {
			if !validUUID(uuid) {
				return fmt.Errorf("target group %q contains invalid UUID %q", group.Name, uuid)
			}
		}
		for _, attrGroup := range group.CMDBGroups {
			if strings.TrimSpace(attrGroup) == "" || len(attrGroup) > 128 {
				return fmt.Errorf("target group %q contains an invalid cmdb group", group.Name)
			}
		}
		for _, idpGroup := range group.IDPGroups {
			if strings.TrimSpace(idpGroup) == "" || len(idpGroup) > 128 {
				return fmt.Errorf("target group %q contains an invalid idp group", group.Name)
			}
		}
		for _, pattern := range group.Principals {
			if !validPrincipalPattern(pattern) {
				return fmt.Errorf("target group %q contains invalid principal pattern %q", group.Name, pattern)
			}
		}
		if group.TTLCapSeconds != nil {
			if err := validateCap("target group "+group.Name+" ttl_cap_seconds", *group.TTLCapSeconds, minimumStandardTTL, standardHardMaxTTL); err != nil {
				return err
			}
		}
		if group.BreakGlassTTLCapSeconds != nil {
			if err := validateCap("target group "+group.Name+" break_glass_ttl_cap_seconds", *group.BreakGlassTTLCapSeconds, minimumBreakGlassTTL, breakGlassHardMaxTTL); err != nil {
				return err
			}
		}
		if group.RequiredApprovals != nil {
			if err := validateApprovals("target group "+group.Name+" required_approvals", *group.RequiredApprovals); err != nil {
				return err
			}
			if d.SingleDeviceMode && *group.RequiredApprovals != 1 {
				return fmt.Errorf("target group %q required_approvals must be 1 in single_device_mode", group.Name)
			}
			if *group.RequiredApprovals == 0 {
				groupAutoSign := *d.AutoSignAllowed
				if group.AutoSignAllowed != nil {
					groupAutoSign = *group.AutoSignAllowed
				}
				if !groupAutoSign {
					return fmt.Errorf("target group %q required_approvals=0 requires auto_sign_allowed=true", group.Name)
				}
			}
		}
	}
	for _, pattern := range d.Principals.Allow {
		if !validPrincipalPattern(pattern) {
			return fmt.Errorf("principals.allow contains invalid pattern %q", pattern)
		}
	}
	for i, rule := range d.ApproverRouting.Rules {
		if !validUUID(rule.DeviceUUID) {
			return fmt.Errorf("approver.rules[%d].device_uuid must be a canonical UUID", i)
		}
		for _, targetGroup := range rule.Match.TargetGroups {
			if _, ok := names[targetGroup]; !ok {
				return fmt.Errorf("approver.rules[%d].match.target_groups references unknown group %q", i, targetGroup)
			}
		}
		if err := validateMatch(rule.Match); err != nil {
			return fmt.Errorf("approver.rules[%d]: %w", i, err)
		}
	}
	return nil
}

func validateMatch(m ApproverMatch) error {
	if m.SubjectType != "" && m.SubjectType != string(domain.SubjectTypeHuman) && m.SubjectType != string(domain.SubjectTypeService) {
		return errors.New("match.subject_type must be HUMAN or SERVICE")
	}
	if m.ConnectionMode != "" && m.ConnectionMode != string(domain.ConnectionModeDirect) && m.ConnectionMode != string(domain.ConnectionModeViaTransportHop) {
		return errors.New("match.connection_mode must be DIRECT or VIA_TRANSPORT_HOP")
	}
	if m.AppContext != "" && !appCtxRE.MatchString(m.AppContext) {
		return errors.New("match.app_context is invalid")
	}
	if m.InitiatorClientType != "" && !domain.ClientType(m.InitiatorClientType).Valid() {
		return errors.New("match.initiator_client_type is invalid")
	}
	if m.InitiatorPlatform != "" {
		switch m.InitiatorPlatform {
		case "LINUX", "WINDOWS", "MACOS", "OTHER":
		default:
			return errors.New("match.initiator_platform is invalid")
		}
	}
	for _, pattern := range m.Principals {
		if !validPrincipalPattern(pattern) {
			return fmt.Errorf("match.principals contains invalid pattern %q", pattern)
		}
	}
	for _, group := range append(append([]string(nil), m.CMDBGroups...), m.IDPGroups...) {
		if strings.TrimSpace(group) == "" || len(group) > 128 {
			return fmt.Errorf("match contains invalid group %q", group)
		}
	}
	return nil
}

func validateCap(field string, seconds, minimum, maximum int) error {
	if seconds < minimum || seconds > maximum {
		return fmt.Errorf("%s must be between %d and %d seconds", field, minimum, maximum)
	}
	return nil
}

func validateApprovals(field string, value int) error {
	if value < 0 || value > 2 {
		return fmt.Errorf("%s must be 0, 1 or 2", field)
	}
	return nil
}

func validPrincipalPattern(pattern string) bool {
	if pattern == "*" {
		return true
	}
	base := strings.TrimSuffix(pattern, "*")
	return base != "" && principalPattern.MatchString(base)
}
