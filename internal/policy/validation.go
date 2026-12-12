package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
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
	if d.RequireApprovalAssertion == nil {
		trueValue := true
		d.RequireApprovalAssertion = &trueValue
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
	if d.ApproverRouting.FallbackEnabled == nil {
		enabled := true
		d.ApproverRouting.FallbackEnabled = &enabled
	}
	if d.ApproverRouting.AllowCrossSubject == nil {
		// Monotonic default: a policy that predates the key never widens the
		// primary route beyond the request Subject or its SERVICE owner.
		enabled := false
		d.ApproverRouting.AllowCrossSubject = &enabled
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
	if d.ApproverRouting.DesignatedDeviceUUID != "" && !domain.IsUUID(d.ApproverRouting.DesignatedDeviceUUID) {
		return errors.New("approver_routing.designated must be a canonical UUID")
	}
	secondarySeen := make(map[string]struct{}, len(d.ApproverRouting.SecondaryDeviceUUIDs))
	for _, uuid := range d.ApproverRouting.SecondaryDeviceUUIDs {
		if !domain.IsUUID(uuid) {
			return errors.New("approver_routing.secondary_device_uuids must contain canonical UUIDs")
		}
		if _, ok := secondarySeen[uuid]; ok {
			return errors.New("approver_routing.secondary_device_uuids contains a duplicate UUID")
		}
		secondarySeen[uuid] = struct{}{}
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
			if !domain.IsUUID(uuid) {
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
		if !domain.IsUUID(rule.DeviceUUID) {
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
	if m.AppContext != "" && !domain.ValidAppContext(m.AppContext) {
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
	return base != "" && domain.ValidPrincipalAccount(base)
}
