package audit

import (
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// The CA validates every uploaded AuditEvent against the frozen
// schemas/audit-event.schema.json at runtime, where the contract checkout is not
// available. eventSchema mirrors that schema's property rules one-for-one and
// auditEventRequired mirrors its required list; the contract tests in
// internal/api fail when this mirror drifts from the frozen schema.
//
// Keep this file declarative: one rule per property, then one generic validator
// per keyword. Adding validation logic by hand into parseEvent made earlier
// revisions silently accept schema-invalid events.
type eventFieldKind int

const (
	fieldConst eventFieldKind = iota
	fieldString
	fieldUUID
	fieldTimestamp
	fieldIP
	fieldHostname
	fieldEnum
	fieldTTL
	fieldBoolean
	fieldHex64
	fieldBase64
	fieldPrincipals
	fieldStringArray
	fieldAttestation
)

type eventField struct {
	kind      eventFieldKind
	constV    string
	notConstV string
	enum      map[string]struct{}
	pattern   *regexp.Regexp
	minLen    int
	maxLen    int

	minItems   int
	maxItems   int
	unique     bool
	itemMaxLen int

	minValue int64
	maxValue int64
}

var (
	// uuidPattern is common.schema.json#/$defs/Uuid: canonical RFC 4122 form
	// with version 1-8 and variant 8/9/a/b.
	uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
	// hex64Pattern is the canonical lowercase hex SHA-256 used by batch_hash,
	// Prev_Record_Hash, Record_Hash and Attestation.payload_sha256.
	hex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

	hostnamePattern         = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	appContextPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	principalPattern        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
	serialPattern           = regexp.MustCompile(`^[0-9]{1,40}$`)
	fingerprintPattern      = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=?$`)
	routingDenialPattern    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	localGrantStatusPattern = regexp.MustCompile(`^(VERIFIED|REJECTED:[A-Z0-9_]+)$`)
	transportSessionPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)
	entitlementPattern      = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	breakGlassTextPattern   = regexp.MustCompile(`^[^\x00\r\n]+$`)
)

// validCanonicalUUID implements the contract UUID pattern without regexp cost:
// canonical 8-4-4-4-12 hex with version 1-8 and variant 8/9/a/b.
func validCanonicalUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	version := s[14]
	if version < '1' || version > '8' {
		return false
	}
	variant := s[19]
	switch variant {
	case '8', '9', 'a', 'b', 'A', 'B':
		return true
	default:
		return false
	}
}

// eventSchema mirrors schemas/audit-event.schema.json#properties.
var eventSchema = map[string]eventField{
	"Activation_Mode":              {kind: fieldEnum, enum: enumSet("OFFLINE")},
	"Activation_Reason":            {kind: fieldString, pattern: breakGlassTextPattern, minLen: 1, maxLen: 1024},
	"Activation_Result":            {kind: fieldEnum, enum: enumSet("SUCCEEDED", "FAILED")},
	"App_Context":                  {kind: fieldString, pattern: appContextPattern, minLen: 1, maxLen: 64},
	"App_Context_Source":           {kind: fieldEnum, enum: enumSet("DECLARED", "PROCESS_TREE", "UNAVAILABLE")},
	"Approval_Assertion_Verified":  {kind: fieldBoolean},
	"Approval_Authenticated_At":    {kind: fieldTimestamp},
	"Approval_Method":              {kind: fieldEnum, enum: enumSet("WINDOWS_HELLO", "FIDO2", "TPM", "PASSWORD", "SSO", "LOCAL_GRANT")},
	"ApprovedAt":                   {kind: fieldTimestamp},
	"Approver_Account":             {kind: fieldString, maxLen: 256},
	"Approver_Device_UUID":         {kind: fieldUUID},
	"Approver_UUID":                {kind: fieldUUID},
	"AttemptedAt":                  {kind: fieldTimestamp},
	"Attestation":                  {kind: fieldAttestation},
	"Attestation_Verified":         {kind: fieldBoolean},
	"Auto_Sign":                    {kind: fieldBoolean},
	"Break_Glass_Entitlement_ID":   {kind: fieldString, pattern: entitlementPattern, minLen: 1, maxLen: 128},
	"CA_Key_ID":                    {kind: fieldString, maxLen: 128},
	"Cached_Certificate_Serial":    {kind: fieldString, pattern: serialPattern},
	"Certificate_Key_ID":           {kind: fieldString, maxLen: 128},
	"Certificate_Purpose":          {kind: fieldEnum, enum: enumSet("STANDARD", "BREAK_GLASS_CACHE")},
	"Certificate_Serial":           {kind: fieldString, pattern: serialPattern},
	"Certificate_Valid_After":      {kind: fieldTimestamp},
	"Certificate_Valid_Before":     {kind: fieldTimestamp},
	"ConnectionMode":               {kind: fieldEnum, enum: enumSet("DIRECT", "VIA_TRANSPORT_HOP")},
	"Decision_Reason":              {kind: fieldString, maxLen: 1024},
	"Declared_IP_Class":            {kind: fieldEnum, enum: enumSet("PRIVATE", "PUBLIC", "VPN", "UNKNOWN")},
	"Declared_Initiator_IP":        {kind: fieldIP},
	"Declared_TransportHop_IP":     {kind: fieldIP},
	"Effective_Public_IP":          {kind: fieldIP},
	"EventID":                      {kind: fieldUUID},
	"EventTime":                    {kind: fieldTimestamp},
	"EventType":                    {kind: fieldEnum, enum: enumSet("REQUEST_RECEIVED", "APPROVAL_GRANTED", "APPROVAL_DENIED", "APPROVAL_ROUTING_DENIED", "CERTIFICATE_ISSUED", "ISSUANCE_FAILED", "REQUEST_EXPIRED", "REQUEST_CANCELLED", "CERTIFICATE_REVOKED", "BREAK_GLASS_ACTIVATION")},
	"Explicit_Confirmed":           {kind: fieldBoolean},
	"Failure_Reason":               {kind: fieldString, pattern: breakGlassTextPattern, minLen: 1, maxLen: 1024},
	"Grant_ID":                     {kind: fieldUUID},
	"Grant_Type":                   {kind: fieldEnum, enum: enumSet("LOCAL_GRANT")},
	"IP_Resolution":                {kind: fieldEnum, enum: enumSet("MATCH", "OBSERVED_PUBLIC_OVER_PRIVATE", "DECLARED_PUBLIC_OVER_OBSERVED_PRIVATE", "VPN_EGRESS_RESOLVED", "AMBIGUOUS", "DECLARED_ONLY")},
	"Initiator_Account":            {kind: fieldString, maxLen: 256},
	"Initiator_Hostname":           {kind: fieldHostname, pattern: hostnamePattern, minLen: 1, maxLen: 253},
	"Initiator_IP":                 {kind: fieldIP},
	"Initiator_Platform":           {kind: fieldEnum, enum: enumSet("LINUX", "WINDOWS", "MACOS", "OTHER")},
	"Initiator_UUID":               {kind: fieldUUID},
	"Local_Grant_Status":           {kind: fieldString, pattern: localGrantStatusPattern},
	"Observed_IP_Class":            {kind: fieldEnum, enum: enumSet("PRIVATE", "PUBLIC", "VPN", "UNKNOWN")},
	"Observed_Source_IP":           {kind: fieldIP},
	"Policy_Decision":              {kind: fieldEnum, enum: enumSet("ALLOW", "DENY")},
	"Policy_ID":                    {kind: fieldString, maxLen: 128},
	"Policy_Reasons":               {kind: fieldStringArray, maxItems: 32, itemMaxLen: 256},
	"Prev_Record_Hash":             {kind: fieldHex64},
	"Principals":                   {kind: fieldPrincipals, minItems: 1, maxItems: 16, unique: true},
	"PublicKey_Algorithm":          {kind: fieldEnum, enum: enumSet("ssh-ed25519", "ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")},
	"PublicKey_Fingerprint_SHA256": {kind: fieldString, pattern: fingerprintPattern},
	"Reauth_Method":                {kind: fieldEnum, enum: enumSet("WINDOWS_HELLO", "FIDO2", "TPM", "PASSWORD", "SSO", "LOCAL_GRANT"), notConstV: "LOCAL_GRANT"},
	"Reauthenticated":              {kind: fieldBoolean},
	"Record_Hash":                  {kind: fieldHex64},
	"RecordedAt":                   {kind: fieldTimestamp},
	"Remembered_Authorization":     {kind: fieldBoolean},
	"RequestID":                    {kind: fieldUUID},
	"Request_Origin":               {kind: fieldEnum, enum: enumSet("CLI", "WINDOWS_APPROVAL", "SYSTEM", "BREAK_GLASS")},
	"Routing_Denial_Reason":        {kind: fieldString, pattern: routingDenialPattern, minLen: 1, maxLen: 64},
	"SchemaVersion":                {kind: fieldConst, constV: SchemaVersion},
	"Subject_Account":              {kind: fieldString, maxLen: 256},
	"Subject_Owner_UUID":           {kind: fieldUUID},
	"Subject_Type":                 {kind: fieldEnum, enum: enumSet("HUMAN", "SERVICE")},
	"Subject_UUID":                 {kind: fieldUUID},
	"TTL_Seconds":                  {kind: fieldTTL, minValue: 60, maxValue: 604800},
	"Target_Hostname":              {kind: fieldHostname, pattern: hostnamePattern, minLen: 1, maxLen: 253},
	"Target_IP":                    {kind: fieldIP},
	"Target_UUID":                  {kind: fieldUUID},
	"TransportHop_Hostname":        {kind: fieldHostname, pattern: hostnamePattern, minLen: 1, maxLen: 253},
	"TransportHop_IP":              {kind: fieldIP},
	"TransportHop_Session_ID":      {kind: fieldString, pattern: transportSessionPattern, maxLen: 128},
	"TransportHop_UUID":            {kind: fieldUUID},
}

// String names the constraint kind for contract drift tests.
func (kind eventFieldKind) String() string {
	switch kind {
	case fieldConst:
		return "const"
	case fieldString:
		return "string"
	case fieldUUID:
		return "uuid"
	case fieldTimestamp:
		return "timestamp"
	case fieldIP:
		return "ip"
	case fieldHostname:
		return "hostname"
	case fieldEnum:
		return "enum"
	case fieldTTL:
		return "integer"
	case fieldBoolean:
		return "boolean"
	case fieldHex64:
		return "hex64"
	case fieldBase64:
		return "base64"
	case fieldPrincipals:
		return "principals"
	case fieldStringArray:
		return "string_array"
	case fieldAttestation:
		return "attestation"
	default:
		return "unknown"
	}
}

// EventSchemaRule is the read-only view of one mirrored AuditEvent property
// rule. Production validation uses eventField; the contract drift test in
// internal/api compares this view with the frozen schema so the mirror cannot
// silently fall behind the contract.
type EventSchemaRule struct {
	Kind       string
	ConstValue string
	NotConst   string
	Enum       []string
	Pattern    string
	MinLen     int
	MaxLen     int
	MinItems   int
	MaxItems   int
	Unique     bool
	ItemMaxLen int
	MinValue   int64
	MaxValue   int64
}

// AuditEventSchemaRules returns the mirrored property rules keyed by contract
// property name.
func AuditEventSchemaRules() map[string]EventSchemaRule {
	return exportEventRules(eventSchema)
}

// AttestationSchemaRules returns the mirrored Attestation object rules.
func AttestationSchemaRules() map[string]EventSchemaRule {
	return exportEventRules(attestationSchema)
}

// AuditEventRequiredKeys returns the mirrored required property list.
func AuditEventRequiredKeys() []string {
	return append([]string(nil), auditEventRequired...)
}

// AttestationRequiredKeys returns the mirrored Attestation required list.
func AttestationRequiredKeys() []string {
	return append([]string(nil), attestationRequired...)
}

func exportEventRules(rules map[string]eventField) map[string]EventSchemaRule {
	out := make(map[string]EventSchemaRule, len(rules))
	for key, rule := range rules {
		exported := EventSchemaRule{
			Kind:       rule.kind.String(),
			ConstValue: rule.constV,
			NotConst:   rule.notConstV,
			MinLen:     rule.minLen,
			MaxLen:     rule.maxLen,
			MinItems:   rule.minItems,
			MaxItems:   rule.maxItems,
			Unique:     rule.unique,
			ItemMaxLen: rule.itemMaxLen,
			MinValue:   rule.minValue,
			MaxValue:   rule.maxValue,
		}
		if rule.pattern != nil {
			exported.Pattern = rule.pattern.String()
		}
		if len(rule.enum) > 0 {
			exported.Enum = make([]string, 0, len(rule.enum))
			for value := range rule.enum {
				exported.Enum = append(exported.Enum, value)
			}
			sort.Strings(exported.Enum)
		}
		out[key] = exported
	}
	return out
}

func enumSet(values ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}

// attestationSchema mirrors common.schema.json#/$defs/Attestation.
var attestationSchema = map[string]eventField{
	"signer":         {kind: fieldEnum, enum: enumSet("WINDOWS_AGENT", "TRANSPORT_HOP_AGENT", "CLI")},
	"key_id":         {kind: fieldString, maxLen: 128},
	"signature":      {kind: fieldBase64, minLen: 16, maxLen: 16384},
	"signed_at":      {kind: fieldTimestamp},
	"nonce":          {kind: fieldBase64, minLen: 8, maxLen: 256},
	"payload_sha256": {kind: fieldHex64},
}

var attestationRequired = []string{"signer", "signature", "signed_at", "nonce", "payload_sha256"}

// attestationKeys keeps validation order deterministic; the order matches the
// schema's property order.
var attestationKeys = []string{
	"signer", "key_id", "signature", "signed_at", "nonce", "payload_sha256",
}

// eventTimestampKeys lists the properties normalized to UTC RFC3339Nano before
// hashing. It is derived from eventSchema so a timestamp rule cannot be added
// without also being canonicalized.
var eventTimestampKeys = func() []string {
	keys := make([]string, 0, 6)
	for key, rule := range eventSchema {
		if rule.kind == fieldTimestamp {
			keys = append(keys, key)
		}
	}
	return keys
}()

// attestationTimestampKeys is the nested counterpart of eventTimestampKeys.
// Attestation.signed_at is part of the event and therefore part of the batch
// canonical payload (unlike signature.signed_at, which is outside it).
var attestationTimestampKeys = func() []string {
	keys := make([]string, 0, 1)
	for key, rule := range attestationSchema {
		if rule.kind == fieldTimestamp {
			keys = append(keys, key)
		}
	}
	return keys
}()

// validateEventSchema checks one event object against every property rule and
// the conditional allOf/not clauses. It returns the first failure with the
// offending field path (for example events[3].Target_IP).
func validateEventSchema(prefix string, raw map[string]any) error {
	return validateEventSchemaCached(prefix, raw, nil)
}

func validateEventSchemaCached(prefix string, raw map[string]any, cache timestampParseCache) error {
	// Fast success path: validate only the ~20 keys present instead of probing
	// every contract property. Any failure (or unknown key) falls back to the
	// ordered validator so error ordering stays deterministic.
	for key, value := range raw {
		rule, ok := eventSchema[key]
		if !ok {
			if _, allowed := contractPayloadKeySet[key]; !allowed {
				return validateEventSchemaOrdered(prefix, raw, cache)
			}
			continue
		}
		if err := validateEventFieldCached(prefix, key, rule, value, cache); err != nil {
			return validateEventSchemaOrdered(prefix, raw, cache)
		}
	}
	for _, key := range auditEventRequired {
		if _, ok := raw[key]; !ok {
			return validateEventSchemaOrdered(prefix, raw, cache)
		}
	}
	return validateEventConditionals(prefix, raw)
}

func validateEventSchemaOrdered(prefix string, raw map[string]any, cache timestampParseCache) error {
	for key := range raw {
		if _, ok := contractPayloadKeySet[key]; !ok {
			return invalid(prefix+"."+key, "additional property is not allowed")
		}
	}
	for _, key := range auditEventRequired {
		if _, ok := raw[key]; !ok {
			return invalid(prefix+"."+key, "is required")
		}
	}
	for _, key := range contractPayloadKeys {
		value, ok := raw[key]
		if !ok {
			continue
		}
		rule, ok := eventSchema[key]
		if !ok {
			continue
		}
		if err := validateEventFieldCached(prefix, key, rule, value, cache); err != nil {
			return err
		}
	}
	return validateEventConditionals(prefix, raw)
}

func validateEventFieldCached(prefix, key string, rule eventField, value any, cache timestampParseCache) error {
	path := func() string { return prefix + "." + key }
	switch rule.kind {
	case fieldConst:
		text, ok := value.(string)
		if !ok || text != rule.constV {
			return invalid(path(), "must be %q", rule.constV)
		}
	case fieldString, fieldHostname:
		text, ok := value.(string)
		if !ok {
			return invalid(path(), "must be a string")
		}
		return validateEventString(prefix, key, text, rule)
	case fieldUUID:
		text, ok := value.(string)
		if !ok || !validCanonicalUUID(text) {
			return invalid(path(), "must be a canonical RFC 4122 UUID")
		}
	case fieldTimestamp:
		_, _, err := timestampValueCached(path(), value, cache)
		return err
	case fieldIP:
		text, ok := value.(string)
		if !ok || net.ParseIP(text) == nil {
			return invalid(path(), "must be an IPv4 or IPv6 address")
		}
	case fieldEnum:
		text, ok := value.(string)
		if !ok {
			return invalid(path(), "must be a string")
		}
		if _, ok := rule.enum[text]; !ok {
			return invalid(path(), "is not an allowed value")
		}
		if rule.notConstV != "" && text == rule.notConstV {
			return invalid(path(), "must not be %s", rule.notConstV)
		}
	case fieldTTL:
		number, ok := value.(jsonNumber)
		if !ok {
			return invalid(path(), "must be an integer")
		}
		ttl, err := number.Int64()
		if err != nil || ttl < rule.minValue || ttl > rule.maxValue {
			return invalid(path(), "must be an integer between %d and %d", rule.minValue, rule.maxValue)
		}
	case fieldBoolean:
		if _, ok := value.(bool); !ok {
			return invalid(path(), "must be a boolean")
		}
	case fieldHex64:
		text, ok := value.(string)
		if !ok || !hex64Pattern.MatchString(text) {
			return invalid(path(), "must be 64 lowercase hex characters")
		}
	case fieldBase64:
		text, ok := value.(string)
		if !ok {
			return invalid(path(), "must be a base64 string")
		}
		if err := validateEventString(prefix, key, text, rule); err != nil {
			return err
		}
		if !isBase64(text) {
			return invalid(path(), "must be base64 encoded")
		}
	case fieldPrincipals:
		return validatePrincipals(prefix, key, rule, value)
	case fieldStringArray:
		return validateStringArray(prefix, key, rule, value)
	case fieldAttestation:
		return validateAttestationCached(prefix, key, value, cache)
	}
	return nil
}

func validateEventField(path string, rule eventField, value any) error {
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 {
		return validateEventFieldCached("", path, rule, value, nil)
	}
	return validateEventFieldCached(path[:dot], path[dot+1:], rule, value, nil)
}

func validateEventString(prefix, key, text string, rule eventField) error {
	length := utf8.RuneCountInString(text)
	if rule.minLen > 0 && length < rule.minLen {
		return invalid(prefix+"."+key, "must be at least %d characters", rule.minLen)
	}
	if rule.maxLen > 0 && length > rule.maxLen {
		return invalid(prefix+"."+key, "must be at most %d characters", rule.maxLen)
	}
	if rule.pattern != nil && !rule.pattern.MatchString(text) {
		return invalid(prefix+"."+key, "does not match the contract pattern")
	}
	return nil
}

// validatePrincipals enforces the contract Principal rules: 1-16 unique SSH
// account names, never a UUID, because OpenSSH joins principals with commas.
func validatePrincipals(prefix, key string, rule eventField, value any) error {
	items, ok := value.([]any)
	if !ok {
		return invalid(prefix+"."+key, "must be an array")
	}
	if len(items) < rule.minItems || len(items) > rule.maxItems {
		return invalid(prefix+"."+key, "must contain between %d and %d principals", rule.minItems, rule.maxItems)
	}
	var seen map[string]struct{}
	if len(items) > 8 {
		seen = make(map[string]struct{}, len(items))
	}
	for index, item := range items {
		text, ok := item.(string)
		if !ok || text == "" || !principalPattern.MatchString(text) || validCanonicalUUID(text) {
			return invalid(fmt.Sprintf("%s.%s[%d]", prefix, key, index), "must be a valid SSH principal, not a UUID")
		}
		if rule.unique {
			duplicate := false
			if seen != nil {
				_, duplicate = seen[text]
				seen[text] = struct{}{}
			} else {
				for prior := 0; prior < index; prior++ {
					if items[prior] == text {
						duplicate = true
						break
					}
				}
			}
			if duplicate {
				return invalid(fmt.Sprintf("%s.%s[%d]", prefix, key, index), "must be unique")
			}
		}
	}
	return nil
}

func validateStringArray(prefix, key string, rule eventField, value any) error {
	items, ok := value.([]any)
	if !ok {
		return invalid(prefix+"."+key, "must be an array")
	}
	if rule.maxItems > 0 && len(items) > rule.maxItems {
		return invalid(prefix+"."+key, "must contain at most %d items", rule.maxItems)
	}
	for index, item := range items {
		text, ok := item.(string)
		if !ok {
			return invalid(fmt.Sprintf("%s.%s[%d]", prefix, key, index), "must be a string")
		}
		if rule.itemMaxLen > 0 && utf8.RuneCountInString(text) > rule.itemMaxLen {
			return invalid(fmt.Sprintf("%s.%s[%d]", prefix, key, index), "must be at most %d characters", rule.itemMaxLen)
		}
	}
	return nil
}

func validateAttestationCached(prefix, key string, value any, cache timestampParseCache) error {
	object, ok := value.(map[string]any)
	if !ok {
		return invalid(prefix+"."+key, "must be an object")
	}
	base := prefix + "." + key
	for field := range object {
		if _, ok := attestationSchema[field]; !ok {
			return invalid(base+"."+field, "additional property is not allowed")
		}
	}
	for _, field := range attestationRequired {
		if _, ok := object[field]; !ok {
			return invalid(base+"."+field, "is required")
		}
	}
	for _, field := range attestationKeys {
		fieldValue, ok := object[field]
		if !ok {
			continue
		}
		if err := validateEventFieldCached(base, field, attestationSchema[field], fieldValue, cache); err != nil {
			return err
		}
	}
	return nil
}

func isBase64(text string) bool {
	if _, err := base64.StdEncoding.DecodeString(text); err == nil {
		return true
	}
	_, err := base64.RawStdEncoding.DecodeString(text)
	return err == nil
}

// normalizeEventTimestamps rewrites every timestamp property to UTC
// RFC3339Nano in place, including the nested Attestation.signed_at. Wire offsets
// and precision variants become the same canonical bytes, which is the T59/T64
// rule the batch signature covers.
func normalizeEventTimestampsInPlace(prefix string, raw map[string]any, cache timestampParseCache) (time.Time, time.Time, error) {
	var (
		eventTime  time.Time
		recordedAt time.Time
	)
	for _, key := range eventTimestampKeys {
		value, ok := raw[key]
		if !ok {
			continue
		}
		parsed, text, err := timestampValueCached(prefix+"."+key, value, cache)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		raw[key] = text
		switch key {
		case "EventTime":
			eventTime = parsed
		case "RecordedAt":
			recordedAt = parsed
		}
	}
	if attestation, ok := raw["Attestation"].(map[string]any); ok {
		for _, key := range attestationTimestampKeys {
			value, ok := attestation[key]
			if !ok {
				continue
			}
			_, text, err := timestampValueCached(prefix+".Attestation."+key, value, cache)
			if err != nil {
				return time.Time{}, time.Time{}, err
			}
			attestation[key] = text
		}
	}
	return eventTime, recordedAt, nil
}

func normalizeEventTimestamps(prefix string, raw map[string]any) (map[string]any, error) {
	normalized := make(map[string]any, len(raw))
	for key, value := range raw {
		normalized[key] = value
	}
	if _, _, err := normalizeEventTimestampsInPlace(prefix, normalized, nil); err != nil {
		return nil, err
	}
	return normalized, nil
}
