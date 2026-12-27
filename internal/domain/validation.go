package domain

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxDecisionReasonRunes is the Decision_Reason/ApprovalDecisionRequest.reason
// maxLength from the frozen contract. The limit counts Unicode code points.
const MaxDecisionReasonRunes = 1024

// MaxSubjectAccountRunes is the contract Subject_Account maxLength. The limit
// counts Unicode code points.
const MaxSubjectAccountRunes = 256

// MaxEnrollmentActorRunes bounds the operator/automation identifier recorded
// with an issued enrollment token.
const MaxEnrollmentActorRunes = 256

var (
	principalPattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
	appContextPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	sessionIDPattern   = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)
	entitlementPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	// machineCodePattern is the contract pattern for stable audit reason codes
	// such as Routing_Denial_Reason. Prose belongs in the service log.
	machineCodePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
)

// ValidMachineCode reports whether value is a stable upper-snake machine code
// accepted by the contract's Routing_Denial_Reason field.
func ValidMachineCode(value string) bool {
	return machineCodePattern.MatchString(value)
}

// ValidDecisionReason reports whether an approval decision reason fits the
// contract's maxLength. An absent reason is valid for approvals; denial
// non-emptiness remains a state-machine rule.
func ValidDecisionReason(reason string) bool {
	return utf8.RuneCountInString(reason) <= MaxDecisionReasonRunes
}

// validSingleLineText reports whether value is valid UTF-8, contains no
// control characters (including NUL, CR, LF, TAB, DEL and C1 controls), and
// fits within maxRunes code points. Token metadata and operator identifiers
// are persisted and printed, so they must never carry terminal/record control
// characters.
func validSingleLineText(value string, maxRunes int) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ValidSubjectAccount reports whether account fits the contract Subject_Account
// bounds: non-blank, at most 256 code points and free of control characters.
func ValidSubjectAccount(account string) bool {
	return strings.TrimSpace(account) != "" && validSingleLineText(account, MaxSubjectAccountRunes)
}

// ValidateSubjectAccount validates a Subject account name and returns a stable
// ErrSubjectInvalid-wrapped error. Enrollment token issuance and enrollment
// binding share this single validation path.
func ValidateSubjectAccount(account string) error {
	if !ValidSubjectAccount(account) {
		return fmt.Errorf("%w: subject_account must be 1-%d characters without control characters", ErrSubjectInvalid, MaxSubjectAccountRunes)
	}
	return nil
}

// ValidPrincipalAccount reports whether name is a syntactically valid SSH
// account principal. It checks the field regex only; list-level rules such as
// count and uniqueness live in ValidatePrincipals. Policy pattern matching
// (for example a trailing '*') trims its wildcard and reuses this function so
// there is one principal regex in the codebase.
func ValidPrincipalAccount(name string) bool {
	return principalPattern.MatchString(name) && !IsUUID(name)
}

// ValidAppContext reports whether value matches the contract app_context
// field pattern used by request validation and policy match rules.
func ValidAppContext(value string) bool {
	return appContextPattern.MatchString(value)
}

// ValidatePrincipals enforces the hard contract rule that principals are SSH
// account names only. Device UUIDs, commas, whitespace and newlines are
// rejected because OpenSSH joins principals with commas.
func ValidatePrincipals(principals []string) error {
	if len(principals) == 0 || len(principals) > 16 {
		return ErrInvalidPrincipal
	}
	seen := make(map[string]struct{}, len(principals))
	for _, p := range principals {
		if !ValidPrincipalAccount(p) {
			return ErrInvalidPrincipal
		}
		if _, ok := seen[p]; ok {
			return ErrInvalidPrincipal
		}
		seen[p] = struct{}{}
	}
	return nil
}

// ValidateAudit checks the cross-field invariants that belong to the domain
// rather than to transport decoding (data-dictionary §10 rules 1-4, 17).
func ValidateAudit(a AuditContext) error {
	if a.ConnectionMode != ConnectionModeDirect && a.ConnectionMode != ConnectionModeViaTransportHop {
		return ErrInvalidRequest
	}
	if a.SubjectUUID == "" || !IsUUID(a.SubjectUUID) ||
		a.InitiatorUUID == "" || !IsUUID(a.InitiatorUUID) ||
		a.TargetUUID == "" || !IsUUID(a.TargetUUID) {
		return ErrInvalidRequest
	}
	if a.InitiatorUUID == a.TargetUUID {
		return ErrInvalidRequest
	}

	if a.SubjectType == SubjectTypeService {
		if a.SubjectOwnerUUID == "" || !IsUUID(a.SubjectOwnerUUID) {
			return ErrInvalidRequest
		}
	} else if a.SubjectType == SubjectTypeHuman {
		if a.SubjectOwnerUUID != "" {
			return ErrInvalidRequest
		}
	} else {
		return ErrInvalidRequest
	}

	switch a.ConnectionMode {
	case ConnectionModeDirect:
		if a.TransportHopUUID != "" || a.TransportHopHostname != "" ||
			a.TransportHopIP != "" || a.TransportHopSessionID != "" {
			return ErrInvalidRequest
		}
	case ConnectionModeViaTransportHop:
		if a.TransportHopUUID == "" || !IsUUID(a.TransportHopUUID) ||
			a.TransportHopHostname == "" || a.TransportHopIP == "" {
			return ErrInvalidRequest
		}
		if a.TransportHopUUID == a.InitiatorUUID || a.TransportHopUUID == a.TargetUUID {
			return ErrInvalidRequest
		}
		if a.AppContextSource == AppContextSourceUnavailable && a.AppContext != "unknown" {
			return ErrInvalidRequest
		}
	}

	if !appContextPattern.MatchString(a.AppContext) {
		return ErrInvalidRequest
	}
	if a.AppContextSource != AppContextSourceDeclared &&
		a.AppContextSource != AppContextSourceProcessTree &&
		a.AppContextSource != AppContextSourceUnavailable {
		return ErrInvalidRequest
	}
	if a.TransportHopSessionID != "" && !sessionIDPattern.MatchString(a.TransportHopSessionID) {
		return ErrInvalidRequest
	}
	return nil
}

func validBreakGlassEntitlement(id string) bool {
	return id != "" && entitlementPattern.MatchString(id) && len(id) <= 128
}

// NormalizePurpose resolves the contract default. It is exported so certificate
// issuance and policy evaluation share one default instead of re-declaring it.
func NormalizePurpose(p CertificatePurpose) CertificatePurpose {
	if p == "" {
		return PurposeStandard
	}
	return p
}
