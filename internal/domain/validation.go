package domain

import (
	"regexp"
)

var (
	principalPattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
	appContextPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	sessionIDPattern   = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)
	entitlementPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
)

// ValidatePrincipals enforces the hard contract rule that principals are SSH
// account names only. Device UUIDs, commas, whitespace and newlines are
// rejected because OpenSSH joins principals with commas.
func ValidatePrincipals(principals []string) error {
	if len(principals) == 0 || len(principals) > 16 {
		return ErrInvalidPrincipal
	}
	seen := make(map[string]struct{}, len(principals))
	for _, p := range principals {
		if !principalPattern.MatchString(p) || IsUUID(p) {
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
