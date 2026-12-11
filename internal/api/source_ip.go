package api

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// SourceIPResolver extracts the transport source address and reconciles it with
// the caller-declared IP per data dictionary §3.5. Forwarding headers are only
// read when the direct peer is inside a configured trusted-proxy network; the
// caller-declared IP never overwrites the observed value.
type SourceIPResolver struct {
	trustedProxies []*net.IPNet
	vpnNetworks    []*net.IPNet
}

// IPReconciliation is the §3.5 result for one endpoint. The declared and
// observed raw values stay on AuditContext; this struct only carries the
// effective public value, classification and resolution reason.
type IPReconciliation struct {
	EffectivePublicIP string
	Resolution        domain.IPResolution
	DeclaredClass     domain.IPClass
	ObservedClass     domain.IPClass
}

// NewSourceIPResolver parses CIDR lists. Invalid CIDRs are rejected at startup
// so a typo cannot silently disable proxy trust or VPN classification.
func NewSourceIPResolver(trustedProxyCIDRs, vpnCIDRs []string) (*SourceIPResolver, error) {
	proxies, err := parseCIDRs("trusted proxy", trustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	vpns, err := parseCIDRs("VPN egress", vpnCIDRs)
	if err != nil {
		return nil, err
	}
	return &SourceIPResolver{trustedProxies: proxies, vpnNetworks: vpns}, nil
}

func parseCIDRs(label string, raw []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(raw))
	for _, value := range raw {
		_, network, err := net.ParseCIDR(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("%s CIDR %q: %w", label, value, err)
		}
		out = append(out, network)
	}
	return out, nil
}

// ObservedSourceIP returns the transport peer address, or the forwarded client
// address when (and only when) the peer is a configured trusted proxy. Walking
// X-Forwarded-For from right to left skips additional trusted hops and rejects
// a spoofed left-most entry.
func (s *SourceIPResolver) ObservedSourceIP(r *http.Request) string {
	remote := hostOnly(r.RemoteAddr)
	if s == nil || len(s.trustedProxies) == 0 || !s.isTrusted(remote) {
		return remote
	}
	header := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if header == "" {
		return remote
	}
	parts := strings.Split(header, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := hostOnly(strings.TrimSpace(parts[i]))
		if net.ParseIP(candidate) == nil {
			continue
		}
		if !s.isTrusted(candidate) {
			return candidate
		}
	}
	return remote
}

// Reconcile applies the §3.5 decision order to the endpoint-appropriate
// declared IP (Initiator for DIRECT, TransportHop for VIA_TRANSPORT_HOP).
func (s *SourceIPResolver) Reconcile(declared, observed string) IPReconciliation {
	declared = hostOnly(declared)
	observed = hostOnly(observed)
	declaredClass := s.classify(declared)
	observedClass := s.classify(observed)
	result := IPReconciliation{DeclaredClass: declaredClass, ObservedClass: observedClass}

	if observed == "" || (observedClass == domain.IPClassUnknown && declaredClass != domain.IPClassUnknown) {
		result.Resolution = domain.IPResolutionDeclaredOnly
		if declaredClass == domain.IPClassPublic {
			result.EffectivePublicIP = declared
		}
		return result
	}

	switch {
	case declaredClass == domain.IPClassPrivate && observedClass == domain.IPClassPublic:
		result.EffectivePublicIP = observed
		result.Resolution = domain.IPResolutionObservedPublicOverPrivate
	case declaredClass == domain.IPClassPublic && observedClass == domain.IPClassPrivate:
		result.EffectivePublicIP = declared
		result.Resolution = domain.IPResolutionDeclaredPublicOverObservedPrivate
	case declaredClass == domain.IPClassPublic && observedClass == domain.IPClassVPN:
		result.EffectivePublicIP = declared
		result.Resolution = domain.IPResolutionVPNEGressResolved
	case declaredClass == domain.IPClassVPN && observedClass == domain.IPClassPublic:
		result.EffectivePublicIP = observed
		result.Resolution = domain.IPResolutionVPNEGressResolved
	case declaredClass == domain.IPClassPublic && observedClass == domain.IPClassPublic:
		if declared == observed {
			result.EffectivePublicIP = declared
			result.Resolution = domain.IPResolutionMatch
		} else {
			result.Resolution = domain.IPResolutionAmbiguous
		}
	case declared == observed && declaredClass != domain.IPClassUnknown:
		result.Resolution = domain.IPResolutionMatch
		if declaredClass == domain.IPClassPublic {
			result.EffectivePublicIP = declared
		}
	default:
		result.Resolution = domain.IPResolutionAmbiguous
	}
	return result
}

func (s *SourceIPResolver) classify(raw string) domain.IPClass {
	ip := net.ParseIP(raw)
	if ip == nil {
		return domain.IPClassUnknown
	}
	if s != nil && containsIP(s.vpnNetworks, ip) {
		return domain.IPClassVPN
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return domain.IPClassPrivate
	}
	return domain.IPClassPublic
}

// applyObservedIP stores the server-observed/derived values on the audit
// context. The declared endpoint is the Initiator for DIRECT and the
// TransportHop for VIA_TRANSPORT_HOP, so a Windows Initiator_IP is never
// compared directly with the Linux hop's observed source.
func applyObservedIP(audit *domain.AuditContext, observed string, resolver *SourceIPResolver) {
	declared := audit.InitiatorIP
	if audit.ConnectionMode == domain.ConnectionModeViaTransportHop {
		declared = audit.TransportHopIP
	}
	result := resolver.Reconcile(declared, observed)
	audit.ObservedSourceIP = observed
	audit.EffectivePublicIP = result.EffectivePublicIP
	audit.IPResolution = result.Resolution
	audit.DeclaredIPClass = result.DeclaredClass
	audit.ObservedIPClass = result.ObservedClass
}

func (s *SourceIPResolver) isTrusted(raw string) bool {
	ip := net.ParseIP(raw)
	if ip == nil || s == nil {
		return false
	}
	return containsIP(s.trustedProxies, ip)
}

func containsIP(networks []*net.IPNet, ip net.IP) bool {
	for _, network := range networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// hostOnly strips a port from RemoteAddr or a forwarded hop. Bracketed IPv6
// addresses are handled without a port as well.
func hostOnly(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	return raw
}
