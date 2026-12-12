package api

import (
	"net/http/httptest"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestObservedSourceIPTrustsOnlyConfiguredProxies(t *testing.T) {
	trusted, err := NewSourceIPResolver([]string{"10.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	untrusted, err := NewSourceIPResolver(nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		resolver *SourceIPResolver
		remote   string
		header   string
		want     string
	}{
		{
			name:     "trusted proxy uses forwarded client",
			resolver: trusted,
			remote:   "10.1.2.3:51324",
			header:   "203.0.113.10",
			want:     "203.0.113.10",
		},
		{
			name:     "trusted proxy skips its own forwarded hop",
			resolver: trusted,
			remote:   "10.1.2.3:51324",
			header:   "203.0.113.10, 10.9.8.7",
			want:     "203.0.113.10",
		},
		{
			name:     "untrusted peer ignores spoofed header",
			resolver: trusted,
			remote:   "198.51.100.4:40000",
			header:   "203.0.113.10",
			want:     "198.51.100.4",
		},
		{
			name:     "no proxy configured ignores header",
			resolver: untrusted,
			remote:   "127.0.0.1:40000",
			header:   "203.0.113.10",
			want:     "127.0.0.1",
		},
		{
			name:     "malformed forwarded header falls back to remote",
			resolver: trusted,
			remote:   "10.1.2.3:51324",
			header:   "not-an-ip",
			want:     "10.1.2.3",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/v1/certificates", nil)
			r.RemoteAddr = tc.remote
			if tc.header != "" {
				r.Header.Set("X-Forwarded-For", tc.header)
			}
			if got := tc.resolver.ObservedSourceIP(r); got != tc.want {
				t.Fatalf("observed source ip = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReconcileIPFollowsDataDictionary(t *testing.T) {
	resolver, err := NewSourceIPResolver(nil, []string{"198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name          string
		declared      string
		observed      string
		effective     string
		resolution    domain.IPResolution
		declaredClass domain.IPClass
		observedClass domain.IPClass
	}{
		{
			name:          "private declared public observed",
			declared:      "10.10.20.15",
			observed:      "203.0.113.10",
			effective:     "203.0.113.10",
			resolution:    domain.IPResolutionObservedPublicOverPrivate,
			declaredClass: domain.IPClassPrivate,
			observedClass: domain.IPClassPublic,
		},
		{
			name:          "public declared private observed",
			declared:      "203.0.113.10",
			observed:      "10.10.20.15",
			effective:     "203.0.113.10",
			resolution:    domain.IPResolutionDeclaredPublicOverObservedPrivate,
			declaredClass: domain.IPClassPublic,
			observedClass: domain.IPClassPrivate,
		},
		{
			name:          "matching public values",
			declared:      "203.0.113.10",
			observed:      "203.0.113.10",
			effective:     "203.0.113.10",
			resolution:    domain.IPResolutionMatch,
			declaredClass: domain.IPClassPublic,
			observedClass: domain.IPClassPublic,
		},
		{
			name:          "different public values are ambiguous",
			declared:      "203.0.113.10",
			observed:      "203.0.113.11",
			effective:     "",
			resolution:    domain.IPResolutionAmbiguous,
			declaredClass: domain.IPClassPublic,
			observedClass: domain.IPClassPublic,
		},
		{
			name:          "vpn egress prefers the real public address",
			declared:      "203.0.113.10",
			observed:      "198.51.100.20",
			effective:     "203.0.113.10",
			resolution:    domain.IPResolutionVPNegressResolved,
			declaredClass: domain.IPClassPublic,
			observedClass: domain.IPClassVPN,
		},
		{
			name:          "declared only without observation",
			declared:      "203.0.113.10",
			observed:      "",
			effective:     "203.0.113.10",
			resolution:    domain.IPResolutionDeclaredOnly,
			declaredClass: domain.IPClassPublic,
			observedClass: domain.IPClassUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolver.Reconcile(tc.declared, tc.observed)
			if got.EffectivePublicIP != tc.effective {
				t.Fatalf("effective = %q, want %q", got.EffectivePublicIP, tc.effective)
			}
			if got.Resolution != tc.resolution {
				t.Fatalf("resolution = %q, want %q", got.Resolution, tc.resolution)
			}
			if got.DeclaredClass != tc.declaredClass || got.ObservedClass != tc.observedClass {
				t.Fatalf("classes = %q/%q, want %q/%q", got.DeclaredClass, got.ObservedClass, tc.declaredClass, tc.observedClass)
			}
		})
	}
}
