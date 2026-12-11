package domain

import "testing"

func TestValidPrincipalAccount(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{name: "plain", in: "deploy", want: true},
		{name: "leading underscore", in: "_svc", want: true},
		{name: "dots and dashes", in: "svc.ops-1", want: true},
		{name: "leading digit", in: "1bad", want: false},
		{name: "space", in: "bad name", want: false},
		{name: "uuid", in: "11111111-1111-4111-8111-111111111111", want: false},
		{name: "empty", in: "", want: false},
		{name: "too long", in: "a1234567890123456789012345678901234567890123456789012345678901234", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidPrincipalAccount(tc.in); got != tc.want {
				t.Fatalf("ValidPrincipalAccount(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestValidAppContext(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{in: "ssh", want: true},
		{in: "db.internal-1", want: true},
		{in: "SSH", want: false},
		{in: "-bad", want: false},
		{in: "", want: false},
	}
	for _, tc := range tests {
		if got := ValidAppContext(tc.in); got != tc.want {
			t.Fatalf("ValidAppContext(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCertificatePurposeValid(t *testing.T) {
	if !PurposeStandard.Valid() || !PurposeBreakGlassCache.Valid() {
		t.Fatal("contract certificate purposes must be valid")
	}
	if CertificatePurpose("").Valid() || CertificatePurpose("OTHER").Valid() {
		t.Fatal("unknown certificate purpose must be invalid")
	}
}
