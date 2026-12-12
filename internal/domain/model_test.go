package domain

import "testing"

func TestPlatformValid(t *testing.T) {
	tests := []struct {
		name     string
		platform Platform
		want     bool
	}{
		{name: "linux", platform: PlatformLinux, want: true},
		{name: "windows", platform: PlatformWindows, want: true},
		{name: "macos", platform: PlatformMacOS, want: true},
		{name: "other", platform: PlatformOther, want: true},
		{name: "empty", platform: "", want: false},
		{name: "unknown", platform: "LINUX_HEADLESS", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.platform.Valid(); got != test.want {
				t.Fatalf("Platform(%q).Valid() = %v, want %v", test.platform, got, test.want)
			}
		})
	}
}

// TestIPResolutionVPNegressWireValue pins the serialized contract/audit value
// independently of the Go identifier spelling.
func TestIPResolutionVPNegressWireValue(t *testing.T) {
	if got := string(IPResolutionVPNegressResolved); got != "VPN_EGRESS_RESOLVED" {
		t.Fatalf("VPN egress resolution = %q, want VPN_EGRESS_RESOLVED", got)
	}
}
