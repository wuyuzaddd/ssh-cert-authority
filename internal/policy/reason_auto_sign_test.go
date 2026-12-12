package policy

import "testing"

// TestAutoSignAllowedReasonValue locks the serialized reason vocabulary. The
// constant is not an internal detail: AUTO_SIGN_ALLOWED is compared by the GUI
// and appears in persisted Policy_Reasons, so its value must never drift.
func TestAutoSignAllowedReasonValue(t *testing.T) {
	if got := ReasonAutoSignAllowed; got != "AUTO_SIGN_ALLOWED" {
		t.Fatalf("ReasonAutoSignAllowed = %q, want %q", got, "AUTO_SIGN_ALLOWED")
	}
}
