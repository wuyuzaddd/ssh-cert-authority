package securecompare

import "testing"

func TestFingerprintEqual(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !FingerprintEqual(fp, fp) {
		t.Fatal("identical fingerprints should match")
	}
	if !FingerprintEqual(fp, "  "+fp+"\n") {
		t.Fatal("whitespace should be ignored")
	}
	if !FingerprintEqual(fp, "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF") {
		t.Fatal("comparison should be case-insensitive")
	}
	if FingerprintEqual(fp, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee") {
		t.Fatal("different fingerprints must not match")
	}
	if FingerprintEqual("", "") || FingerprintEqual(fp, "") {
		t.Fatal("empty fingerprints must not match")
	}
}
