package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifyEmptyExportDirectory(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-action", "verify", "-dir", t.TempDir()}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verified 0 audit records") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestUnknownActionFails(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-action", "delete-everything"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown -action") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}
