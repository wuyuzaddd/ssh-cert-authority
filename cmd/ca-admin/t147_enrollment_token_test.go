package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	t147DeviceUUID  = "d1470000-0000-4000-8000-000000000001"
	t147SubjectUUID = "c1470000-0000-4000-8000-000000000001"
	t147OwnerUUID   = "c1470000-0000-4000-8000-000000000002"
)

func enrollmentTokenOutputValue(t *testing.T, stdout string) string {
	t.Helper()
	var token string
	for _, line := range strings.Split(stdout, "\n") {
		if value, ok := strings.CutPrefix(line, "token: "); ok {
			if token != "" {
				t.Fatalf("token printed more than once: %q", stdout)
			}
			token = value
		}
	}
	if token == "" {
		t.Fatalf("stdout missing token line: %q", stdout)
	}
	return token
}

func TestCLIEnrollmentTokenIssueShowsPlaintextOnceAndStoresHash(t *testing.T) {
	store, opener := cliHarness(t)
	code, stdout, stderr := cliRun(t, opener, "enrollment-token", "issue",
		"--device-uuid", t147DeviceUUID,
		"--client-type", "LINUX_HEADLESS",
		"--subject-uuid", t147SubjectUUID,
		"--subject-account", "svc_deploy",
		"--subject-type", "SERVICE",
		"--owner-subject-uuid", t147OwnerUUID,
		"--ttl", "2h",
		"--actor", "operator@corp.example.com")
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	token := enrollmentTokenOutputValue(t, stdout)
	if strings.Count(stdout, token) != 1 {
		t.Fatalf("plaintext token printed %d times, want once", strings.Count(stdout, token))
	}
	if strings.Contains(stderr, token) {
		t.Fatalf("plaintext token leaked to stderr: %q", stderr)
	}
	if !strings.Contains(stdout, "device_uuid: "+t147DeviceUUID+"\n") ||
		!strings.Contains(stdout, "client_type: LINUX_HEADLESS\n") ||
		!strings.Contains(stdout, "subject_uuid: "+t147SubjectUUID+"\n") ||
		!strings.Contains(stdout, "subject_account: svc_deploy\n") ||
		!strings.Contains(stdout, "subject_type: SERVICE\n") ||
		!strings.Contains(stdout, "owner_subject_uuid: "+t147OwnerUUID+"\n") ||
		!strings.Contains(stdout, "actor: operator@corp.example.com\n") ||
		!strings.Contains(stdout, "expires_at: ") {
		t.Fatalf("stdout missing metadata: %q", stdout)
	}
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	if _, err := store.ConsumeEnrollmentToken(context.Background(), token, t147DeviceUUID, time.Now().UTC()); err == nil {
		t.Fatal("store accepted plaintext token as a storage key")
	}
	stored, err := store.ConsumeEnrollmentToken(context.Background(), hash, t147DeviceUUID, time.Now().UTC())
	if err != nil {
		t.Fatalf("consume stored token hash: %v", err)
	}
	if stored.ClientType != domain.ClientTypeLinuxHeadless || stored.SubjectType != domain.SubjectTypeService ||
		stored.OwnerSubjectUUID != t147OwnerUUID || stored.CreatedBy != "operator@corp.example.com" {
		t.Fatalf("stored token metadata = %+v", stored)
	}
}

func TestCLIEnrollmentTokenDryRunWritesNothing(t *testing.T) {
	store, opener := cliHarness(t)
	code, stdout, stderr := cliRun(t, opener, "--dry-run", "enrollment-token", "issue",
		"--device-uuid", t147DeviceUUID,
		"--client-type", "WINDOWS_GUI",
		"--subject-uuid", t147SubjectUUID,
		"--subject-account", "alice@corp.example.com",
		"--actor", "operator@corp.example.com")
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "dry-run: no database writes") {
		t.Fatalf("stdout = %q", stdout)
	}
	if strings.Contains(stdout, "token: ") {
		t.Fatalf("dry-run printed a token: %q", stdout)
	}
	if tokens := store.EnrollmentTokens(); len(tokens) != 0 {
		t.Fatalf("dry-run stored %d enrollment tokens, want 0: %+v", len(tokens), tokens)
	}
	if devices := store.Devices(); len(devices) != 0 {
		t.Fatalf("dry-run stored %d devices, want 0", len(devices))
	}
	if events := store.DeviceEvents(); len(events) != 0 {
		t.Fatalf("dry-run stored %d device events, want 0", len(events))
	}
	if _, err := store.GetDevice(context.Background(), t147DeviceUUID); !errors.Is(err, domain.ErrDeviceNotFound) {
		t.Fatalf("device lookup after dry-run = %v, want ErrDeviceNotFound", err)
	}
	if _, err := store.ConsumeEnrollmentToken(context.Background(), "no-such-hash", t147DeviceUUID, time.Now().UTC()); !errors.Is(err, domain.ErrEnrollmentTokenInvalid) {
		t.Fatalf("unexpected consume result after dry-run: %v", err)
	}
}

func TestCLIEnrollmentTokenRejectsInvalidActorAndAccountWithoutWrites(t *testing.T) {
	cases := []struct {
		name   string
		flag   string
		value  string
		expect string
	}{
		{name: "actor NUL", flag: "--actor", value: "ops\x00admin", expect: "actor"},
		{name: "actor CR", flag: "--actor", value: "ops\radmin", expect: "actor"},
		{name: "actor LF", flag: "--actor", value: "ops\nadmin", expect: "actor"},
		{name: "actor too long", flag: "--actor", value: strings.Repeat("a", 257), expect: "actor"},
		{name: "actor invalid UTF-8", flag: "--actor", value: "ops\xffadmin", expect: "actor"},
		{name: "account NUL", flag: "--subject-account", value: "alice\x00@corp.example.com", expect: "subject_account"},
		{name: "account CR", flag: "--subject-account", value: "alice\r@corp.example.com", expect: "subject_account"},
		{name: "account LF", flag: "--subject-account", value: "alice\n@corp.example.com", expect: "subject_account"},
		{name: "account too long", flag: "--subject-account", value: strings.Repeat("a", 257), expect: "subject_account"},
		{name: "account invalid UTF-8", flag: "--subject-account", value: "alice\xff@corp.example.com", expect: "subject_account"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, opener := cliHarness(t)
			args := []string{"enrollment-token", "issue",
				"--device-uuid", t147DeviceUUID,
				"--client-type", "WINDOWS_GUI",
				"--subject-uuid", t147SubjectUUID,
				"--subject-account", "alice@corp.example.com",
				"--actor", "operator@corp.example.com"}
			for i := 0; i < len(args); i++ {
				if args[i] == tc.flag {
					args[i+1] = tc.value
				}
			}
			code, stdout, stderr := cliRun(t, opener, args...)
			if code != 1 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("invalid invocation wrote stdout: %q", stdout)
			}
			if !strings.Contains(stderr, tc.expect) {
				t.Fatalf("stderr = %q, want mention of %q", stderr, tc.expect)
			}
			if tokens := store.EnrollmentTokens(); len(tokens) != 0 {
				t.Fatalf("invalid invocation stored %d enrollment tokens, want 0", len(tokens))
			}
			if devices := store.Devices(); len(devices) != 0 {
				t.Fatalf("invalid invocation stored %d devices, want 0", len(devices))
			}
			if events := store.DeviceEvents(); len(events) != 0 {
				t.Fatalf("invalid invocation stored %d device events, want 0", len(events))
			}
		})
	}
}

func TestCLIEnrollmentTokenRejectsInvalidBinding(t *testing.T) {
	_, opener := cliHarness(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "bad device uuid",
			args: []string{"--device-uuid", "not-a-uuid", "--client-type", "LINUX_HEADLESS",
				"--subject-uuid", t147SubjectUUID, "--subject-account", "alice"},
			want: "device_uuid",
		},
		{
			name: "bad client type",
			args: []string{"--device-uuid", t147DeviceUUID, "--client-type", "WINDOWS_XP",
				"--subject-uuid", t147SubjectUUID, "--subject-account", "alice"},
			want: "client_type",
		},
		{
			name: "service missing owner",
			args: []string{"--device-uuid", t147DeviceUUID, "--client-type", "LINUX_HEADLESS",
				"--subject-uuid", t147SubjectUUID, "--subject-account", "svc", "--subject-type", "SERVICE"},
			want: "subject",
		},
		{
			name: "human with owner",
			args: []string{"--device-uuid", t147DeviceUUID, "--client-type", "WINDOWS_GUI",
				"--subject-uuid", t147SubjectUUID, "--subject-account", "alice",
				"--owner-subject-uuid", t147OwnerUUID},
			want: "subject",
		},
		{
			name: "invalid ttl",
			args: []string{"--device-uuid", t147DeviceUUID, "--client-type", "WINDOWS_GUI",
				"--subject-uuid", t147SubjectUUID, "--subject-account", "alice", "--ttl", "0s"},
			want: "ttl",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"enrollment-token", "issue"}, tc.args...)
			code, stdout, stderr := cliRun(t, opener, args...)
			if code != 1 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("failed invocation wrote stdout: %q", stdout)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Fatalf("stderr = %q, want mention of %q", stderr, tc.want)
			}
		})
	}
}
