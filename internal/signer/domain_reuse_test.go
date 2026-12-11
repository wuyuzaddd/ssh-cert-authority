package signer

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// IssueRequest must speak the domain vocabulary directly. If the signer keeps
// its own CertificatePurpose type, a purpose added to domain cannot flow
// through issuance without a second declaration.
func TestIssueRequestUsesDomainPurpose(t *testing.T) {
	req := IssueRequest{Purpose: domain.PurposeBreakGlassCache}
	var purpose domain.CertificatePurpose = req.Purpose
	if purpose != domain.PurposeBreakGlassCache {
		t.Fatalf("purpose = %q, want %q", purpose, domain.PurposeBreakGlassCache)
	}
}

// The signer must not carry a second principal regex/validator. This matrix
// drives both domain.ValidatePrincipals and certificate issuance over the same
// inputs and requires identical verdicts, so signer and policy cannot drift.
func TestSignerPrincipalRulesMatchDomain(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	userKey := userPublicKey(t, ssh.KeyAlgoED25519)

	cases := []struct {
		name       string
		principals []string
	}{
		{name: "single account", principals: []string{"alice"}},
		{name: "multiple accounts", principals: []string{"alice", "deploy"}},
		{name: "leading underscore", principals: []string{"_svc"}},
		{name: "device uuid", principals: []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}},
		{name: "comma joined", principals: []string{"alice,deploy"}},
		{name: "newline", principals: []string{"alice\n"}},
		{name: "empty list", principals: nil},
		{name: "duplicate", principals: []string{"alice", "alice"}},
		{name: "too long", principals: []string{strings.Repeat("a", 65)}},
		{name: "leading digit", principals: []string{"9lives"}},
		{name: "too many", principals: []string{
			"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8",
			"a9", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8",
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			domainErr := domain.ValidatePrincipals(tc.principals)
			req := baseIssueRequest()
			req.PublicKey = userKey
			req.Principals = tc.principals
			_, issueErr := issuer.Issue(context.Background(), req)

			if (domainErr != nil) != (issueErr != nil) {
				t.Fatalf("domain verdict (err=%v) disagrees with issuer verdict (err=%v) for %v",
					domainErr, issueErr, tc.principals)
			}
			if issueErr != nil && CodeOf(issueErr) != CodePrincipalInvalid {
				t.Fatalf("code = %s, want PRINCIPAL_INVALID", CodeOf(issueErr))
			}
		})
	}
}

// A canonical UUID as RequestID is a domain UUID, not a signer-private regex.
func TestIssueRequestIDUsesDomainUUIDRule(t *testing.T) {
	issuer, _ := ed25519Authority(t)
	userKey := userPublicKey(t, ssh.KeyAlgoED25519)

	valid := []string{
		"6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
	}
	for _, requestID := range valid {
		req := baseIssueRequest()
		req.PublicKey = userKey
		req.RequestID = requestID
		if _, err := issuer.Issue(context.Background(), req); err != nil {
			t.Fatalf("domain-valid request id %q rejected: %v", requestID, err)
		}
		if domain.IsUUID(requestID) != true {
			t.Fatalf("domain disagrees that %q is a UUID", requestID)
		}
	}

	invalid := []string{
		"not-a-uuid",
		"6f9619ff-8b86-4c8f-03f5-2b7c1e9d0123", // version 0
		"6f9619ff-8b86-4c8f-c3f5-2b7c1e9d0123", // variant c
		"6f9619ff8b864c8fa3f52b7c1e9d0123",
	}
	for _, requestID := range invalid {
		req := baseIssueRequest()
		req.PublicKey = userKey
		req.RequestID = requestID
		if _, err := issuer.Issue(context.Background(), req); CodeOf(err) != CodeValidationFailed {
			t.Fatalf("invalid request id %q: code = %s, want VALIDATION_FAILED", requestID, CodeOf(err))
		}
		if domain.IsUUID(requestID) {
			t.Fatalf("domain disagrees that %q is invalid", requestID)
		}
	}
}
