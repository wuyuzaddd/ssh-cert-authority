package postgres_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
	"github.com/cloudtools/ssh-cert-authority/internal/trustguard"
)

type t151BlockingSigner struct {
	keyID       string
	pub         ed25519.PublicKey
	priv        ed25519.PrivateKey
	signStarted chan struct{}
	releaseSign chan struct{}
	signCalls   atomic.Int32
}

func newT151BlockingSigner(t *testing.T, keyID string) *t151BlockingSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &t151BlockingSigner{keyID: keyID, pub: pub, priv: priv}
}

func (s *t151BlockingSigner) KeyID() string     { return s.keyID }
func (s *t151BlockingSigner) Algorithm() string { return ssh.KeyAlgoED25519 }
func (s *t151BlockingSigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	return s.pub, nil
}
func (s *t151BlockingSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	s.signCalls.Add(1)
	if s.signStarted != nil {
		select {
		case s.signStarted <- struct{}{}:
		default:
		}
	}
	if s.releaseSign != nil {
		select {
		case <-s.releaseSign:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return ed25519.Sign(s.priv, data), nil
}

func (s *t151BlockingSigner) authorizedKeyLine(t *testing.T) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(s.pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func t151GuardIssueRequest(t *testing.T) signer.IssueRequest {
	t.Helper()
	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshUserPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}
	return signer.IssueRequest{
		RequestID:  "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		Serial:     151,
		PublicKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshUserPub))),
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Purpose:    domain.PurposeStandard,
	}
}

// T151 real-Postgres proof that the signer-key guard holds the same trust
// advisory lock as TrustService mutations across check+sign: a concurrent
// deprecate/revoke cannot commit while the signer call is in flight; once the
// mutation commits, a new guarded issuance fails closed without signing.
func TestIntegrationT151SignerGuardSerializesWithTrustMutations(t *testing.T) {
	for _, mutation := range []string{"deprecate", "revoke"} {
		t.Run(mutation, func(t *testing.T) {
			store, _ := integrationStore(t)
			ctx := context.Background()
			now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
			trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
				WithClock(func() time.Time { return now })

			oldSigner := newT151BlockingSigner(t, "ca-151-old")
			keepSigner := newT151BlockingSigner(t, "ca-151-keep")
			for _, s := range []*t151BlockingSigner{oldSigner, keepSigner} {
				if _, err := trust.AddCAKey(ctx, domain.AddCAKeyInput{
					KeyID: s.keyID, PublicKey: s.authorizedKeyLine(t), Actor: "integration",
				}); err != nil {
					t.Fatalf("add %s: %v", s.keyID, err)
				}
			}

			oldSigner.signStarted = make(chan struct{}, 1)
			oldSigner.releaseSign = make(chan struct{})
			inner, err := signer.NewIssuer(oldSigner, signer.IssuerConfig{
				MaxStandardTTL: time.Hour,
				ClockSkew:      30 * time.Second,
				Now:            func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			guarded := trustguard.NewIssuer(inner, trustguard.New(store, oldSigner, oldSigner.keyID).WithClock(func() time.Time { return now }))
			req := t151GuardIssueRequest(t)

			type issueResult struct {
				issued *signer.IssuedCertificate
				err    error
			}
			issueDone := make(chan issueResult, 1)
			go func() {
				issued, err := guarded.Issue(ctx, req)
				issueDone <- issueResult{issued: issued, err: err}
			}()
			select {
			case <-oldSigner.signStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("guarded issue never reached signer.Sign")
			}

			// The mutation uses a short deadline while sign is blocked: it must
			// fail to acquire the trust lock and leave ca_keys unchanged.
			mutationCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
			defer cancel()
			mutationDone := make(chan error, 1)
			go func() {
				if mutation == "deprecate" {
					_, err := trust.DeprecateCAKey(mutationCtx, domain.DeprecateCAKeyInput{
						KeyID: oldSigner.keyID, ReplacedByKeyID: keepSigner.keyID,
						DeprecatedAt: now, Actor: "integration", Reason: "rotation",
					})
					mutationDone <- err
				} else {
					_, err := trust.RevokeCAKey(mutationCtx, domain.RevokeCAKeyInput{
						KeyID: oldSigner.keyID, Reason: "compromise", Actor: "integration",
					})
					mutationDone <- err
				}
			}()
			select {
			case err := <-mutationDone:
				if err == nil {
					t.Fatalf("%s committed while sign was in flight", mutation)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("mutation did not return while signer was blocked")
			}
			stored, err := trust.ListCAKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range stored {
				if k.KeyID == oldSigner.keyID && k.Status != domain.CAKeyActive {
					t.Fatalf("blocked %s mutated key to %s", mutation, k.Status)
				}
			}

			close(oldSigner.releaseSign)
			result := <-issueDone
			if result.err != nil || result.issued == nil {
				t.Fatalf("in-flight issue failed: issued=%+v err=%v", result.issued, result.err)
			}

			// Complete the mutation after the in-flight sign finishes.
			if mutation == "deprecate" {
				if _, err := trust.DeprecateCAKey(ctx, domain.DeprecateCAKeyInput{
					KeyID: oldSigner.keyID, ReplacedByKeyID: keepSigner.keyID,
					DeprecatedAt: now, Actor: "integration", Reason: "rotation",
				}); err != nil {
					t.Fatalf("deprecate after in-flight sign: %v", err)
				}
			} else {
				if _, err := trust.RevokeCAKey(ctx, domain.RevokeCAKeyInput{
					KeyID: oldSigner.keyID, Reason: "compromise", Actor: "integration",
				}); err != nil {
					t.Fatalf("revoke after in-flight sign: %v", err)
				}
			}

			stored, err = trust.ListCAKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			wantStatus := domain.CAKeyDeprecated
			if mutation == "revoke" {
				wantStatus = domain.CAKeyRevoked
			}
			found := false
			for _, k := range stored {
				if k.KeyID == oldSigner.keyID && k.Status == wantStatus {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s did not commit %s: %+v", mutation, wantStatus, stored)
			}

			callsBefore := oldSigner.signCalls.Load()
			issued, err := guarded.Issue(ctx, req)
			if err == nil || issued != nil {
				t.Fatalf("guarded issue after %s succeeded: %+v", mutation, issued)
			}
			if signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
				t.Fatalf("guarded issue after %s err=%v code=%s retryable=%v",
					mutation, err, signer.CodeOf(err), signer.IsRetryable(err))
			}
			if errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected cancellation error: %v", err)
			}
			if got := oldSigner.signCalls.Load(); got != callsBefore {
				t.Fatalf("signer.Sign called %d times after %s, want no new calls", got-callsBefore, mutation)
			}
		})
	}
}
