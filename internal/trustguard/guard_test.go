package trustguard_test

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
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
	"github.com/cloudtools/ssh-cert-authority/internal/trustguard"
)

type guardTestSigner struct {
	keyID string
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey

	signStarted  chan struct{}
	releaseSign  chan struct{}
	publicKeyErr error
	signCalls    atomic.Int32
}

func newGuardTestSigner(t *testing.T, keyID string) *guardTestSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &guardTestSigner{keyID: keyID, pub: pub, priv: priv}
}

func (s *guardTestSigner) KeyID() string     { return s.keyID }
func (s *guardTestSigner) Algorithm() string { return ssh.KeyAlgoED25519 }
func (s *guardTestSigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	if s.publicKeyErr != nil {
		return nil, s.publicKeyErr
	}
	return s.pub, nil
}
func (s *guardTestSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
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

func (s *guardTestSigner) authorizedKeyLine(t *testing.T) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(s.pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func guardTestKey(t *testing.T, keyID string, status domain.CAKeyStatus) (*guardTestSigner, *memory.Store) {
	t.Helper()
	store := memory.New()
	s := newGuardTestSigner(t, keyID)
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	sshPub, err := ssh.NewPublicKey(s.pub)
	if err != nil {
		t.Fatal(err)
	}
	key := &domain.CAKey{
		KeyID: keyID, Algorithm: ssh.KeyAlgoED25519,
		PublicKey:         strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		FingerprintSHA256: ssh.FingerprintSHA256(sshPub),
		Status:            status, NotBefore: now, CreatedAt: now,
	}
	if err := store.CreateCAKey(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	return s, store
}

func TestGuardRequiresActiveMatchingRegisteredKey(t *testing.T) {
	ctx := context.Background()
	clock := func() time.Time { return time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC) }
	s, store := guardTestKey(t, "ca-active", domain.CAKeyActive)
	guard := trustguard.New(store, s, "ca-active").WithClock(clock)
	if err := guard.Check(ctx); err != nil {
		t.Fatalf("ACTIVE matching guard failed: %v", err)
	}

	for _, status := range []domain.CAKeyStatus{domain.CAKeyDeprecated, domain.CAKeyRevoked} {
		s, store := guardTestKey(t, "ca-not-active", status)
		guard := trustguard.New(store, s, "ca-not-active").WithClock(clock)
		err := guard.Check(ctx)
		if err == nil || signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("status %s: err=%v code=%s retryable=%v", status, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
	}

	// Key ID registered but configured signer material is different.
	_, store = guardTestKey(t, "ca-mismatch", domain.CAKeyActive)
	other := newGuardTestSigner(t, "ca-mismatch")
	guard = trustguard.New(store, other, "ca-mismatch").WithClock(clock)
	if err := guard.Check(ctx); err == nil || signer.CodeOf(err) != signer.CodeSigningFailed {
		t.Fatalf("fingerprint mismatch err=%v code=%s", err, signer.CodeOf(err))
	}

	guard = trustguard.New(store, other, "missing").WithClock(clock)
	if err := guard.Check(ctx); err == nil || signer.CodeOf(err) != signer.CodeSigningFailed {
		t.Fatalf("unknown key err=%v code=%s", err, signer.CodeOf(err))
	}
}

func guardIssueRequest(t *testing.T) signer.IssueRequest {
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
		Serial:     77,
		PublicKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshUserPub))),
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Purpose:    domain.PurposeStandard,
	}
}

// TestGuardedIssuerSerializesWithTrustMutations proves that trust mutations
// cannot commit between the ACTIVE/fingerprint check and the sign call. While
// an issuance is blocked in the signer inside the trust lock, deprecate/revoke
// waits; after it commits, the next guarded issuance fails closed without
// calling the signer.
func TestGuardedIssuerSerializesWithTrustMutations(t *testing.T) {
	for _, mutation := range []string{"deprecate", "revoke"} {
		t.Run(mutation, func(t *testing.T) {
			ctx := context.Background()
			now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
			store := memory.New()
			trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
				WithClock(func() time.Time { return now })

			oldSigner := newGuardTestSigner(t, "ca-old")
			keepSigner := newGuardTestSigner(t, "ca-keep")
			for _, s := range []*guardTestSigner{oldSigner, keepSigner} {
				if _, err := trust.AddCAKey(ctx, domain.AddCAKeyInput{
					KeyID: s.keyID, PublicKey: s.authorizedKeyLine(t), Actor: "test",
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
			req := guardIssueRequest(t)

			type result struct {
				issued *signer.IssuedCertificate
				err    error
			}
			issueDone := make(chan result, 1)
			go func() {
				issued, err := guarded.Issue(ctx, req)
				issueDone <- result{issued: issued, err: err}
			}()
			select {
			case <-oldSigner.signStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("guarded issue never reached signer.Sign")
			}

			mutationDone := make(chan error, 1)
			go func() {
				switch mutation {
				case "deprecate":
					_, err := trust.DeprecateCAKey(ctx, domain.DeprecateCAKeyInput{
						KeyID: oldSigner.keyID, ReplacedByKeyID: keepSigner.keyID,
						DeprecatedAt: now, Actor: "test", Reason: "rotation",
					})
					mutationDone <- err
				default:
					_, err := trust.RevokeCAKey(ctx, domain.RevokeCAKeyInput{
						KeyID: oldSigner.keyID, Reason: "compromise", Actor: "test",
					})
					mutationDone <- err
				}
			}()

			select {
			case err := <-mutationDone:
				t.Fatalf("%s committed while sign was in flight: %v", mutation, err)
			case <-time.After(100 * time.Millisecond):
			}

			close(oldSigner.releaseSign)
			issuedResult := <-issueDone
			if issuedResult.err != nil || issuedResult.issued == nil {
				t.Fatalf("in-flight issue failed: issued=%+v err=%v", issuedResult.issued, issuedResult.err)
			}
			if err := <-mutationDone; err != nil {
				t.Fatalf("%s after in-flight sign: %v", mutation, err)
			}

			key, err := trust.ListCAKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			wantStatus := domain.CAKeyDeprecated
			if mutation == "revoke" {
				wantStatus = domain.CAKeyRevoked
			}
			found := false
			for _, k := range key {
				if k.KeyID == oldSigner.keyID && k.Status == wantStatus {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s left key status not %s: %+v", mutation, wantStatus, key)
			}

			callsBefore := oldSigner.signCalls.Load()
			issued, err := guarded.Issue(ctx, req)
			if err == nil || issued != nil {
				t.Fatalf("guarded issue after %s succeeded: issued=%+v", mutation, issued)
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

func TestGuardRejectsKeysOutsideValidityWindow(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)

	expiredAt := now.Add(-time.Minute)
	s, store := guardTestKey(t, "ca-expired", domain.CAKeyActive)
	key, err := store.GetCAKey(ctx, "ca-expired")
	if err != nil {
		t.Fatal(err)
	}
	key.NotBefore = now.Add(-2 * time.Hour)
	key.NotAfter = &expiredAt
	if err := store.UpdateCAKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	guard := trustguard.New(store, s, "ca-expired").WithClock(func() time.Time { return now })
	if err := guard.Check(ctx); err == nil || signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
		t.Fatalf("expired key err=%v code=%s retryable=%v", err, signer.CodeOf(err), signer.IsRetryable(err))
	}

	s, store = guardTestKey(t, "ca-future", domain.CAKeyActive)
	key, err = store.GetCAKey(ctx, "ca-future")
	if err != nil {
		t.Fatal(err)
	}
	key.NotBefore = now.Add(time.Hour)
	key.NotAfter = nil
	if err := store.UpdateCAKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	guard = trustguard.New(store, s, "ca-future").WithClock(func() time.Time { return now })
	if err := guard.Check(ctx); err == nil || signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
		t.Fatalf("future key err=%v code=%s retryable=%v", err, signer.CodeOf(err), signer.IsRetryable(err))
	}
}

func TestGuardValidityWindowBoundaries(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	atBoundary := now
	cases := []struct {
		name       string
		notBefore  time.Time
		notAfter   *time.Time
		wantReject bool
	}{
		{
			name:      "now equals not_before is allowed",
			notBefore: now,
		},
		{
			name:      "nil not_after is allowed",
			notBefore: now.Add(-time.Hour),
		},
		{
			name:       "now equals not_after is rejected",
			notBefore:  now.Add(-time.Hour),
			notAfter:   &atBoundary,
			wantReject: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, store := guardTestKey(t, "ca-boundary", domain.CAKeyActive)
			key, err := store.GetCAKey(ctx, "ca-boundary")
			if err != nil {
				t.Fatal(err)
			}
			key.NotBefore = tc.notBefore
			if tc.notAfter != nil {
				na := *tc.notAfter
				key.NotAfter = &na
			} else {
				key.NotAfter = nil
			}
			if err := store.UpdateCAKey(ctx, key); err != nil {
				t.Fatal(err)
			}
			guard := trustguard.New(store, s, "ca-boundary").WithClock(func() time.Time { return now })
			err = guard.Check(ctx)
			if tc.wantReject {
				if err == nil || signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
					t.Fatalf("boundary rejection err=%v code=%s retryable=%v, want non-retryable SIGNING_FAILED",
						err, signer.CodeOf(err), signer.IsRetryable(err))
				}
				return
			}
			if err != nil {
				t.Fatalf("boundary allowed check failed: %v", err)
			}
		})
	}
}

func TestGuardErrorPrecedenceChecksStatusBeforeSigner(t *testing.T) {
	ctx := context.Background()
	s, store := guardTestKey(t, "ca-deprecated", domain.CAKeyDeprecated)
	s.publicKeyErr = errors.New("KMS unavailable")
	guard := trustguard.New(store, s, "ca-deprecated")
	err := guard.Check(ctx)
	if err == nil || signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
		t.Fatalf("deprecated key precedence err=%v code=%s retryable=%v", err, signer.CodeOf(err), signer.IsRetryable(err))
	}
}

type exclusiveOnlyRepo struct {
	domain.Repository
}

func (r exclusiveOnlyRepo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(inner domain.Repository) error {
		return fn(exclusiveOnlyRepo{Repository: inner})
	})
}

func TestGuardedIssuerNeedsSharedLockCapabilityNoExclusiveFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	signerImpl, store := guardTestKey(t, "ca-no-fallback", domain.CAKeyActive)
	inner, err := signer.NewIssuer(signerImpl, signer.IssuerConfig{
		MaxStandardTTL: time.Hour,
		ClockSkew:      30 * time.Second,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	guarded := trustguard.NewIssuer(inner, trustguard.New(exclusiveOnlyRepo{Repository: store}, signerImpl, "ca-no-fallback"))
	issued, err := guarded.Issue(ctx, guardIssueRequest(t))
	if err == nil || issued != nil {
		t.Fatalf("guarded issue without shared lock capability issued=%+v err=%v, want fail closed", issued, err)
	}
	if signerImpl.signCalls.Load() != 0 {
		t.Fatal("guarded issue reached signer.Sign without shared trust lock")
	}
}
