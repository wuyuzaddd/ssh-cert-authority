package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	contract "sshca.local/contract"
)

// TestStatusLongPollUsesInjectedClock proves the certificate status wait loop
// takes its deadline from CertificateOptions.Clock. The fake clock advances on
// every read, so an injected-clock implementation returns the still-pending
// request immediately while a time.Now implementation would block for the full
// wait_seconds.
func TestStatusLongPollUsesInjectedClock(t *testing.T) {
	fakeNow := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.Clock = testClock{now: func() time.Time {
			fakeNow = fakeNow.Add(time.Second)
			return fakeNow
		}}
	})
	receipt := h.create(s5Approver1)

	started := time.Now()
	resp, payload := h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID)+"?wait_seconds=1", "dev:"+s5Initiator, nil, nil)
	elapsed := time.Since(started)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("status poll took %v; wait deadline was not taken from opts.Clock", elapsed)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "PENDING" {
		t.Fatalf("status = %s, want PENDING", status.Status)
	}
}

// TestStatusLongPollUsesInjectedAfter drives both halves of the wait clock: Now
// never reaches the deadline on its own, and After fires immediately. The third
// tick moves the injected Now past wait_seconds, so the loop can only exit if it
// reads the tick channel from CertificateOptions.Clock instead of time.After.
func TestStatusLongPollUsesInjectedAfter(t *testing.T) {
	base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	current := base
	ticks := 0
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.Clock = testClock{
			now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return current
			},
			after: func(time.Duration) <-chan time.Time {
				mu.Lock()
				defer mu.Unlock()
				ticks++
				if ticks == 3 {
					current = base.Add(2 * time.Second)
				}
				ch := make(chan time.Time, 1)
				ch <- current
				return ch
			},
		}
	})
	receipt := h.create(s5Approver1)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		h.server.URL+"/v1/certificates/"+string(receipt.RequestID)+"?wait_seconds=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer dev:"+s5Initiator)

	started := time.Now()
	resp, err := http.DefaultClient.Do(req)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("status poll did not return through the injected clock: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("status poll took %v; the tick was not taken from opts.Clock", elapsed)
	}
	mu.Lock()
	gotTicks := ticks
	mu.Unlock()
	if gotTicks < 3 {
		t.Fatalf("After calls = %d, want at least 3 injected ticks", gotTicks)
	}
}

// TestCertificateOptionsDefaultClockDelegatesToTime keeps the production path
// honest: an unconfigured CertificateOptions must use the real clock.
func TestCertificateOptionsDefaultClockDelegatesToTime(t *testing.T) {
	var opts CertificateOptions
	if delta := time.Since(opts.now()); delta < -time.Minute || delta > time.Minute {
		t.Fatalf("default now() = %v, want the real clock", opts.now())
	}
	select {
	case <-opts.after(5 * time.Millisecond):
	case <-time.After(2 * time.Second):
		t.Fatal("default after() did not delegate to time.After")
	}
}
