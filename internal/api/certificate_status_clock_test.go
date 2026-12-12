package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	contract "sshca.local/contract"
)

// TestStatusLongPollUsesInjectedClock proves the certificate status wait loop
// takes its deadline from CertificateOptions.Now. The fake clock advances on
// every read, so an injected-clock implementation returns the still-pending
// request immediately while a time.Now implementation would block for the full
// wait_seconds.
func TestStatusLongPollUsesInjectedClock(t *testing.T) {
	fakeNow := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.Now = func() time.Time {
			fakeNow = fakeNow.Add(time.Second)
			return fakeNow
		}
	})
	receipt := h.create(s5Approver1)

	started := time.Now()
	resp, payload := h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID)+"?wait_seconds=1", "dev:"+s5Initiator, nil, nil)
	elapsed := time.Since(started)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("status poll took %v; wait deadline was not taken from opts.Now", elapsed)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "PENDING" {
		t.Fatalf("status = %s, want PENDING", status.Status)
	}
}
