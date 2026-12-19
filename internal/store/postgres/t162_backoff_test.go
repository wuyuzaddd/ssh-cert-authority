package postgres

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// T162 review fix: notifications arriving during a linker failure backoff must
// not bypass or shorten the backoff timer, preventing a retry storm.
func TestT162AuditLinkerBackoffBoundedUnderContinuousNotifications(t *testing.T) {
	linker := newAuditChainLinker(nil, 0)
	linker.sweepInterval = time.Hour
	var attempts atomic.Int32
	linker.linkBatch = func(context.Context) (map[string]struct{}, error) {
		attempts.Add(1)
		return nil, errors.New("injected linker failure")
	}
	linker.start()
	defer linker.close()

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				linker.Notify()
			}
		}
	}()
	linker.Notify()
	time.Sleep(300 * time.Millisecond)
	close(stop)
	<-done

	got := attempts.Load()
	if got < 2 {
		t.Fatalf("linker retry attempts = %d, want at least 2 under injected failure", got)
	}
	// New backoff schedule (5,10,20,40,80,160,320ms) yields <=10 attempts in
	// 300ms; a notification-bypassed loop would perform hundreds.
	if got > 10 {
		t.Fatalf("linker retry attempts = %d in 300ms; notifications bypassed backoff", got)
	}
}
