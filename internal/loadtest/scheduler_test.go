package loadtest

import (
	"context"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

func schedulerTestSpec(timeout time.Duration) BenchmarkProfile {
	base, _ := ProfileSpec("smoke")
	spec := base
	spec.Name = "scheduler-unit"
	spec.Warmup = 50 * time.Millisecond
	spec.Duration = 500 * time.Millisecond
	spec.HTTPRate = 200
	spec.AuditEventsPerSec = 0
	spec.AuditBatchSize = 50
	spec.Weights = map[Endpoint]float64{EndpointCreate: 100}
	spec.Thresholds.MinHTTPRate = 0
	spec.Thresholds.MinAuditEventRate = 0
	spec.Thresholds.MinSuccessRate = 0
	spec.Thresholds.EnforceLatency = false
	spec.Thresholds.RequireAuditExact = false
	spec.Thresholds.Require304Correct = false
	spec.Thresholds.RequireETagChange = false
	spec.Thresholds.RequireResourceCap = false
	spec.Thresholds.RequireClean = false
	spec.Thresholds.MaxRequestTimeout = timeout
	spec.Budgets = base.Budgets
	return spec
}

func newSchedulerTestEngine(spec BenchmarkProfile, execute func(context.Context, Endpoint, Phase) Observation) *roundEngine {
	return &roundEngine{
		spec:      spec,
		collector: NewCollector(spec),
		executeFn: execute,
		controlledChangeFn: func(context.Context, time.Time) <-chan struct{} {
			done := make(chan struct{})
			close(done)
			return done
		},
	}
}

func flowTotals(flows []FlowCounts) (offered, scheduled, sent, completed, legal, failed, timeouts, dispatchTimeouts, dropped int) {
	for _, flow := range flows {
		offered += flow.Offered
		scheduled += flow.Scheduled
		sent += flow.Sent
		completed += flow.Completed
		legal += flow.Legal
		failed += flow.Failed
		timeouts += flow.Timeout
		dispatchTimeouts += flow.DispatchTimeout
		dropped += flow.Dropped
	}
	return
}

func TestDispatchCapacityCoversFullRequestTimeoutWindow(t *testing.T) {
	// Old harness capacity was ~3s of rate independent of the 5s client
	// timeout (e.g. 300/s => ~900 slots), so a 4.5s-latency service could fill
	// it and silently drop legal requests. New capacity covers
	// ceil(rate*MaxRequestTimeout) plus bounded headroom.
	for _, rate := range []float64{10, 75, 100, 300, 1000} {
		cap5 := dispatchCapacity(rate, 5*time.Second)
		need := int(math.Ceil(rate * 5))
		if cap5 < need+schedulerSlotHeadroom {
			t.Errorf("dispatchCapacity(%v, 5s) = %d, want >= %d (%d timeout window + %d bounded headroom)", rate, cap5, need+schedulerSlotHeadroom, need, schedulerSlotHeadroom)
		}
	}
	if got := dispatchCapacity(0, 5*time.Second); got != 0 {
		t.Errorf("dispatchCapacity(0) = %d, want 0", got)
	}
}

func TestSchedulerHighLatencyWithinTimeoutNoDispatchDrop(t *testing.T) {
	spec := schedulerTestSpec(200 * time.Millisecond)
	spec.Warmup = 50 * time.Millisecond
	spec.Duration = 500 * time.Millisecond
	spec.HTTPRate = 200
	engine := newSchedulerTestEngine(spec, func(_ context.Context, endpoint Endpoint, phase Phase) Observation {
		time.Sleep(120 * time.Millisecond) // high latency, below 200ms timeout
		return Observation{Endpoint: endpoint, Phase: phase, Status: 202, Duration: 120 * time.Millisecond, Legal: true}
	})
	actual, _, err := engine.runWorkload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := engine.collector.Metrics(actual)
	offered, scheduled, sent, completed, legal, failed, timeouts, dispatchTimeouts, dropped := flowTotals(m.Flow)
	if offered != scheduled || scheduled != sent || sent != completed {
		t.Fatalf("flow offered/scheduled/sent/completed = %d/%d/%d/%d, want all equal", offered, scheduled, sent, completed)
	}
	if failed != 0 || timeouts != 0 || dispatchTimeouts != 0 || dropped != 0 || legal != offered {
		t.Fatalf("high-latency driver failures: legal=%d failed=%d timeout=%d dispatch_timeout=%d dropped=%d offered=%d",
			legal, failed, timeouts, dispatchTimeouts, dropped, offered)
	}
	for _, finding := range Evaluate(spec, m) {
		if finding.Code == "DISPATCH_TIMEOUT" || finding.Code == "SCHEDULER_DROP" {
			t.Fatalf("unexpected dispatch finding for within-timeout latency: %+v", finding)
		}
	}
}

func TestSchedulerBlockedWorkersBarrierNoDropBeforeTimeout(t *testing.T) {
	spec := schedulerTestSpec(200 * time.Millisecond)
	spec.Warmup = 20 * time.Millisecond
	spec.Duration = 300 * time.Millisecond
	spec.HTTPRate = 100
	var once sync.Once
	release := make(chan struct{})
	engine := newSchedulerTestEngine(spec, func(_ context.Context, endpoint Endpoint, phase Phase) Observation {
		start := time.Now()
		once.Do(func() {
			go func() {
				time.Sleep(80 * time.Millisecond)
				close(release)
			}()
		})
		<-release
		return Observation{Endpoint: endpoint, Phase: phase, Status: 202, Duration: time.Since(start), Legal: true}
	})
	actual, _, err := engine.runWorkload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := engine.collector.Metrics(actual)
	offered, scheduled, sent, completed, legal, failed, _, dispatchTimeouts, dropped := flowTotals(m.Flow)
	if failed != 0 || dispatchTimeouts != 0 || dropped != 0 || legal != offered {
		t.Fatalf("barrier-blocked workers: legal=%d failed=%d dispatch_timeout=%d dropped=%d offered=%d", legal, failed, dispatchTimeouts, dropped, offered)
	}
	if offered != scheduled || scheduled != sent || sent != completed || offered == 0 {
		t.Fatalf("barrier flow = offered %d scheduled %d sent %d completed %d", offered, scheduled, sent, completed)
	}
}

func TestSchedulerCapacityExhaustionRecordsExplicitDispatchTimeout(t *testing.T) {
	spec := schedulerTestSpec(30 * time.Millisecond)
	spec.Warmup = 0
	spec.Duration = 500 * time.Millisecond
	spec.HTTPRate = 1000
	// Simulate a stalled service that holds every execution slot well past the
	// request timeout. Slots are genuinely exhausted; overflow arrivals must be
	// explicit dispatch_timeout failures, never silent scheduler_queue_full.
	engine := newSchedulerTestEngine(spec, func(_ context.Context, endpoint Endpoint, phase Phase) Observation {
		time.Sleep(250 * time.Millisecond)
		return Observation{Endpoint: endpoint, Phase: phase, Status: 0, Duration: 30 * time.Millisecond,
			Error: "context deadline exceeded", ErrorClass: ErrorClassTimeout}
	})
	actual, _, err := engine.runWorkload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := engine.collector.Metrics(actual)
	offered, scheduled, sent, completed, _, failed, _, dispatchTimeouts, dropped := flowTotals(m.Flow)
	if dropped != 0 {
		t.Fatalf("scheduler reported %d silent drops, want 0", dropped)
	}
	if dispatchTimeouts == 0 {
		t.Fatalf("stalled service did not exhaust capacity: offered=%d scheduled=%d sent=%d completed=%d", offered, scheduled, sent, completed)
	}
	if scheduled != offered || completed != offered {
		t.Fatalf("flow reconcile = offered %d scheduled %d completed %d, want scheduled=offered=completed", offered, scheduled, completed)
	}
	if sent+dispatchTimeouts != completed {
		t.Fatalf("sent(%d)+dispatch_timeout(%d) != completed(%d)", sent, dispatchTimeouts, completed)
	}
	if failed != offered {
		t.Fatalf("failed=%d, want all %d stalled offers failed", failed, offered)
	}
	foundDispatch := false
	for _, ec := range m.ErrorCounts {
		if ec.ErrorClass == ErrorClassDispatchTimeout && ec.Count > 0 {
			foundDispatch = true
		}
		if strings.Contains(ec.ErrorClass, "scheduler_queue_full") {
			t.Fatalf("legacy silent queue class in error counts: %+v", ec)
		}
	}
	if !foundDispatch {
		t.Fatalf("error counts missing dispatch_timeout: %+v", m.ErrorCounts)
	}
	for _, sample := range m.Failures {
		if strings.Contains(sample.Error, "scheduler_queue_full") {
			t.Fatalf("legacy silent queue failure sample: %+v", sample)
		}
	}
	foundFinding := false
	for _, finding := range Evaluate(spec, m) {
		if finding.Code == "DISPATCH_TIMEOUT" {
			foundFinding = true
		}
	}
	if !foundFinding {
		t.Fatalf("Evaluate did not fail exhausted capacity with DISPATCH_TIMEOUT: %+v", Evaluate(spec, m))
	}
}

func TestSchedulerCancellationBeforeWindowEndFailsClosedAndReconciles(t *testing.T) {
	spec := schedulerTestSpec(200 * time.Millisecond)
	spec.Warmup = 0
	spec.Duration = 400 * time.Millisecond
	spec.HTTPRate = 200
	ctx, cancel := context.WithCancel(context.Background())
	engine := newSchedulerTestEngine(spec, func(_ context.Context, endpoint Endpoint, phase Phase) Observation {
		return Observation{Endpoint: endpoint, Phase: phase, Status: 202, Duration: time.Millisecond, Legal: true}
	})
	// runWorkload schedules from t0=now+100ms; cancel ~50ms before the
	// measurement window closes so the last arrivals are never launched.
	go func() {
		time.Sleep(100*time.Millisecond + 350*time.Millisecond)
		cancel()
	}()
	actual, _, err := engine.runWorkload(ctx)
	if err == nil {
		t.Fatal("canceled scheduling returned nil error (fail-open)")
	}
	if !strings.Contains(err.Error(), "scheduler incomplete") && !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("scheduler error = %v, want incomplete/context cancellation", err)
	}
	m := engine.collector.Metrics(actual)
	var createMeasure *FlowCounts
	for i := range m.Flow {
		if m.Flow[i].Endpoint == string(EndpointCreate) && m.Flow[i].Phase == string(PhaseMeasure) {
			createMeasure = &m.Flow[i]
		}
	}
	if createMeasure == nil {
		t.Fatalf("create measure flow row missing: %+v", m.Flow)
	}
	if createMeasure.Offered != 80 {
		t.Fatalf("offered = %d, want 80 fixed-rate arrivals", createMeasure.Offered)
	}
	if createMeasure.Unscheduled <= 0 || createMeasure.Scheduled >= createMeasure.Offered {
		t.Fatalf("canceled scheduler accounting = %+v, want unscheduled>0 and scheduled<offered", *createMeasure)
	}
	if createMeasure.Dropped != createMeasure.Unscheduled {
		t.Fatalf("dropped %d != unscheduled %d", createMeasure.Dropped, createMeasure.Unscheduled)
	}
	if createMeasure.Offered != createMeasure.Scheduled+createMeasure.Unscheduled {
		t.Fatalf("offered %d != scheduled %d + unscheduled %d", createMeasure.Offered, createMeasure.Scheduled, createMeasure.Unscheduled)
	}
	if createMeasure.Completed != createMeasure.Sent+createMeasure.DispatchTimeout {
		t.Fatalf("completed %d != sent %d + dispatch_timeout %d", createMeasure.Completed, createMeasure.Sent, createMeasure.DispatchTimeout)
	}
	var contextCancelled int
	for _, ec := range m.ErrorCounts {
		if ec.Endpoint == string(EndpointCreate) && ec.Phase == string(PhaseMeasure) && ec.ErrorClass == ErrorClassContextCancelled {
			contextCancelled += ec.Count
		}
	}
	if contextCancelled != createMeasure.Unscheduled {
		t.Fatalf("context_cancelled errors = %d, want unscheduled %d", contextCancelled, createMeasure.Unscheduled)
	}
	findings := Evaluate(spec, m)
	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.Code] = true
	}
	for _, want := range []string{"SCHEDULER_INCOMPLETE", "SCHEDULER_DROP"} {
		if !codes[want] {
			t.Fatalf("canceled scheduling findings %+v missing %s", findings, want)
		}
	}
}
