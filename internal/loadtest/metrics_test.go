package loadtest

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestPercentileNearestRank(t *testing.T) {
	samples := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	cases := []struct {
		p    float64
		want float64
	}{
		{50, 5},
		{95, 10},
		{99, 10},
		{90, 9},
		{100, 10},
		{0, 0},
	}
	for _, tc := range cases {
		if got := PercentileNearestRank(samples, tc.p); got != tc.want {
			t.Errorf("p%v = %v, want %v", tc.p, got, tc.want)
		}
	}
	if got := PercentileNearestRank(nil, 95); got != 0 {
		t.Errorf("p95(nil) = %v, want 0", got)
	}
	// 100 samples 1..100: nearest rank p95 = ceil(0.95*100)=95 -> 95.
	big := make([]float64, 100)
	for i := range big {
		big[i] = float64(i + 1)
	}
	if got := PercentileNearestRank(big, 95); got != 95 {
		t.Errorf("p95(1..100) = %v, want 95", got)
	}
	if got := PercentileNearestRank(big, 99); got != 99 {
		t.Errorf("p99(1..100) = %v, want 99", got)
	}
}

func TestClassifyCompletionMovesPostWindowMeasureToDrain(t *testing.T) {
	windowEnd := time.Date(2026, 12, 16, 12, 0, 15, 0, time.UTC)
	if got := ClassifyCompletion(PhaseMeasure, windowEnd, windowEnd); got != PhaseMeasure {
		t.Fatalf("completion at boundary = %q, want measure", got)
	}
	if got := ClassifyCompletion(PhaseMeasure, windowEnd.Add(time.Millisecond), windowEnd); got != PhaseDrain {
		t.Fatalf("post-window measure = %q, want post_window", got)
	}
	if got := ClassifyCompletion(PhaseWarmup, windowEnd.Add(time.Second), windowEnd); got != PhaseWarmup {
		t.Fatalf("warmup reclassified = %q", got)
	}
	if got := ClassifyCompletion(PhaseMeasure, windowEnd.Add(time.Second), time.Time{}); got != PhaseMeasure {
		t.Fatalf("zero window end reclassified = %q", got)
	}
}

func TestCollectorSeparatesPostWindowDrainAndAudit(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	c := NewCollector(profile)
	c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Status: 202, Duration: 10 * time.Millisecond, Legal: true})
	c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseDrain, Status: 202, Duration: 500 * time.Millisecond, Legal: true})
	c.RecordAudit(AuditObservation{Phase: PhaseMeasure, SentEvents: 50, Accepted: 50, ReceiptOK: true})
	c.RecordAudit(AuditObservation{Phase: PhaseDrain, SentEvents: 50, Accepted: 50, ReceiptOK: true})
	m := c.Metrics(1)
	if m.TotalRequests != 1 || m.LegalRequests != 1 {
		t.Fatalf("measured totals = %d/%d, want 1/1", m.TotalRequests, m.LegalRequests)
	}
	if m.PostWindow.Requests != 1 || m.PostWindow.Legal != 1 {
		t.Fatalf("post-window = %+v, want 1/1", m.PostWindow)
	}
	if m.InteractiveLatency.Count != 1 || m.InteractiveLatency.MaxMS != 10 {
		t.Fatalf("interactive latency included drain: %+v", m.InteractiveLatency)
	}
	if m.AuditIntegrity.SentEvents != 100 || m.AuditIntegrity.ReceiptAccepted != 100 {
		t.Fatalf("audit integrity totals = %+v, want 100 total", m.AuditIntegrity)
	}
	if m.AuditIntegrity.MeasurementSentEvents != 50 || m.AuditIntegrity.MeasurementAccepted != 50 {
		t.Fatalf("measurement audit totals = %+v, want 50", m.AuditIntegrity)
	}
	if m.PostWindow.AuditBatches != 1 || m.PostWindow.AuditAccepted != 50 {
		t.Fatalf("post-window audit = %+v", m.PostWindow)
	}
}

func TestRunWorkloadSlowDrainCannotPass(t *testing.T) {
	base, err := ProfileSpec("smoke")
	if err != nil {
		t.Fatal(err)
	}
	spec := base
	spec.Warmup = 10 * time.Millisecond
	spec.Duration = 100 * time.Millisecond
	spec.HTTPRate = 100
	spec.AuditEventsPerSec = 0
	spec.Weights = map[Endpoint]float64{EndpointCreate: 100}
	spec.Thresholds.MinHTTPRate = 99
	spec.Thresholds.MinAuditEventRate = 0
	spec.Thresholds.EnforceLatency = false
	spec.Thresholds.RequireAuditExact = false
	spec.Thresholds.Require304Correct = false
	spec.Thresholds.RequireETagChange = false
	spec.Thresholds.RequireResourceCap = false
	spec.Thresholds.RequireClean = false
	spec.Thresholds.MaxRequestTimeout = 2 * time.Second
	engine := &roundEngine{
		spec:      spec,
		collector: NewCollector(spec),
		controlledChangeFn: func(context.Context, time.Time) <-chan struct{} {
			done := make(chan struct{})
			close(done)
			return done
		},
	}
	engine.executeFn = func(_ context.Context, endpoint Endpoint, phase Phase) Observation {
		time.Sleep(250 * time.Millisecond)
		return Observation{Endpoint: endpoint, Phase: phase, Status: 202, Duration: 250 * time.Millisecond, Legal: true}
	}
	actualSeconds, wallSeconds, err := engine.runWorkload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := engine.collector.Metrics(actualSeconds)
	m.WallSeconds = wallSeconds
	if m.LegalRequests != 0 {
		t.Fatalf("post-window completions counted as measured legal: %+v", m)
	}
	if m.HTTPThroughput != 0 {
		t.Fatalf("slow drain throughput = %v, want 0", m.HTTPThroughput)
	}
	if m.PostWindow.Requests == 0 {
		t.Fatalf("slow drain produced no post-window requests: %+v", m.PostWindow)
	}
	if wallSeconds <= actualSeconds {
		t.Fatalf("wall %.3fs should exceed actual measured window %.3fs for a slow drain", wallSeconds, actualSeconds)
	}
	findings := Evaluate(spec, m)
	found := false
	for _, finding := range findings {
		if finding.Code == "HTTP_THROUGHPUT" {
			found = true
		}
	}
	if !found {
		t.Fatalf("slow drain findings %+v missing HTTP_THROUGHPUT", findings)
	}
}

func TestCollectorAggregatesAndSeparatesPhases(t *testing.T) {
	profile, _ := ProfileSpec("ci")
	c := NewCollector(profile)
	// Warmup request must not affect measurement counts/latency.
	c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseWarmup, Status: 202, Duration: 9 * time.Second, Legal: true})
	c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Status: 202, Duration: 10 * time.Millisecond, Legal: true})
	c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Status: 202, Duration: 30 * time.Millisecond, Legal: true})
	c.Record(Observation{Endpoint: EndpointStatus, Phase: PhaseMeasure, Status: 304, Duration: 5 * time.Millisecond, Legal: true, Expected304: true, Got304: true})
	c.Record(Observation{Endpoint: EndpointStatus, Phase: PhaseMeasure, Status: 500, Duration: time.Millisecond, Unexpected5xx: true})
	c.Record(Observation{Endpoint: EndpointBundle, Phase: PhaseMeasure, Status: 200, Duration: 20 * time.Millisecond, Legal: true})
	c.Record(Observation{Endpoint: EndpointAudit, Phase: PhaseMeasure, Status: 202, Duration: 40 * time.Millisecond, Legal: true})
	c.RecordAudit(AuditObservation{Phase: PhaseWarmup, SentEvents: 50, Accepted: 50, ReceiptOK: true})
	c.RecordAudit(AuditObservation{Phase: PhaseMeasure, SentEvents: 250, Accepted: 250, ReceiptOK: true})
	m := c.Metrics(10)
	if m.TotalRequests != 6 {
		t.Errorf("measurement total = %d, want 6", m.TotalRequests)
	}
	if m.LegalRequests != 5 || m.FailedRequests != 1 || m.Unexpected5xx != 1 {
		t.Errorf("legal/failed/5xx = %d/%d/%d", m.LegalRequests, m.FailedRequests, m.Unexpected5xx)
	}
	if math.Abs(m.SuccessRate-5.0/6.0) > 1e-9 {
		t.Errorf("success rate = %v", m.SuccessRate)
	}
	if m.Endpoints[string(EndpointCreate)].Requests != 2 {
		t.Errorf("create requests = %d", m.Endpoints[string(EndpointCreate)].Requests)
	}
	if m.InteractiveLatency.Count != 5 {
		t.Errorf("interactive latency count = %d, want 5 (exclude audit)", m.InteractiveLatency.Count)
	}
	if m.AuditLatency.Count != 1 || m.AuditLatency.P95MS != 40 {
		t.Errorf("audit latency = %+v", m.AuditLatency)
	}
	if m.Warmup.Requests != 1 {
		t.Errorf("warmup requests = %d, want 1", m.Warmup.Requests)
	}
	if m.AuditIntegrity.SentEvents != 300 || m.AuditIntegrity.ReceiptAccepted != 300 {
		t.Errorf("audit totals = %+v", m.AuditIntegrity)
	}
	if m.AuditEventsPerSec != 25 {
		t.Errorf("audit events/s = %v, want 25", m.AuditEventsPerSec)
	}
	if math.Abs(m.HTTPThroughput-0.5) > 1e-9 {
		t.Errorf("http throughput = %v, want 0.5", m.HTTPThroughput)
	}
}

func basePassingMetrics() *RoundMetrics {
	profile, _ := ProfileSpec("full")
	c := NewCollector(profile)
	c.RecordOffered(EndpointCreate, PhaseMeasure, 1000)
	for i := 0; i < 1000; i++ {
		c.RecordScheduled(EndpointCreate, PhaseMeasure)
		c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Status: 202, Duration: 10 * time.Millisecond, Legal: true})
	}
	c.RecordAudit(AuditObservation{Phase: PhaseMeasure, SentEvents: 5000, Accepted: 5000, ReceiptOK: true})
	m := c.Metrics(1)
	create := m.Endpoints[string(EndpointCreate)]
	create.ThroughputPerSec = 1000
	m.Endpoints[string(EndpointCreate)] = create
	m.AuditEventsPerSec = 5000
	m.HTTPThroughput = 1000
	m.AuditIntegrity.ExportVerified = true
	m.AuditIntegrity.ExportDeviceEvents = 5000
	m.AuditIntegrity.ExportFiles = 1
	m.ETag = &ETagMetrics{Expected304: 10, Got304: 10, Expected200: 10, Got200: 10}
	m.ETagChange = &ETagChangeResult{Attempted: true, OldETag: `"bundle-1"`, NewETag: `"bundle-2"`, First200OK: true, Next304OK: true}
	m.Resources = &ResourceMetrics{Passed: true}
	m.Cleanup = &CleanupResult{Passed: true}
	m.Diagnostics = []string{}
	return m
}

func TestEvaluatePassingFullProfile(t *testing.T) {
	profile, _ := ProfileSpec("full")
	m := basePassingMetrics()
	findings := Evaluate(profile, m)
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestEvaluateFailsEachThresholdWithDiagnostics(t *testing.T) {
	profile, _ := ProfileSpec("full")
	tests := []struct {
		name   string
		mutate func(*RoundMetrics)
		code   string
	}{
		{"unexpected_5xx", func(m *RoundMetrics) { m.Unexpected5xx = 1 }, "UNEXPECTED_5XX"},
		{"success_rate", func(m *RoundMetrics) { m.LegalRequests = 998; m.TotalRequests = 1000; m.SuccessRate = 0.998 }, "SUCCESS_RATE"},
		{"interactive_p95", func(m *RoundMetrics) { m.InteractiveLatency.P95MS = 251 }, "LATENCY_INTERACTIVE_P95"},
		{"interactive_p99", func(m *RoundMetrics) { m.InteractiveLatency.P99MS = 501 }, "LATENCY_INTERACTIVE_P99"},
		{"audit_p95", func(m *RoundMetrics) { m.AuditLatency.P95MS = 501 }, "LATENCY_AUDIT_P95"},
		{"audit_p99", func(m *RoundMetrics) { m.AuditLatency.P99MS = 1001 }, "LATENCY_AUDIT_P99"},
		{"http_throughput", func(m *RoundMetrics) { m.HTTPThroughput = 989 }, "HTTP_THROUGHPUT"},
		{"audit_throughput", func(m *RoundMetrics) { m.AuditEventsPerSec = 4949 }, "AUDIT_THROUGHPUT"},
		{"audit_lost", func(m *RoundMetrics) { m.AuditIntegrity.Measurement.ReceiptAccepted = 4999 }, "AUDIT_LOSS"},
		{"audit_duplicates", func(m *RoundMetrics) { m.AuditIntegrity.Measurement.ReceiptDuplicates = 1 }, "AUDIT_DUPLICATE"},
		{"audit_rejected", func(m *RoundMetrics) { m.AuditIntegrity.Measurement.ReceiptRejected = 1 }, "AUDIT_REJECTED"},
		{"audit_export", func(m *RoundMetrics) { m.AuditIntegrity.ExportVerified = false }, "AUDIT_EXPORT"},
		{"audit_integrity_errors", func(m *RoundMetrics) { m.AuditIntegrity.Errors = []string{"bad signature"} }, "AUDIT_INTEGRITY"},
		{"etag_304", func(m *RoundMetrics) { m.ETag.Got304 = 9 }, "ETAG_304"},
		{"etag_200", func(m *RoundMetrics) { m.ETag.Got200 = 9 }, "ETAG_200"},
		{"etag_change", func(m *RoundMetrics) { m.ETagChange.NewETag = `"bundle-1"` }, "ETAG_CHANGE"},
		{"etag_change_missing", func(m *RoundMetrics) { m.ETagChange = nil }, "ETAG_CHANGE"},
		{"resource_budget", func(m *RoundMetrics) {
			m.Resources.Passed = false
			m.Resources.Violations = []string{"ca rss exceeded"}
		}, "RESOURCE_BUDGET"},
		{"cleanup", func(m *RoundMetrics) { m.Cleanup.Passed = false; m.Cleanup.Errors = []string{"db rows left"} }, "CLEANUP"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := basePassingMetrics()
			tc.mutate(m)
			findings := Evaluate(profile, m)
			found := false
			for _, f := range findings {
				if f.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatalf("findings %+v do not contain %s", findings, tc.code)
			}
		})
	}
}

func TestEvaluateSmokeDoesNotEnforceLatency(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	c := NewCollector(profile)
	c.RecordOffered(EndpointCreate, PhaseMeasure, 10)
	for i := 0; i < 10; i++ {
		c.RecordScheduled(EndpointCreate, PhaseMeasure)
		c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Status: 202, Duration: 2 * time.Second, Legal: true})
	}
	c.RecordAudit(AuditObservation{Phase: PhaseMeasure, SentEvents: 50, Accepted: 50, ReceiptOK: true})
	m := c.Metrics(1)
	m.AuditEventsPerSec = 100
	m.HTTPThroughput = 50
	create := m.Endpoints[string(EndpointCreate)]
	create.ThroughputPerSec = 50
	m.Endpoints[string(EndpointCreate)] = create
	m.AuditIntegrity.ExportVerified = true
	m.ETag = &ETagMetrics{Expected304: 1, Got304: 1, Expected200: 1, Got200: 1}
	m.ETagChange = &ETagChangeResult{}
	m.Resources = &ResourceMetrics{Passed: true}
	m.Cleanup = &CleanupResult{Passed: true}
	if findings := Evaluate(profile, m); len(findings) != 0 {
		t.Fatalf("smoke latency should not fail: %+v", findings)
	}
}

func TestWarmupAuditErrorsDoNotFailMeasurementIntegrity(t *testing.T) {
	profile, _ := ProfileSpec("full")
	m := basePassingMetrics()
	// Five warmup audit batches timed out after being sent (sent-unaccepted)
	// while the measurement window completed perfectly: audit integrity for
	// the measurement window must PASS.
	m.AuditIntegrity.Warmup = AuditPhaseAccounting{
		ScheduledBatches: 5, ScheduledEvents: 2500,
		SentBatches: 5, SentEvents: 2500,
		ReceiptAccepted: 0, ReceiptErrors: 5, SentUnacceptedEvents: 2500,
	}
	m.AuditIntegrity.SentEvents += 2500
	m.AuditIntegrity.ReceiptAccepted += 0
	m.AuditIntegrity.ReceiptErrors += 5
	if findings := Evaluate(profile, m); len(findings) != 0 {
		t.Fatalf("warmup audit receipt errors leaked into measurement integrity: %+v", findings)
	}

	// A loss in the measurement window must still fail.
	loss := basePassingMetrics()
	loss.AuditIntegrity.Measurement.ReceiptAccepted -= 500
	loss.AuditIntegrity.Measurement.SentUnacceptedEvents = 500
	codes := map[string]bool{}
	for _, f := range Evaluate(profile, loss) {
		codes[f.Code] = true
	}
	if !codes["AUDIT_LOSS"] {
		t.Fatalf("measurement loss findings = %+v, want AUDIT_LOSS", Evaluate(profile, loss))
	}

	// A measurement batch never sent due to dispatch timeout is also loss.
	neverSent := basePassingMetrics()
	neverSent.AuditIntegrity.Measurement.NeverSentBatches = 1
	neverSent.AuditIntegrity.Measurement.NeverSentEvents = 500
	codes = map[string]bool{}
	for _, f := range Evaluate(profile, neverSent) {
		codes[f.Code] = true
	}
	if !codes["AUDIT_LOSS"] {
		t.Fatalf("never-sent measurement batch findings = %+v, want AUDIT_LOSS", Evaluate(profile, neverSent))
	}

	// Measurement duplicates/rejections/receipt errors remain fail-closed.
	for name, mutate := range map[string]func(*AuditIntegrity){
		"AUDIT_DUPLICATE": func(ai *AuditIntegrity) { ai.Measurement.ReceiptDuplicates = 1 },
		"AUDIT_REJECTED":  func(ai *AuditIntegrity) { ai.Measurement.ReceiptRejected = 1 },
		"AUDIT_RECEIPT":   func(ai *AuditIntegrity) { ai.Measurement.ReceiptErrors = 1 },
	} {
		broken := basePassingMetrics()
		mutate(broken.AuditIntegrity)
		found := false
		for _, f := range Evaluate(profile, broken) {
			if f.Code == name {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s not reported for measurement accounting: %+v", name, Evaluate(profile, broken))
		}
	}
}

func TestAuditAccountingReconcilesNeverSentAndSentUnaccepted(t *testing.T) {
	profile, _ := ProfileSpec("full")
	c := NewCollector(profile)
	phase := PhaseMeasure
	c.RecordOffered(EndpointAudit, phase, 3)
	for i := 0; i < 3; i++ {
		c.RecordScheduled(EndpointAudit, phase)
		c.RecordAuditScheduled(phase, 500)
	}
	// Batch 1 accepted.
	c.Record(Observation{Endpoint: EndpointAudit, Phase: phase, Status: 202, Duration: 10 * time.Millisecond, Legal: true})
	c.RecordAudit(AuditObservation{ScheduledPhase: phase, Phase: phase, Status: 202, SentEvents: 500, Accepted: 500, ReceiptOK: true})
	// Batch 2 sent, then timed out without a receipt (sent-unaccepted).
	c.Record(Observation{Endpoint: EndpointAudit, Phase: phase, Status: 0, Duration: 5 * time.Second, Error: "context deadline exceeded"})
	c.RecordAudit(AuditObservation{ScheduledPhase: phase, Phase: phase, SentEvents: 500, ReceiptOK: false, Error: "context deadline exceeded", ErrorClass: ErrorClassTimeout})
	// Batch 3 never acquired a dispatch slot (never-sent, no ledger add).
	c.Record(Observation{Endpoint: EndpointAudit, Phase: phase, Status: 0, Error: "dispatch_timeout: capacity exhausted", ErrorClass: ErrorClassDispatchTimeout})
	c.RecordAuditNeverSent(phase, 500)

	m := c.Metrics(10)
	ai := m.AuditIntegrity
	acc := ai.Measurement
	if acc.ScheduledBatches != 3 || acc.ScheduledEvents != 1500 {
		t.Fatalf("scheduled accounting = %+v, want 3 batches/1500 events", acc)
	}
	if acc.NeverSentBatches != 1 || acc.NeverSentEvents != 500 {
		t.Fatalf("never-sent accounting = %+v, want 1 batch/500 events", acc)
	}
	if acc.SentBatches != 2 || acc.SentEvents != 1000 || acc.ReceiptAccepted != 500 {
		t.Fatalf("sent/accepted accounting = %+v, want 2 batches/1000 sent/500 accepted", acc)
	}
	if acc.ReceiptErrors != 1 || acc.SentUnacceptedEvents != 500 {
		t.Fatalf("receipt error/unaccepted accounting = %+v, want errors=1 unaccepted=500", acc)
	}
	if ai.MeasurementSentEvents != 1000 || ai.MeasurementAccepted != 500 {
		t.Fatalf("legacy measurement totals = sent %d accepted %d", ai.MeasurementSentEvents, ai.MeasurementAccepted)
	}
	if ai.NeverSentBatches != 1 || ai.NeverSentEvents != 500 {
		t.Fatalf("total never-sent = %d/%d", ai.NeverSentBatches, ai.NeverSentEvents)
	}
	offered, scheduled, sent, completed, _, failed, _, dispatchTimeouts, dropped := flowTotals(m.Flow)
	if offered != 3 || scheduled != 3 || sent != 2 || completed != 3 || failed != 2 || dispatchTimeouts != 1 || dropped != 0 {
		t.Fatalf("audit flow = offered %d scheduled %d sent %d completed %d failed %d dispatch_timeout %d dropped %d",
			offered, scheduled, sent, completed, failed, dispatchTimeouts, dropped)
	}
	errs := map[string]int{}
	for _, ec := range m.ErrorCounts {
		if ec.Endpoint == string(EndpointAudit) && ec.Phase == string(PhaseMeasure) {
			errs[ec.ErrorClass] += ec.Count
		}
	}
	if errs[ErrorClassDispatchTimeout] != 1 || errs[ErrorClassTimeout] != 1 {
		t.Fatalf("audit error aggregation = %v, want timeout=1 dispatch_timeout=1", errs)
	}

	// Warmup accounting is separate from measurement accounting.
	c.Record(Observation{Endpoint: EndpointAudit, Phase: PhaseWarmup, Status: 0, Error: "context deadline exceeded"})
	c.RecordAudit(AuditObservation{ScheduledPhase: PhaseWarmup, Phase: PhaseWarmup, SentEvents: 500, ReceiptOK: false, Error: "context deadline exceeded", ErrorClass: ErrorClassTimeout})
	m = c.Metrics(10)
	if m.AuditIntegrity.Warmup.SentEvents != 500 || m.AuditIntegrity.Warmup.ReceiptErrors != 1 || m.AuditIntegrity.Warmup.SentUnacceptedEvents != 500 {
		t.Fatalf("warmup accounting = %+v", m.AuditIntegrity.Warmup)
	}
	if m.AuditIntegrity.Measurement.SentEvents != 1000 || m.AuditIntegrity.Measurement.ReceiptAccepted != 500 {
		t.Fatalf("warmup changed measurement accounting: %+v", m.AuditIntegrity.Measurement)
	}
	if m.AuditIntegrity.Warmup.ReceiptAccepted != 0 || m.AuditIntegrity.SentEvents != 1500 || m.AuditIntegrity.ReceiptAccepted != 500 {
		t.Fatalf("total vs phase accounting mismatch: %+v", m.AuditIntegrity)
	}
}

func TestFailureAggregationByEndpointPhaseClassAndSampleBounds(t *testing.T) {
	profile, _ := ProfileSpec("full")
	c := NewCollector(profile)
	c.RecordOffered(EndpointCreate, PhaseWarmup, 100)
	c.RecordOffered(EndpointCreate, PhaseMeasure, 13)
	c.RecordOffered(EndpointBundle, PhaseMeasure, 2)
	for i := 0; i < 100; i++ {
		c.RecordScheduled(EndpointCreate, PhaseWarmup)
		c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseWarmup, Duration: time.Millisecond, Error: "dial tcp: connection refused"})
	}
	for i := 0; i < 3; i++ {
		c.RecordScheduled(EndpointCreate, PhaseMeasure)
		c.RecordDispatchLag(EndpointCreate, PhaseMeasure, 5*time.Millisecond)
		c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Duration: 5 * time.Second, Error: "context deadline exceeded"})
	}
	for i := 0; i < 2; i++ {
		c.RecordScheduled(EndpointBundle, PhaseMeasure)
		c.Record(Observation{Endpoint: EndpointBundle, Phase: PhaseMeasure, Status: 500, Duration: 50 * time.Millisecond, Error: "unexpected status 500", Unexpected5xx: true})
	}
	for i := 0; i < 10; i++ {
		c.RecordScheduled(EndpointCreate, PhaseMeasure)
		c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Status: 202, Duration: 10 * time.Millisecond, Legal: true})
	}
	m := c.Metrics(10)
	if m.TotalRequests != 15 || m.LegalRequests != 10 || m.FailedRequests != 5 || m.Unexpected5xx != 2 {
		t.Fatalf("measurement totals = total %d legal %d failed %d 5xx %d, want 15/10/5/2", m.TotalRequests, m.LegalRequests, m.FailedRequests, m.Unexpected5xx)
	}
	if m.Warmup.Requests != 100 || m.Warmup.Failed != 100 {
		t.Fatalf("warmup totals = %+v, want 100 requests/100 failed", m.Warmup)
	}
	gotErrors := map[string]int{}
	for _, ec := range m.ErrorCounts {
		gotErrors[ec.Endpoint+"|"+ec.Phase+"|"+ec.ErrorClass] = ec.Count
	}
	wantErrors := map[string]int{
		string(EndpointCreate) + "|warmup|connection":   100,
		string(EndpointCreate) + "|measure|timeout":     3,
		string(EndpointBundle) + "|measure|http_status": 2,
	}
	for key, want := range wantErrors {
		if gotErrors[key] != want {
			t.Errorf("error count %s = %d, want %d (all=%v)", key, gotErrors[key], want, gotErrors)
		}
	}
	// Warmup failures must not consume the bounded measurement failure samples.
	sampleCounts := map[string]int{}
	for _, sample := range m.Failures {
		sampleCounts[string(sample.Endpoint)+"|"+string(sample.Phase)]++
	}
	if sampleCounts[string(EndpointCreate)+"|measure"] != 3 {
		t.Fatalf("measurement failure samples = %d, want 3 (warmup starved samples: %v)", sampleCounts[string(EndpointCreate)+"|measure"], sampleCounts)
	}
	if sampleCounts[string(EndpointCreate)+"|warmup"] > maxFailureSamplesPerEndpointPhase {
		t.Fatalf("warmup failure samples unbounded: %d", sampleCounts[string(EndpointCreate)+"|warmup"])
	}
	if len(m.Failures) > maxFailureSamplesPerEndpointPhase*len(Endpoints)*len(phaseOrder) {
		t.Fatalf("total failure samples unbounded: %d", len(m.Failures))
	}
	foundCreateFlow := false
	for _, flow := range m.Flow {
		if flow.Endpoint == string(EndpointCreate) && flow.Phase == string(PhaseMeasure) {
			foundCreateFlow = true
			if flow.Offered != 13 || flow.Scheduled != 13 || flow.Sent != 13 || flow.Completed != 13 || flow.Legal != 10 || flow.Failed != 3 || flow.Timeout != 3 || flow.DispatchTimeout != 0 || flow.Dropped != 0 {
				t.Fatalf("create measure flow = %+v", flow)
			}
			if flow.DispatchLagSamples != 3 || flow.DispatchLagMaxMS != 5 || flow.DispatchLagAvgMS != 5 {
				t.Fatalf("dispatch lag diagnostics = %+v", flow)
			}
		}
	}
	if !foundCreateFlow {
		t.Fatalf("create measure flow row missing: %+v", m.Flow)
	}
	if m.LatencyBasis == "" {
		t.Fatal("latency denominator basis not documented in metrics")
	}
}

func TestEvaluateFailsDispatchTimeoutAndSchedulerDropInAnyPhase(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	m := basePassingMetrics()
	m.Flow = []FlowCounts{{Endpoint: string(EndpointCreate), Phase: string(PhaseWarmup), Offered: 1, Scheduled: 1, Completed: 1, Failed: 1, DispatchTimeout: 1}}
	found := false
	for _, f := range Evaluate(profile, m) {
		if f.Code == "DISPATCH_TIMEOUT" {
			found = true
		}
	}
	if !found {
		t.Fatalf("dispatch_timeout did not fail round: %+v", Evaluate(profile, m))
	}
	m2 := basePassingMetrics()
	m2.Flow = []FlowCounts{{Endpoint: string(EndpointCreate), Phase: string(PhaseMeasure), Offered: 1, Scheduled: 1, Dropped: 1}}
	found = false
	for _, f := range Evaluate(profile, m2) {
		if f.Code == "SCHEDULER_DROP" {
			found = true
		}
	}
	if !found {
		t.Fatalf("scheduler drop did not fail round: %+v", Evaluate(profile, m2))
	}
}
