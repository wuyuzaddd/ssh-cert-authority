package loadtest

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// Phase separates warmup traffic (excluded from statistical thresholds) from
// the measured window.
type Phase string

const (
	PhaseWarmup  Phase = "warmup"
	PhaseMeasure Phase = "measure"
	// PhaseDrain is a measured-phase request that completed after the fixed
	// measurement window closed. It is reported separately and excluded from
	// measured legal/throughput/latency statistics so a slow drain cannot pass.
	PhaseDrain Phase = "post_window"
)

// Observation is one completed (or failed) external HTTP request.
type Observation struct {
	Endpoint      Endpoint
	Phase         Phase
	Status        int
	Duration      time.Duration
	Legal         bool
	Expected304   bool
	Got304        bool
	Unexpected5xx bool
	Error         string
	RequestID     string
	// CompletedAt is the wall-clock completion time used to classify a request
	// that finishes after the fixed measurement window as post-window drain.
	CompletedAt time.Time
}

// AuditObservation is one POST /v1/audit/events receipt outcome.
type AuditObservation struct {
	Phase      Phase
	SentEvents int
	Accepted   int64
	Duplicates int64
	Rejected   int
	ReceiptOK  bool
	Error      string
}

// EndpointMetrics is the per-endpoint aggregate for the measured window.
type EndpointMetrics struct {
	Requests         int            `json:"requests"`
	Legal            int            `json:"legal"`
	Failed           int            `json:"failed"`
	Unexpected5xx    int            `json:"unexpected_5xx"`
	StatusCounts     map[string]int `json:"status_counts"`
	Latency          LatencyMetrics `json:"latency_ms"`
	ThroughputPerSec float64        `json:"throughput_per_sec"`
}

// LatencyMetrics holds nearest-rank percentiles in milliseconds.
type LatencyMetrics struct {
	Count int     `json:"count"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	P99MS float64 `json:"p99_ms"`
	MaxMS float64 `json:"max_ms"`
}

// PhaseMetrics records warmup counts without mixing them into measurement
// statistics.
type PhaseMetrics struct {
	Requests      int            `json:"requests"`
	Legal         int            `json:"legal"`
	Failed        int            `json:"failed"`
	Unexpected5xx int            `json:"unexpected_5xx"`
	StatusCounts  map[string]int `json:"status_counts"`
	AuditBatches  int            `json:"audit_batches"`
	AuditAccepted int64          `json:"audit_accepted"`
}

// AuditIntegrity is the audit-acceptance and export/chain verification result.
// EventsSent/ReceiptAccepted cover warmup and measurement; throughput uses
// MeasurementAccepted only.
type AuditIntegrity struct {
	Batches               int      `json:"batches"`
	SentEvents            int64    `json:"events_sent"`
	ReceiptAccepted       int64    `json:"receipt_accepted"`
	ReceiptDuplicates     int64    `json:"receipt_duplicates"`
	ReceiptRejected       int64    `json:"receipt_rejected"`
	ReceiptErrors         int      `json:"receipt_errors"`
	MeasurementBatches    int      `json:"measurement_batches"`
	MeasurementSentEvents int64    `json:"measurement_events_sent"`
	MeasurementAccepted   int64    `json:"measurement_events_accepted"`
	SentUnique            int64    `json:"sent_unique"`
	ExportVerified        bool     `json:"export_verified"`
	ExportFiles           int      `json:"export_files"`
	ExportDeviceBatches   int      `json:"export_device_batches"`
	ExportDeviceEvents    int64    `json:"export_device_events"`
	Missing               int64    `json:"missing"`
	Duplicates            int64    `json:"duplicates"`
	Extra                 int64    `json:"extra"`
	ChainHeadSeq          int64    `json:"chain_head_seq"`
	ChainHeadHash         string   `json:"chain_head_hash"`
	Errors                []string `json:"errors,omitempty"`
}

// ETagMetrics counts conditional-request outcomes for bundle/KRL/status.
type ETagMetrics struct {
	Expected304           int      `json:"expected_304"`
	Got304                int      `json:"got_304"`
	Expected200           int      `json:"expected_200"`
	Got200                int      `json:"got_200"`
	ConditionalRequests   int      `json:"conditional_requests"`
	UnconditionalRequests int      `json:"unconditional_requests"`
	BundleConditional     int      `json:"bundle_conditional"`
	KRL                   int      `json:"krl_requests"`
	StatusConditional     int      `json:"status_conditional"`
	Violations            []string `json:"violations,omitempty"`
}

// ETagChangeResult records the controlled mid-measurement bundle update and
// the 200 -> 304 toggle it must produce.
type ETagChangeResult struct {
	Attempted  bool   `json:"attempted"`
	OldETag    string `json:"old_etag,omitempty"`
	NewETag    string `json:"new_etag,omitempty"`
	First200OK bool   `json:"first_200_ok"`
	Next304OK  bool   `json:"next_304_ok"`
	Error      string `json:"error,omitempty"`
}

// ResourceMetrics is filled by the process/cgroup sampler.
type ResourceMetrics struct {
	Passed     bool                `json:"passed"`
	Violations []string            `json:"violations,omitempty"`
	Components []ComponentResource `json:"components,omitempty"`
	Storage    *StorageMetrics     `json:"storage,omitempty"`
}

// ComponentResource is the observed peak of one component/process group.
type ComponentResource struct {
	Name         string  `json:"name"`
	PID          int     `json:"pid,omitempty"`
	PeakRSSBytes uint64  `json:"peak_rss_bytes"`
	MaxRSSBytes  uint64  `json:"max_rss_bytes"`
	PeakCPUCores float64 `json:"peak_cpu_cores"`
	MaxCPUCores  float64 `json:"max_cpu_cores"`
	OOM          bool    `json:"oom"`
	Restarted    bool    `json:"restarted"`
	Samples      int     `json:"samples"`
}

// StorageMetrics records local disk usage during the run. Sampling errors and
// a missing/zero free-space reading fail closed (FreeBytesValid=false).
type StorageMetrics struct {
	PostgresDataBytes uint64   `json:"postgres_data_bytes"`
	TempBytes         uint64   `json:"temp_bytes"`
	TotalPeakBytes    uint64   `json:"total_peak_bytes"`
	FreeBytes         uint64   `json:"free_bytes_at_end"`
	FreeBytesValid    bool     `json:"free_bytes_valid"`
	PostgresDataMax   uint64   `json:"postgres_data_max_bytes,omitempty"`
	TempMax           uint64   `json:"temp_max_bytes,omitempty"`
	TotalMax          uint64   `json:"total_max_bytes,omitempty"`
	FreeMin           uint64   `json:"free_min_bytes,omitempty"`
	Errors            []string `json:"errors,omitempty"`
}

// CleanupResult records transient-state/database/local-stage cleanup at round
// end.
type CleanupResult struct {
	Passed            bool     `json:"passed"`
	RowsRemoved       int64    `json:"transient_rows_removed"`
	Vacuumed          bool     `json:"vacuumed"`
	Checkpointed      bool     `json:"checkpointed"`
	LocalStageRemoved bool     `json:"local_stage_removed"`
	DBBytesBefore     int64    `json:"db_bytes_before"`
	DBBytesAfter      int64    `json:"db_bytes_after"`
	Errors            []string `json:"errors,omitempty"`
}

// RequestFailure is a bounded diagnostic sample of failed requests.
type RequestFailure struct {
	Endpoint   Endpoint `json:"endpoint"`
	Phase      Phase    `json:"phase"`
	Status     int      `json:"status"`
	Error      string   `json:"error,omitempty"`
	RequestID  string   `json:"request_id,omitempty"`
	DurationMS float64  `json:"duration_ms"`
}

// Finding is one failed assertion.
type Finding struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// RoundMetrics is the machine-readable result of one measured round.
type RoundMetrics struct {
	ActualSeconds      float64                    `json:"actual_seconds"`
	ConfiguredSeconds  float64                    `json:"configured_seconds"`
	WallSeconds        float64                    `json:"wall_seconds"`
	TotalRequests      int                        `json:"total_requests"`
	LegalRequests      int                        `json:"legal_requests"`
	FailedRequests     int                        `json:"failed_requests"`
	Unexpected5xx      int                        `json:"unexpected_5xx"`
	SuccessRate        float64                    `json:"success_rate"`
	HTTPThroughput     float64                    `json:"http_throughput_per_sec"`
	AuditEventsPerSec  float64                    `json:"audit_events_per_sec"`
	Endpoints          map[string]EndpointMetrics `json:"endpoints"`
	InteractiveLatency LatencyMetrics             `json:"interactive_latency_ms"`
	AuditLatency       LatencyMetrics             `json:"audit_latency_ms"`
	Warmup             PhaseMetrics               `json:"warmup"`
	PostWindow         PhaseMetrics               `json:"post_window"`
	AuditIntegrity     *AuditIntegrity            `json:"audit_integrity,omitempty"`
	ETag               *ETagMetrics               `json:"etag,omitempty"`
	ETagChange         *ETagChangeResult          `json:"etag_change,omitempty"`
	Resources          *ResourceMetrics           `json:"resources,omitempty"`
	Cleanup            *CleanupResult             `json:"cleanup,omitempty"`
	Failures           []RequestFailure           `json:"failure_samples,omitempty"`
	Diagnostics        []string                   `json:"diagnostics,omitempty"`
	Findings           []Finding                  `json:"findings,omitempty"`
	Passed             bool                       `json:"passed"`
}

type endpointAccumulator struct {
	requests      int
	legal         int
	failed        int
	unexpected5xx int
	statusCounts  map[int]int
	latencies     []float64 // milliseconds
}

type phaseAccumulator struct {
	requests      int
	legal         int
	failed        int
	unexpected5xx int
	statusCounts  map[int]int
	auditBatches  int
	auditAccepted int64
}

// Collector aggregates observations under a mutex so concurrent endpoint
// workers can record without holding per-request result slices.
type Collector struct {
	profile          BenchmarkProfile
	mu               sync.Mutex
	measureEndpoints map[Endpoint]*endpointAccumulator
	measureTotal     int
	measureLegal     int
	measureFailed    int
	measure5xx       int
	interactiveLat   []float64
	auditLat         []float64
	warmup           phaseAccumulator
	postWindow       phaseAccumulator
	auditBatches     int
	auditSent        int64
	auditAccepted    int64
	auditDuplicates  int64
	auditRejected    int64
	auditErrors      int
	measureBatches   int
	measureSent      int64
	measureAccepted  int64
	failures         []RequestFailure
	diagnostics      []string
}

// NewCollector creates an empty collector for profile.
func NewCollector(profile BenchmarkProfile) *Collector {
	return &Collector{
		profile:          profile,
		measureEndpoints: make(map[Endpoint]*endpointAccumulator),
		warmup: phaseAccumulator{
			statusCounts: make(map[int]int),
		},
		postWindow: phaseAccumulator{
			statusCounts: make(map[int]int),
		},
	}
}

// ClassifyCompletion maps a measured-phase request that completed after the
// fixed measurement window to PhaseDrain. Warmup and already-classified
// requests are unchanged.
func ClassifyCompletion(phase Phase, completedAt, windowEnd time.Time) Phase {
	if phase == PhaseMeasure && !windowEnd.IsZero() && completedAt.After(windowEnd) {
		return PhaseDrain
	}
	return phase
}

func recordPhase(acc *phaseAccumulator, obs Observation) {
	acc.requests++
	acc.statusCounts[obs.Status]++
	if obs.Error != "" {
		acc.failed++
	} else if obs.Legal {
		acc.legal++
	} else {
		acc.failed++
	}
	if obs.Unexpected5xx {
		acc.unexpected5xx++
	}
}

func (c *Collector) endpointAccumulator(endpoint Endpoint) *endpointAccumulator {
	acc := c.measureEndpoints[endpoint]
	if acc == nil {
		acc = &endpointAccumulator{statusCounts: make(map[int]int)}
		c.measureEndpoints[endpoint] = acc
	}
	return acc
}

// Record adds one request outcome. Warmup outcomes are counted separately and
// never contribute to measured latency or success statistics.
func (c *Collector) Record(obs Observation) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if obs.Phase == PhaseWarmup || obs.Phase == PhaseDrain {
		if obs.Phase == PhaseWarmup {
			recordPhase(&c.warmup, obs)
		} else {
			recordPhase(&c.postWindow, obs)
		}
		if !obs.Legal && len(c.failures) < maxFailureSamples {
			c.failures = append(c.failures, RequestFailure{
				Endpoint: obs.Endpoint, Phase: obs.Phase, Status: obs.Status,
				Error: obs.Error, RequestID: obs.RequestID,
				DurationMS: durationMS(obs.Duration),
			})
		}
		return
	}

	acc := c.endpointAccumulator(obs.Endpoint)
	acc.requests++
	acc.statusCounts[obs.Status]++
	c.measureTotal++
	if obs.Error != "" {
		acc.failed++
		c.measureFailed++
	} else if obs.Legal {
		acc.legal++
		c.measureLegal++
	} else {
		acc.failed++
		c.measureFailed++
	}
	if obs.Unexpected5xx {
		acc.unexpected5xx++
		c.measure5xx++
	}
	if obs.Duration > 0 {
		ms := durationMS(obs.Duration)
		acc.latencies = append(acc.latencies, ms)
		if obs.Endpoint == EndpointAudit {
			c.auditLat = append(c.auditLat, ms)
		} else {
			c.interactiveLat = append(c.interactiveLat, ms)
		}
	}
	if !obs.Legal && len(c.failures) < maxFailureSamples {
		c.failures = append(c.failures, RequestFailure{
			Endpoint: obs.Endpoint, Phase: obs.Phase, Status: obs.Status,
			Error: obs.Error, RequestID: obs.RequestID,
			DurationMS: durationMS(obs.Duration),
		})
	}
}

const maxFailureSamples = 50

// RecordAudit adds one audit batch receipt outcome. Integrity totals include
// warmup+measurement; measurement counters drive throughput.
func (c *Collector) RecordAudit(obs AuditObservation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.auditBatches++
	c.auditSent += int64(obs.SentEvents)
	c.auditAccepted += obs.Accepted
	c.auditDuplicates += obs.Duplicates
	c.auditRejected += int64(obs.Rejected)
	if !obs.ReceiptOK {
		c.auditErrors++
		if len(c.failures) < maxFailureSamples {
			c.failures = append(c.failures, RequestFailure{
				Endpoint: EndpointAudit, Phase: obs.Phase, Error: obs.Error,
			})
		}
	}
	switch obs.Phase {
	case PhaseWarmup:
		c.warmup.auditBatches++
		c.warmup.auditAccepted += obs.Accepted
		return
	case PhaseDrain:
		c.postWindow.auditBatches++
		c.postWindow.auditAccepted += obs.Accepted
		return
	}
	c.measureBatches++
	c.measureSent += int64(obs.SentEvents)
	c.measureAccepted += obs.Accepted
}

// AddDiagnostic records a harness diagnostic line in the report.
func (c *Collector) AddDiagnostic(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.diagnostics = append(c.diagnostics, fmt.Sprintf(format, args...))
}

// PercentileNearestRank returns the nearest-rank percentile (p in [0,100]) of
// unsorted samples. Empty input returns 0.
func PercentileNearestRank(samples []float64, p float64) float64 {
	if len(samples) == 0 || p <= 0 {
		return 0
	}
	ordered := append([]float64(nil), samples...)
	sort.Float64s(ordered)
	if p >= 100 {
		return ordered[len(ordered)-1]
	}
	rank := int(math.Ceil(p / 100 * float64(len(ordered))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(ordered) {
		rank = len(ordered)
	}
	return ordered[rank-1]
}

func durationMS(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func latencyMetrics(samples []float64) LatencyMetrics {
	if len(samples) == 0 {
		return LatencyMetrics{}
	}
	max := 0.0
	for _, sample := range samples {
		if sample > max {
			max = sample
		}
	}
	return LatencyMetrics{
		Count: len(samples),
		P50MS: PercentileNearestRank(samples, 50),
		P95MS: PercentileNearestRank(samples, 95),
		P99MS: PercentileNearestRank(samples, 99),
		MaxMS: max,
	}
}

// Metrics snapshots the collected statistics. actualSeconds is the measured
// window wall duration used for throughput.
func (c *Collector) Metrics(actualSeconds float64) *RoundMetrics {
	c.mu.Lock()
	defer c.mu.Unlock()
	if actualSeconds <= 0 {
		actualSeconds = c.profile.Duration.Seconds()
	}
	m := &RoundMetrics{
		ActualSeconds:      actualSeconds,
		ConfiguredSeconds:  c.profile.Duration.Seconds(),
		TotalRequests:      c.measureTotal,
		LegalRequests:      c.measureLegal,
		FailedRequests:     c.measureFailed,
		Unexpected5xx:      c.measure5xx,
		Endpoints:          make(map[string]EndpointMetrics, len(Endpoints)),
		InteractiveLatency: latencyMetrics(c.interactiveLat),
		AuditLatency:       latencyMetrics(c.auditLat),
		Warmup: PhaseMetrics{
			Requests:      c.warmup.requests,
			Legal:         c.warmup.legal,
			Failed:        c.warmup.failed,
			Unexpected5xx: c.warmup.unexpected5xx,
			StatusCounts:  statusCountsString(c.warmup.statusCounts),
			AuditBatches:  c.warmup.auditBatches,
			AuditAccepted: c.warmup.auditAccepted,
		},
		PostWindow: PhaseMetrics{
			Requests:      c.postWindow.requests,
			Legal:         c.postWindow.legal,
			Failed:        c.postWindow.failed,
			Unexpected5xx: c.postWindow.unexpected5xx,
			StatusCounts:  statusCountsString(c.postWindow.statusCounts),
			AuditBatches:  c.postWindow.auditBatches,
			AuditAccepted: c.postWindow.auditAccepted,
		},
		AuditIntegrity: &AuditIntegrity{
			Batches:               c.auditBatches,
			SentEvents:            c.auditSent,
			ReceiptAccepted:       c.auditAccepted,
			ReceiptDuplicates:     c.auditDuplicates,
			ReceiptRejected:       c.auditRejected,
			ReceiptErrors:         c.auditErrors,
			MeasurementBatches:    c.measureBatches,
			MeasurementSentEvents: c.measureSent,
			MeasurementAccepted:   c.measureAccepted,
		},
		Failures:    append([]RequestFailure(nil), c.failures...),
		Diagnostics: append([]string(nil), c.diagnostics...),
	}
	if c.measureTotal > 0 {
		m.SuccessRate = float64(c.measureLegal) / float64(c.measureTotal)
	}
	if actualSeconds > 0 {
		m.HTTPThroughput = float64(c.measureLegal) / actualSeconds
		m.AuditEventsPerSec = float64(c.measureAccepted) / actualSeconds
	}
	for _, endpoint := range Endpoints {
		acc := c.measureEndpoints[endpoint]
		if acc == nil {
			m.Endpoints[string(endpoint)] = EndpointMetrics{StatusCounts: map[string]int{}}
			continue
		}
		em := EndpointMetrics{
			Requests:      acc.requests,
			Legal:         acc.legal,
			Failed:        acc.failed,
			Unexpected5xx: acc.unexpected5xx,
			StatusCounts:  statusCountsString(acc.statusCounts),
			Latency:       latencyMetrics(acc.latencies),
		}
		if actualSeconds > 0 {
			em.ThroughputPerSec = float64(acc.legal) / actualSeconds
		}
		m.Endpoints[string(endpoint)] = em
	}
	return m
}

func statusCountsString(in map[int]int) map[string]int {
	out := make(map[string]int, len(in))
	for status, count := range in {
		out[fmt.Sprintf("%d", status)] = count
	}
	return out
}

// Evaluate applies every threshold for profile to one completed round. It
// returns one Finding per failed assertion; an empty slice means PASS.
func Evaluate(profile BenchmarkProfile, m *RoundMetrics) []Finding {
	var findings []Finding
	add := func(code, format string, args ...any) {
		findings = append(findings, Finding{Code: code, Message: fmt.Sprintf(format, args...)})
	}
	if m == nil {
		return []Finding{{Code: "NO_METRICS", Message: "round produced no metrics"}}
	}
	th := profile.Thresholds
	if m.Unexpected5xx > th.MaxUnexpected5xx {
		add("UNEXPECTED_5XX", "unexpected 5xx = %d, want <= %d", m.Unexpected5xx, th.MaxUnexpected5xx)
	}
	if m.PostWindow.Unexpected5xx > th.MaxUnexpected5xx {
		add("UNEXPECTED_5XX", "post-window unexpected 5xx = %d, want <= %d", m.PostWindow.Unexpected5xx, th.MaxUnexpected5xx)
	}
	if m.SuccessRate < th.MinSuccessRate {
		add("SUCCESS_RATE", "legal success rate = %.6f, want >= %.6f", m.SuccessRate, th.MinSuccessRate)
	}
	if th.EnforceLatency {
		if m.InteractiveLatency.P95MS > th.InteractiveP95MS {
			add("LATENCY_INTERACTIVE_P95", "interactive p95 = %.2f ms, want <= %.2f ms", m.InteractiveLatency.P95MS, th.InteractiveP95MS)
		}
		if m.InteractiveLatency.P99MS > th.InteractiveP99MS {
			add("LATENCY_INTERACTIVE_P99", "interactive p99 = %.2f ms, want <= %.2f ms", m.InteractiveLatency.P99MS, th.InteractiveP99MS)
		}
		if m.AuditLatency.P95MS > th.AuditP95MS {
			add("LATENCY_AUDIT_P95", "audit p95 = %.2f ms, want <= %.2f ms", m.AuditLatency.P95MS, th.AuditP95MS)
		}
		if m.AuditLatency.P99MS > th.AuditP99MS {
			add("LATENCY_AUDIT_P99", "audit p99 = %.2f ms, want <= %.2f ms", m.AuditLatency.P99MS, th.AuditP99MS)
		}
	}
	if m.HTTPThroughput < th.MinHTTPRate {
		add("HTTP_THROUGHPUT", "legal throughput = %.2f req/s, want >= %.2f req/s", m.HTTPThroughput, th.MinHTTPRate)
	}
	if m.AuditEventsPerSec < th.MinAuditEventRate {
		add("AUDIT_THROUGHPUT", "audit event throughput = %.2f events/s, want >= %.2f events/s", m.AuditEventsPerSec, th.MinAuditEventRate)
	}
	if th.RequireAuditExact {
		ai := m.AuditIntegrity
		if ai == nil {
			add("AUDIT_INTEGRITY", "audit integrity metrics missing")
		} else {
			if ai.SentEvents != ai.ReceiptAccepted {
				add("AUDIT_LOSS", "sent unique events = %d, receipt accepted sum = %d", ai.SentEvents, ai.ReceiptAccepted)
			}
			if ai.ReceiptDuplicates != 0 {
				add("AUDIT_DUPLICATE", "receipt duplicates = %d, want 0", ai.ReceiptDuplicates)
			}
			if ai.ReceiptRejected != 0 {
				add("AUDIT_REJECTED", "receipt rejected = %d, want 0", ai.ReceiptRejected)
			}
			if ai.ReceiptErrors != 0 {
				add("AUDIT_RECEIPT", "audit receipt errors = %d, want 0", ai.ReceiptErrors)
			}
			if !ai.ExportVerified {
				add("AUDIT_EXPORT", "audit export/chain verification did not pass")
			}
			if len(ai.Errors) > 0 {
				add("AUDIT_INTEGRITY", "audit integrity errors: %v", ai.Errors)
			}
		}
	}
	if th.Require304Correct {
		if m.ETag == nil {
			add("ETAG_MISSING", "ETag/304 metrics missing")
		} else {
			if m.ETag.Violations != nil && len(m.ETag.Violations) > 0 {
				add("ETAG_CORRECTNESS", "ETag/304 violations: %v", m.ETag.Violations)
			}
			if m.ETag.Expected304 == 0 {
				add("ETAG_304", "no expected-304 conditional requests were observed")
			}
			if m.ETag.Got304 != m.ETag.Expected304 {
				add("ETAG_304", "expected 304 requests = %d, got 304 = %d", m.ETag.Expected304, m.ETag.Got304)
			}
			if m.ETag.Expected200 > 0 && m.ETag.Got200 != m.ETag.Expected200 {
				add("ETAG_200", "expected 200 full/conditional-miss requests = %d, got 200 = %d", m.ETag.Expected200, m.ETag.Got200)
			}
		}
	}
	if th.RequireETagChange {
		change := m.ETagChange
		if change == nil || !change.Attempted {
			add("ETAG_CHANGE", "controlled mid-measurement ETag change was not attempted")
		} else if change.Error != "" || change.OldETag == "" || change.NewETag == "" || change.OldETag == change.NewETag || !change.First200OK || !change.Next304OK {
			add("ETAG_CHANGE", "controlled ETag change failed: %+v", *change)
		}
	}
	if th.RequireResourceCap {
		if m.Resources == nil {
			add("RESOURCE_BUDGET", "resource metrics missing")
		} else if !m.Resources.Passed {
			add("RESOURCE_BUDGET", "resource budget exceeded: %v", m.Resources.Violations)
		}
	}
	if th.RequireClean {
		if m.Cleanup == nil {
			add("CLEANUP", "cleanup result missing")
		} else if !m.Cleanup.Passed {
			add("CLEANUP", "cleanup failed: %v", m.Cleanup.Errors)
		}
	}
	return findings
}
