package loadtest

import (
	"fmt"
	"math"
	"sort"
	"strings"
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

// Machine-readable error classes used by failure aggregation. Every failed
// request outcome is counted under exactly one class in
// RoundMetrics.ErrorCounts and RoundMetrics.RequestFlow.
const (
	ErrorClassTimeout          = "timeout"
	ErrorClassConnection       = "connection"
	ErrorClassDispatchTimeout  = "dispatch_timeout"
	ErrorClassHTTPStatus       = "http_status"
	ErrorClassAuditReceipt     = "audit_receipt"
	ErrorClassValidation       = "validation"
	ErrorClassHarness          = "harness_error"
	ErrorClassContextCancelled = "context_cancelled"
)

var phaseOrder = []Phase{PhaseWarmup, PhaseMeasure, PhaseDrain}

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
	ErrorClass    string
	RequestID     string
	// CompletedAt is the wall-clock completion time used to classify a request
	// that finishes after the fixed measurement window as post-window drain.
	CompletedAt time.Time
}

// AuditObservation is one POST /v1/audit/events receipt outcome.
type AuditObservation struct {
	Phase          Phase
	ScheduledPhase Phase
	Status         int
	SentEvents     int
	Accepted       int64
	Duplicates     int64
	Rejected       int
	ReceiptOK      bool
	Error          string
	ErrorClass     string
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

// PhaseMetrics records warmup/post-window counts without mixing them into
// measurement statistics.
type PhaseMetrics struct {
	Requests      int            `json:"requests"`
	Legal         int            `json:"legal"`
	Failed        int            `json:"failed"`
	Unexpected5xx int            `json:"unexpected_5xx"`
	StatusCounts  map[string]int `json:"status_counts"`
	AuditBatches  int            `json:"audit_batches"`
	AuditAccepted int64          `json:"audit_accepted"`
}

// AuditPhaseAccounting reconciles scheduled, never-sent (dispatch timeout)
// and sent/receipt outcomes for one audit phase. Sent is incremented only when
// the batch was actually sent (ledger added before the HTTP attempt); a
// dispatch timeout before execution increments NeverSent and is never added to
// the ledger, so scheduled = sent + never_sent (+ pre-send build errors
// counted in receipt errors).
type AuditPhaseAccounting struct {
	ScheduledBatches     int   `json:"scheduled_batches"`
	ScheduledEvents      int64 `json:"scheduled_events"`
	NeverSentBatches     int   `json:"never_sent_dispatch_timeout_batches"`
	NeverSentEvents      int64 `json:"never_sent_dispatch_timeout_events"`
	SentBatches          int   `json:"sent_batches"`
	SentEvents           int64 `json:"sent_events"`
	ReceiptAccepted      int64 `json:"receipt_accepted"`
	ReceiptDuplicates    int64 `json:"receipt_duplicates"`
	ReceiptRejected      int64 `json:"receipt_rejected"`
	ReceiptErrors        int   `json:"receipt_errors"`
	SentUnacceptedEvents int64 `json:"sent_unaccepted_events"`
}

// AuditIntegrity is the audit-acceptance and export/chain verification result.
// Measurement accounting is authoritative for the §4 audit-integrity
// assertions; warmup and post-window outcomes are reported separately and do
// not fail measurement integrity.
type AuditIntegrity struct {
	Batches                int                  `json:"batches"`
	SentEvents             int64                `json:"events_sent"`
	ReceiptAccepted        int64                `json:"receipt_accepted"`
	ReceiptDuplicates      int64                `json:"receipt_duplicates"`
	ReceiptRejected        int64                `json:"receipt_rejected"`
	ReceiptErrors          int                  `json:"receipt_errors"`
	MeasurementBatches     int                  `json:"measurement_batches"`
	MeasurementSentEvents  int64                `json:"measurement_events_sent"`
	MeasurementAccepted    int64                `json:"measurement_events_accepted"`
	MeasurementSentUnique  int64                `json:"measurement_sent_unique"`
	MeasurementExported    int64                `json:"measurement_exported_events"`
	NonMeasurementExported int64                `json:"non_measurement_exported_events"`
	SentUnique             int64                `json:"sent_unique"`
	ExportVerified         bool                 `json:"export_verified"`
	ExportFiles            int                  `json:"export_files"`
	ExportDeviceBatches    int                  `json:"export_device_batches"`
	ExportDeviceEvents     int64                `json:"export_device_events"`
	Missing                int64                `json:"missing"`
	Duplicates             int64                `json:"duplicates"`
	Extra                  int64                `json:"extra"`
	ChainHeadSeq           int64                `json:"chain_head_seq"`
	ChainHeadHash          string               `json:"chain_head_hash"`
	Warmup                 AuditPhaseAccounting `json:"warmup_accounting"`
	Measurement            AuditPhaseAccounting `json:"measurement_accounting"`
	PostWindow             AuditPhaseAccounting `json:"post_window_accounting"`
	NeverSentBatches       int                  `json:"never_sent_dispatch_timeout_batches"`
	NeverSentEvents        int64                `json:"never_sent_dispatch_timeout_events"`
	Errors                 []string             `json:"errors,omitempty"`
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
	Window     *ResourceWindow     `json:"window,omitempty"`
	Anomalies  []string            `json:"sampling_anomalies,omitempty"`
	Violations []string            `json:"violations,omitempty"`
	Components []ComponentResource `json:"components,omitempty"`
	Storage    *StorageMetrics     `json:"storage,omitempty"`
}

// ComponentResource is the observed peak of one component/process group.
// PeakRSSBytes/PeakCPUCores/Samples/MeasurementSamples are measurement-window
// values used for budgets; Phases carries warmup/post_window/export_verify/
// cleanup peaks separately.
type ComponentResource struct {
	Name                      string                          `json:"name"`
	PID                       int                             `json:"pid,omitempty"`
	PeakRSSBytes              uint64                          `json:"peak_rss_bytes"`
	MaxRSSBytes               uint64                          `json:"max_rss_bytes"`
	PeakCPUCores              float64                         `json:"peak_cpu_cores"`
	RawPeakCPUCores           float64                         `json:"raw_peak_cpu_cores"`
	RawPeakCPUToleranceCores  float64                         `json:"raw_peak_cpu_tolerance_cores,omitempty"`
	MaxCPUCores               float64                         `json:"max_cpu_cores"`
	FullRoundPeakRSSBytes     uint64                          `json:"full_round_peak_rss_bytes,omitempty"`
	CumulativeMemoryPeakBytes uint64                          `json:"cumulative_memory_peak_bytes,omitempty"`
	OOM                       bool                            `json:"oom"`
	Restarted                 bool                            `json:"restarted"`
	Samples                   int                             `json:"samples"`
	MeasurementSamples        int                             `json:"measurement_samples"`
	Phases                    map[string]PhaseResourceMetrics `json:"phases,omitempty"`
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
	ErrorClass string   `json:"error_class,omitempty"`
	Error      string   `json:"error,omitempty"`
	RequestID  string   `json:"request_id,omitempty"`
	DurationMS float64  `json:"duration_ms"`
}

// ErrorCount is one endpoint x phase x error-class aggregate.
type ErrorCount struct {
	Endpoint   string `json:"endpoint"`
	Phase      string `json:"phase"`
	ErrorClass string `json:"error_class"`
	Count      int    `json:"count"`
}

// FlowCounts reconciles offered/scheduled/sent/completed outcomes for one
// endpoint and phase. Dropped is always zero: capacity exhaustion is recorded
// explicitly as DispatchTimeout (never a silent scheduler drop). Offered and
// Scheduled are counted when arrivals are launched; Sent/Completed are counted
// when a dispatched request returns (a post-window completion is therefore
// counted in post_window Sent/Completed while its arrival was scheduled in
// measure; totals across phases reconcile).
type FlowCounts struct {
	Endpoint           string  `json:"endpoint"`
	Phase              string  `json:"phase"`
	Offered            int     `json:"offered"`
	Scheduled          int     `json:"scheduled"`
	Unscheduled        int     `json:"unscheduled"`
	Sent               int     `json:"sent"`
	Completed          int     `json:"completed"`
	Legal              int     `json:"legal"`
	Failed             int     `json:"failed"`
	Timeout            int     `json:"timeout"`
	DispatchTimeout    int     `json:"dispatch_timeout"`
	Dropped            int     `json:"dropped"`
	DispatchLagSamples int     `json:"dispatch_lag_samples"`
	DispatchLagMaxMS   float64 `json:"dispatch_lag_max_ms"`
	DispatchLagAvgMS   float64 `json:"dispatch_lag_avg_ms"`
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
	LatencyBasis       string                     `json:"latency_denominator"`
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
	Flow               []FlowCounts               `json:"request_flow,omitempty"`
	ErrorCounts        []ErrorCount               `json:"error_counts,omitempty"`
	Failures           []RequestFailure           `json:"failure_samples,omitempty"`
	Diagnostics        []string                   `json:"diagnostics,omitempty"`
	Findings           []Finding                  `json:"findings,omitempty"`
	Passed             bool                       `json:"passed"`
}

const maxFailureSamplesPerEndpointPhase = 10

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

type flowKey struct {
	endpoint Endpoint
	phase    Phase
}

type errorKey struct {
	endpoint   Endpoint
	phase      Phase
	errorClass string
}

type flowAccumulator struct {
	offered         int
	scheduled       int
	unscheduled     int
	sent            int
	completed       int
	legal           int
	failed          int
	timeout         int
	dispatchTimeout int
	dropped         int
	lagSamples      int
	lagMaxMS        float64
	lagTotalMS      float64
}

type auditPhaseAccumulator struct {
	scheduledBatches  int
	scheduledEvents   int64
	neverSentBatches  int
	neverSentEvents   int64
	sentBatches       int
	sentEvents        int64
	receiptAccepted   int64
	receiptDuplicates int64
	receiptRejected   int64
	receiptErrors     int
}

func (a *auditPhaseAccumulator) addScheduled(events int) {
	a.scheduledBatches++
	a.scheduledEvents += int64(events)
}

func (a *auditPhaseAccumulator) addNeverSent(events int) {
	a.neverSentBatches++
	a.neverSentEvents += int64(events)
}

func (a *auditPhaseAccumulator) accounting() AuditPhaseAccounting {
	out := AuditPhaseAccounting{
		ScheduledBatches:  a.scheduledBatches,
		ScheduledEvents:   a.scheduledEvents,
		NeverSentBatches:  a.neverSentBatches,
		NeverSentEvents:   a.neverSentEvents,
		SentBatches:       a.sentBatches,
		SentEvents:        a.sentEvents,
		ReceiptAccepted:   a.receiptAccepted,
		ReceiptDuplicates: a.receiptDuplicates,
		ReceiptRejected:   a.receiptRejected,
		ReceiptErrors:     a.receiptErrors,
	}
	out.SentUnacceptedEvents = out.SentEvents - out.ReceiptAccepted
	return out
}

// Collector aggregates observations under a mutex so concurrent endpoint
// workers can record without holding per-request result slices.
type Collector struct {
	profile              BenchmarkProfile
	mu                   sync.Mutex
	measureEndpoints     map[Endpoint]*endpointAccumulator
	measureTotal         int
	measureLegal         int
	measureFailed        int
	measure5xx           int
	interactiveLat       []float64
	auditLat             []float64
	warmup               phaseAccumulator
	postWindow           phaseAccumulator
	flows                map[flowKey]*flowAccumulator
	errors               map[errorKey]int
	failureCounts        map[flowKey]int
	failures             []RequestFailure
	diagnostics          []string
	auditAccounting      map[Phase]*auditPhaseAccumulator
	measureAuditAccepted int64
}

// NewCollector creates an empty collector for profile.
func NewCollector(profile BenchmarkProfile) *Collector {
	return &Collector{
		profile:          profile,
		measureEndpoints: make(map[Endpoint]*endpointAccumulator),
		warmup:           phaseAccumulator{statusCounts: make(map[int]int)},
		postWindow:       phaseAccumulator{statusCounts: make(map[int]int)},
		flows:            make(map[flowKey]*flowAccumulator),
		errors:           make(map[errorKey]int),
		failureCounts:    make(map[flowKey]int),
		auditAccounting:  make(map[Phase]*auditPhaseAccumulator),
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

func (c *Collector) flowLocked(endpoint Endpoint, phase Phase) *flowAccumulator {
	key := flowKey{endpoint: endpoint, phase: phase}
	acc := c.flows[key]
	if acc == nil {
		acc = &flowAccumulator{}
		c.flows[key] = acc
	}
	return acc
}

func (c *Collector) auditAccountingLocked(phase Phase) *auditPhaseAccumulator {
	acc := c.auditAccounting[phase]
	if acc == nil {
		acc = &auditPhaseAccumulator{}
		c.auditAccounting[phase] = acc
	}
	return acc
}

// RecordOffered records the fixed-rate arrivals the profile targets for an
// endpoint/phase (before dispatch).
func (c *Collector) RecordOffered(endpoint Endpoint, phase Phase, count int) {
	if count <= 0 {
		// Still materialize the flow row for zero-count phases.
		count = 0
	}
	c.mu.Lock()
	c.flowLocked(endpoint, phase).offered += count
	c.mu.Unlock()
}

// RecordScheduled records one arrival that reached its target time and was
// handed to the dispatcher.
func (c *Collector) RecordScheduled(endpoint Endpoint, phase Phase) {
	c.mu.Lock()
	c.flowLocked(endpoint, phase).scheduled++
	c.mu.Unlock()
}

// RecordUnscheduled records offered fixed-rate arrivals that were never
// launched because the scheduler's context was canceled before their target
// time. They are explicit failures/drops (not silently omitted), so
// offered = scheduled + unscheduled and the round fails closed.
func (c *Collector) RecordUnscheduled(endpoint Endpoint, phase Phase, count int) {
	if count <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	flow := c.flowLocked(endpoint, phase)
	flow.unscheduled += count
	flow.dropped += count
	flow.failed += count
	c.errors[errorKey{endpoint: endpoint, phase: phase, errorClass: ErrorClassContextCancelled}] += count
}

// RecordDispatchLag records how long after its scheduled arrival a request
// acquired an execution slot.
func (c *Collector) RecordDispatchLag(endpoint Endpoint, phase Phase, lag time.Duration) {
	ms := durationMS(lag)
	if ms < 0 {
		ms = 0
	}
	c.mu.Lock()
	flow := c.flowLocked(endpoint, phase)
	flow.lagSamples++
	flow.lagTotalMS += ms
	if ms > flow.lagMaxMS {
		flow.lagMaxMS = ms
	}
	c.mu.Unlock()
}

// RecordAuditScheduled records one audit batch arrival (batch events fixed by
// the profile) before dispatch.
func (c *Collector) RecordAuditScheduled(phase Phase, events int) {
	c.mu.Lock()
	c.auditAccountingLocked(phase).addScheduled(events)
	c.mu.Unlock()
}

// RecordAuditNeverSent records a batch that timed out waiting for a dispatch
// slot before any ledger add / HTTP send (never-sent, distinct from
// sent-unaccepted).
func (c *Collector) RecordAuditNeverSent(phase Phase, events int) {
	c.mu.Lock()
	c.auditAccountingLocked(phase).addNeverSent(events)
	c.mu.Unlock()
}

func inferObservationErrorClass(obs Observation) string {
	if obs.ErrorClass != "" {
		return obs.ErrorClass
	}
	if obs.Legal || obs.Error == "" {
		return ""
	}
	low := strings.ToLower(obs.Error)
	if strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded") || strings.Contains(low, "context deadline") {
		return ErrorClassTimeout
	}
	if obs.Status == 0 {
		return ErrorClassConnection
	}
	if obs.Status >= 400 {
		return ErrorClassHTTPStatus
	}
	return ErrorClassValidation
}

func inferAuditErrorClass(obs AuditObservation) string {
	if obs.ErrorClass != "" {
		return obs.ErrorClass
	}
	if obs.ReceiptOK {
		return ""
	}
	low := strings.ToLower(obs.Error)
	if strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded") || strings.Contains(low, "context deadline") {
		return ErrorClassTimeout
	}
	if obs.Status == 0 {
		return ErrorClassConnection
	}
	if obs.Status != 202 {
		return ErrorClassHTTPStatus
	}
	return ErrorClassAuditReceipt
}

func (c *Collector) appendFailureLocked(obs Observation, class string) {
	key := flowKey{endpoint: obs.Endpoint, phase: obs.Phase}
	if c.failureCounts[key] >= maxFailureSamplesPerEndpointPhase {
		return
	}
	c.failureCounts[key]++
	c.failures = append(c.failures, RequestFailure{
		Endpoint: obs.Endpoint, Phase: obs.Phase, Status: obs.Status,
		ErrorClass: class, Error: obs.Error, RequestID: obs.RequestID,
		DurationMS: durationMS(obs.Duration),
	})
}

// Record adds one request outcome. Warmup and post-window outcomes are counted
// separately and never contribute to measured latency or success statistics.
func (c *Collector) Record(obs Observation) {
	class := ""
	if !obs.Legal {
		class = inferObservationErrorClass(obs)
		obs.ErrorClass = class
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	flow := c.flowLocked(obs.Endpoint, obs.Phase)
	flow.completed++
	if class != ErrorClassDispatchTimeout {
		flow.sent++
	}
	if obs.Legal {
		flow.legal++
	} else {
		flow.failed++
		if class == ErrorClassTimeout {
			flow.timeout++
		}
		if class == ErrorClassDispatchTimeout {
			flow.dispatchTimeout++
		}
		if class == "" {
			class = ErrorClassValidation
		}
		c.errors[errorKey{endpoint: obs.Endpoint, phase: obs.Phase, errorClass: class}]++
		c.appendFailureLocked(obs, class)
	}

	if obs.Phase == PhaseWarmup || obs.Phase == PhaseDrain {
		if obs.Phase == PhaseWarmup {
			recordPhase(&c.warmup, obs)
		} else {
			recordPhase(&c.postWindow, obs)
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
	// Latency denominator: dispatched measurement requests including timeout
	// errors; never-sent dispatch_timeout observations have zero duration and
	// are excluded (documented in RoundMetrics.LatencyBasis).
	if obs.Duration > 0 && class != ErrorClassDispatchTimeout {
		ms := durationMS(obs.Duration)
		acc.latencies = append(acc.latencies, ms)
		if obs.Endpoint == EndpointAudit {
			c.auditLat = append(c.auditLat, ms)
		} else {
			c.interactiveLat = append(c.interactiveLat, ms)
		}
	}
}

// RecordAudit adds one audit batch receipt outcome. Integrity accounting is
// keyed by the scheduled phase (measurement assertions ignore warmup and
// post-window); throughput uses measurement-completion accepted events.
func (c *Collector) RecordAudit(obs AuditObservation) {
	scheduled := obs.ScheduledPhase
	if scheduled == "" {
		scheduled = obs.Phase
	}
	if obs.Phase == "" {
		obs.Phase = scheduled
	}
	if !obs.ReceiptOK && obs.ErrorClass == "" && obs.Error != "" {
		obs.ErrorClass = inferAuditErrorClass(obs)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	acc := c.auditAccountingLocked(scheduled)
	if obs.SentEvents > 0 {
		acc.sentBatches++
		acc.sentEvents += int64(obs.SentEvents)
	}
	acc.receiptAccepted += obs.Accepted
	acc.receiptDuplicates += obs.Duplicates
	acc.receiptRejected += int64(obs.Rejected)
	if !obs.ReceiptOK {
		acc.receiptErrors++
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
	c.measureAuditAccepted += obs.Accepted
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

func phaseIndex(p Phase) int {
	for i, candidate := range phaseOrder {
		if candidate == p {
			return i
		}
	}
	return len(phaseOrder)
}

func endpointIndex(endpoint Endpoint) int {
	for i, candidate := range Endpoints {
		if candidate == endpoint {
			return i
		}
	}
	return len(Endpoints)
}

func (c *Collector) sortedFlowLocked() []FlowCounts {
	keys := make([]flowKey, 0, len(c.flows))
	for key := range c.flows {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		ei, ej := endpointIndex(keys[i].endpoint), endpointIndex(keys[j].endpoint)
		if ei != ej {
			return ei < ej
		}
		if keys[i].endpoint != keys[j].endpoint {
			return keys[i].endpoint < keys[j].endpoint
		}
		pi, pj := phaseIndex(keys[i].phase), phaseIndex(keys[j].phase)
		if pi != pj {
			return pi < pj
		}
		return keys[i].phase < keys[j].phase
	})
	out := make([]FlowCounts, 0, len(keys))
	for _, key := range keys {
		acc := c.flows[key]
		avg := 0.0
		if acc.lagSamples > 0 {
			avg = acc.lagTotalMS / float64(acc.lagSamples)
		}
		out = append(out, FlowCounts{
			Endpoint: string(key.endpoint), Phase: string(key.phase),
			Offered: acc.offered, Scheduled: acc.scheduled, Unscheduled: acc.unscheduled, Sent: acc.sent,
			Completed: acc.completed, Legal: acc.legal, Failed: acc.failed,
			Timeout: acc.timeout, DispatchTimeout: acc.dispatchTimeout, Dropped: acc.dropped,
			DispatchLagSamples: acc.lagSamples, DispatchLagMaxMS: acc.lagMaxMS, DispatchLagAvgMS: avg,
		})
	}
	return out
}

func (c *Collector) sortedErrorsLocked() []ErrorCount {
	keys := make([]errorKey, 0, len(c.errors))
	for key := range c.errors {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		ei, ej := endpointIndex(keys[i].endpoint), endpointIndex(keys[j].endpoint)
		if ei != ej {
			return ei < ej
		}
		if keys[i].endpoint != keys[j].endpoint {
			return keys[i].endpoint < keys[j].endpoint
		}
		pi, pj := phaseIndex(keys[i].phase), phaseIndex(keys[j].phase)
		if pi != pj {
			return pi < pj
		}
		if keys[i].phase != keys[j].phase {
			return keys[i].phase < keys[j].phase
		}
		return keys[i].errorClass < keys[j].errorClass
	})
	out := make([]ErrorCount, 0, len(keys))
	for _, key := range keys {
		out = append(out, ErrorCount{Endpoint: string(key.endpoint), Phase: string(key.phase), ErrorClass: key.errorClass, Count: c.errors[key]})
	}
	return out
}

// Metrics snapshots the collected statistics. actualSeconds is the measured
// window wall duration used for throughput.
func (c *Collector) Metrics(actualSeconds float64) *RoundMetrics {
	c.mu.Lock()
	defer c.mu.Unlock()
	if actualSeconds <= 0 {
		actualSeconds = c.profile.Duration.Seconds()
	}
	measure := c.auditAccountingLocked(PhaseMeasure).accounting()
	warmup := c.auditAccountingLocked(PhaseWarmup).accounting()
	postWindow := c.auditAccountingLocked(PhaseDrain).accounting()
	var totalBatches int
	var totalSent, totalAccepted, totalDuplicates, totalRejected int64
	var totalErrors int
	var totalNeverSentBatches int
	var totalNeverSentEvents int64
	for _, acc := range []AuditPhaseAccounting{warmup, measure, postWindow} {
		totalBatches += acc.SentBatches
		totalSent += acc.SentEvents
		totalAccepted += acc.ReceiptAccepted
		totalDuplicates += acc.ReceiptDuplicates
		totalRejected += acc.ReceiptRejected
		totalErrors += acc.ReceiptErrors
		totalNeverSentBatches += acc.NeverSentBatches
		totalNeverSentEvents += acc.NeverSentEvents
	}
	m := &RoundMetrics{
		ActualSeconds:      actualSeconds,
		ConfiguredSeconds:  c.profile.Duration.Seconds(),
		TotalRequests:      c.measureTotal,
		LegalRequests:      c.measureLegal,
		FailedRequests:     c.measureFailed,
		Unexpected5xx:      c.measure5xx,
		Endpoints:          make(map[string]EndpointMetrics, len(Endpoints)),
		LatencyBasis:       "dispatched measurement requests (legal + failed, including timeout outcomes; excludes never-sent dispatch_timeout, warmup and post-window completions)",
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
			Batches:               totalBatches,
			SentEvents:            totalSent,
			ReceiptAccepted:       totalAccepted,
			ReceiptDuplicates:     totalDuplicates,
			ReceiptRejected:       totalRejected,
			ReceiptErrors:         totalErrors,
			MeasurementBatches:    measure.SentBatches,
			MeasurementSentEvents: measure.SentEvents,
			MeasurementAccepted:   measure.ReceiptAccepted,
			Warmup:                warmup,
			Measurement:           measure,
			PostWindow:            postWindow,
			NeverSentBatches:      totalNeverSentBatches,
			NeverSentEvents:       totalNeverSentEvents,
		},
		Flow:        c.sortedFlowLocked(),
		ErrorCounts: c.sortedErrorsLocked(),
		Failures:    append([]RequestFailure(nil), c.failures...),
		Diagnostics: append([]string(nil), c.diagnostics...),
	}
	if c.measureTotal > 0 {
		m.SuccessRate = float64(c.measureLegal) / float64(c.measureTotal)
	}
	if actualSeconds > 0 {
		m.HTTPThroughput = float64(c.measureLegal) / actualSeconds
		m.AuditEventsPerSec = float64(c.measureAuditAccepted) / actualSeconds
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
	totalDispatchTimeouts := 0
	totalDrops := 0
	totalOffered := 0
	totalScheduled := 0
	totalUnscheduled := 0
	totalCompleted := 0
	for _, flow := range m.Flow {
		totalDispatchTimeouts += flow.DispatchTimeout
		totalDrops += flow.Dropped
		totalOffered += flow.Offered
		totalScheduled += flow.Scheduled
		totalUnscheduled += flow.Unscheduled
		totalCompleted += flow.Completed
		if flow.Offered != flow.Scheduled+flow.Unscheduled {
			add("SCHEDULER_ACCOUNTING", "flow %s [%s]: offered=%d != scheduled=%d + unscheduled=%d",
				flow.Endpoint, flow.Phase, flow.Offered, flow.Scheduled, flow.Unscheduled)
		}
		if flow.Completed != flow.Sent+flow.DispatchTimeout {
			add("SCHEDULER_ACCOUNTING", "flow %s [%s]: completed=%d != sent=%d + dispatch_timeout=%d",
				flow.Endpoint, flow.Phase, flow.Completed, flow.Sent, flow.DispatchTimeout)
		}
		if flow.Offered != flow.Scheduled || flow.Unscheduled > 0 {
			add("SCHEDULER_INCOMPLETE", "flow %s [%s]: offered=%d scheduled=%d unscheduled=%d (incomplete scheduling fails closed)",
				flow.Endpoint, flow.Phase, flow.Offered, flow.Scheduled, flow.Unscheduled)
		}
	}
	if len(m.Flow) > 0 {
		if totalOffered != totalScheduled+totalUnscheduled {
			add("SCHEDULER_ACCOUNTING", "total offered=%d != scheduled=%d + unscheduled=%d", totalOffered, totalScheduled, totalUnscheduled)
		}
		if totalScheduled != totalCompleted {
			add("SCHEDULER_INCOMPLETE", "scheduled arrivals=%d != completed outcomes=%d (unfinished/dropped scheduling)", totalScheduled, totalCompleted)
		}
	}
	if totalDrops > 0 {
		add("SCHEDULER_DROP", "scheduler dropped %d offered requests, want 0", totalDrops)
	}
	if totalDispatchTimeouts > 0 {
		add("DISPATCH_TIMEOUT", "scheduler dispatch_timeout = %d requests (capacity exhausted before request deadline), want 0", totalDispatchTimeouts)
	}
	if th.RequireAuditExact {
		ai := m.AuditIntegrity
		if ai == nil {
			add("AUDIT_INTEGRITY", "audit integrity metrics missing")
		} else {
			if ai.Measurement.SentEvents != ai.Measurement.ReceiptAccepted {
				add("AUDIT_LOSS", "measurement sent unique events = %d, receipt accepted sum = %d", ai.Measurement.SentEvents, ai.Measurement.ReceiptAccepted)
			}
			if ai.Measurement.ReceiptDuplicates != 0 {
				add("AUDIT_DUPLICATE", "measurement receipt duplicates = %d, want 0", ai.Measurement.ReceiptDuplicates)
			}
			if ai.Measurement.ReceiptRejected != 0 {
				add("AUDIT_REJECTED", "measurement receipt rejected = %d, want 0", ai.Measurement.ReceiptRejected)
			}
			if ai.Measurement.ReceiptErrors != 0 {
				add("AUDIT_RECEIPT", "measurement audit receipt errors = %d, want 0", ai.Measurement.ReceiptErrors)
			}
			if ai.Measurement.NeverSentBatches != 0 {
				add("AUDIT_LOSS", "measurement audit batches never sent (dispatch timeout) = %d, events = %d", ai.Measurement.NeverSentBatches, ai.Measurement.NeverSentEvents)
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
	if m.Resources != nil && len(m.Resources.Anomalies) > 0 {
		add("RESOURCE_SAMPLING_ANOMALY", "resource sampling anomalies: %v", m.Resources.Anomalies)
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
