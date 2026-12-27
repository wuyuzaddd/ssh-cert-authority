// Package loadtest implements the repeatable S13/T154 CA load harness.
//
// The harness drives the real CA over HTTPS+mTLS, prepares the device dataset
// directly in Postgres, applies the fixed open-loop workload from
// docs/performance-baseline.md in the contract repository, verifies audit
// chain/WORM integrity, and emits a machine-readable pass/fail report.
package loadtest

import (
	"fmt"
	"time"
)

// Endpoint identifies one workload endpoint in the fixed mixed profile.
type Endpoint string

const (
	EndpointCreate   Endpoint = "POST /v1/certificates"
	EndpointStatus   Endpoint = "GET /v1/certificates/{request_id}"
	EndpointPending  Endpoint = "GET /v1/approvals/pending"
	EndpointDecision Endpoint = "POST /v1/approvals/{request_id}/decision"
	EndpointBundle   Endpoint = "GET /v1/ca/public-keys"
	EndpointKRL      Endpoint = "GET /v1/revocations/krl"
	EndpointAudit    Endpoint = "POST /v1/audit/events"
)

// Endpoints is the fixed report order for the workload endpoints.
var Endpoints = []Endpoint{
	EndpointCreate,
	EndpointStatus,
	EndpointPending,
	EndpointDecision,
	EndpointBundle,
	EndpointKRL,
	EndpointAudit,
}

// BenchmarkProfile is the fixed profile definition mirrored from
// contract-v1.5.3 docs/performance-baseline.md (staged S0-S4, CI 50k and
// PR smoke profiles).
type BenchmarkProfile struct {
	Name              string
	Devices           int
	Subjects          int
	Targets           int
	HTTPRate          float64
	Warmup            time.Duration
	Duration          time.Duration
	Rounds            int
	AuditBatchSize    int
	AuditEventsPerSec float64
	Weights           map[Endpoint]float64 // percentage weights from section 2.1
	Thresholds        Thresholds
	Budgets           Budgets
	BaselineDocument  string
	BaselineContract  string
	Smoke             bool
}

// Thresholds are the pass/fail thresholds from section 4.
type Thresholds struct {
	MinSuccessRate     float64       `json:"min_success_rate"`
	MaxUnexpected5xx   int           `json:"max_unexpected_5xx"`
	InteractiveP95MS   float64       `json:"interactive_p95_ms"`
	InteractiveP99MS   float64       `json:"interactive_p99_ms"`
	AuditP95MS         float64       `json:"audit_p95_ms"`
	AuditP99MS         float64       `json:"audit_p99_ms"`
	MinHTTPRate        float64       `json:"min_http_rate"`
	MinAuditEventRate  float64       `json:"min_audit_event_rate"`
	EnforceLatency     bool          `json:"enforce_latency"`
	RequireAuditExact  bool          `json:"require_audit_exact"`
	Require304Correct  bool          `json:"require_304_correct"`
	RequireETagChange  bool          `json:"require_etag_change"`
	RequireResourceCap bool          `json:"require_resource_cap"`
	RequireClean       bool          `json:"require_cleanup"`
	MaxRequestTimeout  time.Duration `json:"-"`
}

// Budgets are the component resource and execution storage limits from
// section 1.2. Bytes are bytes; CPU is logical cores (fractional use allowed).
type Budgets struct {
	PostgresCPUCores     float64
	PostgresRSSBytes     uint64
	CACores              float64
	CARSSBytes           uint64
	MocksCPUCores        float64
	MocksRSSBytes        uint64
	HarnessCPUCores      float64
	HarnessRSSBytes      uint64
	PostgresDataMaxBytes uint64
	TempMaxBytes         uint64
	LocalPeakBytes       uint64 // total local peak budget when fixed by the tier; 0 = PostgresData+Temp
	FreeSpaceMinBytes    uint64
}

// ProfileSpec returns the fixed profile by name. The numeric values are
// reported against contract-v1.5.3 docs/performance-baseline.md and are not
// tunable.
func ProfileSpec(name string) (BenchmarkProfile, error) {
	baseThresholds := Thresholds{
		MinSuccessRate:     0.999,
		MaxUnexpected5xx:   0,
		InteractiveP95MS:   250,
		InteractiveP99MS:   500,
		AuditP95MS:         500,
		AuditP99MS:         1000,
		EnforceLatency:     true,
		RequireAuditExact:  true,
		Require304Correct:  true,
		RequireETagChange:  true,
		RequireResourceCap: true,
		RequireClean:       true,
		MaxRequestTimeout:  5 * time.Second,
	}
	componentBudgets := Budgets{
		PostgresCPUCores:  4,
		PostgresRSSBytes:  7 << 29, // 3.5 GiB (3,758,096,384 B, contract-v1.5.3)
		CACores:           4,
		CARSSBytes:        3 << 29, // 1.5 GiB
		MocksCPUCores:     1,
		MocksRSSBytes:     512 << 20, // 0.5 GiB
		HarnessCPUCores:   2,
		HarnessRSSBytes:   3 << 29, // 1.5 GiB
		FreeSpaceMinBytes: 2 << 30,
	}
	weights := map[Endpoint]float64{
		EndpointCreate:   30,
		EndpointStatus:   30,
		EndpointPending:  15,
		EndpointDecision: 10,
		EndpointBundle:   10,
		EndpointKRL:      4,
		EndpointAudit:    1,
	}
	// Contract-v1.5.3 staged S0-S4 / legacy full storage budgets: Postgres
	// data+WAL <= 6 GiB, temp <= 1 GiB, local peak <= 7 GiB, free >= 2 GiB.
	localBudgets := componentBudgets
	localBudgets.PostgresDataMaxBytes = 6 << 30 // 6,442,450,944 B
	localBudgets.TempMaxBytes = 1 << 30
	localBudgets.LocalPeakBytes = 7 << 30 // 7,516,192,768 B

	// CI 50k profile keeps its contract §2.2 budgets (PG <= 2 GiB, temp
	// <= 0.5 GiB, derived peak <= 2.5 GiB); PR smoke local peak stays 0.5 GiB.
	ciBudgets := componentBudgets
	ciBudgets.PostgresDataMaxBytes = 2 << 30
	ciBudgets.TempMaxBytes = 512 << 20

	switch name {
	case "smoke":
		thresholds := baseThresholds
		// Baseline §2.3 / §4: PR smoke executes only the §2.3 assertions (no
		// §4 p95/p99 latency or throughput gates), while still reporting rates.
		thresholds.MinHTTPRate = 0
		thresholds.MinAuditEventRate = 0
		thresholds.EnforceLatency = false
		thresholds.RequireETagChange = false
		b := componentBudgets
		b.PostgresDataMaxBytes = 0
		b.TempMaxBytes = 0
		b.LocalPeakBytes = 512 << 20
		b.FreeSpaceMinBytes = 0
		return BenchmarkProfile{
			Name: "smoke", Devices: 1000, Subjects: 100, Targets: 100,
			HTTPRate: 50, Warmup: 5 * time.Second, Duration: 15 * time.Second,
			Rounds: 1, AuditBatchSize: 50, AuditEventsPerSec: 100,
			Weights: weights, Thresholds: thresholds, Budgets: b,
			BaselineDocument: "docs/performance-baseline.md",
			BaselineContract: "contract-v1.5.3", Smoke: true,
		}, nil
	case "stage0-5k":
		return stagedProfile("stage0-5k", 5000, 500, 250, 250, 1250, 30*time.Second, 120*time.Second, 1, baseThresholds, localBudgets, weights), nil
	case "stage1-20k":
		return stagedProfile("stage1-20k", 20000, 2000, 1000, 500, 2500, 30*time.Second, 120*time.Second, 1, baseThresholds, localBudgets, weights), nil
	case "stage2-50k":
		return stagedProfile("stage2-50k", 50000, 5000, 2500, 1000, 5000, 60*time.Second, 300*time.Second, 3, baseThresholds, localBudgets, weights), nil
	case "stage3-100k":
		return stagedProfile("stage3-100k", 100000, 10000, 5000, 1000, 5000, 60*time.Second, 300*time.Second, 3, baseThresholds, localBudgets, weights), nil
	case "ci":
		// Baseline §2.2: CI scale profile is 50k devices at 250 req/s and
		// 1,250 audit events/s with batch size 500 (§4 thresholds unchanged).
		thresholds := baseThresholds
		thresholds.MinHTTPRate = 250 * 0.99
		thresholds.MinAuditEventRate = 1250 * 0.99
		return stagedProfile("ci", 50000, 5000, 2500, 250, 1250, 30*time.Second, 120*time.Second, 1, thresholds, ciBudgets, weights), nil
	case "full":
		thresholds := baseThresholds
		thresholds.MinHTTPRate = 1000 * 0.99
		thresholds.MinAuditEventRate = 5000 * 0.99
		return stagedProfile("full", 200000, 20000, 10000, 1000, 5000, 60*time.Second, 300*time.Second, 3, thresholds, localBudgets, weights), nil
	default:
		return BenchmarkProfile{}, fmt.Errorf("unknown load profile %q (want smoke, stage0-5k, stage1-20k, stage2-50k, stage3-100k, ci or full)", name)
	}
}

// stagedProfile builds one fixed S0-S4/CI/full profile entry. All staged
// profiles use the fixed §2.1 endpoint weights and batch size 500 (smoke keeps
// its §2.3 50-event batch); thresholds and budgets are owned by §4/§1.2.
func stagedProfile(name string, devices, subjects, targets int, httpRate, auditRate float64,
	warmup, duration time.Duration, rounds int, thresholds Thresholds, budgets Budgets,
	weights map[Endpoint]float64) BenchmarkProfile {
	thresholds.MinHTTPRate = httpRate * 0.99
	thresholds.MinAuditEventRate = auditRate * 0.99
	return BenchmarkProfile{
		Name: name, Devices: devices, Subjects: subjects, Targets: targets,
		HTTPRate: httpRate, Warmup: warmup, Duration: duration, Rounds: rounds,
		AuditBatchSize: 500, AuditEventsPerSec: auditRate,
		Weights: weights, Thresholds: thresholds, Budgets: budgets,
		BaselineDocument: "docs/performance-baseline.md",
		BaselineContract: "contract-v1.5.3",
	}
}

// EndpointRates derives the per-endpoint request rates. The audit batch rate
// is fixed by the profile's audit event target and batch size; the remaining
// request budget is split over the six non-audit endpoints by renormalizing
// the section 2.1 weights (sum 99) so the total endpoint rate is exactly the
// profile HTTP rate in every tier.
func (p BenchmarkProfile) EndpointRates() map[Endpoint]float64 {
	rates := make(map[Endpoint]float64, len(p.Weights))
	auditRate := p.AuditEventsPerSec / float64(p.AuditBatchSize)
	rates[EndpointAudit] = auditRate
	remaining := p.HTTPRate - auditRate
	if remaining < 0 {
		remaining = 0
	}
	nonAuditWeight := 0.0
	for endpoint, weight := range p.Weights {
		if endpoint != EndpointAudit {
			nonAuditWeight += weight
		}
	}
	for endpoint, weight := range p.Weights {
		if endpoint == EndpointAudit || nonAuditWeight == 0 {
			continue
		}
		rates[endpoint] = remaining * weight / nonAuditWeight
	}
	return rates
}
