package loadtest

import (
	"math"
	"testing"
	"time"
)

// Every profile in internal/loadtest/profile.go mirrors the fixed T158
// contract baseline (contract-v1.5.3 docs/performance-baseline.md): staged
// S0-S4, CI 50k/batch 500, PR smoke and legacy 200k full stretch.
func TestProfilesMatchContractBaseline(t *testing.T) {
	type tc struct {
		name              string
		devices, subjects int
		targets           int
		httpRate          float64
		auditRate         float64
		auditBatch        int
		warmup, duration  time.Duration
		rounds            int
		minHTTP           float64
		minAudit          float64
		pgDataMax         uint64
		tempMax           uint64
		localPeakMax      uint64
		freeMin           uint64
		smoke             bool
	}
	cases := []tc{
		{"smoke", 1000, 100, 100, 50, 100, 50, 5 * time.Second, 15 * time.Second, 1, 0, 0, 0, 0, 512 << 20, 0, true},
		{"stage0-5k", 5000, 500, 250, 250, 1250, 500, 30 * time.Second, 120 * time.Second, 1, 247.5, 1237.5, 6 << 30, 1 << 30, 7 << 30, 2 << 30, false},
		{"stage1-20k", 20000, 2000, 1000, 500, 2500, 500, 30 * time.Second, 120 * time.Second, 1, 495, 2475, 6 << 30, 1 << 30, 7 << 30, 2 << 30, false},
		{"stage2-50k", 50000, 5000, 2500, 1000, 5000, 500, 60 * time.Second, 300 * time.Second, 3, 990, 4950, 6 << 30, 1 << 30, 7 << 30, 2 << 30, false},
		{"stage3-100k", 100000, 10000, 5000, 1000, 5000, 500, 60 * time.Second, 300 * time.Second, 3, 990, 4950, 6 << 30, 1 << 30, 7 << 30, 2 << 30, false},
		{"ci", 50000, 5000, 2500, 250, 1250, 500, 30 * time.Second, 120 * time.Second, 1, 247.5, 1237.5, 2 << 30, 512 << 20, 0, 2 << 30, false},
		{"full", 200000, 20000, 10000, 1000, 5000, 500, 60 * time.Second, 300 * time.Second, 3, 990, 4950, 6 << 30, 1 << 30, 7 << 30, 2 << 30, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := ProfileSpec(tc.name)
			if err != nil {
				t.Fatalf("ProfileSpec(%q): %v", tc.name, err)
			}
			if spec.Name != tc.name || spec.Devices != tc.devices || spec.Subjects != tc.subjects || spec.Targets != tc.targets {
				t.Errorf("%s dataset = %s/%d/%d/%d, want %s/%d/%d/%d", tc.name, spec.Name, spec.Devices, spec.Subjects, spec.Targets, tc.name, tc.devices, tc.subjects, tc.targets)
			}
			if spec.HTTPRate != tc.httpRate || spec.Warmup != tc.warmup || spec.Duration != tc.duration || spec.Rounds != tc.rounds {
				t.Errorf("%s timing = rate %v warmup %v duration %v rounds %d", tc.name, spec.HTTPRate, spec.Warmup, spec.Duration, spec.Rounds)
			}
			if spec.AuditBatchSize != tc.auditBatch || spec.AuditEventsPerSec != tc.auditRate {
				t.Errorf("%s audit = batch %d events/s %v", tc.name, spec.AuditBatchSize, spec.AuditEventsPerSec)
			}
			if spec.Thresholds.MinHTTPRate != tc.minHTTP || spec.Thresholds.MinAuditEventRate != tc.minAudit {
				t.Errorf("%s throughput thresholds = %v/%v, want %v/%v", tc.name, spec.Thresholds.MinHTTPRate, spec.Thresholds.MinAuditEventRate, tc.minHTTP, tc.minAudit)
			}
			th := spec.Thresholds
			if !tc.smoke {
				if th.MinSuccessRate != 0.999 || th.MaxUnexpected5xx != 0 ||
					th.InteractiveP95MS != 250 || th.InteractiveP99MS != 500 ||
					th.AuditP95MS != 500 || th.AuditP99MS != 1000 ||
					!th.EnforceLatency || !th.RequireAuditExact || !th.Require304Correct ||
					!th.RequireETagChange || !th.RequireResourceCap || !th.RequireClean || th.MaxRequestTimeout != 5*time.Second {
					t.Errorf("%s thresholds = %+v", tc.name, th)
				}
			} else if th.EnforceLatency || th.RequireETagChange || th.MinHTTPRate != 0 || th.MinAuditEventRate != 0 {
				t.Errorf("smoke thresholds = %+v", th)
			}
			b := spec.Budgets
			if b.PostgresCPUCores != 4 || b.PostgresRSSBytes != 3758096384 ||
				b.CACores != 4 || b.CARSSBytes != 3<<29 ||
				b.MocksCPUCores != 1 || b.MocksRSSBytes != 512<<20 ||
				b.HarnessCPUCores != 2 || b.HarnessRSSBytes != 3<<29 {
				t.Errorf("%s component budgets = %+v", tc.name, b)
			}
			if b.PostgresDataMaxBytes != tc.pgDataMax || b.TempMaxBytes != tc.tempMax || b.LocalPeakBytes != tc.localPeakMax || b.FreeSpaceMinBytes != tc.freeMin {
				t.Errorf("%s storage budgets = %+v, want pg=%d temp=%d peak=%d freeMin=%d", tc.name, b, tc.pgDataMax, tc.tempMax, tc.localPeakMax, tc.freeMin)
			}
			if spec.BaselineDocument != "docs/performance-baseline.md" || spec.BaselineContract != "contract-v1.5.3" {
				t.Errorf("%s baseline = %q/%q", tc.name, spec.BaselineDocument, spec.BaselineContract)
			}
			if spec.Smoke != tc.smoke {
				t.Errorf("%s smoke = %v, want %v", tc.name, spec.Smoke, tc.smoke)
			}
		})
	}
	if _, err := ProfileSpec("nope"); err == nil {
		t.Error("unknown profile accepted")
	}
	for _, name := range []string{"stage4-200k", "stage"} {
		if _, err := ProfileSpec(name); err == nil {
			t.Errorf("unsupported profile %q accepted", name)
		}
	}
}

func TestEndpointRatesMatchFixedWeights(t *testing.T) {
	type rates struct {
		name     string
		audit    float64
		create   float64
		status   float64
		pending  float64
		decision float64
		bundle   float64
		krl      float64
	}
	cases := []rates{
		{"smoke", 2, 14.545454545454545, 14.545454545454545, 7.2727272727272725, 4.848484848484849, 4.848484848484849, 1.9393939393939394},
		{"stage0-5k", 2.5, 75, 75, 37.5, 25, 25, 10},
		{"ci", 2.5, 75, 75, 37.5, 25, 25, 10},
		{"stage1-20k", 5, 150, 150, 75, 50, 50, 20},
		{"stage2-50k", 10, 300, 300, 150, 100, 100, 40},
		{"stage3-100k", 10, 300, 300, 150, 100, 100, 40},
		{"full", 10, 300, 300, 150, 100, 100, 40},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := ProfileSpec(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			r := spec.EndpointRates()
			want := map[Endpoint]float64{
				EndpointAudit: tc.audit, EndpointCreate: tc.create, EndpointStatus: tc.status,
				EndpointPending: tc.pending, EndpointDecision: tc.decision,
				EndpointBundle: tc.bundle, EndpointKRL: tc.krl,
			}
			sum := 0.0
			for endpoint, expected := range want {
				got := r[endpoint]
				if math.Abs(got-expected) > 1e-9 {
					t.Errorf("rate[%s] = %v, want %v", endpoint, got, expected)
				}
				sum += got
			}
			if math.Abs(sum-spec.HTTPRate) > 1e-6 {
				t.Errorf("rate sum = %v, want HTTPRate %v", sum, spec.HTTPRate)
			}
			// Explicit baseline §2.1 arithmetic: audit POST = events/batch,
			// interactive = total - audit, six weights normalized over sum 99.
			audit := spec.AuditEventsPerSec / float64(spec.AuditBatchSize)
			interactive := spec.HTTPRate - audit
			if math.Abs(r[EndpointAudit]-audit) > 1e-9 {
				t.Errorf("audit rate = %v, want %v", r[EndpointAudit], audit)
			}
			var interactiveSum float64
			for endpoint, weight := range spec.Weights {
				if endpoint == EndpointAudit {
					continue
				}
				interactiveSum += r[endpoint]
				if math.Abs(r[endpoint]-interactive*weight/99) > 1e-9 {
					t.Errorf("%s rate = %v, want %v (%v*%v/99)", endpoint, r[endpoint], interactive*weight/99, interactive, weight)
				}
			}
			if math.Abs(interactiveSum-interactive) > 1e-6 {
				t.Errorf("interactive sum = %v, want %v", interactiveSum, interactive)
			}
		})
	}
}

func TestThresholdsAndBudgetsFollowBaseline(t *testing.T) {
	full, _ := ProfileSpec("full")
	if full.Thresholds.MinSuccessRate != 0.999 {
		t.Errorf("success threshold = %v", full.Thresholds.MinSuccessRate)
	}
	if full.Thresholds.InteractiveP95MS != 250 || full.Thresholds.InteractiveP99MS != 500 {
		t.Errorf("interactive latency thresholds = %+v", full.Thresholds)
	}
	if full.Thresholds.AuditP95MS != 500 || full.Thresholds.AuditP99MS != 1000 {
		t.Errorf("audit latency thresholds = %+v", full.Thresholds)
	}
	if full.Thresholds.MinHTTPRate != 990 || full.Thresholds.MinAuditEventRate != 4950 {
		t.Errorf("throughput thresholds = %v/%v", full.Thresholds.MinHTTPRate, full.Thresholds.MinAuditEventRate)
	}
	if !full.Thresholds.EnforceLatency {
		t.Error("full profile must enforce latency thresholds")
	}
	smoke, _ := ProfileSpec("smoke")
	if smoke.Thresholds.EnforceLatency {
		t.Error("smoke profile must not enforce p95/p99 latency thresholds")
	}
	if smoke.Thresholds.MinHTTPRate != 0 || smoke.Thresholds.MinAuditEventRate != 0 {
		t.Errorf("smoke profile must execute only §2.3 assertions, got throughput gates %v/%v",
			smoke.Thresholds.MinHTTPRate, smoke.Thresholds.MinAuditEventRate)
	}
	if smoke.Budgets.LocalPeakBytes != 512<<20 {
		t.Errorf("smoke local peak budget = %d, want 512 MiB", smoke.Budgets.LocalPeakBytes)
	}
	ci, _ := ProfileSpec("ci")
	if ci.Budgets.PostgresDataMaxBytes != 2<<30 || ci.Budgets.TempMaxBytes != 512<<20 {
		t.Errorf("ci storage budgets = %+v", ci.Budgets)
	}
	if ci.Devices != 50000 || ci.Subjects != 5000 || ci.Targets != 2500 || ci.AuditBatchSize != 500 {
		t.Errorf("ci must be the 50k/batch500 contract §2.2 profile: %+v", ci)
	}
	// Contract-v1.5.3 exact staged/full budgets and CI/smoke storage rows: old
	// 3 GiB RSS / 4 GiB PG / 5 GiB local values must be rejected.
	for _, name := range []string{"stage0-5k", "stage1-20k", "stage2-50k", "stage3-100k", "full"} {
		spec, err := ProfileSpec(name)
		if err != nil {
			t.Fatal(err)
		}
		if spec.Budgets.PostgresRSSBytes != 3758096384 ||
			spec.Budgets.PostgresDataMaxBytes != 6442450944 ||
			spec.Budgets.TempMaxBytes != 1073741824 ||
			spec.Budgets.LocalPeakBytes != 7516192768 ||
			spec.Budgets.FreeSpaceMinBytes != 2147483648 {
			t.Errorf("%s budgets = %+v, want exact contract-v1.5.3 bytes", name, spec.Budgets)
		}
		for _, stale := range []uint64{3 << 30, 4 << 30, 5 << 30} {
			if spec.Budgets.PostgresRSSBytes == stale || spec.Budgets.PostgresDataMaxBytes == stale || spec.Budgets.LocalPeakBytes == stale {
				t.Errorf("%s still carries stale budget %d", name, stale)
			}
		}
	}
	for _, name := range []string{"smoke", "ci", "stage0-5k", "stage1-20k", "stage2-50k", "stage3-100k", "full"} {
		spec, _ := ProfileSpec(name)
		if spec.Budgets.PostgresCPUCores != 4 || spec.Budgets.CACores != 4 || spec.Budgets.MocksCPUCores != 1 || spec.Budgets.HarnessCPUCores != 2 {
			t.Errorf("%s CPU budgets changed: %+v", name, spec.Budgets)
		}
		if spec.Budgets.PostgresRSSBytes != 7<<29 {
			t.Errorf("%s PG RSS budget = %d, want 3.5 GiB (all profiles)", name, spec.Budgets.PostgresRSSBytes)
		}
	}
}
