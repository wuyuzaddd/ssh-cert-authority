package loadtest

import (
	"testing"
	"time"
)

// These cases cover the pre-T160 profile set; staged S0-S4/CI 50k alignment
// is tracked by T160 (wuyuzaddd/ssh-ca-center#180).
func TestProfilesMatchContractBaseline(t *testing.T) {
	cases := []struct {
		name      string
		devices   int
		subjects  int
		targets   int
		rate      float64
		warmup    time.Duration
		duration  time.Duration
		batch     int
		auditRate float64
		rounds    int
	}{
		{"smoke", 1000, 100, 100, 50, 5 * time.Second, 15 * time.Second, 50, 100, 1},
		{"ci", 200000, 20000, 10000, 250, 30 * time.Second, 120 * time.Second, 250, 1250, 1},
		{"full", 200000, 20000, 10000, 1000, 60 * time.Second, 300 * time.Second, 500, 5000, 3},
	}
	for _, tc := range cases {
		spec, err := ProfileSpec(tc.name)
		if err != nil {
			t.Fatalf("ProfileSpec(%q): %v", tc.name, err)
		}
		if spec.Devices != tc.devices || spec.Subjects != tc.subjects || spec.Targets != tc.targets {
			t.Errorf("%s dataset = %d/%d/%d, want %d/%d/%d", tc.name, spec.Devices, spec.Subjects, spec.Targets, tc.devices, tc.subjects, tc.targets)
		}
		if spec.HTTPRate != tc.rate || spec.Warmup != tc.warmup || spec.Duration != tc.duration {
			t.Errorf("%s timing = rate %v warmup %v duration %v", tc.name, spec.HTTPRate, spec.Warmup, spec.Duration)
		}
		if spec.AuditBatchSize != tc.batch || spec.AuditEventsPerSec != tc.auditRate || spec.Rounds != tc.rounds {
			t.Errorf("%s audit = batch %d events/s %v rounds %d", tc.name, spec.AuditBatchSize, spec.AuditEventsPerSec, spec.Rounds)
		}
	}
}

func TestEndpointRatesMatchFixedWeights(t *testing.T) {
	full, _ := ProfileSpec("full")
	rates := full.EndpointRates()
	if got := rates[EndpointCreate]; got != 300 {
		t.Errorf("full create rate = %v, want 300", got)
	}
	if got := rates[EndpointStatus]; got != 300 {
		t.Errorf("full status rate = %v, want 300", got)
	}
	if got := rates[EndpointPending]; got != 150 {
		t.Errorf("full pending rate = %v, want 150", got)
	}
	if got := rates[EndpointDecision]; got != 100 {
		t.Errorf("full decision rate = %v, want 100", got)
	}
	if got := rates[EndpointBundle]; got != 100 {
		t.Errorf("full bundle rate = %v, want 100", got)
	}
	if got := rates[EndpointKRL]; got != 40 {
		t.Errorf("full KRL rate = %v, want 40", got)
	}
	if got := rates[EndpointAudit]; got != 10 {
		t.Errorf("full audit batch rate = %v, want 10", got)
	}

	ci, _ := ProfileSpec("ci")
	crates := ci.EndpointRates()
	if crates[EndpointAudit] != 5 {
		t.Errorf("ci audit batch rate = %v, want 5", crates[EndpointAudit])
	}
	sum := 0.0
	for endpoint, rate := range crates {
		sum += rate
		if endpoint != EndpointAudit && rate <= 0 {
			t.Errorf("ci rate for %s = %v", endpoint, rate)
		}
	}
	if sum < 249.99 || sum > 250.01 {
		t.Errorf("ci endpoint rates sum = %v, want 250", sum)
	}

	smoke, _ := ProfileSpec("smoke")
	srates := smoke.EndpointRates()
	if srates[EndpointAudit] != 2 {
		t.Errorf("smoke audit batch rate = %v, want 2", srates[EndpointAudit])
	}
	sum = 0
	for _, rate := range srates {
		sum += rate
	}
	if sum < 49.99 || sum > 50.01 {
		t.Errorf("smoke endpoint rates sum = %v, want 50", sum)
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
	if full.Thresholds.EnforceLatency != true {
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
	if full.Budgets.PostgresRSSBytes != 3<<30 || full.Budgets.CARSSBytes != 3<<29 {
		t.Errorf("full component RSS budgets = %+v", full.Budgets)
	}
	if full.Budgets.PostgresCPUCores != 4 || full.Budgets.CACores != 4 || full.Budgets.MocksCPUCores != 1 || full.Budgets.HarnessCPUCores != 2 {
		t.Errorf("full CPU budgets = %+v", full.Budgets)
	}
	if full.Budgets.PostgresDataMaxBytes != 4<<30 || full.Budgets.TempMaxBytes != 1<<30 {
		t.Errorf("full storage budgets = %+v", full.Budgets)
	}
	ci, _ := ProfileSpec("ci")
	if ci.Budgets.PostgresDataMaxBytes != 2<<30 || ci.Budgets.TempMaxBytes != 512<<20 {
		t.Errorf("ci storage budgets = %+v", ci.Budgets)
	}
	if _, err := ProfileSpec("nope"); err == nil {
		t.Error("unknown profile accepted")
	}
}
