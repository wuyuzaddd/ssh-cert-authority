package loadtest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseComponentSpec(t *testing.T) {
	spec, err := ParseComponentSpec("mocks=pid:123,456")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Name != "mocks" || len(spec.PIDs) != 2 || spec.PIDs[0] != 123 || spec.PIDs[1] != 456 {
		t.Fatalf("parsed = %+v", spec)
	}
	self, err := ParseComponentSpec("harness=self")
	if err != nil || !self.Self || self.Name != "harness" {
		t.Fatalf("self spec = %+v, %v", self, err)
	}
	if _, err := ParseComponentSpec("bad"); err == nil {
		t.Fatal("accepted malformed spec")
	}
}

func TestResourceSamplerMeasuresSelfAndStorage(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blob"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	sampler := NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true},
		{Name: "ca", Self: true},
		{Name: "mocks", Self: true},
		{Name: "harness", Self: true},
	}, StorageConfig{PostgresDataDir: dir, TempDirs: []string{dir}, FreeSpacePath: dir})
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	metrics := sampler.Stop()
	if len(metrics.Components) != 4 {
		t.Fatalf("components = %d, want 4", len(metrics.Components))
	}
	for _, component := range metrics.Components {
		if component.Samples == 0 || component.PeakRSSBytes == 0 {
			t.Fatalf("component %s not sampled: %+v", component.Name, component)
		}
	}
	if metrics.Storage == nil || metrics.Storage.PostgresDataBytes < 4096 || metrics.Storage.TempBytes < 4096 {
		t.Fatalf("storage metrics = %+v", metrics.Storage)
	}
	if !metrics.Passed {
		t.Fatalf("unexpected violations for tiny self setup: %v", metrics.Violations)
	}
}

func TestResourceSamplerFailsOversizedBudget(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	// Smoke local peak is 512MiB; report a larger storage peak directly via
	// a directory with a sparse/logical file bigger than the budget is not
	// practical in a unit test, so assert the evaluation helper path.
	metrics := &ResourceMetrics{
		Components: []ComponentResource{{Name: "harness", PeakRSSBytes: 1, MaxRSSBytes: 1, PeakCPUCores: 0.1, MaxCPUCores: 2}},
		Storage:    &StorageMetrics{PostgresDataBytes: 600 << 20, TempBytes: 0, TotalPeakBytes: 600 << 20, PostgresDataMax: 0, TempMax: 0, TotalMax: profile.Budgets.LocalPeakBytes},
	}
	EvaluateResourceBudgets(profile, metrics)
	if metrics.Passed {
		t.Fatal("oversized storage passed")
	}
	if len(metrics.Violations) == 0 || !strings.Contains(strings.Join(metrics.Violations, ";"), "storage") {
		t.Fatalf("violations = %v", metrics.Violations)
	}
}
