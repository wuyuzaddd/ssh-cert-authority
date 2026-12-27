package loadtest

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func sleepComponentSpec(t *testing.T, name string) ComponentSpec {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return ComponentSpec{Name: name, PIDs: []int{cmd.Process.Pid}}
}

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
		sleepComponentSpec(t, "mocks"),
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
	if !metrics.Storage.FreeBytesValid || metrics.Storage.FreeBytes == 0 {
		t.Fatalf("free space not recorded as valid: %+v", metrics.Storage)
	}
	if !metrics.Passed {
		t.Fatalf("unexpected violations for tiny self setup: %v", metrics.Violations)
	}
}

func TestResourceSamplerFailsClosedOnStorageWriteError(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blob"), make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	// Use the real sampler with a tight temporary-file budget so the violation
	// is produced through actual directory sampling, not just a helper call.
	profile.Budgets.LocalPeakBytes = 1024
	sampler := NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true},
		{Name: "ca", Self: true},
		{Name: "mocks", Self: true},
		{Name: "harness", Self: true},
	}, StorageConfig{PostgresDataDir: dir, TempDirs: []string{dir}, FreeSpacePath: dir})
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	metrics := sampler.Stop()
	if metrics.Passed {
		t.Fatal("oversized storage passed through the real sampler")
	}
	if metrics.Storage == nil || metrics.Storage.TotalPeakBytes < 8192 {
		t.Fatalf("sampled storage = %+v", metrics.Storage)
	}
	if !strings.Contains(strings.Join(metrics.Violations, ";"), "storage") {
		t.Fatalf("violations = %v", metrics.Violations)
	}
}

func TestStorageSamplerFailsClosedOnWalkAndStatfsErrors(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	dir := t.TempDir()
	// Missing/unreadable data directory must be recorded fail-closed.
	missing := filepath.Join(dir, "does-not-exist")
	sampler := NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true},
		{Name: "ca", Self: true},
		{Name: "mocks", Self: true},
		{Name: "harness", Self: true},
	}, StorageConfig{PostgresDataDir: missing, FreeSpacePath: dir})
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	metrics := sampler.Stop()
	if metrics.Passed || metrics.Storage == nil || len(metrics.Storage.Errors) == 0 {
		t.Fatalf("missing data directory did not fail closed: %+v", metrics)
	}
	if metrics.Storage.FreeBytesValid != true {
		t.Fatalf("valid free space should still be sampled: %+v", metrics.Storage)
	}

	// Simulate an unreadable subpath / WalkDir permission error through the
	// package seam and verify directorySize and the sampler fail closed.
	originalWalk := walkDirFunc
	t.Cleanup(func() { walkDirFunc = originalWalk })
	walkDirFunc = func(root string, fn fs.WalkDirFunc) error {
		return fn(filepath.Join(root, "unreadable"), nil, errors.New("permission denied"))
	}
	if _, err := directorySize(dir); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("directorySize walk error = %v, want permission denied", err)
	}
	sampler = NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true}, {Name: "ca", Self: true},
		{Name: "mocks", Self: true}, {Name: "harness", Self: true},
	}, StorageConfig{PostgresDataDir: dir, FreeSpacePath: dir})
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	metrics = sampler.Stop()
	if metrics.Passed || metrics.Storage == nil || len(metrics.Storage.Errors) == 0 {
		t.Fatalf("walk permission error did not fail closed: %+v", metrics)
	}
	walkDirFunc = originalWalk

	// Simulate statfs failure and verify FreeBytesValid=false and a violation.
	originalStatfs := statfsFunc
	t.Cleanup(func() { statfsFunc = originalStatfs })
	statfsFunc = func(string, *syscall.Statfs_t) error { return errors.New("statfs unavailable") }
	sampler = NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true}, {Name: "ca", Self: true},
		{Name: "mocks", Self: true}, {Name: "harness", Self: true},
	}, StorageConfig{PostgresDataDir: dir, FreeSpacePath: dir})
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	metrics = sampler.Stop()
	if metrics.Passed || metrics.Storage == nil || metrics.Storage.FreeBytesValid || len(metrics.Storage.Errors) == 0 {
		t.Fatalf("statfs failure did not fail closed: %+v", metrics)
	}
	if !strings.Contains(strings.Join(metrics.Violations, ";"), "free space could not be determined") {
		t.Fatalf("violations = %v", metrics.Violations)
	}
}

func TestResourceSamplerCombinesMockBudgets(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	dir := t.TempDir()
	cmd1 := exec.Command("sleep", "5")
	cmd2 := exec.Command("sleep", "5")
	if err := cmd1.Start(); err != nil {
		t.Fatal(err)
	}
	if err := cmd2.Start(); err != nil {
		_ = cmd1.Process.Kill()
		_ = cmd1.Wait()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd1.Process.Kill()
		_ = cmd2.Process.Kill()
		_ = cmd1.Wait()
		_ = cmd2.Wait()
	})
	// Force a combined-budget violation to prove both mock PIDs are sampled as
	// one 1-CPU/0.5GiB-budget component rather than checked independently.
	profile.Budgets.MocksRSSBytes = 1
	profile.Budgets.MocksCPUCores = 1
	sampler := NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true},
		{Name: "ca", Self: true},
		{Name: "mocks", PIDs: []int{cmd1.Process.Pid, cmd2.Process.Pid}},
		{Name: "harness", Self: true},
	}, StorageConfig{PostgresDataDir: dir, FreeSpacePath: dir})
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	metrics := sampler.Stop()
	var mocks *ComponentResource
	for i := range metrics.Components {
		if metrics.Components[i].Name == "mocks" {
			mocks = &metrics.Components[i]
		}
	}
	if mocks == nil || mocks.Samples == 0 || mocks.PeakRSSBytes == 0 {
		t.Fatalf("combined mocks monitor not sampled: %+v", mocks)
	}
	if mocks.MaxRSSBytes != 1 || mocks.MaxCPUCores != 1 {
		t.Fatalf("mocks budget = rss %d cpu %v", mocks.MaxRSSBytes, mocks.MaxCPUCores)
	}
	if metrics.Passed || !strings.Contains(strings.Join(metrics.Violations, ";"), "mocks") {
		t.Fatalf("combined mock budget violation not recorded: %+v", metrics)
	}
}

func TestAssessEnvironmentRecordsReferenceDeviations(t *testing.T) {
	ref := AssessEnvironment(HostInfo{CPUCores: 16, MemoryMB: 16384, SwapMB: 0})
	if ReferenceCPUCores != 16 || ReferenceMemoryMB != 16384 || ReferenceSwapMB != 0 {
		t.Fatalf("reference constants = %d/%d/%d, want 16/16384/0", ReferenceCPUCores, ReferenceMemoryMB, ReferenceSwapMB)
	}
	if !ref.MeetsReference || len(ref.HardwareDeviations) != 0 {
		t.Fatalf("reference environment assessed as deviating: %+v", ref)
	}
	ci := AssessEnvironment(HostInfo{CPUCores: 4, MemoryMB: 8192, SwapMB: 2048})
	if ci.MeetsReference || !ci.CPUDeviation || !ci.MemoryDeviation || !ci.SwapDeviation {
		t.Fatalf("runner deviations missing: %+v", ci)
	}
	joined := strings.Join(ci.HardwareDeviations, "; ")
	for _, want := range []string{"cpu_cores=4 (reference=16)", "memory_mb=8192 (reference=16384)", "swap_mb=2048 (reference=0"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("deviations %q missing %q", joined, want)
		}
	}
	if ci.ThresholdPolicy == "" {
		t.Fatal("threshold policy note missing")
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

func TestPostgresContainerDataSizeParsesSuccessAndRejectsBadInput(t *testing.T) {
	original := dockerExecFunc
	t.Cleanup(func() { dockerExecFunc = original })

	var gotContainer string
	var gotArgs []string
	dockerExecFunc = func(ctx context.Context, container string, args ...string) ([]byte, error) {
		gotContainer = container
		gotArgs = append([]string(nil), args...)
		return []byte("4096\t/var/lib/postgresql/data\n"), nil
	}
	bytes, err := postgresContainerDataSize(context.Background(), "pg-test")
	if err != nil || bytes != 4096 {
		t.Fatalf("postgresContainerDataSize = %d, %v; want 4096, nil", bytes, err)
	}
	if gotContainer != "pg-test" || strings.Join(gotArgs, " ") != "du -sb /var/lib/postgresql/data" {
		t.Fatalf("docker exec called with container=%q args=%v", gotContainer, gotArgs)
	}

	dockerExecFunc = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("du: cannot access: No such file or directory\n"), errors.New("exit status 1")
	}
	if _, err := postgresContainerDataSize(context.Background(), "pg-test"); err == nil || !strings.Contains(err.Error(), "docker exec du failed") {
		t.Fatalf("command failure error = %v", err)
	}

	for _, output := range []string{"", "not-a-number\t/var/lib/postgresql/data\n", "123 /data extra\n", "123\t/data\n456\t/wal\n"} {
		dockerExecFunc = func(context.Context, string, ...string) ([]byte, error) {
			return []byte(output), nil
		}
		if _, err := postgresContainerDataSize(context.Background(), "pg-test"); err == nil {
			t.Fatalf("malformed output %q accepted", output)
		}
	}

	called := false
	dockerExecFunc = func(context.Context, string, ...string) ([]byte, error) {
		called = true
		return []byte("1\t/var/lib/postgresql/data\n"), nil
	}
	if _, err := postgresContainerDataSize(context.Background(), "   "); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty container error = %v", err)
	}
	if called {
		t.Fatal("empty container invoked docker exec")
	}
}

func TestResourceSamplerUsesContainerPostgresDataAndFailsClosed(t *testing.T) {
	originalExec := dockerExecFunc
	t.Cleanup(func() { dockerExecFunc = originalExec })
	profile, _ := ProfileSpec("smoke")
	dir := t.TempDir()
	components := []ComponentSpec{
		{Name: "postgres", Self: true},
		{Name: "ca", Self: true},
		sleepComponentSpec(t, "mocks"),
		{Name: "harness", Self: true},
	}

	// Container sampling takes precedence over a host PGDATA path that is not
	// readable/walkable (missing here), matching non-root CI runners.
	dockerExecFunc = func(_ context.Context, container string, args ...string) ([]byte, error) {
		if container != "pg-test" {
			return nil, errors.New("unexpected container")
		}
		return []byte("8192\t/var/lib/postgresql/data\n"), nil
	}
	sampler := NewResourceSampler(profile, components, StorageConfig{
		PostgresDataContainer: "pg-test",
		PostgresDataDir:       filepath.Join(dir, "missing-host-pgdata"),
		FreeSpacePath:         dir,
	})
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	metrics := sampler.Stop()
	if !metrics.Passed || metrics.Storage == nil || metrics.Storage.PostgresDataBytes != 8192 {
		t.Fatalf("container storage sample = %+v, violations=%v", metrics.Storage, metrics.Violations)
	}
	if len(metrics.Storage.Errors) != 0 {
		t.Fatalf("container storage errors = %v", metrics.Storage.Errors)
	}

	// Exec failure, malformed output and whitespace-only container must all
	// produce storage sampler errors and fail evaluation.
	for name, fake := range map[string]func(context.Context, string, ...string) ([]byte, error){
		"exec failure": func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Error response from daemon: no such container\n"), errors.New("exit status 1")
		},
		"malformed output": func(context.Context, string, ...string) ([]byte, error) {
			return []byte("garbage\n"), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			dockerExecFunc = fake
			sampler := NewResourceSampler(profile, components, StorageConfig{
				PostgresDataContainer: "pg-test", FreeSpacePath: dir,
			})
			if err := sampler.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			metrics := sampler.Stop()
			if metrics.Passed || metrics.Storage == nil || len(metrics.Storage.Errors) == 0 {
				t.Fatalf("%s did not fail closed: %+v", name, metrics)
			}
			if !strings.Contains(strings.Join(metrics.Violations, ";"), "storage: sampler errors") {
				t.Fatalf("%s violations = %v", name, metrics.Violations)
			}
		})
	}

	t.Run("blank container", func(t *testing.T) {
		dockerExecFunc = func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("blank container invoked docker exec")
			return nil, nil
		}
		sampler := NewResourceSampler(profile, components, StorageConfig{
			PostgresDataContainer: "   ", FreeSpacePath: dir,
		})
		if err := sampler.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		metrics := sampler.Stop()
		if metrics.Passed || metrics.Storage == nil || len(metrics.Storage.Errors) == 0 {
			t.Fatalf("blank container did not fail closed: %+v", metrics)
		}
	})
}

func TestDirectorySizeIgnoresVanishedExportChildButFailsRoot(t *testing.T) {
	dir := t.TempDir()
	originalWalk := walkDirFunc
	t.Cleanup(func() { walkDirFunc = originalWalk })
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	rootEntry := fs.FileInfoToDirEntry(info)
	walkDirFunc = func(root string, fn fs.WalkDirFunc) error {
		if err := fn(root, rootEntry, nil); err != nil {
			return err
		}
		// Simulates the WORM exporter's temp file being renamed between the
		// directory read and the child lstat.
		return fn(filepath.Join(root, ".audit-export-tmp"), nil, os.ErrNotExist)
	}
	if _, err := directorySize(dir); err != nil {
		t.Fatalf("vanished export child should be ignored, got %v", err)
	}
	walkDirFunc = func(root string, fn fs.WalkDirFunc) error {
		return fn(root, nil, os.ErrNotExist)
	}
	if _, err := directorySize(dir); err == nil {
		t.Fatal("missing sampled root must still fail closed")
	}
}

func TestComputePeakCPUUsesAnchoredRollingWindowAndClampsToPhysicalCap(t *testing.T) {
	t0 := time.Unix(0, 0)
	// Regression for the pre-T160 sampler artifact: a stale/shifted timestamp
	// produces a 0.1 s consecutive interval carrying 2 core-seconds of CPU,
	// which the old consecutive-delta formula would report as 20 cores. The
	// anchored >=1 s rolling window sees the true 2.0 cores.
	samples := []resourceSample{
		{at: t0, cpu: 0, mode: "proc_ns"},
		{at: t0.Add(900 * time.Millisecond), cpu: 0, mode: "proc_ns"},
		{at: t0.Add(time.Second), cpu: 2_000_000_000, mode: "proc_ns"},
	}
	legacy := float64(samples[2].cpu-samples[1].cpu) / ((samples[2].at.Sub(samples[1].at)).Seconds() * 1e9)
	if legacy <= 4 {
		t.Fatalf("test fixture legacy consecutive peak = %v, want >4 core impossible peak", legacy)
	}
	got := computePeakCPU(samples, time.Second, 4)
	if got < 1.99 || got > 2.01 {
		t.Fatalf("computePeakCPU = %v cores, want 2.0 (legacy would report %v)", got, legacy)
	}
	if got > 4 {
		t.Fatalf("reported peak %v exceeds 4-core affinity/cgroup cap", got)
	}

	// A shorter-than-minimum window is ignored, preventing a single 100 ms tick
	// from being extrapolated into an impossible peak.
	short := []resourceSample{
		{at: t0, cpu: 0, mode: "proc_ns"},
		{at: t0.Add(100 * time.Millisecond), cpu: 2_000_000_000, mode: "proc_ns"},
	}
	if got := computePeakCPU(short, time.Second, 4); got != 0 {
		t.Fatalf("short interval peak = %v, want 0 (below 1s minimum window)", got)
	}

	// Even an anomalous counter jump is clamped to the detected physical cap.
	spike := []resourceSample{
		{at: t0, cpu: 0, mode: "proc_ns"},
		{at: t0.Add(1 * time.Second), cpu: 10_000_000_000, mode: "proc_ns"},
	}
	if got := computePeakCPU(spike, time.Second, 4); got != 4 {
		t.Fatalf("spike peak = %v, want clamped 4", got)
	}
}

func TestResourceSamplerSeparatesMeasurementFromWarmupPostExportCleanup(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	sampler := NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true}, {Name: "ca", Self: true},
		{Name: "mocks", Self: true}, {Name: "harness", Self: true},
	}, StorageConfig{})
	start := time.Unix(1000, 0)
	end := start.Add(15 * time.Second)
	sampler.measureStart, sampler.measureEnd = start, end
	t0 := start.Add(-5 * time.Second)
	add := func(name string, samples ...resourceSample) {
		for _, m := range sampler.monitors {
			if m.name != name {
				continue
			}
			m.samples = append(m.samples, samples...)
		}
	}
	tMeasure := start.Add(5 * time.Second)
	for _, name := range []string{"postgres", "ca", "mocks", "harness"} {
		cpuDelta := uint64(4_000_000_000) // 2 cores over 2 s
		if name == "mocks" {
			cpuDelta = 2_000_000_000 // 1 core over 2 s (combined mock budget = 1)
		}
		add(name, resourceSample{at: tMeasure, phase: ResourcePhaseMeasure, cpu: 0, mode: "proc_ns", rss: 1 << 20})
		add(name, resourceSample{at: tMeasure.Add(2 * time.Second), phase: ResourcePhaseMeasure, cpu: cpuDelta, mode: "proc_ns", rss: 1 << 20})
	}
	// Warmup and post-measure export spikes exceed the component budgets but
	// must be reported separately and must not fail measurement-window budgets.
	add("harness",
		resourceSample{at: t0, phase: ResourcePhaseWarmup, cpu: 0, mode: "proc_ns", rss: 2 << 30},
		resourceSample{at: t0.Add(2 * time.Second), phase: ResourcePhaseWarmup, cpu: 9_000_000_000, mode: "proc_ns", rss: 2 << 30},
		resourceSample{at: end.Add(2 * time.Second), phase: ResourcePhaseExport, cpu: 0, mode: "proc_ns", rss: 3 << 30},
		resourceSample{at: end.Add(4 * time.Second), phase: ResourcePhaseExport, cpu: 8_000_000_000, mode: "proc_ns", rss: 3 << 30},
		resourceSample{at: end.Add(6 * time.Second), phase: ResourcePhaseCleanup, cpu: 0, mode: "proc_ns", rss: 4 << 30},
		resourceSample{at: end.Add(8 * time.Second), phase: ResourcePhaseCleanup, cpu: 8_000_000_000, mode: "proc_ns", rss: 4 << 30},
	)
	sampler.mu.Lock()
	sampler.storageMetrics = StorageMetrics{FreeBytes: 10 << 30, FreeBytesValid: true}
	sampler.mu.Unlock()
	metrics := sampler.result()
	var harness *ComponentResource
	for i := range metrics.Components {
		if metrics.Components[i].Name == "harness" {
			harness = &metrics.Components[i]
		}
	}
	if harness == nil {
		t.Fatal("harness component missing")
	}
	if harness.PeakRSSBytes != 1<<20 || harness.PeakCPUCores < 1.99 || harness.PeakCPUCores > 2.01 {
		t.Fatalf("measurement peaks = rss %d cpu %v, want 1MiB/2.0 cores (warmup/export excluded)", harness.PeakRSSBytes, harness.PeakCPUCores)
	}
	if harness.MeasurementSamples != 2 {
		t.Fatalf("measurement samples = %d, want 2", harness.MeasurementSamples)
	}
	for _, phase := range []string{ResourcePhaseWarmup, ResourcePhaseExport, ResourcePhaseCleanup} {
		pr, ok := harness.Phases[phase]
		if !ok || pr.Samples == 0 || pr.PeakRSSBytes < 2<<30 {
			t.Fatalf("phase %s not reported separately: %+v (all=%+v)", phase, pr, harness.Phases)
		}
	}
	if !metrics.Passed {
		t.Fatalf("warmup/export spikes incorrectly failed measurement-window budget: %v", metrics.Violations)
	}
	if metrics.Window == nil || !metrics.Window.MeasureStartedAt.Equal(start) || !metrics.Window.MeasureEndedAt.Equal(end) || metrics.Window.MinCPUWindowSeconds != 1 {
		t.Fatalf("resource window = %+v", metrics.Window)
	}
}

func TestResourceSamplerBlockingStorageProbeDoesNotStallMonitorSampling(t *testing.T) {
	originalExec := dockerExecFunc
	t.Cleanup(func() { dockerExecFunc = originalExec })
	blocked := make(chan struct{})
	release := make(chan struct{})
	dockerExecFunc = func(ctx context.Context, container string, args ...string) ([]byte, error) {
		select {
		case <-blocked:
		default:
			close(blocked)
		}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []byte("1\t/var/lib/postgresql/data\n"), nil
	}
	profile, _ := ProfileSpec("smoke")
	dir := t.TempDir()
	sampler := NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true}, {Name: "ca", Self: true},
		sleepComponentSpec(t, "mocks"), {Name: "harness", Self: true},
	}, StorageConfig{PostgresDataContainer: "pg-test", FreeSpacePath: dir})
	sampler.sampleEvery = 20 * time.Millisecond
	sampler.storageEvery = 10 * time.Millisecond
	if err := sampler.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("storage probe did not start")
	}
	// Hold the storage probe blocked while the CPU/RSS monitor loop must keep
	// sampling independently.
	time.Sleep(250 * time.Millisecond)
	close(release)
	metrics := sampler.Stop()
	var samples int
	for _, c := range metrics.Components {
		if c.Name == "harness" {
			samples = c.Samples
		}
	}
	if samples < 5 {
		t.Fatalf("monitor samples = %d while storage probe blocked; CPU/RSS loop stalled behind docker exec", samples)
	}
	if !metrics.Passed {
		t.Fatalf("sampler violations = %v", metrics.Violations)
	}
}

func writeFakeCgroup(t *testing.T, dir string, usageUsec, memCurrent, memPeak uint64) {
	t.Helper()
	files := map[string]string{
		"cpu.stat":       "usage_usec " + strconv.FormatUint(usageUsec, 10) + "\n",
		"cpu.max":        "max 100000\n",
		"memory.current": strconv.FormatUint(memCurrent, 10) + "\n",
		"memory.peak":    strconv.FormatUint(memPeak, 10) + "\n",
		"memory.events":  "oom_kill 0\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCgroupMemoryCurrentPerPhaseAndPeakTrackedSeparately(t *testing.T) {
	profile, _ := ProfileSpec("smoke")
	profile.Budgets.HarnessRSSBytes = 512 << 20
	dir := t.TempDir()
	sampler := NewResourceSampler(profile, []ComponentSpec{
		{Name: "postgres", Self: true},
		{Name: "ca", Self: true},
		{Name: "mocks", Self: true},
		{Name: "harness", Self: true},
	}, StorageConfig{})
	var harness *componentMonitor
	now := time.Now()
	for _, monitor := range sampler.monitors {
		if monitor.name == "harness" {
			harness = monitor
		} else {
			monitor.samples = append(monitor.samples, resourceSample{
				at: now.Add(120 * time.Millisecond), phase: ResourcePhaseMeasure, cpu: 0, mode: "proc_ns", rss: 1 << 20,
			})
		}
	}
	harness.cgroupPath = dir
	sampler.mu.Lock()
	sampler.measureStart = now.Add(80 * time.Millisecond)
	sampler.measureEnd = now.Add(180 * time.Millisecond)
	sampler.storageMetrics = StorageMetrics{FreeBytes: 10 << 30, FreeBytesValid: true}
	sampler.mu.Unlock()

	const (
		warmupRSS  = uint64(700 << 20)
		measureRSS = uint64(200 << 20)
		exportRSS  = uint64(900 << 20)
		cleanupRSS = uint64(950 << 20)
		kernelPeak = uint64(1300 << 20)
	)
	// memory.peak is cumulative since container creation and far above every
	// phase memory.current; it must not leak into any phase RSS peak.
	writeFakeCgroup(t, dir, 1_000_000, warmupRSS, kernelPeak)
	sampler.sampleMonitor(harness) // warmup (before measureStart)
	time.Sleep(100 * time.Millisecond)
	writeFakeCgroup(t, dir, 2_000_000, measureRSS, kernelPeak)
	sampler.sampleMonitor(harness) // measurement window
	sampler.SetPhase(ResourcePhaseExport)
	writeFakeCgroup(t, dir, 3_000_000, exportRSS, kernelPeak)
	sampler.sampleMonitor(harness)
	sampler.SetPhase(ResourcePhaseCleanup)
	writeFakeCgroup(t, dir, 4_000_000, cleanupRSS, kernelPeak)
	sampler.sampleMonitor(harness)

	metrics := sampler.result()
	var got *ComponentResource
	for i := range metrics.Components {
		if metrics.Components[i].Name == "harness" {
			got = &metrics.Components[i]
		}
	}
	if got == nil {
		t.Fatal("harness component missing")
	}
	if got.PeakRSSBytes != measureRSS {
		t.Fatalf("measurement-window RSS peak = %d, want memory.current %d (kernel memory.peak %d must not leak)", got.PeakRSSBytes, measureRSS, kernelPeak)
	}
	if got.FullRoundPeakRSSBytes != cleanupRSS {
		t.Fatalf("per-round full-round peak RSS = %d, want max memory.current sample %d", got.FullRoundPeakRSSBytes, cleanupRSS)
	}
	if got.CumulativeMemoryPeakBytes != kernelPeak {
		t.Fatalf("cumulative container-lifetime memory peak = %d, want separate kernel memory.peak %d", got.CumulativeMemoryPeakBytes, kernelPeak)
	}
	wantPhase := map[string]uint64{
		ResourcePhaseWarmup:  warmupRSS,
		ResourcePhaseMeasure: measureRSS,
		ResourcePhaseExport:  exportRSS,
		ResourcePhaseCleanup: cleanupRSS,
	}
	for phase, want := range wantPhase {
		pr, ok := got.Phases[phase]
		if !ok || pr.PeakRSSBytes != want {
			t.Errorf("phase %s peak RSS = %+v, want memory.current %d", phase, pr, want)
		}
	}
	if !metrics.Passed {
		t.Fatalf("measurement-window RSS budget incorrectly affected by warmup/export/cleanup peaks: %v", metrics.Violations)
	}

	// Measurement-window memory.current above the budget must fail even when
	// memory.peak and other phases are different.
	profile2, _ := ProfileSpec("smoke")
	profile2.Budgets.HarnessRSSBytes = 512 << 20
	dir2 := t.TempDir()
	sampler2 := NewResourceSampler(profile2, []ComponentSpec{
		{Name: "postgres", Self: true}, {Name: "ca", Self: true},
		{Name: "mocks", Self: true}, {Name: "harness", Self: true},
	}, StorageConfig{})
	var harness2 *componentMonitor
	now2 := time.Now()
	for _, monitor := range sampler2.monitors {
		if monitor.name == "harness" {
			harness2 = monitor
		} else {
			monitor.samples = append(monitor.samples, resourceSample{
				at: now2, phase: ResourcePhaseMeasure, cpu: 0, mode: "proc_ns", rss: 1 << 20,
			})
		}
	}
	harness2.cgroupPath = dir2
	sampler2.mu.Lock()
	sampler2.measureStart = now2.Add(-time.Second)
	sampler2.measureEnd = now2.Add(time.Hour)
	sampler2.storageMetrics = StorageMetrics{FreeBytes: 10 << 30, FreeBytesValid: true}
	sampler2.mu.Unlock()
	writeFakeCgroup(t, dir2, 1_000_000, 600<<20, 1<<30)
	sampler2.sampleMonitor(harness2)
	metrics2 := sampler2.result()
	if metrics2.Passed {
		t.Fatalf("measurement-window memory.current over 512MiB budget passed: %+v", metrics2)
	}
	found := false
	for _, v := range metrics2.Violations {
		if strings.Contains(v, "measurement-window peak RSS") && strings.Contains(v, "harness") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing measurement-window RSS budget violation: %v", metrics2.Violations)
	}
}

func TestRawCPUPreservedBudgetAndPhysicalCapAnomaly(t *testing.T) {
	t0 := time.Unix(0, 0)
	spike := []resourceSample{
		{at: t0, cpu: 0, mode: "proc_ns"},
		{at: t0.Add(time.Second), cpu: 10_000_000_000, mode: "proc_ns"},
	}
	raw := computeRawPeakCPU(spike, time.Second)
	if raw != 10 {
		t.Fatalf("computeRawPeakCPU = %v, want unclamped 10 cores", raw)
	}
	display, anomaly := clampPeakCPU(raw, 4)
	if display != 4 || !anomaly {
		t.Fatalf("clampPeakCPU(10, 4) = %v/%v, want 4/true", display, anomaly)
	}
	if got := computePeakCPU(spike, time.Second, 4); got != 4 {
		t.Fatalf("display computePeakCPU = %v, want clamped 4", got)
	}

	profile, _ := ProfileSpec("full")
	profile.Budgets.HarnessCPUCores = 4
	profiles := []string{"postgres", "ca", "mocks", "harness"}
	newMetrics := func(harnessRaw, harnessDisplay float64) *ResourceMetrics {
		res := &ResourceMetrics{}
		for _, name := range profiles {
			comp := ComponentResource{
				Name: name, PeakRSSBytes: 1 << 20, MaxRSSBytes: 1 << 30,
				PeakCPUCores: 0.5, RawPeakCPUCores: 0.5, MaxCPUCores: 2,
			}
			if name == "harness" {
				comp.PeakCPUCores = harnessDisplay
				comp.RawPeakCPUCores = harnessRaw
				comp.MaxCPUCores = 4
			}
			res.Components = append(res.Components, comp)
		}
		res.Storage = &StorageMetrics{FreeBytes: 10 << 30, FreeBytesValid: true}
		return res
	}

	// Raw 4.2 with physical cap 4 and budget 4: display may be clamped to the
	// physical affinity cap, but raw must remain visible and fail the budget.
	res := newMetrics(4.2, 4.0)
	EvaluateResourceBudgets(profile, res)
	if res.Passed {
		t.Fatalf("raw 4.2 CPU over budget 4 passed after display clamp: %+v", res.Violations)
	}
	joined := strings.Join(res.Violations, "; ")
	if !strings.Contains(joined, "raw peak CPU 4.200") {
		t.Fatalf("violations %q missing raw peak CPU budget failure", joined)
	}

	// Raw below physical cap but over budget must also fail on raw value.
	res2 := newMetrics(2.5, 2.5)
	res2.Components[3].MaxCPUCores = 2
	EvaluateResourceBudgets(profile, res2)
	if res2.Passed || !strings.Contains(strings.Join(res2.Violations, ";"), "raw peak CPU 2.500") {
		t.Fatalf("raw 2.5 over budget 2 did not fail: %+v", res2)
	}

	// Sampler keeps both raw and display values and records an explicit
	// sampling anomaly when raw exceeds the detected affinity/online cap.
	profile3, _ := ProfileSpec("smoke")
	profile3.Budgets.HarnessCPUCores = 4
	sampler := NewResourceSampler(profile3, []ComponentSpec{
		{Name: "postgres", Self: true}, {Name: "ca", Self: true},
		{Name: "mocks", Self: true}, {Name: "harness", Self: true},
	}, StorageConfig{})
	now := time.Now()
	for _, monitor := range sampler.monitors {
		monitor.physicalCap = 4
		if monitor.name == "harness" {
			monitor.maxCPU = 4
			monitor.samples = append(monitor.samples,
				resourceSample{at: now, phase: ResourcePhaseMeasure, cpu: 0, mode: "proc_ns", rss: 1 << 20},
				resourceSample{at: now.Add(time.Second), phase: ResourcePhaseMeasure, cpu: 4_200_000_000, mode: "proc_ns", rss: 1 << 20},
			)
		} else {
			monitor.samples = append(monitor.samples,
				resourceSample{at: now, phase: ResourcePhaseMeasure, cpu: 0, mode: "proc_ns", rss: 1 << 20},
				resourceSample{at: now.Add(time.Second), phase: ResourcePhaseMeasure, cpu: 1_000_000_000, mode: "proc_ns", rss: 1 << 20},
			)
		}
	}
	sampler.mu.Lock()
	sampler.measureStart = now.Add(-time.Second)
	sampler.measureEnd = now.Add(time.Hour)
	sampler.storageMetrics = StorageMetrics{FreeBytes: 10 << 30, FreeBytesValid: true}
	sampler.mu.Unlock()
	metrics := sampler.result()
	var harness *ComponentResource
	for i := range metrics.Components {
		if metrics.Components[i].Name == "harness" {
			harness = &metrics.Components[i]
		}
	}
	if harness == nil || harness.RawPeakCPUCores != 4.2 || harness.PeakCPUCores != 4 {
		t.Fatalf("sampler raw/display CPU = %+v, want raw 4.2 display 4", harness)
	}
	if len(metrics.Anomalies) == 0 || metrics.Passed {
		t.Fatalf("raw > physical cap not flagged/failed: anomalies=%v violations=%v passed=%v", metrics.Anomalies, metrics.Violations, metrics.Passed)
	}
	// Evaluate exposes a dedicated anomaly finding.
	m := basePassingMetrics()
	m.Resources = metrics
	foundAnomaly := false
	for _, f := range Evaluate(profile, m) {
		if f.Code == "RESOURCE_SAMPLING_ANOMALY" {
			foundAnomaly = true
		}
	}
	if !foundAnomaly {
		t.Fatalf("Evaluate missing RESOURCE_SAMPLING_ANOMALY: %+v", Evaluate(profile, m))
	}
}

func TestTickQuantizedBoundaryToleranceAndHighResolutionAccounting(t *testing.T) {
	t0 := time.Unix(0, 0)
	// USER_HZ tick quantization: 401 ticks over 1s is at most 4.01 cores
	// (quantization tolerance 0.01), so at a 4-core budget/cap it is a valid
	// boundary sample and must not falsely fail or flag an anomaly.
	tickSamples := []resourceSample{
		{at: t0, cpu: 0, mode: "proc"},
		{at: t0.Add(time.Second), cpu: 401, mode: "proc"},
	}
	raw, tol := computeRawPeakCPUWithTolerance(tickSamples, time.Second)
	if raw < 4.009 || raw > 4.011 {
		t.Fatalf("tick raw peak = %v, want 4.01", raw)
	}
	if tol < 0.0099 || tol > 0.0101 {
		t.Fatalf("tick tolerance = %v, want 0.01", tol)
	}
	display, anomaly := clampPeakCPUWithTolerance(raw, tol, 4)
	if display != 4 || anomaly {
		t.Fatalf("tick boundary clamp = %v/%v, want display 4, anomaly false", display, anomaly)
	}
	profile, _ := ProfileSpec("smoke")
	profile.Budgets.HarnessCPUCores = 4
	m := &ResourceMetrics{}
	for _, name := range []string{"postgres", "ca", "mocks", "harness"} {
		comp := ComponentResource{Name: name, PeakRSSBytes: 1, MaxRSSBytes: 1 << 30, PeakCPUCores: 0.5, RawPeakCPUCores: 0.5, MaxCPUCores: 2}
		if name == "harness" {
			comp.MaxCPUCores = 4
			comp.PeakCPUCores = display
			comp.RawPeakCPUCores = raw
			comp.RawPeakCPUToleranceCores = tol
		}
		m.Components = append(m.Components, comp)
	}
	m.Storage = &StorageMetrics{FreeBytes: 10 << 30, FreeBytesValid: true}
	EvaluateResourceBudgets(profile, m)
	if !m.Passed {
		t.Fatalf("tick-quantized boundary 4.01/4 falsely failed: %v", m.Violations)
	}

	// Two ticks over the quantized boundary (4.02 cores) is a real overrun.
	over := []resourceSample{
		{at: t0, cpu: 0, mode: "proc"},
		{at: t0.Add(time.Second), cpu: 402, mode: "proc"},
	}
	rawOver, tolOver := computeRawPeakCPUWithTolerance(over, time.Second)
	if rawOver < 4.019 || rawOver > 4.021 || tolOver < 0.0099 || tolOver > 0.0101 {
		t.Fatalf("over tick raw/tol = %v/%v, want 4.02/0.01", rawOver, tolOver)
	}
	if display, anomaly := clampPeakCPUWithTolerance(rawOver, tolOver, 4); display != 4 || !anomaly {
		t.Fatalf("over tick clamp = %v/%v, want 4/true", display, anomaly)
	}
	m.Components[3].PeakCPUCores = 4
	m.Components[3].RawPeakCPUCores = rawOver
	m.Components[3].RawPeakCPUToleranceCores = tolOver
	EvaluateResourceBudgets(profile, m)
	if m.Passed {
		t.Fatalf("raw 4.02 over 4-core budget passed: %v", m.Violations)
	}

	// Multi-process USER_HZ fallback: each process tick counter is independently
	// quantized, so a 2-process tree at ~1.02 cores over 1s is within its
	// 2-tick (0.02-core) tolerance at a 1-core budget/cap, while 1.03 fails.
	twoProc := []resourceSample{
		{at: t0, cpu: 0, mode: "proc", counterCount: 2, resolutionNanos: procTickResolutionNanos},
		{at: t0.Add(time.Second), cpu: 102, mode: "proc", counterCount: 2, resolutionNanos: procTickResolutionNanos},
	}
	raw2, tol2 := computeRawPeakCPUWithTolerance(twoProc, time.Second)
	if raw2 < 1.019 || raw2 > 1.021 || tol2 < 0.0199 || tol2 > 0.0201 {
		t.Fatalf("2-process tick raw/tol = %v/%v, want 1.02/0.02", raw2, tol2)
	}
	if display, anomaly := clampPeakCPUWithTolerance(raw2, tol2, 1); display != 1 || anomaly {
		t.Fatalf("2-process tick 1.02 boundary clamp = %v/%v, want 1/false", display, anomaly)
	}
	procProfile, _ := ProfileSpec("smoke")
	procProfile.Budgets.MocksCPUCores = 1
	procMetrics := &ResourceMetrics{}
	for _, name := range []string{"postgres", "ca", "mocks", "harness"} {
		comp := ComponentResource{Name: name, PeakRSSBytes: 1, MaxRSSBytes: 1 << 30, PeakCPUCores: 0.1, RawPeakCPUCores: 0.1, MaxCPUCores: 2}
		if name == "mocks" {
			comp.MaxCPUCores = 1
			comp.PeakCPUCores = display
			comp.RawPeakCPUCores = raw2
			comp.RawPeakCPUToleranceCores = tol2
		}
		procMetrics.Components = append(procMetrics.Components, comp)
	}
	procMetrics.Storage = &StorageMetrics{FreeBytes: 10 << 30, FreeBytesValid: true}
	EvaluateResourceBudgets(procProfile, procMetrics)
	if !procMetrics.Passed {
		t.Fatalf("2-process 1.02/1 tick boundary falsely failed: %v", procMetrics.Violations)
	}
	twoOver := []resourceSample{
		{at: t0, cpu: 0, mode: "proc", counterCount: 2, resolutionNanos: procTickResolutionNanos},
		{at: t0.Add(time.Second), cpu: 103, mode: "proc", counterCount: 2, resolutionNanos: procTickResolutionNanos},
	}
	raw2Over, tol2Over := computeRawPeakCPUWithTolerance(twoOver, time.Second)
	if raw2Over < 1.029 || raw2Over > 1.031 || tol2Over < 0.0199 || tol2Over > 0.0201 {
		t.Fatalf("2-process over tick raw/tol = %v/%v, want 1.03/0.02", raw2Over, tol2Over)
	}
	if display, anomaly := clampPeakCPUWithTolerance(raw2Over, tol2Over, 1); display != 1 || !anomaly {
		t.Fatalf("2-process tick 1.03 clamp = %v/%v, want 1/true", display, anomaly)
	}
	procMetrics.Components[2].PeakCPUCores = display
	procMetrics.Components[2].RawPeakCPUCores = raw2Over
	procMetrics.Components[2].RawPeakCPUToleranceCores = tol2Over
	EvaluateResourceBudgets(procProfile, procMetrics)
	if procMetrics.Passed {
		t.Fatalf("2-process 1.03/1 over-budget passed: %v", procMetrics.Violations)
	}

	// High-resolution schedstat samples at exactly 4 cores over 1s stay <=4
	// with only nanosecond-scale resolution tolerance.
	nsSamples := []resourceSample{
		{at: t0, cpu: 0, mode: "proc_ns"},
		{at: t0.Add(time.Second), cpu: 4_000_000_000, mode: "proc_ns"},
	}
	rawNS, tolNS := computeRawPeakCPUWithTolerance(nsSamples, time.Second)
	if rawNS != 4 || tolNS > 1e-6 {
		t.Fatalf("ns boundary raw/tol = %v/%v, want 4/<=1e-6", rawNS, tolNS)
	}
	if display, anomaly := clampPeakCPUWithTolerance(rawNS, tolNS, 4); display != 4 || anomaly {
		t.Fatalf("ns boundary clamp = %v/%v", display, anomaly)
	}

	// Multi-process/multi-thread collection: discover real child processes and
	// read per-thread schedstat in ns mode; total CPU must advance across a
	// busy multi-thread interval.
	child1 := sleepComponentSpec(t, "mocks")
	child2 := sleepComponentSpec(t, "mocks")
	pids := discoverProcTree([]int{os.Getpid()})
	found := map[int]bool{}
	for _, pid := range pids {
		found[pid] = true
	}
	for _, want := range []int{os.Getpid(), child1.PIDs[0], child2.PIDs[0]} {
		if !found[want] {
			t.Fatalf("discoverProcTree missing pid %d in %v", want, pids)
		}
	}
	cpu1, meta, rss, ok, at1 := collectProcTree([]int{os.Getpid()})
	if !ok || meta.mode != "proc_ns" || meta.counterCount < 1 || at1.IsZero() || rss == 0 {
		t.Fatalf("collectProcTree self = meta=%+v rss=%d ok=%v at=%v, want proc_ns multicore sample", meta, rss, ok, at1)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < runtime.NumCPU(); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x := uint64(1)
			for {
				select {
				case <-stop:
					return
				default:
					for j := 0; j < 100000; j++ {
						x = x*6364136223846793005 + 1442695040888963407
					}
				}
			}
		}()
	}
	time.Sleep(60 * time.Millisecond)
	close(stop)
	wg.Wait()
	time.Sleep(5 * time.Millisecond)
	cpu2, meta2, _, ok2, _ := collectProcTree([]int{os.Getpid()})
	if !ok2 || meta2.mode != "proc_ns" || cpu2 <= cpu1 {
		t.Fatalf("multi-thread CPU did not advance in proc_ns mode: %d -> %d meta=%+v", cpu1, cpu2, meta2)
	}
}

func TestReadProcTreeTickSnapshotCarriesPerProcessCounterCount(t *testing.T) {
	child1 := sleepComponentSpec(t, "mocks")
	child2 := sleepComponentSpec(t, "mocks")
	pids := []int{os.Getpid(), child1.PIDs[0], child2.PIDs[0]}
	ticks1, count, at1 := readProcTreeTickSnapshot(pids)
	if count != 3 || at1.IsZero() {
		t.Fatalf("tick snapshot count=%d at=%v, want 3 live process tick counters and non-zero anchored time", count, at1)
	}
	// The fallback helper must expose one resolution unit per quantized process
	// counter so a 2-process tree tolerance is 2 ticks, not 1.
	sample2 := resourceSample{mode: "proc", counterCount: 2, resolutionNanos: procTickResolutionNanos}
	if got := counterResolutionToleranceCores(sample2, time.Second); got < 0.0199 || got > 0.0201 {
		t.Fatalf("2-process proc tolerance over 1s = %v, want 0.02", got)
	}
	sampleNS := resourceSample{mode: "proc_ns", counterCount: 12, resolutionNanos: 1}
	if got := counterResolutionToleranceCores(sampleNS, time.Second); got <= 0 || got > 1e-6 {
		t.Fatalf("high-res 12-thread ns tolerance = %v, want tiny positive <1e-6", got)
	}
	if t2, _, _ := readProcTreeTickSnapshot(pids); t2 < ticks1 {
		t.Fatalf("process tick counters moved backwards: %d -> %d", ticks1, t2)
	}
	if _, alive := readProcTicks(os.Getpid()); !alive {
		t.Fatal("readProcTicks failed for self process")
	}
}
