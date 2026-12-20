package loadtest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ComponentSpec identifies one monitored process component. PIDs may point at
// a process tree root (for example the Postgres container init process).
type ComponentSpec struct {
	Name string
	PIDs []int
	Self bool
}

// ParseComponentSpec parses "name=pid:123,456" or "name=self".
func ParseComponentSpec(raw string) (ComponentSpec, error) {
	name, value, ok := strings.Cut(strings.TrimSpace(raw), "=")
	if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(value) == "" {
		return ComponentSpec{}, fmt.Errorf("component spec %q must be name=pid:1,2 or name=self", raw)
	}
	spec := ComponentSpec{Name: strings.TrimSpace(name)}
	value = strings.TrimSpace(value)
	if value == "self" {
		spec.Self = true
		return spec, nil
	}
	if !strings.HasPrefix(value, "pid:") {
		return ComponentSpec{}, fmt.Errorf("component spec %q must use pid: or self", raw)
	}
	for _, part := range strings.Split(strings.TrimPrefix(value, "pid:"), ",") {
		pid, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || pid <= 0 {
			return ComponentSpec{}, fmt.Errorf("component spec %q has invalid pid %q", raw, part)
		}
		spec.PIDs = append(spec.PIDs, pid)
	}
	if len(spec.PIDs) == 0 {
		return ComponentSpec{}, fmt.Errorf("component spec %q has no pids", raw)
	}
	return spec, nil
}

// StorageConfig configures local-disk budget sampling. PostgresDataDir is the
// local PGDATA (including its pg_wal directory); PostgresDataContainer, when
// set, samples PGDATA+WAL inside that running container instead (needed when
// PGDATA is container-owned/0700 and the host runner runs non-root). TempDirs
// are temporary keys, logs and scratch space. NAS/evidence paths must never be
// passed here.
type StorageConfig struct {
	PostgresDataDir       string
	PostgresDataContainer string
	TempDirs              []string
	FreeSpacePath         string
}

// Resource sampling phases. Component CPU/RSS budgets are evaluated only for
// the fixed measurement window (warmup end through measure end); warmup,
// post-window drain, export/verify and cleanup are reported separately.
const (
	ResourcePhaseWarmup     = "warmup"
	ResourcePhaseMeasure    = "measure"
	ResourcePhasePostWindow = "post_window"
	ResourcePhaseExport     = "export_verify"
	ResourcePhaseCleanup    = "cleanup"

	// resourceMinCPUWindow is the minimum cumulative counter interval used to
	// derive a CPU peak. Short sampling ticks or scheduler stalls can never make
	// a single delta appear as an impossible core count.
	resourceMinCPUWindow = time.Second
)

// PhaseResourceMetrics records sampled peaks in one resource phase.
type PhaseResourceMetrics struct {
	Samples                  int     `json:"samples"`
	PeakRSSBytes             uint64  `json:"peak_rss_bytes"`
	PeakCPUCores             float64 `json:"peak_cpu_cores"`
	RawPeakCPUCores          float64 `json:"raw_peak_cpu_cores"`
	RawPeakCPUToleranceCores float64 `json:"raw_peak_cpu_tolerance_cores,omitempty"`
}

// ResourceWindow records which wall-clock window governs the component
// CPU/RSS budget assertions; everything outside it is reported separately.
type ResourceWindow struct {
	BudgetScope         string    `json:"budget_scope"`
	MeasureStartedAt    time.Time `json:"measure_started_at,omitempty"`
	MeasureEndedAt      time.Time `json:"measure_ended_at,omitempty"`
	MeasureSeconds      float64   `json:"measure_seconds,omitempty"`
	MinCPUWindowSeconds float64   `json:"min_cpu_window_seconds"`
}

type resourceSample struct {
	at              time.Time
	phase           string
	cpu             uint64
	mode            string
	counterCount    int     // independently quantized cumulative counters summed
	resolutionNanos float64 // quantization step per counter in nanoseconds
	rss             uint64
	oom             bool
	restarted       bool
}

// cpuSampleMeta carries per-sample CPU counter resolution metadata so
// tolerance is computed from the actual collection mode/counter count rather
// than a fixed single-counter assumption.
type cpuSampleMeta struct {
	mode            string
	counterCount    int
	resolutionNanos float64
}

type componentMonitor struct {
	name             string
	spec             ComponentSpec
	maxCPU           float64
	maxRSS           uint64
	cgroupPath       string
	cgroupOOM0       uint64
	cgroupMemoryPeak uint64
	oom              bool
	restarted        bool
	totalSamples     int
	physicalCap      float64
	samples          []resourceSample
}

// ResourceSampler samples /proc (or a Docker cgroup for containerized
// Postgres) and local-disk usage while a round runs. Monitor sampling and
// blocking storage probes run in separate goroutines so a slow `docker exec du`
// cannot stall CPU/RSS sampling or distort its interval.
type ResourceSampler struct {
	profile        BenchmarkProfile
	monitors       []*componentMonitor
	storage        StorageConfig
	mu             sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	started        bool
	stopped        bool
	storageMetrics StorageMetrics
	storageErrors  []string
	sampleEvery    time.Duration
	storageEvery   time.Duration
	phase          string
	measureStart   time.Time
	measureEnd     time.Time
}

// Test seams for failure-path sampling tests. Production uses the OS calls.
var (
	walkDirFunc    = filepath.WalkDir
	statfsFunc     = syscall.Statfs
	dockerExecFunc = dockerExecOutput
)

// dockerExecOutput runs `docker exec <container> <args...>` and returns its
// combined output. The container data directory is expected to contain PGDATA
// (and pg_wal), owned by the container's postgres user.
func dockerExecOutput(ctx context.Context, container string, args ...string) ([]byte, error) {
	cmdArgs := append([]string{"exec", container}, args...)
	return exec.CommandContext(ctx, "docker", cmdArgs...).CombinedOutput()
}

// NewResourceSampler builds a sampler with profile budgets attached to each
// component by name.
func NewResourceSampler(profile BenchmarkProfile, specs []ComponentSpec, storage StorageConfig) *ResourceSampler {
	s := &ResourceSampler{
		profile: profile, storage: storage,
		ctx: context.Background(), cancel: func() {},
		sampleEvery: 500 * time.Millisecond, storageEvery: 2 * time.Second,
		phase: ResourcePhaseWarmup,
	}
	for _, spec := range specs {
		monitor := &componentMonitor{name: spec.Name, spec: spec}
		switch spec.Name {
		case "postgres":
			monitor.maxCPU = profile.Budgets.PostgresCPUCores
			monitor.maxRSS = profile.Budgets.PostgresRSSBytes
		case "ca":
			monitor.maxCPU = profile.Budgets.CACores
			monitor.maxRSS = profile.Budgets.CARSSBytes
		case "mocks":
			monitor.maxCPU = profile.Budgets.MocksCPUCores
			monitor.maxRSS = profile.Budgets.MocksRSSBytes
		case "harness":
			monitor.maxCPU = profile.Budgets.HarnessCPUCores
			monitor.maxRSS = profile.Budgets.HarnessRSSBytes
		}
		s.monitors = append(s.monitors, monitor)
	}
	return s
}

// SetMeasureWindow sets the fixed measurement window (warmup end -> measure
// end). Component budget peaks are computed only from samples in this window
// when set; warmup/drain/export/cleanup are reported separately.
func (s *ResourceSampler) SetMeasureWindow(start, end time.Time) {
	s.mu.Lock()
	s.measureStart = start
	s.measureEnd = end
	s.mu.Unlock()
}

// SetPhase marks a named post-measurement phase (export/verify or cleanup) so
// those samples are reported separately from the measurement window.
func (s *ResourceSampler) SetPhase(phase string) {
	s.mu.Lock()
	s.phase = phase
	s.mu.Unlock()
}

func (s *ResourceSampler) currentPhase(at time.Time) string {
	s.mu.Lock()
	phase, start, end := s.phase, s.measureStart, s.measureEnd
	s.mu.Unlock()
	if phase == ResourcePhaseExport || phase == ResourcePhaseCleanup {
		return phase
	}
	if start.IsZero() || end.IsZero() {
		// Before the workload publishes its measurement window (or in
		// sampler-only unit tests) samples are provisional warmup; result()
		// maps them into the measurement bucket when no window was ever set.
		return ResourcePhaseWarmup
	}
	if at.Before(start) {
		return ResourcePhaseWarmup
	}
	if at.After(end) {
		return ResourcePhasePostWindow
	}
	return ResourcePhaseMeasure
}

// Start begins periodic sampling. It is an error to start twice.
func (s *ResourceSampler) Start(parent context.Context) error {
	if s.started {
		return errors.New("resource sampler already started")
	}
	s.started = true
	s.ctx, s.cancel = context.WithCancel(parent)
	s.sampleAllMonitors()
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(s.sampleEvery)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.sampleAllMonitors()
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		s.sampleStorage(s.ctx)
		ticker := time.NewTicker(s.storageEvery)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.sampleStorage(s.ctx)
			}
		}
	}()
	return nil
}

// Stop stops sampling, takes final samples and returns evaluated metrics.
func (s *ResourceSampler) Stop() *ResourceMetrics {
	if !s.started || s.stopped {
		if s.started && s.stopped {
			return s.result()
		}
		return &ResourceMetrics{Passed: false, Violations: []string{"resource sampler was not started"}}
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
	s.sampleAllMonitors()
	s.sampleStorage(context.Background())
	s.stopped = true
	return s.result()
}

func (s *ResourceSampler) sampleAllMonitors() {
	for _, monitor := range s.monitors {
		s.sampleMonitor(monitor)
	}
}

func (s *ResourceSampler) result() *ResourceMetrics {
	metrics := &ResourceMetrics{Passed: true}
	s.mu.Lock()
	start, end := s.measureStart, s.measureEnd
	s.mu.Unlock()
	window := &ResourceWindow{
		BudgetScope:         "component CPU/RSS budget assertions apply to the fixed measurement window (warmup end -> measure end); warmup/post_window/export_verify/cleanup are reported separately and are not used for component budget peaks; OOM/restart flags and storage cover the full round",
		MinCPUWindowSeconds: resourceMinCPUWindow.Seconds(),
	}
	if !start.IsZero() && !end.IsZero() {
		window.MeasureStartedAt = start.UTC()
		window.MeasureEndedAt = end.UTC()
		window.MeasureSeconds = end.Sub(start).Seconds()
	}
	metrics.Window = window

	s.mu.Lock()
	var anomalies []string
	for _, monitor := range s.monitors {
		phases := make(map[string]PhaseResourceMetrics)
		cpuSamples := make(map[string][]resourceSample)
		var fullRoundPeakRSS uint64
		for _, sample := range monitor.samples {
			if sample.rss > fullRoundPeakRSS {
				fullRoundPeakRSS = sample.rss
			}
			phase := sample.phase
			if start.IsZero() || end.IsZero() {
				if phase != ResourcePhaseExport && phase != ResourcePhaseCleanup {
					phase = ResourcePhaseMeasure
				}
			} else if phase != ResourcePhaseExport && phase != ResourcePhaseCleanup {
				switch {
				case sample.at.Before(start):
					phase = ResourcePhaseWarmup
				case sample.at.After(end):
					phase = ResourcePhasePostWindow
				default:
					phase = ResourcePhaseMeasure
				}
			}
			if phase == "" {
				phase = ResourcePhaseMeasure
			}
			pr := phases[phase]
			pr.Samples++
			if sample.rss > pr.PeakRSSBytes {
				pr.PeakRSSBytes = sample.rss
			}
			phases[phase] = pr
			if sample.mode != "" {
				cpuSamples[phase] = append(cpuSamples[phase], sample)
			}
			if sample.oom {
				monitor.oom = true
			}
			if sample.restarted {
				monitor.restarted = true
			}
		}
		for phase, list := range cpuSamples {
			pr := phases[phase]
			raw, tolerance := computeRawPeakCPUWithTolerance(list, resourceMinCPUWindow)
			display, anomaly := clampPeakCPUWithTolerance(raw, tolerance, monitor.physicalCap)
			pr.RawPeakCPUCores = raw
			pr.RawPeakCPUToleranceCores = tolerance
			pr.PeakCPUCores = display
			phases[phase] = pr
			if anomaly {
				anomalies = append(anomalies, fmt.Sprintf("%s phase %s raw CPU %.3f cores exceeds physical affinity/online cap %.3f cores beyond %.3f-core counter resolution (clamped display %.3f; budget evaluation uses raw)",
					monitor.name, phase, raw, monitor.physicalCap, tolerance, display))
			}
		}
		measure := phases[ResourcePhaseMeasure]
		metrics.Components = append(metrics.Components, ComponentResource{
			Name:                      monitor.name,
			PeakRSSBytes:              measure.PeakRSSBytes,
			MaxRSSBytes:               monitor.maxRSS,
			PeakCPUCores:              measure.PeakCPUCores,
			RawPeakCPUCores:           measure.RawPeakCPUCores,
			RawPeakCPUToleranceCores:  measure.RawPeakCPUToleranceCores,
			MaxCPUCores:               monitor.maxCPU,
			FullRoundPeakRSSBytes:     fullRoundPeakRSS,
			CumulativeMemoryPeakBytes: monitor.cgroupMemoryPeak,
			OOM:                       monitor.oom,
			Restarted:                 monitor.restarted,
			Samples:                   len(monitor.samples),
			MeasurementSamples:        measure.Samples,
			Phases:                    phases,
		})
	}
	storage := s.storageMetrics
	storage.Errors = append([]string(nil), s.storageErrors...)
	metrics.Storage = &storage
	metrics.Anomalies = anomalies
	s.mu.Unlock()
	EvaluateResourceBudgets(s.profile, metrics)
	return metrics
}

// EvaluateResourceBudgets applies the section 1.2 component/storage budgets
// and sets Passed/Violations. Component peaks are the measurement-window
// values; storage covers the full round.
func EvaluateResourceBudgets(profile BenchmarkProfile, metrics *ResourceMetrics) {
	if metrics == nil {
		return
	}
	var violations []string
	present := make(map[string]ComponentResource, len(metrics.Components))
	for _, component := range metrics.Components {
		present[component.Name] = component
		if component.OOM {
			violations = append(violations, fmt.Sprintf("%s experienced OOM", component.Name))
		}
		if component.Restarted {
			violations = append(violations, fmt.Sprintf("%s process restarted/disappeared", component.Name))
		}
		if component.MaxRSSBytes > 0 && component.PeakRSSBytes > component.MaxRSSBytes {
			violations = append(violations, fmt.Sprintf("%s measurement-window peak RSS %d bytes exceeds budget %d bytes", component.Name, component.PeakRSSBytes, component.MaxRSSBytes))
		}
		rawCPU := component.RawPeakCPUCores
		if rawCPU == 0 {
			// Backward-compatible for manually constructed metrics/tests that do
			// not populate the raw field.
			rawCPU = component.PeakCPUCores
		}
		if component.MaxCPUCores > 0 && rawCPU > component.MaxCPUCores+component.RawPeakCPUToleranceCores+1e-9 {
			violations = append(violations, fmt.Sprintf("%s measurement-window raw peak CPU %.3f cores exceeds budget %.3f (counter resolution tolerance %.3f)",
				component.Name, rawCPU, component.MaxCPUCores, component.RawPeakCPUToleranceCores))
		}
	}
	if len(metrics.Anomalies) > 0 {
		violations = append(violations, fmt.Sprintf("RESOURCE_SAMPLING_ANOMALY: %s", strings.Join(metrics.Anomalies, "; ")))
	}
	for _, name := range []string{"postgres", "ca", "mocks", "harness"} {
		if _, ok := present[name]; !ok {
			violations = append(violations, fmt.Sprintf("%s component was not sampled", name))
		}
	}
	if metrics.Storage != nil {
		st := metrics.Storage
		st.PostgresDataMax = profile.Budgets.PostgresDataMaxBytes
		st.TempMax = profile.Budgets.TempMaxBytes
		st.TotalMax = profile.Budgets.LocalPeakBytes
		st.FreeMin = profile.Budgets.FreeSpaceMinBytes
		if st.TotalMax == 0 && (st.PostgresDataMax > 0 || st.TempMax > 0) {
			st.TotalMax = st.PostgresDataMax + st.TempMax
		}
		if len(st.Errors) > 0 {
			violations = append(violations, fmt.Sprintf("storage: sampler errors: %v", st.Errors))
		}
		if !st.FreeBytesValid || st.FreeBytes == 0 {
			violations = append(violations, "storage: free space could not be determined (missing or zero)")
		}
		if st.PostgresDataMax > 0 && st.PostgresDataBytes > st.PostgresDataMax {
			violations = append(violations, fmt.Sprintf("storage: postgres data+WAL %d bytes exceeds budget %d bytes", st.PostgresDataBytes, st.PostgresDataMax))
		}
		if st.TempMax > 0 && st.TempBytes > st.TempMax {
			violations = append(violations, fmt.Sprintf("storage: temp files %d bytes exceeds budget %d bytes", st.TempBytes, st.TempMax))
		}
		if st.TotalMax > 0 && st.TotalPeakBytes > st.TotalMax {
			violations = append(violations, fmt.Sprintf("storage: local total peak %d bytes exceeds budget %d bytes", st.TotalPeakBytes, st.TotalMax))
		}
		if st.FreeBytesValid && st.FreeMin > 0 && st.FreeBytes < st.FreeMin {
			violations = append(violations, fmt.Sprintf("storage: free space %d bytes is below required %d bytes", st.FreeBytes, st.FreeMin))
		}
	} else {
		violations = append(violations, "storage metrics are missing")
	}
	metrics.Violations = violations
	metrics.Passed = len(violations) == 0
}

func (s *ResourceSampler) sampleStorage(ctx context.Context) {
	var pgBytes, tempBytes uint64
	var errs []string
	if s.storage.PostgresDataContainer != "" {
		opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		n, err := postgresContainerDataSize(opCtx, s.storage.PostgresDataContainer)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("postgres data container %s: %v", s.storage.PostgresDataContainer, err))
		} else {
			pgBytes = n
		}
	} else if s.storage.PostgresDataDir != "" {
		n, err := directorySize(s.storage.PostgresDataDir)
		if err != nil {
			errs = append(errs, fmt.Sprintf("postgres data directory %s: %v", s.storage.PostgresDataDir, err))
		} else {
			pgBytes = n
		}
	}
	for _, dir := range s.storage.TempDirs {
		if dir == "" {
			continue
		}
		n, err := directorySize(dir)
		if err != nil {
			errs = append(errs, fmt.Sprintf("temp directory %s: %v", dir, err))
		} else {
			tempBytes += n
		}
	}
	freePath := s.storage.FreeSpacePath
	if freePath == "" {
		freePath = s.storage.PostgresDataDir
	}
	if freePath == "" && len(s.storage.TempDirs) > 0 {
		freePath = s.storage.TempDirs[0]
	}
	var free uint64
	freeValid := false
	if freePath == "" {
		errs = append(errs, "free-space path is not configured")
	} else {
		info, err := os.Stat(freePath)
		if err != nil {
			errs = append(errs, fmt.Sprintf("stat free-space path %s: %v", freePath, err))
		} else {
			if !info.IsDir() {
				freePath = filepath.Dir(freePath)
			}
			var stat syscall.Statfs_t
			if err := statfsFunc(freePath, &stat); err != nil {
				errs = append(errs, fmt.Sprintf("statfs free-space path %s: %v", freePath, err))
			} else if stat.Bavail == 0 || stat.Bsize == 0 {
				errs = append(errs, fmt.Sprintf("statfs free-space path %s returned zero capacity", freePath))
			} else {
				free = uint64(stat.Bavail) * uint64(stat.Bsize)
				if free == 0 {
					errs = append(errs, fmt.Sprintf("free space for %s reported zero", freePath))
				} else {
					freeValid = true
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.storageMetrics
	if pgBytes > st.PostgresDataBytes {
		st.PostgresDataBytes = pgBytes
	}
	if tempBytes > st.TempBytes {
		st.TempBytes = tempBytes
	}
	total := pgBytes + tempBytes
	if total > st.TotalPeakBytes {
		st.TotalPeakBytes = total
	}
	if freeValid {
		st.FreeBytes = free
		st.FreeBytesValid = true
	} else if len(errs) > 0 {
		st.FreeBytes = 0
		st.FreeBytesValid = false
	}
	for _, message := range errs {
		found := false
		for _, existing := range s.storageErrors {
			if existing == message {
				found = true
				break
			}
		}
		if !found && len(s.storageErrors) < 50 {
			s.storageErrors = append(s.storageErrors, message)
		}
	}
}

// postgresContainerDataSize measures PGDATA+WAL through the running Postgres
// container so non-root runners never walk container-owned host bind mounts.
// Errors and malformed output fail closed.
func postgresContainerDataSize(ctx context.Context, container string) (uint64, error) {
	container = strings.TrimSpace(container)
	if container == "" {
		return 0, errors.New("postgres data container is empty")
	}
	output, err := dockerExecFunc(ctx, container, "du", "-sb", "/var/lib/postgresql/data")
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail != "" {
			return 0, fmt.Errorf("docker exec du failed: %w (output: %s)", err, detail)
		}
		return 0, fmt.Errorf("docker exec du failed: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) != 1 {
		return 0, fmt.Errorf("unexpected du output %q", strings.TrimSpace(string(output)))
	}
	fields := strings.Fields(lines[0])
	if len(fields) == 0 || len(fields) > 2 {
		return 0, fmt.Errorf("malformed du output %q", strings.TrimSpace(string(output)))
	}
	bytes, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("malformed du byte count %q: %w", fields[0], err)
	}
	return bytes, nil
}

func directorySize(root string) (uint64, error) {
	if root == "" {
		return 0, nil
	}
	var total uint64
	err := walkDirFunc(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			// A directory being removed/replaced between ReadDir and WalkDir
			// is a real sampling failure. A single child file renaming away
			// mid-walk (the WORM exporter writes a temp file then atomically
			// renames it while the sampler runs) is not a missing directory;
			// skip only that vanished child and keep all other errors closed.
			if path != root && errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("walk %s: %w", path, walkErr)
		}
		info, err := entry.Info()
		if err != nil {
			if path != root && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("stat %s: %w", path, err)
		}
		if !info.IsDir() && info.Size() > 0 {
			total += uint64(info.Size())
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

func (s *ResourceSampler) sampleMonitor(monitor *componentMonitor) {
	monitor.totalSamples++
	meta, cpuValue, rss, oom, restarted, capCores, readAt := sampleComponent(monitor)
	now := readAt
	if now.IsZero() {
		now = time.Now()
	}
	if capCores > 0 {
		monitor.physicalCap = capCores
	}
	phase := s.currentPhase(now)
	s.mu.Lock()
	monitor.samples = append(monitor.samples, resourceSample{
		at: now, phase: phase, cpu: cpuValue, mode: meta.mode,
		counterCount: meta.counterCount, resolutionNanos: meta.resolutionNanos,
		rss: rss, oom: oom, restarted: restarted,
	})
	if oom {
		monitor.oom = true
	}
	if restarted {
		monitor.restarted = true
	}
	s.mu.Unlock()
}

func cpuUnitsPerSecond(mode string) float64 {
	switch mode {
	case "cgroup":
		return 1_000_000 // cpu.stat usage_usec
	case "proc_ns":
		return 1_000_000_000 // schedstat runtime nanoseconds
	default:
		return 100 // Linux USER_HZ CLK_TCK
	}
}

const procTickResolutionNanos = 1_000_000_000.0 / 100.0 // USER_HZ=100 => 10ms jiffy

// sampleCounterResolution resolves the quantization step metadata for a
// sample. Synthetic/legacy samples that only populate mode default to one
// counter at that mode's native resolution.
func sampleCounterResolution(sample resourceSample) (count int, resolutionNanos float64) {
	count = sample.counterCount
	if count < 1 {
		count = 1
	}
	resolutionNanos = sample.resolutionNanos
	if resolutionNanos > 0 {
		return count, resolutionNanos
	}
	switch sample.mode {
	case "proc_ns":
		return count, 1
	case "cgroup":
		return count, 1_000 // usage_usec
	case "proc":
		return count, procTickResolutionNanos
	default:
		units := cpuUnitsPerSecond(sample.mode)
		if units <= 0 {
			return count, 0
		}
		return count, 1_000_000_000.0 / units
	}
}

// counterResolutionToleranceCores returns the maximum over-report caused by
// summing independently quantized cumulative counters over an elapsed
// interval: counterCount steps of resolutionNanos each, converted to cores.
// proc_ns (schedstat, 1ns/thread) and cgroup usage_usec (1us) have tiny
// tolerance even across threads; the USER_HZ jiffy fallback (10ms per process
// tick counter) scales by the number of independently quantized process
// counters, e.g. a 2-process mocks tree has 2 ticks over ~1s => 0.02 cores.
// The raw peak is never reduced; tolerance is used only to distinguish a
// boundary quantization artifact from a real budget/cap overrun.
func counterResolutionToleranceCores(sample resourceSample, elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return 0
	}
	count, resolutionNanos := sampleCounterResolution(sample)
	if resolutionNanos <= 0 {
		return 0
	}
	return float64(count) * resolutionNanos / (elapsed.Seconds() * 1_000_000_000.0)
}

// computeRawPeakCPUWithTolerance derives the raw CPU peak from cumulative
// counter samples using only intervals at least minWindow long, plus the
// quantization tolerance of the winning interval. Consecutive short intervals
// (ticker catch-up, a stalled sampler, or CPU read timestamping jitter) can
// never produce a physically impossible peak. No capability or quota clamping
// is applied to the raw value.
func computeRawPeakCPUWithTolerance(samples []resourceSample, minWindow time.Duration) (raw, tolerance float64) {
	if len(samples) < 2 {
		return 0, 0
	}
	if minWindow <= 0 {
		minWindow = resourceMinCPUWindow
	}
	best := 0.0
	bestTol := 0.0
	for j := 1; j < len(samples); j++ {
		sj := samples[j]
		if sj.mode == "" || sj.at.IsZero() {
			continue
		}
		for i := j - 1; i >= 0; i-- {
			si := samples[i]
			if si.mode != sj.mode || si.mode == "" || si.at.IsZero() {
				break
			}
			elapsed := sj.at.Sub(si.at)
			if elapsed < minWindow {
				continue
			}
			if sj.cpu < si.cpu {
				break
			}
			rate := float64(sj.cpu-si.cpu) / (elapsed.Seconds() * cpuUnitsPerSecond(sj.mode))
			tol := counterResolutionToleranceCores(sj, elapsed)
			if rate > best || (rate == best && tol > bestTol) {
				best = rate
				bestTol = tol
			}
		}
	}
	if best < 0 {
		best = 0
	}
	return best, bestTol
}

func computeRawPeakCPU(samples []resourceSample, minWindow time.Duration) float64 {
	raw, _ := computeRawPeakCPUWithTolerance(samples, minWindow)
	return raw
}

// clampPeakCPUWithTolerance clamps only the display value to the true
// physical process affinity/online CPU cap (never to a cgroup CFS quota that
// can be exceeded over sub-second windows). A raw value above the cap beyond
// the counter quantization tolerance is flagged as a sampling anomaly; a
// boundary value within one counter resolution unit is displayed at the cap
// without losing the raw value or tolerance.
func clampPeakCPUWithTolerance(raw, tolerance, physicalCap float64) (display float64, anomaly bool) {
	if raw < 0 {
		raw = 0
	}
	if physicalCap > 0 && raw > physicalCap {
		if raw > physicalCap+tolerance+1e-9 {
			return physicalCap, true
		}
		return physicalCap, false
	}
	return raw, false
}

// clampPeakCPU is the zero-tolerance display clamp helper used by unit tests.
func clampPeakCPU(raw, physicalCap float64) (display float64, anomaly bool) {
	return clampPeakCPUWithTolerance(raw, 0, physicalCap)
}

// computePeakCPU returns the display CPU peak (raw clamped only to the true
// physical affinity/online cap). Budget evaluation uses RawPeakCPUCores.
func computePeakCPU(samples []resourceSample, minWindow time.Duration, physicalCap float64) float64 {
	display, _ := clampPeakCPU(computeRawPeakCPU(samples, minWindow), physicalCap)
	return display
}

func sampleComponent(monitor *componentMonitor) (meta cpuSampleMeta, cpu uint64, rss uint64, oom bool, restarted bool, physicalCap float64, readAt time.Time) {
	pids := monitor.spec.PIDs
	if monitor.spec.Self || len(pids) == 0 {
		pids = []int{os.Getpid()}
	}
	alive := make([]int, 0, len(pids))
	for _, pid := range pids {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			if !monitor.spec.Self {
				restarted = true
			}
			continue
		}
		alive = append(alive, pid)
	}
	if len(alive) == 0 {
		return cpuSampleMeta{}, 0, 0, false, restarted, 0, time.Time{}
	}
	physicalCap = componentPhysicalCPUCap(alive)
	if monitor.cgroupPath == "" {
		cpath := readDockerCgroupPath(alive[0])
		if cpath != "" && pathExists(filepath.Join("/sys/fs/cgroup", cpath)) {
			monitor.cgroupPath = filepath.Join("/sys/fs/cgroup", cpath)
		}
	}
	if monitor.cgroupPath != "" {
		before := time.Now()
		usage, ok := readCgroupCPU(monitor.cgroupPath)
		after := time.Now()
		if ok {
			readAt = before.Add(after.Sub(before) / 2)
			// Cgroup CFS quota is intentionally NOT used as a clamp for a
			// >=1s rolling window: quota throttles can make a short anomalous
			// sample exceed the quota and must surface as a raw budget failure
			// or RESOURCE_SAMPLING_ANOMALY rather than being hidden.
			mem := readCgroupMemory(monitor.cgroupPath)
			if peak, peakOK := readCgroupMemoryPeak(monitor.cgroupPath); peakOK && peak > monitor.cgroupMemoryPeak {
				monitor.cgroupMemoryPeak = peak
			}
			oomKills, hasOOM := readCgroupOOM(monitor.cgroupPath)
			if hasOOM {
				if monitor.cgroupOOM0 == 0 && monitor.totalSamples <= 1 {
					monitor.cgroupOOM0 = oomKills
				}
				if oomKills > monitor.cgroupOOM0 {
					oom = true
				}
			}
			return cpuSampleMeta{mode: "cgroup", counterCount: 1, resolutionNanos: 1_000}, usage, mem, oom, restarted, physicalCap, readAt
		}
	}
	cpuValue, meta, rssSum, ok, readAt := collectProcTree(alive)
	if !ok && len(alive) == 0 {
		return cpuSampleMeta{}, 0, 0, false, true, physicalCap, readAt
	}
	return meta, cpuValue, rssSum, false, restarted, physicalCap, readAt
}

// componentPhysicalCPUCap detects the process affinity union and any cgroup
// CPU quota for the monitored PIDs. It is used only to clamp impossible
// measurement artifacts; it does not replace the fixed profile budget.
func componentPhysicalCPUCap(pids []int) float64 {
	union := make(map[int]struct{})
	for _, pid := range pids {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(line, "Cpus_allowed_list:") {
				continue
			}
			value := strings.TrimSpace(strings.TrimPrefix(line, "Cpus_allowed_list:"))
			for _, cpu := range parseCPUList(value) {
				union[cpu] = struct{}{}
			}
		}
	}
	if len(union) == 0 {
		return 0
	}
	return float64(len(union))
}

func parseCPUList(value string) []int {
	var out []int
	for _, part := range strings.Split(strings.TrimSpace(value), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, hi = a, b
		}
		start, err1 := strconv.Atoi(lo)
		end, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || start < 0 || end < start || end-start > 4096 {
			continue
		}
		for cpu := start; cpu <= end; cpu++ {
			out = append(out, cpu)
		}
	}
	return out
}

func readDockerCgroupPath(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || parts[0] != "0" {
			continue
		}
		path := strings.TrimSpace(parts[2])
		if strings.Contains(path, "docker-") || strings.Contains(path, "/docker/") {
			return path
		}
	}
	return ""
}

func readCgroupCPU(path string) (uint64, bool) {
	data, err := os.ReadFile(filepath.Join(path, "cpu.stat"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "usage_usec" {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

// readCgroupMemory returns memory.current for per-sample/per-phase RSS peaks.
// memory.peak is cumulative since cgroup creation and must never be used as a
// phase sample (it would leak warmup/previous-round/export peaks into the
// measurement-window budget).
func readCgroupMemory(path string) uint64 {
	data, err := os.ReadFile(filepath.Join(path, "memory.current"))
	if err != nil {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// readCgroupMemoryPeak reads the kernel cumulative memory.peak for separate
// full-round reporting/context only; it is not fed into phase peaks or
// measurement-window budget assertions.
func readCgroupMemoryPeak(path string) (uint64, bool) {
	data, err := os.ReadFile(filepath.Join(path, "memory.peak"))
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readCgroupOOM(path string) (uint64, bool) {
	data, err := os.ReadFile(filepath.Join(path, "memory.events"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "oom_kill" {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				return v, true
			}
		}
	}
	return 0, true
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

type procInfo struct {
	pid   int
	ppid  int
	ticks uint64
	rss   uint64
}

// discoverProcTree walks the process tree roots including children forked from
// any runtime thread. It performs only directory/stat discovery (no CPU
// counters) so the caller can anchor CPU counter reads tightly afterwards.
func discoverProcTree(roots []int) []int {
	visited := make(map[int]bool)
	queue := append([]int(nil), roots...)
	var pids []int
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if pid <= 0 || visited[pid] {
			continue
		}
		visited[pid] = true
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			continue
		}
		pids = append(pids, pid)
		threads, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		if err != nil {
			continue
		}
		for _, thread := range threads {
			if !thread.IsDir() {
				continue
			}
			childrenData, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/children", pid, thread.Name()))
			if err != nil {
				continue
			}
			for _, field := range strings.Fields(string(childrenData)) {
				child, err := strconv.Atoi(field)
				if err == nil && child > 0 && !visited[child] {
					queue = append(queue, child)
				}
			}
		}
	}
	sort.Ints(pids)
	return pids
}

type procThreadRef struct {
	pid int
	tid string
}

func collectProcTree(roots []int) (cpu uint64, meta cpuSampleMeta, rssTotal uint64, ok bool, readAt time.Time) {
	pids := discoverProcTree(roots)
	if len(pids) == 0 {
		return 0, cpuSampleMeta{}, 0, false, time.Time{}
	}
	// RSS and thread-directory discovery happen before the CPU counter read so
	// they cannot widen the timestamp window.
	for _, pid := range pids {
		if statm, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid)); err == nil {
			parts := strings.Fields(string(statm))
			if len(parts) >= 2 {
				if pages, err := strconv.ParseUint(parts[1], 10, 64); err == nil {
					rssTotal += pages * uint64(os.Getpagesize())
				}
			}
		}
	}
	var threads []procThreadRef
	for _, pid := range pids {
		entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				threads = append(threads, procThreadRef{pid: pid, tid: entry.Name()})
			}
		}
	}
	sort.Slice(threads, func(i, j int) bool {
		if threads[i].pid != threads[j].pid {
			return threads[i].pid < threads[j].pid
		}
		return threads[i].tid < threads[j].tid
	})
	// Read high-resolution cumulative schedstat runtime (nanoseconds) across
	// all threads back-to-back. The timestamp is the midpoint of just this
	// counter read (tree/RSS/thread scanning excluded), and deterministic
	// sorted thread order keeps per-thread read offsets aligned across samples
	// so thread-scan skew cannot manufacture impossible peaks.
	before := time.Now()
	var totalNanos uint64
	readCount := 0
	for _, ref := range threads {
		if nanos, threadOK := readTaskCPUNs(ref.pid, ref.tid); threadOK {
			totalNanos += nanos
			readCount++
		}
	}
	after := time.Now()
	readAt = before.Add(after.Sub(before) / 2)
	if readCount > 0 {
		return totalNanos, cpuSampleMeta{mode: "proc_ns", counterCount: readCount, resolutionNanos: 1}, rssTotal, true, readAt
	}
	// Fallback only if schedstat is unavailable: process-wide jiffy counters.
	// Read only /proc/<pid>/stat between the weighted timestamps (RSS/statm was
	// already collected above), and count each independently quantized process
	// tick counter for the tolerance bound.
	totalTicks, tickCount, tickReadAt := readProcTreeTickSnapshot(pids)
	if tickCount == 0 {
		return 0, cpuSampleMeta{}, 0, false, tickReadAt
	}
	return totalTicks, cpuSampleMeta{mode: "proc", counterCount: tickCount, resolutionNanos: procTickResolutionNanos}, rssTotal, true, tickReadAt
}

func readProcTreeTickSnapshot(pids []int) (ticks uint64, counterCount int, readAt time.Time) {
	before := time.Now()
	for _, pid := range pids {
		t, alive := readProcTicks(pid)
		if alive {
			ticks += t
			counterCount++
		}
	}
	after := time.Now()
	return ticks, counterCount, before.Add(after.Sub(before) / 2)
}

func readTaskCPUNs(pid int, tid string) (uint64, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/schedstat", pid, tid))
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	nanos, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}
	return nanos, true
}

// readProcTicks reads only the process-wide utime+stime fields from
// /proc/<pid>/stat so the tick fallback's weighted timestamp window is not
// widened by statm/RSS reads (already collected before counters).
func readProcTicks(pid int) (uint64, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	closeIdx := bytes.LastIndexByte(data, ')')
	if closeIdx < 0 || closeIdx+2 >= len(data) {
		return 0, false
	}
	fields := bytes.Fields(data[closeIdx+2:])
	if len(fields) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseUint(string(fields[11]), 10, 64)
	stime, err2 := strconv.ParseUint(string(fields[12]), 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return utime + stime, true
}

// HostInfo records the measured runtime hardware and runner identity for the
// report. CPUCores is the effective affinity-aware runtime.NumCPU value.
type HostInfo struct {
	CPUCores     int    `json:"cpu_cores"`
	AffinityCPUs int    `json:"affinity_cpus"`
	MemoryMB     uint64 `json:"memory_mb"`
	SwapMB       uint64 `json:"swap_mb"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Kernel       string `json:"kernel,omitempty"`
	CI           bool   `json:"ci"`
	RunnerName   string `json:"runner_name,omitempty"`
	RunnerOS     string `json:"runner_os,omitempty"`
	RunnerImage  string `json:"runner_image,omitempty"`
}

// Reference hardware from contract docs/performance-baseline.md §1.2
// (contract-v1.5.3 VMware Linux VM: 16 vCPU, 16 GiB RAM, no swap).
const (
	ReferenceCPUCores = 16
	ReferenceMemoryMB = uint64(16384)
	ReferenceSwapMB   = uint64(0)
)

// EnvironmentAssessment compares the actual runner with the reference
// environment and records deviations in the machine-readable report. Thresholds
// are never relaxed when the environment differs.
type EnvironmentAssessment struct {
	ReferenceCPUCores  int      `json:"reference_cpu_cores"`
	ReferenceMemoryMB  uint64   `json:"reference_memory_mb"`
	ReferenceSwapMB    uint64   `json:"reference_swap_mb"`
	ActualCPUCores     int      `json:"actual_cpu_cores"`
	ActualMemoryMB     uint64   `json:"actual_memory_mb"`
	ActualSwapMB       uint64   `json:"actual_swap_mb"`
	MeetsReference     bool     `json:"meets_reference"`
	CPUDeviation       bool     `json:"cpu_deviation"`
	MemoryDeviation    bool     `json:"memory_deviation"`
	SwapDeviation      bool     `json:"swap_deviation"`
	HardwareDeviations []string `json:"hardware_deviations,omitempty"`
	ThresholdPolicy    string   `json:"threshold_policy"`
}

// AssessEnvironment records hardware deviations from the fixed reference
// environment. Missing/short readings are deviations, never silently ignored.
func AssessEnvironment(host HostInfo) EnvironmentAssessment {
	out := EnvironmentAssessment{
		ReferenceCPUCores: ReferenceCPUCores,
		ReferenceMemoryMB: ReferenceMemoryMB,
		ReferenceSwapMB:   ReferenceSwapMB,
		ActualCPUCores:    host.CPUCores,
		ActualMemoryMB:    host.MemoryMB,
		ActualSwapMB:      host.SwapMB,
		ThresholdPolicy:   "baseline thresholds unchanged; deviations recorded in report",
	}
	if host.CPUCores != ReferenceCPUCores {
		out.CPUDeviation = true
		out.HardwareDeviations = append(out.HardwareDeviations,
			fmt.Sprintf("cpu_cores=%d (reference=%d)", host.CPUCores, ReferenceCPUCores))
	}
	if host.MemoryMB != ReferenceMemoryMB {
		out.MemoryDeviation = true
		out.HardwareDeviations = append(out.HardwareDeviations,
			fmt.Sprintf("memory_mb=%d (reference=%d)", host.MemoryMB, ReferenceMemoryMB))
	}
	if host.SwapMB != ReferenceSwapMB {
		out.SwapDeviation = true
		out.HardwareDeviations = append(out.HardwareDeviations,
			fmt.Sprintf("swap_mb=%d (reference=%d, no swap required)", host.SwapMB, ReferenceSwapMB))
	}
	out.MeetsReference = len(out.HardwareDeviations) == 0
	return out
}

// ReadHostInfo reads static hardware/runner facts without external commands.
// CPUCores is the host logical CPU count from /proc/cpuinfo (not the harness's
// taskset affinity), while AffinityCPUs records the process affinity.
func ReadHostInfo() HostInfo {
	info := HostInfo{
		CPUCores:     runtime.NumCPU(),
		AffinityCPUs: runtime.NumCPU(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		CI:           os.Getenv("GITHUB_ACTIONS") == "true" || os.Getenv("CI") != "",
		RunnerName:   strings.TrimSpace(os.Getenv("RUNNER_NAME")),
		RunnerOS:     strings.TrimSpace(os.Getenv("RUNNER_OS")),
		RunnerImage:  strings.TrimSpace(os.Getenv("ImageOS")),
	}
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		count := 0
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "processor") {
				count++
			}
		}
		if count > 0 {
			info.CPUCores = count
		}
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					info.MemoryMB = kb / 1024
				}
			case "SwapTotal:":
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					info.SwapMB = kb / 1024
				}
			}
		}
	}
	return info
}
