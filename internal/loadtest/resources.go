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

type componentMonitor struct {
	name       string
	spec       ComponentSpec
	maxCPU     float64
	maxRSS     uint64
	peakRSS    uint64
	peakCPU    float64
	lastCPU    uint64 // ticks for proc, microseconds for cgroup
	lastAt     time.Time
	lastMode   string // "proc" or "cgroup"
	cgroupPath string
	cgroupOOM0 uint64
	samples    int
	oom        bool
	restarted  bool
}

// ResourceSampler samples /proc (or a Docker cgroup for containerized
// Postgres) and local-disk usage while a round runs.
type ResourceSampler struct {
	profile        BenchmarkProfile
	monitors       []*componentMonitor
	storage        StorageConfig
	mu             sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	done           chan struct{}
	started        bool
	stopped        bool
	storageMetrics StorageMetrics
	storageErrors  []string
	sampleEvery    time.Duration
	storageEvery   time.Duration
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

// Start begins periodic sampling. It is an error to start twice.
func (s *ResourceSampler) Start(parent context.Context) error {
	if s.started {
		return errors.New("resource sampler already started")
	}
	s.started = true
	s.ctx, s.cancel = context.WithCancel(parent)
	s.done = make(chan struct{})
	s.sampleStorage()
	for _, monitor := range s.monitors {
		s.sampleMonitor(monitor)
	}
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(s.sampleEvery)
		defer ticker.Stop()
		lastStorage := time.Now()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				for _, monitor := range s.monitors {
					s.sampleMonitor(monitor)
				}
				now := time.Now()
				if now.Sub(lastStorage) >= s.storageEvery {
					s.sampleStorage()
					lastStorage = now
				}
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
	if s.done != nil {
		<-s.done
	}
	for _, monitor := range s.monitors {
		s.sampleMonitor(monitor)
	}
	s.sampleStorage()
	s.stopped = true
	return s.result()
}

func (s *ResourceSampler) result() *ResourceMetrics {
	metrics := &ResourceMetrics{Passed: true}
	for _, monitor := range s.monitors {
		metrics.Components = append(metrics.Components, ComponentResource{
			Name:         monitor.name,
			PeakRSSBytes: monitor.peakRSS,
			MaxRSSBytes:  monitor.maxRSS,
			PeakCPUCores: monitor.peakCPU,
			MaxCPUCores:  monitor.maxCPU,
			OOM:          monitor.oom,
			Restarted:    monitor.restarted,
			Samples:      monitor.samples,
		})
	}
	s.mu.Lock()
	storage := s.storageMetrics
	storage.Errors = append([]string(nil), s.storageErrors...)
	s.mu.Unlock()
	metrics.Storage = &storage
	EvaluateResourceBudgets(s.profile, metrics)
	return metrics
}

// EvaluateResourceBudgets applies the section 1.2 component/storage budgets
// and sets Passed/Violations.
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
			violations = append(violations, fmt.Sprintf("%s peak RSS %d bytes exceeds budget %d bytes", component.Name, component.PeakRSSBytes, component.MaxRSSBytes))
		}
		if component.MaxCPUCores > 0 && component.PeakCPUCores > component.MaxCPUCores+0.001 {
			violations = append(violations, fmt.Sprintf("%s peak CPU %.3f cores exceeds budget %.3f", component.Name, component.PeakCPUCores, component.MaxCPUCores))
		}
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

func (s *ResourceSampler) sampleStorage() {
	var pgBytes, tempBytes uint64
	var errs []string
	if s.storage.PostgresDataContainer != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		n, err := postgresContainerDataSize(ctx, s.storage.PostgresDataContainer)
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
	monitor.samples++
	mode, cpuValue, rss, oom, restarted, readAt := sampleComponent(monitor)
	// Timestamp the CPU counter read itself, not the ticker schedule or the
	// later memory/OOM reads: a slow /proc walk or extra file read must not
	// make a full-interval CPU delta look like a shorter interval (which would
	// over-report cores).
	now := readAt
	if now.IsZero() {
		now = time.Now()
	}
	if rss > monitor.peakRSS {
		monitor.peakRSS = rss
	}
	if oom {
		monitor.oom = true
	}
	if restarted {
		monitor.restarted = true
	}
	if !monitor.lastAt.IsZero() && now.After(monitor.lastAt) && cpuValue >= monitor.lastCPU && mode == monitor.lastMode {
		elapsed := now.Sub(monitor.lastAt)
		// Ignore tiny final/start intervals: one 10 ms tick over a 1 ms
		// sample would otherwise look like 10 cores and falsely exceed the
		// component CPU budget.
		if elapsed >= 100*time.Millisecond {
			delta := float64(cpuValue-monitor.lastCPU) / (elapsed.Seconds() * cpuUnitsPerSecond(mode))
			if delta > monitor.peakCPU {
				monitor.peakCPU = delta
			}
		}
	}
	if mode == "proc" || mode == "proc_ns" || mode == "cgroup" {
		monitor.lastMode = mode
		monitor.lastCPU = cpuValue
		monitor.lastAt = now
	}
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

func sampleComponent(monitor *componentMonitor) (mode string, cpu uint64, rss uint64, oom bool, restarted bool, readAt time.Time) {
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
		return "", 0, 0, false, restarted, time.Time{}
	}
	if monitor.cgroupPath == "" {
		cpath := readDockerCgroupPath(alive[0])
		if cpath != "" && pathExists(filepath.Join("/sys/fs/cgroup", cpath)) {
			monitor.cgroupPath = filepath.Join("/sys/fs/cgroup", cpath)
		}
	}
	if monitor.cgroupPath != "" {
		if usage, ok := readCgroupCPU(monitor.cgroupPath); ok {
			readAt = time.Now()
			mem := readCgroupMemory(monitor.cgroupPath)
			oomKills, hasOOM := readCgroupOOM(monitor.cgroupPath)
			if hasOOM {
				if monitor.cgroupOOM0 == 0 && monitor.samples <= 1 {
					monitor.cgroupOOM0 = oomKills
				}
				if oomKills > monitor.cgroupOOM0 {
					oom = true
				}
			}
			if mem > monitor.peakRSS {
				// keep direct update too
				monitor.peakRSS = mem
			}
			return "cgroup", usage, mem, oom, restarted, readAt
		}
	}
	cpuValue, mode, rssSum, ok := collectProcTree(alive)
	readAt = time.Now()
	if !ok && len(alive) == 0 {
		return "", 0, 0, false, true, readAt
	}
	return mode, cpuValue, rssSum, false, restarted, readAt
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

func readCgroupMemory(path string) uint64 {
	var best uint64
	for _, name := range []string{"memory.peak", "memory.current"} {
		data, err := os.ReadFile(filepath.Join(path, name))
		if err != nil {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		if err == nil {
			if name == "memory.current" {
				// If memory.peak exists it is authoritative; still take max.
				if v > best {
					best = v
				}
				if _, err := os.Stat(filepath.Join(path, "memory.peak")); err == nil {
					continue
				}
				return v
			}
			if v > best {
				best = v
			}
			return v
		}
	}
	return best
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

func collectProcTree(roots []int) (cpu uint64, mode string, rssTotal uint64, ok bool) {
	var totalTicks, totalNanos, totalRSS uint64
	allNanos := true
	visited := make(map[int]bool)
	queue := append([]int(nil), roots...)
	anyAlive := false
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if pid <= 0 || visited[pid] {
			continue
		}
		visited[pid] = true
		info, ok := readProcInfo(pid)
		if !ok {
			continue
		}
		anyAlive = true
		totalTicks += info.ticks
		totalRSS += info.rss
		if nanos, ok := readProcCPUNs(pid); ok {
			totalNanos += nanos
		} else {
			allNanos = false
		}
		// Read the children of every thread in the thread group: os/exec may
		// fork from a non-leader Go runtime thread, so only the leader's
		// children file would miss spawned helpers. Scanning task entries is
		// still bounded to the monitored process tree instead of all /proc.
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
	if !anyAlive {
		return 0, "", 0, false
	}
	if allNanos {
		return totalNanos, "proc_ns", totalRSS, true
	}
	return totalTicks, "proc", totalRSS, true
}

// readProcCPUNs sums the nanosecond scheduler runtime of every thread in one
// process. /proc/<pid>/stat reports user+system time in 10 ms jiffies, which
// can over-report a four-core or two-core component at a 500 ms sample by
// ~1-2% at the budget boundary; schedstat is high-resolution and avoids that
// quantization false positive.
func readProcCPUNs(pid int) (uint64, bool) {
	tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil || len(tasks) == 0 {
		return 0, false
	}
	var total uint64
	read := 0
	for _, task := range tasks {
		if !task.IsDir() {
			continue
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/schedstat", pid, task.Name()))
		if err != nil {
			continue
		}
		fields := strings.Fields(string(data))
		if len(fields) == 0 {
			continue
		}
		nanos, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		total += nanos
		read++
	}
	if read == 0 {
		return 0, false
	}
	return total, true
}

func readProcInfo(pid int) (procInfo, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procInfo{}, false
	}
	closeIdx := bytes.LastIndexByte(data, ')')
	if closeIdx < 0 || closeIdx+2 >= len(data) {
		return procInfo{}, false
	}
	fields := bytes.Fields(data[closeIdx+2:])
	if len(fields) < 13 {
		return procInfo{}, false
	}
	ppid, err1 := strconv.Atoi(string(fields[1]))
	utime, err2 := strconv.ParseUint(string(fields[11]), 10, 64)
	stime, err3 := strconv.ParseUint(string(fields[12]), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return procInfo{}, false
	}
	var rss uint64
	if statm, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid)); err == nil {
		parts := strings.Fields(string(statm))
		if len(parts) >= 2 {
			if pages, err := strconv.ParseUint(parts[1], 10, 64); err == nil {
				rss = pages * uint64(os.Getpagesize())
			}
		}
	}
	return procInfo{pid: pid, ppid: ppid, ticks: utime + stime, rss: rss}, true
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

// Reference hardware from contract docs/performance-baseline.md §1.2.
const (
	ReferenceCPUCores = 12
	ReferenceMemoryMB = uint64(8192)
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
